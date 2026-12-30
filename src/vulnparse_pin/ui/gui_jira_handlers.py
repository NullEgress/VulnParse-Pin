# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Mixin providing /api/jira/* backend handlers for VppGuiApp with 5-minute metadata caching."""

from __future__ import annotations

import os
from pathlib import Path
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Tuple

from vulnparse_pin.integrations.jira.client import JiraClient
from vulnparse_pin.integrations.jira.owners_csv import import_owners_csv_text
from vulnparse_pin.integrations.jira.routing import (
    load_effective_routing_rules,
    overlay_in_memory_assets_rules,
    persist_gui_memory_overrides,
    sync_assets_d_rules_to_db,
)
from vulnparse_pin.io.pfhandler import FilePathError
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.integrations.jira.secrets import (
    is_keyring_available,
    load_jira_token,
    store_jira_token,
)
from vulnparse_pin.integrations.jira.sync import (
    JiraSyncEngine,
    prepare_sync_snapshot,
)
from vulnparse_pin.integrations.jira.validators import (
    DEFAULT_MAX_CREATE,
    JiraApiError,
    JiraCircuitBreakerError,
    JiraError,
    JiraOfflineError,
    build_safe_jira_browse_url,
    validate_auth_mode,
    validate_jira_base_url,
    validate_max_create,
    validate_owner_email,
    validate_project_key,
    validate_short_text_field,
)
from vulnparse_pin.storage.jira_repository import (
    get_jira_config,
    get_latest_jira_status_by_action,
    list_owner_routing_rules,
    upsert_jira_config,
)
from vulnparse_pin.utils.http_hardening import _redact_http_error_message

JIRA_METADATA_CACHE_TTL_SECONDS = 300.0  # 5 minutes
MAX_GUI_OWNERS_CSV_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_CACHED_PROJECTS_FOR_USERS = 25


def _parse_strict_bool(raw: Any, *, field_name: str, default: bool) -> bool:
    """Strictly parse a JSON boolean field (reject strings like 'false' or integers)."""
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise ValueError(f"'{field_name}' must be a JSON boolean (true or false).")
    return raw


class GuiJiraHandlersMixin:
    """Stateless Jira handoff routes mixed into ``VppGuiApp``."""

    config: Any
    dispatcher: Any
    pfh: Any
    _exec_lock: Any
    _jira_meta_lock: threading.Lock
    _jira_meta_cache: Dict[Tuple[str, str], Dict[str, Any]]

    def _init_jira_cache(self) -> None:
        self._jira_meta_lock = threading.Lock()
        self._jira_meta_cache = {}

    def _invalidate_jira_meta_cache(self) -> None:
        lock = getattr(self, "_jira_meta_lock", None)
        if lock is None:
            return
        with lock:
            self._jira_meta_cache.clear()

    def _is_gui_offline(self) -> bool:
        return bool(getattr(self.config, "offline", False))

    def _allow_private_jira(self) -> bool:
        return bool(getattr(self.config, "allow_private_jira", False))

    def _load_gui_assets_matcher(self) -> Optional[Any]:
        """
        Load configured GUI assets via canonical ``AssetContextMatcher.from_file(..., pfh=...)``.

        Explicitly checks symlinks/loops before ``os.lstat`` and returns ``None`` ONLY on
        ``FileNotFoundError`` (normalizing all other OS errors such as ELOOP/EACCES/ENOTDIR
        fail-closed to ``FilePathError``). Must be invoked under ``self._exec_lock``.
        """
        assets_path = getattr(self.config, "assets_path", None)
        if assets_path is None:
            return None
        raw = Path(assets_path).expanduser()
        try:
            _check_no_symlinks_or_loops(raw, label="Assets Config")
        except ValueError as exc:
            raise FilePathError(str(exc)) from exc
        try:
            os.lstat(str(raw))
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise FilePathError(f"Could not inspect Assets Config: {raw.name} ({exc})") from exc
        from vulnparse_pin.core.assets_context import AssetContextMatcher

        assets_pfh = self.dispatcher._pfh_for_assets(raw)
        return AssetContextMatcher.from_file(raw, pfh=assets_pfh)

    def _sanitize_assignable_users_for_gui(
        self,
        raw_users: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Expose human-readable displayName + emailAddress ONLY (never raw Jira accountId)."""
        out: List[Dict[str, Any]] = []
        seen_emails: set[str] = set()
        for u in raw_users:
            email = str(u.get("emailAddress") or "").strip().lower()
            name = str(u.get("displayName") or email).strip()
            if not email or email in seen_emails:
                continue
            seen_emails.add(email)
            out.append(
                {
                    "display_name": name,
                    "email": email,
                    "active": bool(u.get("active", True)),
                }
            )
        return out

    def _build_badges_map(
        self,
        raw_badges: Mapping[str, List[Dict[str, Any]]],
        *,
        base_url: Optional[str],
    ) -> Dict[str, List[Dict[str, Any]]]:
        out: Dict[str, List[Dict[str, Any]]] = {}
        allow_priv = self._allow_private_jira()
        for action_key, entries in raw_badges.items():
            clean_list: List[Dict[str, Any]] = []
            for entry in entries:
                jira_key = entry.get("jira_key")
                browse_url = None
                if jira_key and base_url:
                    try:
                        browse_url = build_safe_jira_browse_url(
                            base_url,
                            str(jira_key),
                            allow_private_jira=allow_priv,
                        )
                    except Exception:
                        browse_url = None
                clean_list.append(
                    {
                        "jira_project": entry.get("jira_project"),
                        "jira_key": jira_key,
                        "action": entry.get("action"),
                        "vpp_id": entry.get("vpp_id"),
                        "synced_at": entry.get("synced_at"),
                        "browse_url": browse_url,
                    }
                )
            if clean_list:
                out[action_key] = clean_list
        return out

    def _normalize_overrides(
        self,
        raw_overrides: Any,
    ) -> Dict[str, Dict[str, Any]]:
        if raw_overrides is None:
            return {}
        if not isinstance(raw_overrides, dict):
            raise ValueError("'overrides' must be an object mapping patch_group_id -> {project, owner_email}.")
        clean: Dict[str, Dict[str, Any]] = {}
        for gid, spec in raw_overrides.items():
            gid_str = str(gid or "").strip()
            if not gid_str:
                continue
            if not isinstance(spec, dict):
                raise ValueError(f"Override for '{gid_str}' must be an object.")
            entry: Dict[str, Any] = {}
            if spec.get("project") is not None and str(spec.get("project")).strip():
                entry["project"] = validate_project_key(str(spec["project"]))
            if "owner_email" in spec:
                entry["owner_email"] = validate_owner_email(spec.get("owner_email"), required=False)
            if spec.get("issue_type") is not None and str(spec.get("issue_type")).strip():
                entry["issue_type"] = validate_short_text_field(
                    str(spec["issue_type"]),
                    field_name="issue_type",
                )
            if entry:
                clean[gid_str] = entry
        return clean

    def _normalize_patch_group_ids(self, raw_ids: Any) -> Optional[List[str]]:
        if raw_ids is None:
            return None
        if not isinstance(raw_ids, list):
            raise ValueError("'patch_group_ids' must be a list of action ID strings.")
        out: List[str] = []
        for item in raw_ids:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("'patch_group_ids' entries must be non-empty strings.")
            val = item.strip()
            if val not in out:
                out.append(val)
        if not out:
            raise ValueError("'patch_group_ids' must contain at least one patch group ID.")
        return out

    def _handle_jira_status(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """GET /api/jira/status — zero outbound HTTP when unconfigured or offline; 5m cache for metadata."""
        offline = self._is_gui_offline()
        allow_write = bool(self.config.allow_write)
        include_metadata = _parse_strict_bool(
            params.get("include_metadata"), field_name="include_metadata", default=False
        )
        force_refresh = _parse_strict_bool(
            params.get("refresh"), field_name="refresh", default=False
        )
        run_id = str(params.get("run_id") or self.config.run_id or "").strip() or None

        # Short PFH-confined RO DB read under _exec_lock (released BEFORE any outbound HTTP!)
        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                cfg = get_jira_config(db)
                rules = list_owner_routing_rules(db)
                raw_badges = get_latest_jira_status_by_action(db, run_id=run_id)

        if not cfg:
            return {
                "configured": False,
                "offline": offline,
                "allow_write": allow_write,
                "keyring_available": is_keyring_available(),
                "base_url": None,
                "default_project": None,
                "projects": [],
                "assignable_users_by_project": {},
                "badges_by_action": {},
                "routing_rules_count": len(rules),
                "cache_hit": False,
            }

        base_url = str(cfg["base_url"])
        user_email = str(cfg["user_email"])
        auth_mode = str(cfg.get("auth_mode") or "keyring")
        badges = self._build_badges_map(raw_badges, base_url=base_url)

        projects: List[Dict[str, Any]] = []
        users_by_project: Dict[str, List[Dict[str, Any]]] = {}
        cache_hit = False
        metadata_error: Optional[str] = None

        if (include_metadata or force_refresh) and not offline:
            cache_key = (base_url, user_email)
            now = time.monotonic()
            cached_entry: Optional[Dict[str, Any]] = None
            with self._jira_meta_lock:
                entry = self._jira_meta_cache.get(cache_key)
                if (
                    not force_refresh
                    and entry is not None
                    and (now - float(entry.get("fetched_at", 0.0))) < JIRA_METADATA_CACHE_TTL_SECONDS
                ):
                    cached_entry = entry

            if cached_entry is not None:
                projects = list(cached_entry["projects"])
                users_by_project = dict(cached_entry["assignable_users_by_project"])
                cache_hit = True
            else:
                try:
                    norm_url = validate_jira_base_url(
                        base_url,
                        allow_private_jira=self._allow_private_jira(),
                    )
                    token = load_jira_token(
                        norm_url,
                        user_email,
                        auth_mode=auth_mode,
                    )
                    client = JiraClient(
                        base_url=norm_url,
                        user_email=user_email,
                        api_token=token,
                        offline=False,
                        allow_private_jira=self._allow_private_jira(),
                        auth_mode=auth_mode,
                        timeout=(5.0, 10.0),
                        max_retries=2,
                        max_retry_wait_seconds=4.0,
                    )
                    raw_projects = client.search_projects()
                    projects = [
                        {"key": str(p["key"]), "name": str(p.get("name") or p["key"])}
                        for p in raw_projects
                    ]
                    for proj in projects[:MAX_CACHED_PROJECTS_FOR_USERS]:
                        pkey = proj["key"]
                        try:
                            raw_u = client.search_assignable_users(pkey)
                            users_by_project[pkey] = self._sanitize_assignable_users_for_gui(raw_u)
                        except (JiraApiError, ValueError):
                            users_by_project[pkey] = []
                    with self._jira_meta_lock:
                        self._jira_meta_cache[cache_key] = {
                            "fetched_at": time.monotonic(),
                            "projects": projects,
                            "assignable_users_by_project": users_by_project,
                        }
                except JiraError as exc:
                    metadata_error = _redact_http_error_message(
                        exc.message,
                        config=self.config,
                        pfh=getattr(self, "pfh", None),
                    )

        payload: Dict[str, Any] = {
            "configured": True,
            "offline": offline,
            "allow_write": allow_write,
            "keyring_available": is_keyring_available(),
            "base_url": base_url,
            "user_email": user_email,
            "auth_mode": auth_mode,
            "default_project": str(cfg.get("default_project") or ""),
            "default_issue_type": str(cfg.get("default_issue_type") or "Task"),
            "reopen_status": str(cfg.get("reopen_status") or "To Do"),
            "close_status": str(cfg.get("close_status") or "Done"),
            "max_create": int(cfg.get("max_create") or DEFAULT_MAX_CREATE),
            "auto_reopen": bool(cfg.get("auto_reopen", True)),
            "auto_close": bool(cfg.get("auto_close", True)),
            "projects": projects,
            "assignable_users_by_project": users_by_project,
            "badges_by_action": badges,
            "routing_rules_count": len(rules),
            "cache_hit": cache_hit,
        }
        if metadata_error:
            payload["metadata_error"] = metadata_error
        return payload

    def _handle_jira_config(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """POST /api/jira/config — validate live Jira credentials and persist non-secret config."""
        if not self.config.allow_write:
            raise PermissionError("Write operation 'gui_jira_config' requires --allow-write.")
        if self._is_gui_offline():
            raise JiraOfflineError("GUI Jira configuration")

        allow_priv = self._allow_private_jira()
        norm_url = validate_jira_base_url(str(params.get("base_url") or ""), allow_private_jira=allow_priv)
        norm_email = validate_owner_email(params.get("user_email") or params.get("email"), required=True)
        assert norm_email is not None
        norm_proj = validate_project_key(str(params.get("default_project") or params.get("project") or ""))
        norm_auth_mode = validate_auth_mode(str(params.get("auth_mode") or "keyring"))
        norm_issue_type = validate_short_text_field(
            str(params.get("default_issue_type") or params.get("issue_type") or "Task"),
            field_name="default_issue_type",
        )
        norm_reopen = validate_short_text_field(
            str(params.get("reopen_status") or "To Do"),
            field_name="reopen_status",
        )
        norm_close = validate_short_text_field(
            str(params.get("close_status") or "Done"),
            field_name="close_status",
        )
        norm_max_create = validate_max_create(params.get("max_create", DEFAULT_MAX_CREATE))
        auto_reopen = _parse_strict_bool(params.get("auto_reopen"), field_name="auto_reopen", default=True)
        auto_close = _parse_strict_bool(params.get("auto_close"), field_name="auto_close", default=True)

        supplied_token = str(params.get("api_token") or "").strip()
        if norm_auth_mode == "keyring":
            if supplied_token:
                if not is_keyring_available():
                    raise JiraError(
                        "OS keyring backend is unavailable; install optional extra "
                        "`pip install 'vulnparse-pin[jira]'` or switch auth_mode to 'env'.",
                        exit_code=2,
                    )
                api_token = supplied_token
            else:
                api_token = load_jira_token(norm_url, norm_email, auth_mode="keyring")
        else:
            api_token = load_jira_token(norm_url, norm_email, auth_mode="env")

        # Validate live credentials against Jira OUTSIDE any DB lock
        client = JiraClient(
            base_url=norm_url,
            user_email=norm_email,
            api_token=api_token,
            offline=False,
            allow_private_jira=allow_priv,
            auth_mode=norm_auth_mode,
            timeout=(5.0, 10.0),
            max_retries=1,
            max_retry_wait_seconds=2.0,
        )
        myself = client.get_myself()

        keyring_stored = False
        if norm_auth_mode == "keyring" and supplied_token:
            store_jira_token(norm_url, norm_email, api_token)
            keyring_stored = True

        with self._exec_lock:
            with self.dispatcher._open_db_rw() as db:
                saved = upsert_jira_config(
                    db,
                    base_url=norm_url,
                    user_email=norm_email,
                    auth_mode=norm_auth_mode,
                    default_project=norm_proj,
                    default_issue_type=norm_issue_type,
                    reopen_status=norm_reopen,
                    close_status=norm_close,
                    max_create=norm_max_create,
                    auto_reopen=auto_reopen,
                    auto_close=auto_close,
                )

        self._invalidate_jira_meta_cache()
        return {
            "configured": True,
            "base_url": saved["base_url"],
            "user_email": saved["user_email"],
            "display_name": str(myself.get("displayName") or norm_email),
            "auth_mode": saved["auth_mode"],
            "default_project": saved["default_project"],
            "default_issue_type": saved["default_issue_type"],
            "reopen_status": saved["reopen_status"],
            "close_status": saved["close_status"],
            "max_create": saved["max_create"],
            "auto_reopen": saved["auto_reopen"],
            "auto_close": saved["auto_close"],
            "keyring_stored": keyring_stored,
        }

    def _handle_jira_owners_import(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """POST /api/jira/owners/import — validate and non-destructively upsert owners.csv text."""
        if not self.config.allow_write:
            raise PermissionError("Write operation 'gui_jira_owners_import' requires --allow-write.")
        csv_text = params.get("csv_text")
        if not isinstance(csv_text, str) or not csv_text.strip():
            raise ValueError("'csv_text' must be a non-empty CSV string.")
        if len(csv_text.encode("utf-8")) > MAX_GUI_OWNERS_CSV_BYTES:
            raise ValueError(f"'csv_text' exceeds maximum allowed size ({MAX_GUI_OWNERS_CSV_BYTES} bytes).")

        with self._exec_lock:
            with self.dispatcher._open_db_rw() as db:
                summary = import_owners_csv_text(db, csv_text, strict=True)
        return summary

    def _build_plan_for_gui(
        self,
        params: Dict[str, Any],
    ) -> Tuple[JiraSyncEngine, Any, Dict[str, Any], str, Optional[Any]]:
        if self._is_gui_offline():
            raise JiraOfflineError("GUI Jira sync")
        allow_priv = self._allow_private_jira()
        patch_group_ids = self._normalize_patch_group_ids(params.get("patch_group_ids"))
        overrides = self._normalize_overrides(params.get("overrides"))
        run_id = str(params.get("run_id") or self.config.run_id or "").strip() or None
        max_create = (
            validate_max_create(params["max_create"])
            if params.get("max_create") is not None
            else None
        )
        no_reopen = (
            None
            if params.get("no_reopen") is None
            else _parse_strict_bool(params.get("no_reopen"), field_name="no_reopen", default=False)
        )
        no_auto_close = (
            None
            if params.get("no_auto_close") is None
            else _parse_strict_bool(params.get("no_auto_close"), field_name="no_auto_close", default=False)
        )
        auto_reopen = None if no_reopen is None else (not no_reopen)
        auto_close = None if no_auto_close is None else (not no_auto_close)

        # Short PFH-confined RO DB snapshot + assets load under _exec_lock (released BEFORE any outbound Jira HTTP!)
        with self._exec_lock:
            assets_matcher = self._load_gui_assets_matcher()
            with self.dispatcher._open_db_ro() as db:
                routing_rules_override: Optional[List[Dict[str, Any]]] = None
                if assets_matcher is not None:
                    db_rules = load_effective_routing_rules(db)
                    routing_rules_override = overlay_in_memory_assets_rules(db_rules, assets_matcher)
                snapshot = prepare_sync_snapshot(
                    db,
                    run_id=run_id,
                    action_ids=patch_group_ids,
                    routing_rules=routing_rules_override,
                )

        # Zero DB handles and zero _exec_lock held across outbound Jira HTTP calls!
        cfg = snapshot.jira_config
        auth_mode = str(cfg.get("auth_mode") or "keyring")
        norm_url = validate_jira_base_url(str(cfg["base_url"]), allow_private_jira=allow_priv)
        token = load_jira_token(
            norm_url,
            str(cfg["user_email"]),
            auth_mode=auth_mode,
        )
        client = JiraClient(
            base_url=norm_url,
            user_email=str(cfg["user_email"]),
            api_token=token,
            offline=False,
            allow_private_jira=allow_priv,
            auth_mode=auth_mode,
            timeout=(5.0, 10.0),
            max_retries=2,
            max_retry_wait_seconds=4.0,
        )
        engine = JiraSyncEngine(
            client=client,
            jira_config=cfg,
            allow_private_jira=allow_priv,
        )
        plan = engine.plan_from_snapshot(
            snapshot,
            overrides=overrides,
            max_create=max_create,
            auto_reopen=auto_reopen,
            auto_close=auto_close,
        )
        return engine, plan, overrides, norm_url, assets_matcher

    def _handle_jira_preview(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """POST /api/jira/preview — read-only sync planner returning exact counts and actions."""
        _engine, plan, _overrides, norm_url, _assets_matcher = self._build_plan_for_gui(params)
        return plan.to_preview_dict(
            base_url=norm_url,
            allow_private_jira=self._allow_private_jira(),
        )

    def _handle_jira_push(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """POST /api/jira/push — persist gui_memory owners (when enabled), execute sync, save receipts."""
        if not self.config.allow_write:
            raise PermissionError("Write operation 'gui_jira_push' requires --allow-write.")
        remember_owners = _parse_strict_bool(
            params.get("remember_owners"),
            field_name="remember_owners",
            default=True,
        )

        engine, plan, overrides, _norm_url, assets_matcher = self._build_plan_for_gui(params)
        if plan.circuit_breaker_tripped:
            raise JiraCircuitBreakerError(plan.planned_creates, plan.max_create)

        # Phase 3a: Execute Jira HTTP mutations OUTSIDE any DuckDB lock!
        receipts, resolved_accounts = engine.execute_http_sync(plan)

        # Phase 3b: Short PFH-confined RW DB transaction to persist assets_d + gui_memory + receipts + ledger
        remembered_rules = 0
        with self._exec_lock:
            with self.dispatcher._open_db_rw() as db:
                if assets_matcher is not None:
                    sync_assets_d_rules_to_db(db, assets_matcher)
                if remember_owners and overrides:
                    succeeded_pairs = {
                        (str(r.get("remediation_action_key") or ""), str(r.get("jira_project") or ""))
                        for r in receipts
                        if r.get("action") in {"CREATE", "UPDATE", "REOPEN", "CLOSE", "NOOP"}
                    }
                    mem_tuples = []
                    for item in plan.items:
                        if (
                            item.remediation_action_key in overrides
                            and (item.remediation_action_key, item.jira_project) in succeeded_pairs
                        ):
                            acct = (
                                resolved_accounts.get(item.owner_email.lower())
                                if item.owner_email
                                else item.owner_account_id
                            )
                            for adesc in item.asset_descriptors:
                                mem_tuples.append(
                                    (adesc, item.jira_project, item.owner_email, acct)
                                )
                    if mem_tuples:
                        remembered_rules = persist_gui_memory_overrides(db, mem_tuples)
                result = engine.persist_sync_results(db, plan, receipts, resolved_accounts)

        result["remembered_rules"] = remembered_rules
        return result


__all__ = [
    "GuiJiraHandlersMixin",
    "JIRA_METADATA_CACHE_TTL_SECONDS",
    "MAX_GUI_OWNERS_CSV_BYTES",
]
