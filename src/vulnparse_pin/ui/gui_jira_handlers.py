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
    JiraSyncPlan,
    prepare_sync_snapshot,
    require_jira_config,
)
from vulnparse_pin.integrations.jira.validators import (
    DEFAULT_MAX_CREATE,
    JiraApiError,
    JiraCircuitBreakerError,
    JiraError,
    JiraOfflineError,
    build_safe_jira_browse_url,
    validate_auth_mode,
    validate_issue_key,
    validate_jira_base_url,
    validate_max_create,
    validate_owner_email,
    validate_project_key,
    validate_short_text_field,
    validate_vpp_id,
)
from vulnparse_pin.storage.jira_repository import (
    get_jira_config,
    get_latest_jira_status_by_action,
    list_owner_routing_rules,
    upsert_jira_config,
)
from vulnparse_pin.storage.repositories import list_runs, query_remediation_actions
from vulnparse_pin.utils.http_hardening import _redact_http_error_message

JIRA_METADATA_CACHE_TTL_SECONDS = 300.0  # 5 minutes
JIRA_ZOMBIES_CACHE_TTL_SECONDS = 60.0    # 60 seconds
MAX_ZOMBIE_CACHE_ENTRIES = 16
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
    _jira_zombies_lock: threading.Lock
    _jira_zombies_cache: Dict[Tuple[str, str, str], Dict[str, Any]]
    _jira_zombies_epoch: int

    def _init_jira_cache(self) -> None:
        self._jira_meta_lock = threading.Lock()
        self._jira_meta_cache = {}
        self._jira_zombies_lock = threading.Lock()
        self._jira_zombies_cache = {}
        self._jira_zombies_epoch = 0

    def _invalidate_jira_zombies_cache(self) -> None:
        lock = getattr(self, "_jira_zombies_lock", None)
        if lock is None:
            return
        with lock:
            self._jira_zombies_cache.clear()
            self._jira_zombies_epoch = int(getattr(self, "_jira_zombies_epoch", 0)) + 1

    def _invalidate_jira_meta_cache(self) -> None:
        lock = getattr(self, "_jira_meta_lock", None)
        if lock is not None:
            with lock:
                self._jira_meta_cache.clear()
        self._invalidate_jira_zombies_cache()

    def _is_gui_offline(self) -> bool:
        return bool(getattr(self.config, "offline", False))

    def _allow_private_jira(self) -> bool:
        return bool(getattr(self.config, "allow_private_jira", False))

    def _load_gui_assets_matcher_with_sha256(self) -> Tuple[Optional[Any], Optional[str]]:
        """
        Single-pass load + canonical SHA-256 of configured/workspace-local GUI assets via
        ``AssetContextMatcher.from_file_with_sha256(..., pfh=..., prefixed=True)``.

        Explicitly checks symlinks/loops before ``os.lstat`` and returns ``(None, None)`` ONLY on
        ``FileNotFoundError`` (normalizing all other OS errors fail-closed to ``FilePathError``).
        Must be invoked under ``self._exec_lock``.
        """
        assets_path = getattr(self.config, "assets_path", None)
        if assets_path is None:
            resolver = getattr(self, "_resolve_existing_assets_path", None)
            if callable(resolver):
                assets_path = resolver()
        if assets_path is None:
            return None, None
        raw = Path(assets_path).expanduser()
        try:
            _check_no_symlinks_or_loops(raw, label="Assets Config")
        except ValueError as exc:
            raise FilePathError(str(exc)) from exc
        try:
            os.lstat(str(raw))
        except FileNotFoundError:
            return None, None
        except OSError as exc:
            raise FilePathError(f"Could not inspect Assets Config: {raw.name} ({exc})") from exc
        from vulnparse_pin.core.assets_context import AssetContextMatcher

        assets_pfh = self.dispatcher._pfh_for_assets(raw)
        return AssetContextMatcher.from_file_with_sha256(raw, pfh=assets_pfh, prefixed=True)

    def _load_gui_assets_matcher(self) -> Optional[Any]:
        """Load configured GUI assets via canonical ``_load_gui_assets_matcher_with_sha256``."""
        matcher, _sha = self._load_gui_assets_matcher_with_sha256()
        return matcher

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
            self._invalidate_jira_zombies_cache()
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
        remembered_rules = 0
        try:
            receipts, resolved_accounts = engine.execute_http_sync(plan)

            # Phase 3b: Short PFH-confined RW DB transaction to persist assets_d + gui_memory + receipts + ledger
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
                self._invalidate_jira_zombies_cache()
        finally:
            self._invalidate_jira_zombies_cache()
        result["remembered_rules"] = remembered_rules
        return result

    # ------------------------------------------------------------------
    # Phase 2 Overlay #5: Zombie-Ticket Reconciliation Banner
    # ------------------------------------------------------------------

    def _handle_jira_zombies(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        GET /api/jira/zombies — read-only check for Done Jira tickets whose CVEs remain active.

        Performs strictly 0 outbound HTTP when unconfigured, --offline, or when the workspace has
        0 runs / 0 remediation actions. Uses a bounded 16-entry 60s cache keyed by
        (base_url, user_email, effective_run_id) and holds zero DB locks during Jira HTTP.
        """
        allowed_keys = {"run_id", "refresh"}
        extra = set(params.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_jira_zombies: {', '.join(sorted(extra))}."
            )
        req_run = params.get("run_id")
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")
        force_refresh = _parse_strict_bool(params.get("refresh"), field_name="refresh", default=False)

        offline = self._is_gui_offline()
        allow_priv = self._allow_private_jira()

        # Short RO DB read under _exec_lock: validate run_id BEFORE touching cache or Jira
        with self._exec_lock:
            assets_matcher = self._load_gui_assets_matcher()
            with self.dispatcher._open_db_ro() as db:
                runs = list_runs(db)
                cfg = get_jira_config(db)
                if req_run is not None and req_run.strip():
                    target_run = req_run.strip()
                    if not any(str(r.get("run_id") or "") == target_run for r in runs):
                        raise FileNotFoundError(f"Run '{target_run}' does not exist in workspace.")
                    eff_run_id: Optional[str] = target_run
                elif self.config.run_id and any(
                    str(r.get("run_id") or "") == str(self.config.run_id) for r in runs
                ):
                    eff_run_id = str(self.config.run_id)
                elif runs:
                    eff_run_id = str(runs[0]["run_id"])
                else:
                    eff_run_id = None

                if cfg is None or offline or eff_run_id is None:
                    return {
                        "configured": cfg is not None,
                        "offline": offline,
                        "run_id": eff_run_id,
                        "base_url": None,
                        "zombies": [],
                        "count": 0,
                        "cache_hit": False,
                    }

                norm_url = validate_jira_base_url(str(cfg["base_url"]), allow_private_jira=allow_priv)
                user_email = str(cfg["user_email"])
                cache_key = (norm_url, user_email, eff_run_id)
                req_epoch = 0
                z_lock = getattr(self, "_jira_zombies_lock", None)
                if z_lock is not None:
                    with z_lock:
                        req_epoch = int(getattr(self, "_jira_zombies_epoch", 0))
                        if not force_refresh:
                            cached = self._jira_zombies_cache.get(cache_key)
                            if cached and (time.monotonic() - cached["fetched_at"]) < JIRA_ZOMBIES_CACHE_TTL_SECONDS:
                                return {
                                    "configured": True,
                                    "offline": False,
                                    "run_id": eff_run_id,
                                    "base_url": norm_url,
                                    "zombies": list(cached["zombies"]),
                                    "count": len(cached["zombies"]),
                                    "cache_hit": True,
                                }

                # Always inspect LIVE active remediation_actions so stale remediation_handoffs
                # never trigger false zombies or outbound HTTP when 0 active actions remain!
                live_actions = query_remediation_actions(db, run_id=eff_run_id, limit=10_000)
                live_action_ids = [
                    str(a["action_id"]) for a in live_actions if a.get("action_id")
                ]
                if not live_action_ids:
                    return {
                        "configured": True,
                        "offline": False,
                        "run_id": eff_run_id,
                        "base_url": norm_url,
                        "zombies": [],
                        "count": 0,
                        "cache_hit": False,
                    }

                routing_rules_override: Optional[List[Dict[str, Any]]] = None
                if assets_matcher is not None:
                    db_rules = load_effective_routing_rules(db)
                    routing_rules_override = overlay_in_memory_assets_rules(db_rules, assets_matcher)
                try:
                    snapshot = prepare_sync_snapshot(
                        db,
                        run_id=eff_run_id,
                        action_ids=live_action_ids,
                        routing_rules=routing_rules_override,
                    )
                except ValueError:
                    return {
                        "configured": True,
                        "offline": False,
                        "run_id": eff_run_id,
                        "base_url": norm_url,
                        "zombies": [],
                        "count": 0,
                        "cache_hit": False,
                    }

        # Zero DB handles / zero _exec_lock held during outbound Jira JQL query!
        auth_mode = str(cfg.get("auth_mode") or "keyring")
        token = load_jira_token(norm_url, user_email, auth_mode=auth_mode)
        client = JiraClient(
            base_url=norm_url,
            user_email=user_email,
            api_token=token,
            offline=False,
            allow_private_jira=allow_priv,
            auth_mode=auth_mode,
            timeout=(5.0, 10.0),
            max_retries=1,
            max_retry_wait_seconds=2.0,
        )
        engine = JiraSyncEngine(
            client=client,
            jira_config=cfg,
            allow_private_jira=allow_priv,
        )
        plan = engine.plan_from_snapshot(
            snapshot,
            overrides=None,
            auto_reopen=True,
            auto_close=False,
        )

        zombies: List[Dict[str, Any]] = []
        for item in plan.items:
            if item.action != "REOPEN" or not item.jira_key:
                continue
            browse_url: Optional[str] = None
            try:
                browse_url = build_safe_jira_browse_url(
                    norm_url,
                    item.jira_key,
                    allow_private_jira=allow_priv,
                )
            except (ValueError, JiraError):
                browse_url = None
            rem_assets = list(item.verification.remaining_assets or item.assets)
            rem_finding_cnt = len(item.verification.remaining_finding_ids) or len(item.cves)
            zombies.append(
                {
                    "jira_key": item.jira_key,
                    "browse_url": browse_url,
                    "jira_project": item.jira_project,
                    "vpp_id": item.vpp_id,
                    "remediation_action_key": item.remediation_action_key,
                    "title": item.summary,
                    "remaining_assets": rem_assets,
                    "remaining_finding_count": rem_finding_cnt,
                    "cves": list(item.cves[:25]),
                    "detail": item.detail,
                }
            )

        z_lock = getattr(self, "_jira_zombies_lock", None)
        if z_lock is not None:
            with z_lock:
                # Epoch guard prevents in-flight GET from re-poisoning cache after a concurrent mutation
                if int(getattr(self, "_jira_zombies_epoch", 0)) == req_epoch:
                    if len(self._jira_zombies_cache) >= MAX_ZOMBIE_CACHE_ENTRIES and cache_key not in self._jira_zombies_cache:
                        oldest_key = min(
                            self._jira_zombies_cache.items(),
                            key=lambda kv: kv[1]["fetched_at"],
                        )[0]
                        self._jira_zombies_cache.pop(oldest_key, None)
                    self._jira_zombies_cache[cache_key] = {
                        "fetched_at": time.monotonic(),
                        "zombies": list(zombies),
                    }

        return {
            "configured": True,
            "offline": False,
            "run_id": eff_run_id,
            "base_url": norm_url,
            "zombies": zombies,
            "count": len(zombies),
            "cache_hit": False,
        }

    def _handle_jira_reopen(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        POST /api/jira/reopen — execute strictly planned REOPEN transitions & scan-evidence comments.

        Constructs a filtered REOPEN-only JiraSyncPlan (0 creates/updates/closes, never trips
        max_create circuit breaker) and rejects any client-supplied jira_key/vpp_id not in the
        server-verified REOPEN set (HTTP 400).
        """
        if not self.config.allow_write:
            raise PermissionError("Write operation 'gui_jira_reopen' requires --allow-write.")
        if self._is_gui_offline():
            raise JiraOfflineError("GUI Jira zombie-ticket reopen")

        allowed_keys = {"run_id", "vpp_ids", "jira_keys"}
        extra = set(params.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_jira_reopen: {', '.join(sorted(extra))}."
            )
        req_run = params.get("run_id")
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")

        req_vpp_ids: Optional[List[str]] = None
        if params.get("vpp_ids") is not None:
            raw_v = params["vpp_ids"]
            if not isinstance(raw_v, list) or not raw_v:
                raise ValueError("'vpp_ids' must be a non-empty list when provided.")
            if not all(isinstance(v, str) for v in raw_v):
                raise ValueError("Every item in 'vpp_ids' must be a string.")
            req_vpp_ids = [validate_vpp_id(v) for v in raw_v]

        req_jira_keys: Optional[List[str]] = None
        if params.get("jira_keys") is not None:
            raw_k = params["jira_keys"]
            if not isinstance(raw_k, list) or not raw_k:
                raise ValueError("'jira_keys' must be a non-empty list when provided.")
            if not all(isinstance(k, str) for k in raw_k):
                raise ValueError("Every item in 'jira_keys' must be a string.")
            req_jira_keys = [validate_issue_key(k) for k in raw_k]

        allow_priv = self._allow_private_jira()

        with self._exec_lock:
            assets_matcher = self._load_gui_assets_matcher()
            with self.dispatcher._open_db_ro() as db:
                require_jira_config(db)
                runs = list_runs(db)
                if req_run is not None and req_run.strip():
                    if not any(str(r.get("run_id") or "") == req_run.strip() for r in runs):
                        raise FileNotFoundError(f"Run '{req_run.strip()}' does not exist in workspace.")
                    eff_run: Optional[str] = req_run.strip()
                elif self.config.run_id and any(
                    str(r.get("run_id") or "") == str(self.config.run_id) for r in runs
                ):
                    eff_run = str(self.config.run_id)
                elif runs:
                    eff_run = str(runs[0]["run_id"])
                else:
                    raise FileNotFoundError("No scan runs exist in workspace.")

                live_actions = query_remediation_actions(db, run_id=eff_run, limit=10_000)
                live_action_ids = [
                    str(a["action_id"]) for a in live_actions if a.get("action_id")
                ]
                if not live_action_ids:
                    if req_vpp_ids or req_jira_keys:
                        raise ValueError(
                            "No active remediation actions exist for this run; requested zombie key(s) cannot be reopened."
                        )
                    self._invalidate_jira_zombies_cache()
                    return {
                        "ok": True,
                        "run_id": eff_run,
                        "reopened_count": 0,
                        "reopened": [],
                        "errors": [],
                        "receipts": [],
                    }

                routing_rules_override: Optional[List[Dict[str, Any]]] = None
                if assets_matcher is not None:
                    db_rules = load_effective_routing_rules(db)
                    routing_rules_override = overlay_in_memory_assets_rules(db_rules, assets_matcher)
                snapshot = prepare_sync_snapshot(
                    db,
                    run_id=eff_run,
                    action_ids=live_action_ids,
                    routing_rules=routing_rules_override,
                )

        # Plan strictly outside DB lock with explicit auto_reopen=True
        cfg = snapshot.jira_config
        auth_mode = str(cfg.get("auth_mode") or "keyring")
        norm_url = validate_jira_base_url(str(cfg["base_url"]), allow_private_jira=allow_priv)
        token = load_jira_token(norm_url, str(cfg["user_email"]), auth_mode=auth_mode)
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
        full_plan = engine.plan_from_snapshot(
            snapshot,
            overrides=None,
            auto_reopen=True,
            auto_close=False,
        )

        reopen_candidates = [it for it in full_plan.items if it.action == "REOPEN"]
        by_vpp = {it.vpp_id: it for it in reopen_candidates}
        by_key = {it.jira_key: it for it in reopen_candidates if it.jira_key}

        if req_vpp_ids is not None or req_jira_keys is not None:
            selected_map: Dict[str, Any] = {}
            for vid in req_vpp_ids or []:
                if vid not in by_vpp:
                    raise ValueError(
                        f"Requested vpp_id '{vid}' is not a verified REOPEN zombie ticket for this run."
                    )
                selected_map[vid] = by_vpp[vid]
            for jkey in req_jira_keys or []:
                if jkey not in by_key:
                    raise ValueError(
                        f"Requested Jira key '{jkey}' is not a verified REOPEN zombie ticket for this run."
                    )
                it = by_key[jkey]
                selected_map[it.vpp_id] = it
            selected_items = tuple(selected_map.values())
        else:
            selected_items = tuple(reopen_candidates)

        if not selected_items:
            self._invalidate_jira_zombies_cache()
            return {
                "ok": True,
                "run_id": full_plan.run_id,
                "reopened_count": 0,
                "reopened": [],
                "errors": [],
                "receipts": [],
            }

        # Construct strictly REOPEN-only plan: 0 CREATE/UPDATE/CLOSE, planned_creates == 0!
        reopen_only_plan = JiraSyncPlan(
            run_id=full_plan.run_id,
            handoff_id=full_plan.handoff_id,
            handoff_sha256=full_plan.handoff_sha256,
            max_create=full_plan.max_create,
            items=list(selected_items),
        )

        # Phase 3a: Execute Jira REOPEN transitions & evidence comments OUTSIDE any DB lock!
        try:
            receipts, resolved_accounts = engine.execute_http_sync(reopen_only_plan)

            # Phase 3b: Short RW DB transaction to persist REOPEN receipts & ledger event
            with self._exec_lock:
                with self.dispatcher._open_db_rw() as db:
                    result = engine.persist_sync_results(db, reopen_only_plan, receipts, resolved_accounts)
                self._invalidate_jira_zombies_cache()
        finally:
            self._invalidate_jira_zombies_cache()
        reopened_items = [
            {
                "jira_key": r.get("jira_key"),
                "browse_url": r.get("browse_url"),
                "jira_project": r.get("jira_project"),
                "vpp_id": r.get("vpp_id"),
                "detail": r.get("detail"),
            }
            for r in (result.get("receipts") or [])
            if r.get("action") == "REOPEN"
        ]
        err_items = [
            r for r in (result.get("receipts") or []) if r.get("action") == "ERROR"
        ]
        return {
            "ok": len(err_items) == 0,
            "run_id": full_plan.run_id,
            "reopened_count": len(reopened_items),
            "reopened": reopened_items,
            "errors": err_items,
            "receipts": result.get("receipts") or [],
        }


__all__ = [
    "GuiJiraHandlersMixin",
    "JIRA_METADATA_CACHE_TTL_SECONDS",
    "JIRA_ZOMBIES_CACHE_TTL_SECONDS",
    "MAX_GUI_OWNERS_CSV_BYTES",
    "MAX_ZOMBIE_CACHE_ENTRIES",
]
