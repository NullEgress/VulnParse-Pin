# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""HTTP/RPC workflow overlay handlers (Dismiss/Snooze, Drop & Diff, Unassigned Owners) for `vpp gui`."""

from __future__ import annotations

from dataclasses import replace as dc_replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence

from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import AssetContextMatcher, DecisionsRegistry
from vulnparse_pin.core.classes.dataclass import RunContext, Services
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.deferral_tx import restore_db_run_snapshot, snapshot_db_run_state
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.core.vex import VALID_VEX_JUSTIFICATIONS, load_vex_files
from vulnparse_pin.integrations.jira.routing import (
    group_unassigned_assets,
    load_effective_routing_rules,
    overlay_in_memory_assets_rules,
    validate_and_persist_bulk_owner_rules,
)
from vulnparse_pin.integrations.jira.sync import _load_asset_descriptors_map
from vulnparse_pin.integrations.jira.validators import WILDCARD_MATCH_TOKEN
from vulnparse_pin.mcp.handlers.common import _ExactTargetPermFileHandler
from vulnparse_pin.storage.jira_repository import get_jira_config
from vulnparse_pin.storage.repositories import _table_columns, _table_exists, list_runs
from vulnparse_pin.storage.workflow_repository import (
    delete_gui_decision,
    get_gui_decision,
    list_gui_decisions,
    serialize_gui_decisions_openvex,
    serialize_gui_decisions_yaml,
    upsert_gui_decision,
)
from vulnparse_pin.ui.gui_drop_ingest import StagedUploadFile, execute_drop_and_diff_ingest
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

_VULN_ID_RE = re.compile(
    r"\A(?:CVE-\d{4}-\d{4,}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})\Z",
    re.IGNORECASE,
)


def _normalize_snooze_days(raw: Any, default: int = 30) -> int:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if isinstance(raw, (bool, float)):
        raise ValueError("'snooze_days' must be an integer between 1 and 365.")
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped.isdigit():
            raise ValueError("'snooze_days' must be an integer between 1 and 365.")
        val = int(stripped)
    elif isinstance(raw, int):
        val = raw
    else:
        raise ValueError("'snooze_days' must be an integer between 1 and 365.")
    if val < 1 or val > 365:
        raise ValueError("'snooze_days' must be between 1 and 365.")
    return val


def _make_gui_decision_id(mode: str, finding_id: str, cve_or_rule_id: str, asset_pattern: str) -> str:
    prefix = "gui-vex" if mode == "vex_dismiss" else "gui-snooze"
    raw = f"{prefix}|{finding_id}|{cve_or_rule_id.lower()}|{asset_pattern.lower()}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    slug = re.sub(r"[^a-z0-9]+", "-", cve_or_rule_id.lower()).strip("-")[:24]
    return f"{prefix}-{slug}-{digest}" if slug else f"{prefix}-{digest}"


class GuiWorkflowHandlersMixin:
    """Mixin wired into ``VppGuiApp`` providing Phase 2 GUI Workflow Overlay endpoints."""

    def _invalidate_workflow_caches(self) -> None:
        inv_fn = getattr(self, "_invalidate_jira_zombies_cache", None)
        if callable(inv_fn):
            inv_fn()

    def _resolve_workflow_run_id_strict(self, db: Any, raw_run_id: Optional[str]) -> str:
        """Resolve an optional run_id against existing DuckDB runs, raising FileNotFoundError if unknown."""
        runs = list_runs(db)
        if raw_run_id is not None and str(raw_run_id).strip():
            target = str(raw_run_id).strip()
            if not any(str(r.get("run_id") or "") == target for r in runs):
                raise FileNotFoundError(f"Run '{target}' does not exist in workspace.")
            return target
        if self.config.run_id and any(str(r.get("run_id") or "") == str(self.config.run_id) for r in runs):
            return str(self.config.run_id)
        if runs:
            return str(runs[0]["run_id"])
        raise FileNotFoundError("No scan runs exist in workspace.")

    # ------------------------------------------------------------------
    # Overlay #1: Dismiss / Snooze Drawer + Export (GitOps YAML / OpenVEX)
    # ------------------------------------------------------------------

    def _handle_workflow_dismiss(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """POST /api/workflows/dismiss — persist VEX dismissal or Snooze to DuckDB and re-project passes."""
        if not self.config.allow_write:
            raise PermissionError("Write operation 'gui_workflow_dismiss' requires --allow-write.")

        allowed_keys = {
            "run_id",
            "finding_id",
            "mode",
            "justification",
            "snooze_days",
            "expires_at",
            "owner",
            "rationale",
            "assumptions",
            "status",
        }
        extra = set(params.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_workflow_dismiss: {', '.join(sorted(extra))}."
            )

        from vulnparse_pin.ui.gui_server import (
            _append_rechained_ledger_events_to_db,
            _build_silent_mcp_logger,
            _normalize_assumptions,
            _parse_future_iso_expiry,
        )

        raw_mode = str(params.get("mode") or "").strip().lower()
        if raw_mode not in ("vex_dismiss", "snooze"):
            raise ValueError("'mode' must be 'vex_dismiss' or 'snooze'.")

        raw_finding_id = params.get("finding_id")
        if not isinstance(raw_finding_id, str) or not raw_finding_id.strip():
            raise ValueError("'finding_id' is required and must be a non-empty string.")
        finding_id = sanitize_terminal_text(raw_finding_id, max_chars=128, multiline=False).strip()

        raw_rationale = params.get("rationale")
        if not isinstance(raw_rationale, str) or not raw_rationale.strip():
            raise ValueError("'rationale' (impact statement / justification note) is required.")
        rationale = sanitize_terminal_text(raw_rationale, max_chars=4096, multiline=True).strip()
        if not rationale:
            raise ValueError("'rationale' cannot be empty after sanitization.")

        raw_owner = params.get("owner")
        owner = (
            sanitize_terminal_text(str(raw_owner), max_chars=256, multiline=False).strip()
            if raw_owner is not None and str(raw_owner).strip()
            else "gui-analyst"
        )

        req_run = params.get("run_id")
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")

        vex_justification: Optional[str] = None
        expires_at_utc: Optional[str] = None
        assumptions: Dict[str, Any] = {}
        status_val: str

        if raw_mode == "vex_dismiss":
            raw_just = str(params.get("justification") or "").strip()
            if raw_just not in VALID_VEX_JUSTIFICATIONS:
                raise ValueError(
                    f"Invalid VEX justification {raw_just!r}. Must be one of: "
                    f"{', '.join(sorted(VALID_VEX_JUSTIFICATIONS))}."
                )
            vex_justification = raw_just
            status_val = "not_affected"
        else:
            raw_status = str(params.get("status") or "deferred").strip().lower()
            if raw_status not in ("accepted", "deferred"):
                raise ValueError("For mode='snooze', 'status' must be 'accepted' or 'deferred'.")
            status_val = raw_status
            today_utc = datetime.now(timezone.utc).date()
            has_expires_at = "expires_at" in params and params.get("expires_at") is not None
            has_snooze_days = "snooze_days" in params and params.get("snooze_days") is not None
            if has_expires_at and has_snooze_days:
                raise ValueError("Cannot specify both 'expires_at' and 'snooze_days' on mode='snooze'.")
            if has_expires_at:
                raw_exp = params.get("expires_at")
                if not isinstance(raw_exp, str) or not raw_exp.strip():
                    raise ValueError("'expires_at' must be a non-empty ISO-8601 date or timestamp.")
                expires_at_utc, parsed_exp_dt = _parse_future_iso_expiry(raw_exp)
                if isinstance(parsed_exp_dt, datetime):
                    exp_utc_dt = (
                        parsed_exp_dt.astimezone(timezone.utc)
                        if parsed_exp_dt.tzinfo is not None
                        else parsed_exp_dt.replace(tzinfo=timezone.utc)
                    )
                    exp_date = exp_utc_dt.date()
                else:
                    exp_date = datetime.fromisoformat(str(expires_at_utc)[:10]).date()
                delta_days = (exp_date - today_utc).days
                if delta_days < 1 or delta_days > 365:
                    raise ValueError(
                        "'expires_at' for mode='snooze' must fall between 1 and 365 calendar days in the future (UTC)."
                    )
                expires_at_utc = exp_date.isoformat()
            else:
                days = _normalize_snooze_days(params.get("snooze_days"), default=30)
                expires_at_utc = (today_utc + timedelta(days=days)).isoformat()
            raw_asm = params.get("assumptions")
            if raw_asm is None:
                # Safe falsifiable default when analyst uses quick 30-day snooze
                raw_asm = {"in_kev": False}
            assumptions = _normalize_assumptions(raw_asm)

        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        def _is_glob_free_label(val: Any) -> Optional[str]:
            if val is None:
                return None
            clean = sanitize_terminal_text(str(val), max_chars=512, multiline=False).strip()
            if not clean or any(ch in clean for ch in (WILDCARD_MATCH_TOKEN, "?", "[", "]")):
                return None
            return clean

        with self._exec_lock:
            bundle, paths = self.dispatcher._resolve_active_config_bundle_and_paths()
            base_dec_reg = self._load_effective_decisions_registry()
            mutated = False
            rolled_back = False
            db_snapshot = None
            prior_finding_rows: List[Dict[str, Any]] = []
            decision_id = ""

            def _restore_gui_rows(conn_db: Any, errors_out: List[str]) -> None:
                try:
                    if decision_id:
                        delete_gui_decision(conn_db, decision_id)
                    for prev_r in prior_finding_rows:
                        upsert_gui_decision(conn_db, prev_r)
                except Exception as gui_rb_exc:
                    errors_out.append(f"gui_decisions rollback failed: {gui_rb_exc}")

            try:
                with self.dispatcher._open_db_rw() as db:
                    run_id = self._resolve_workflow_run_id_strict(db, req_run)
                    f_row = db.execute(
                        """
                        SELECT
                            f.finding_id, f.asset_id, f.primary_cve, f.cves_json,
                            f.ghsa_ids_json, f.package_purl, f.title,
                            a.hostname, a.ip_address, a.canonical_key, a.image_or_repo
                        FROM findings f
                        LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
                        WHERE f.run_id = ? AND f.finding_id = ?
                        LIMIT 1
                        """,
                        [run_id, finding_id],
                    ).fetchone()
                    if f_row is None:
                        raise FileNotFoundError(f"Finding '{finding_id}' not found in run '{run_id}'.")

                    asset_id = str(f_row[1]).strip() if f_row[1] else None
                    primary_cve = str(f_row[2]).strip() if f_row[2] else None
                    cves_list: List[str] = []
                    if primary_cve and _VULN_ID_RE.match(primary_cve):
                        cves_list.append(primary_cve.upper())
                    for raw_json_col in (f_row[3], f_row[4]):
                        if raw_json_col:
                            try:
                                parsed = json.loads(str(raw_json_col))
                                if isinstance(parsed, list):
                                    for item in parsed:
                                        s = str(item or "").strip()
                                        if _VULN_ID_RE.match(s) and s.upper() not in cves_list:
                                            cves_list.append(s.upper())
                            except Exception:
                                pass
                    if _table_exists(db.conn, "finding_cves"):
                        for (fc_cve,) in db.execute(
                            "SELECT DISTINCT cve_id FROM finding_cves WHERE run_id = ? AND finding_id = ?",
                            [run_id, finding_id],
                        ).fetchall():
                            s = str(fc_cve or "").strip()
                            if _VULN_ID_RE.match(s) and s.upper() not in cves_list:
                                cves_list.append(s.upper())

                    package_purl = str(f_row[5]).strip() if f_row[5] else None
                    # Skip scanner glob metacharacters (*, ?, [) so wildcards cannot be injected into asset_pattern
                    asset_pattern = (
                        _is_glob_free_label(f_row[7])
                        or _is_glob_free_label(f_row[8])
                        or _is_glob_free_label(f_row[10])
                        or _is_glob_free_label(f_row[9])
                        or _is_glob_free_label(asset_id)
                        or _is_glob_free_label(finding_id)
                    )
                    if not asset_pattern:
                        raise ValueError(
                            f"Cannot pin glob-free asset selector for finding '{finding_id}'."
                        )

                    if raw_mode == "vex_dismiss":
                        if not cves_list:
                            raise ValueError(
                                "OpenVEX 'not_affected' dismissal requires a CVE or GHSA vulnerability ID "
                                "(use mode='snooze' for Track B non-CVE exposure/misconfiguration findings)."
                            )
                        if len(cves_list) > 1:
                            raise ValueError(
                                f"Finding '{finding_id}' aggregates multiple vulnerability IDs "
                                f"({', '.join(cves_list[:5])}); single-CVE GUI VEX dismissal cannot "
                                "suppress multi-CVE findings fail-closed. Import a full OpenVEX document "
                                "covering every CVE or use mode='snooze' with falsifiable assumptions."
                            )
                        cve_or_rule_id = cves_list[0]
                    else:
                        # Pin GUI per-finding snoozes to finding_id whenever package_purl or multi-CVE
                        # is present so a snooze never widens to sibling packages on the same host!
                        cve_or_rule_id = (
                            finding_id
                            if (package_purl or len(cves_list) != 1)
                            else cves_list[0]
                        )

                    decision_id = _make_gui_decision_id(raw_mode, finding_id, cve_or_rule_id, asset_pattern)
                    # Snapshot ALL prior GUI decisions for this finding (both same-mode and opposite-mode)
                    # so asset-label drift or mode switches never leave duplicate/shadowed rows!
                    prior_finding_rows = [
                        r
                        for r in list_gui_decisions(db)
                        if (
                            str(r.get("finding_id") or "") == finding_id
                            or str(r.get("decision_id") or "") == decision_id
                        )
                    ]
                    db_snapshot = snapshot_db_run_state(db, run_id)

                    run_profile_row = db.execute(
                        "SELECT profile FROM runs WHERE run_id = ? LIMIT 1", [run_id]
                    ).fetchone()
                    run_profile = str(run_profile_row[0] or "default").strip() if run_profile_row else "default"

                    record: Dict[str, Any] = {
                        "decision_id": decision_id,
                        "mode": raw_mode,
                        "run_id": run_id,
                        "finding_id": finding_id,
                        "asset_id": asset_id,
                        "asset_pattern": asset_pattern,
                        "cve_or_rule_id": cve_or_rule_id,
                        "package_purl": package_purl,
                        "status": status_val,
                        "vex_justification": vex_justification,
                        "rationale": rationale,
                        "owner": owner,
                        "created_at_utc": now_iso,
                        "expires_at_utc": expires_at_utc,
                        "assumptions": assumptions,
                        "conflict_override": False,
                        "conflict_reason": None,
                    }

                    try:
                        mutated = True
                        # Remove all prior GUI decisions for this finding before inserting the replacement
                        for prev_r in prior_finding_rows:
                            delete_gui_decision(db, str(prev_r["decision_id"]))
                        saved = upsert_gui_decision(db, record)

                        ledger = LedgerService()
                        services = Services(
                            db=db,
                            run_id=run_id,
                            decisions_registry=base_dec_reg,
                            ledger=ledger,
                        )
                        pass_ctx = RunContext(
                            paths=paths,
                            pfh=self.pfh,
                            logger=_build_silent_mcp_logger(),
                            services=services,
                            db=db,
                            run_id=run_id,
                            decisions_registry=base_dec_reg,
                        )
                        # Canonical pass re-projection (auto-merges gui_decisions + evaluates VEX_CONFLICT_OVERRIDE & BOD 3-day!)
                        TriageDecisionPass(
                            bundle.triage_policy,
                            profile=run_profile,
                            decisions_registry=base_dec_reg,
                        ).run(pass_ctx)
                        RemediationPass().run(pass_ctx)

                        # Read back exact projected triage outcome for this finding
                        td_cols = _table_columns(db.conn, "triage_decisions")
                        vex_sel = (
                            "vex_status, vex_rationale"
                            if ("vex_status" in td_cols and "vex_rationale" in td_cols)
                            else "NULL, NULL"
                        )
                        td_row = db.execute(
                            f"SELECT decision_status, priority_tier, sla_bucket, rationale_summary, {vex_sel} "
                            "FROM triage_decisions WHERE run_id = ? AND finding_id = ? LIMIT 1",
                            [run_id, finding_id],
                        ).fetchone()
                        projected_status = str(td_row[0] or "active") if td_row else "active"
                        projected_tier = str(td_row[1] or "") if td_row else ""
                        projected_sla = str(td_row[2] or "") if td_row else ""
                        projected_rationale = str(td_row[3] or "") if td_row else ""
                        projected_vex_status = str(td_row[4] or "") if td_row and td_row[4] else None
                        projected_vex_rat = str(td_row[5] or "") if td_row and td_row[5] else None

                        conflict_override = False
                        conflict_reason: Optional[str] = None
                        if raw_mode == "vex_dismiss":
                            if (
                                "CONFLICT" in str(projected_vex_status or "").upper()
                                or "VEX_CONFLICT_OVERRIDE" in str(projected_vex_rat or "").upper()
                            ):
                                conflict_override = True
                                conflict_reason = (
                                    projected_vex_rat
                                    or "VEX_CONFLICT_OVERRIDE: Active exploitation or statutory P1 evidence prevented suppression."
                                )
                        elif "invalidated" in projected_status.lower():
                            conflict_override = True
                            conflict_reason = (
                                projected_rationale
                                or "Snooze assumptions or BOD 26-04 3-day forensic attestation failed validation."
                            )

                        if conflict_override:
                            saved = upsert_gui_decision(
                                db,
                                {
                                    **saved,
                                    "conflict_override": True,
                                    "conflict_reason": conflict_reason,
                                },
                            )

                        # Null stale manifest_digest and append hash-chained ledger event
                        db.execute("UPDATE runs SET manifest_digest = NULL WHERE run_id = ?", [run_id])
                        ledger.append_event(
                            component="GUI",
                            event_type="GUI_DECISION_RECORDED",
                            subject_ref=f"finding:{finding_id}",
                            reason_code="GUI_DECISION_RECORDED",
                            reason_text=(
                                f"GUI recorded {raw_mode} ({status_val}) '{decision_id}' for {cve_or_rule_id} "
                                f"on '{asset_pattern}' (projected={projected_status}, conflict_override={conflict_override})."
                            ),
                            evidence={
                                "decision_id": decision_id,
                                "mode": raw_mode,
                                "status": status_val,
                                "projected_status": projected_status,
                                "conflict_override": conflict_override,
                            },
                        )
                        _append_rechained_ledger_events_to_db(db, run_id, pass_ctx)
                    except BaseException:
                        rb_errors: List[str] = []
                        if db_snapshot is not None:
                            try:
                                restore_db_run_snapshot(db, db_snapshot)
                            except Exception as db_rb_exc:
                                rb_errors.append(f"DuckDB snapshot restore failed: {db_rb_exc}")
                        _restore_gui_rows(db, rb_errors)
                        rolled_back = len(rb_errors) == 0
                        # Re-raise unmodified so outer fresh-handle rollback runs when needed
                        # without downgrading BaseException (KeyboardInterrupt/SystemExit).
                        raise
            except BaseException as close_exc:
                if mutated and not rolled_back:
                    close_rb_errors: List[str] = []
                    try:
                        with self.dispatcher._open_db_rw() as rb_db:
                            if db_snapshot is not None:
                                try:
                                    restore_db_run_snapshot(rb_db, db_snapshot)
                                except Exception as db_rb_exc:
                                    close_rb_errors.append(f"DuckDB snapshot restore failed: {db_rb_exc}")
                            _restore_gui_rows(rb_db, close_rb_errors)
                    except Exception as reopen_exc:
                        close_rb_errors.append(f"fresh-handle rollback reopen failed: {reopen_exc}")
                    if close_rb_errors and isinstance(close_exc, Exception):
                        raise RuntimeError(
                            f"GUI decision recording failed ({close_exc}) and rollback encountered error(s): "
                            f"{'; '.join(close_rb_errors)}"
                        ) from close_exc
                raise
            finally:
                # Guarantee zombie cache invalidation even if rollback left dirty DB state
                if mutated and not rolled_back:
                    self._invalidate_workflow_caches()
            # Invalidate zombie cache strictly inside _exec_lock on commit (lock order: _exec_lock -> _jira_zombies_lock)
            self._invalidate_workflow_caches()

        yaml_fragment = serialize_gui_decisions_yaml([saved]) if raw_mode == "snooze" else ""
        openvex_json = serialize_gui_decisions_openvex([saved]) if raw_mode == "vex_dismiss" else ""
        return {
            "ok": True,
            "run_id": run_id,
            "finding_id": finding_id,
            "decision": saved,
            "projected_status": projected_status,
            "projected_tier": projected_tier,
            "projected_sla": projected_sla,
            "vex_status": projected_vex_status,
            "conflict_override": conflict_override,
            "conflict_reason": conflict_reason,
            "yaml_fragment": yaml_fragment,
            "openvex_json": openvex_json,
        }

    def _handle_workflow_decisions_export(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """GET /api/workflows/decisions/export?format=yaml|openvex — read-only validated export."""
        allowed_keys = {"format", "run_id"}
        extra = set(params.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_workflow_decisions_export: {', '.join(sorted(extra))}."
            )
        fmt = str(params.get("format") or "yaml").strip().lower()
        if fmt not in ("yaml", "openvex"):
            raise ValueError("'format' must be 'yaml' or 'openvex'.")
        req_run = params.get("run_id")
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")

        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                run_filter: Optional[str] = None
                if req_run is not None and req_run.strip():
                    run_filter = self._resolve_workflow_run_id_strict(db, req_run)
                mode_filter = "snooze" if fmt == "yaml" else "vex_dismiss"
                rows = list_gui_decisions(db, run_id=run_filter, mode=mode_filter)

        if fmt == "yaml":
            content = serialize_gui_decisions_yaml(rows)
            return {
                "format": "yaml",
                "filename": "vpp_gui_decisions.yaml",
                "mime_type": "text/yaml; charset=utf-8",
                "count": len(rows),
                "content": content,
            }
        content = serialize_gui_decisions_openvex(rows)
        return {
            "format": "openvex",
            "filename": "vpp_gui_decisions.openvex.json",
            "mime_type": "application/json; charset=utf-8",
            "count": len(rows),
            "content": content,
        }

    # ------------------------------------------------------------------
    # Overlay #4: Unassigned Assets Triage Pill & Bulk Owner Assignment
    # ------------------------------------------------------------------

    def _handle_workflow_unassigned_assets(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """GET /api/workflows/unassigned-assets — read-only unassigned hosts grouped by subnet/prefix."""
        allowed_keys = {"run_id"}
        extra = set(params.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_workflow_unassigned_assets: {', '.join(sorted(extra))}."
            )
        req_run = params.get("run_id")
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")

        with self._exec_lock:
            assets_matcher = self._load_gui_assets_matcher()
            with self.dispatcher._open_db_ro() as db:
                runs = list_runs(db)
                if not runs:
                    if req_run is not None and req_run.strip():
                        raise FileNotFoundError(f"Run '{req_run.strip()}' does not exist in workspace.")
                    return {
                        "run_id": None,
                        "total_assets": 0,
                        "unassigned_count": 0,
                        "unassigned_assets": [],
                        "subnet_groups": [],
                        "prefix_groups": [],
                        "direct_groups": [],
                        "jira_configured": False,
                        "default_project": None,
                    }
                run_id = self._resolve_workflow_run_id_strict(db, req_run)
                assets_map = _load_asset_descriptors_map(db, run_id)
                rules = load_effective_routing_rules(db)
                if assets_matcher is not None:
                    rules = overlay_in_memory_assets_rules(rules, assets_matcher)
                jira_cfg = get_jira_config(db)

        grouped = group_unassigned_assets(list(assets_map.values()), rules)
        grouped["run_id"] = run_id
        grouped["jira_configured"] = jira_cfg is not None
        grouped["default_project"] = str(jira_cfg["default_project"]) if jira_cfg else None
        return grouped

    def _handle_workflow_bulk_assign_owners(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """POST /api/workflows/bulk-assign-owners — validate and persist gui_memory owner rules."""
        if not self.config.allow_write:
            raise PermissionError("Write operation 'gui_workflow_bulk_assign_owners' requires --allow-write.")
        allowed_keys = {"assignments", "run_id"}
        extra = set(params.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_workflow_bulk_assign_owners: {', '.join(sorted(extra))}."
            )
        assignments = params.get("assignments")
        if not isinstance(assignments, list) or not assignments:
            raise ValueError("'assignments' must be a non-empty list of owner routing rules.")
        req_run = params.get("run_id")
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")

        with self._exec_lock:
            assets_matcher = self._load_gui_assets_matcher()
            with self.dispatcher._open_db_rw() as db:
                runs = list_runs(db)
                target_run_id: Optional[str] = None
                if req_run is not None and req_run.strip():
                    target_run_id = self._resolve_workflow_run_id_strict(db, req_run)
                elif runs:
                    target_run_id = self._resolve_workflow_run_id_strict(db, None)

                jira_cfg = get_jira_config(db)
                def_proj = str(jira_cfg["default_project"]) if jira_cfg else None
                saved = validate_and_persist_bulk_owner_rules(
                    db,
                    assignments,
                    default_project=def_proj,
                )
                unassigned_after = 0
                if target_run_id is not None:
                    assets_map = _load_asset_descriptors_map(db, target_run_id)
                    rules = load_effective_routing_rules(db)
                    if assets_matcher is not None:
                        rules = overlay_in_memory_assets_rules(rules, assets_matcher)
                    unassigned_after = int(
                        group_unassigned_assets(list(assets_map.values()), rules)["unassigned_count"]
                    )
            self._invalidate_workflow_caches()
        return {
            "ok": True,
            "saved_count": saved["saved_count"],
            "rules": saved["rules"],
            "unassigned_count": unassigned_after,
        }

    # ------------------------------------------------------------------
    # Overlay #2: Drag-and-Drop "Drop & Diff" Staged Offline Ingestion
    # ------------------------------------------------------------------

    def _handle_workflow_drop_ingest_staged(
        self,
        *,
        staged_files: Sequence[StagedUploadFile],
        staging_dir: Path,
        profile: str = "",
    ) -> Dict[str, Any]:
        """Execute offline Drop & Diff ingestion under short ``_exec_lock`` after external staging/validation."""
        if not self.config.allow_write:
            raise PermissionError("Write operation 'gui_workflow_drop_ingest' requires --allow-write.")

        with self._exec_lock:
            asset_matcher, assets_sha256 = self._load_gui_assets_matcher_with_sha256()
            raw_dec_path = self._resolve_existing_decisions_path()
            base_dec_reg, decisions_sha256 = (
                self.dispatcher._load_effective_decisions_registry_with_sha256(
                    decisions_file=raw_dec_path,
                    asset_matcher=asset_matcher,
                )
            )
            ws_cfg = getattr(self.config, "workspace_config", None)
            ws_cache_override = getattr(ws_cfg, "intel_cache_dir", None) if ws_cfg is not None else None
            ws_profile = getattr(ws_cfg, "profile", None) if ws_cfg is not None else None
            ws_ml_mode = getattr(ws_cfg, "ml_mode", None) if ws_cfg is not None else None
            ws_vex_paths = getattr(ws_cfg, "vex", None) if ws_cfg is not None else None

            base_paths = self.dispatcher._resolve_active_app_paths()
            if ws_cache_override is not None:
                override_paths = AppPaths.resolve(
                    portable=bool(getattr(self.config, "portable", False)),
                    cache_dir_override=ws_cache_override,
                )
                active_paths = dc_replace(
                    base_paths,
                    cache_dir=override_paths.cache_dir,
                    nvd_dir=override_paths.nvd_dir,
                    nvd_feeds_dir=override_paths.nvd_feeds_dir,
                    kev_dir=override_paths.kev_dir,
                    epss_dir=override_paths.epss_dir,
                    exploitdb_dir=override_paths.exploitdb_dir,
                )
            else:
                active_paths = base_paths

            base_vex_reg = None
            if ws_vex_paths:
                vex_list = [Path(p) for p in ws_vex_paths]
                vex_pfh = (
                    _ExactTargetPermFileHandler(vex_list, base_pfh=self.pfh)
                    if getattr(self.config, "workspace_root", None) is None
                    else self.pfh
                )
                base_vex_reg = load_vex_files(vex_list, pfh=vex_pfh)

            result = execute_drop_and_diff_ingest(
                db_path=Path(self.config.db_path),
                staged_files=staged_files,
                staging_dir=staging_dir,
                profile=profile,
                default_profile=ws_profile,
                ml_mode=ws_ml_mode,
                asset_matcher=asset_matcher,
                assets_sha256=assets_sha256,
                base_decisions_registry=base_dec_reg,
                decisions_sha256=decisions_sha256,
                base_vex_registry=base_vex_reg,
                app_paths=active_paths,
                db_path_hint=self.dispatcher._mcp_diff_db_hint(),
                db_opener=self.dispatcher._open_db_rw,
            )
            self._invalidate_workflow_caches()

        return result


__all__ = ["GuiWorkflowHandlersMixin"]
