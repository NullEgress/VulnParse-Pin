# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Deferral proposal and hardlink/basename guard helpers for MCP handlers."""

from __future__ import annotations

from datetime import datetime, timezone
import hmac
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, List, Optional

from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.app.runtime_helpers import validate_uncreated_ancestor
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher, DecisionsRegistry, _fn_accepts_kwarg,
    assert_decision_target_not_protected, collect_workspace_config_protected_targets,
    discover_yaml_overlay_files, make_deterministic_decision_id, write_decision_fragment,
)
from vulnparse_pin.core.deferral_tx import (
    ABSENT_OCC_SENTINEL, DeferralOccConflictError, DeferralTxRequest, execute_transactional_deferral,
)
from vulnparse_pin.core.diagnostics import diag_occ_conflict
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.io.pfhandler import FilePathError
from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.mcp.handlers.common import (
    _ALLOWED_STATUSES, _OCC_SHA256_HEX_RE, _ExactTargetPermFileHandler, _build_silent_mcp_logger,
    _normalize_assumptions, _normalize_forensic_evidence_input, _parse_future_iso_expiry, _tool_result,
)
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.utils.http_hardening import _redact_http_error_message, _redact_http_error_payload
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text


def _safe_mcp_target_basename(path: Path, *, default: str = "decisions.yaml") -> str:
    """Return sanitized basename-only display label (strips both / and \\ directory prefixes)."""
    raw = sanitize_terminal_text(str(path.name or ""), multiline=False).strip().rstrip("/\\")
    parts = [seg for seg in re.split(r"[\\/]", raw) if seg] if raw else []
    base = parts[-1].strip() if parts else ""
    if not base or base in (".", "..") or re.fullmatch(r"[A-Za-z]:", base):
        return default
    return sanitize_terminal_text(base, max_chars=96, multiline=False).strip() or default


def _reject_hardlinked_regular_stat(st: os.stat_result, *, label: str, name: str) -> None:
    if os.name == "posix" and stat.S_ISREG(st.st_mode) and int(getattr(st, "st_nlink", 1)) > 1:
        raise FilePathError(f"Refusing hardlinked regular {label} (st_nlink={st.st_nlink}): {name}")


def _assert_not_hardlinked_regular_path(path: Path, *, label: str) -> None:
    if os.path.lexists(str(path)):
        _reject_hardlinked_regular_stat(os.lstat(str(path)), label=label, name=path.name)


class McpDeferHandlersMixin:
    """Mixin implementing transactional deferral proposals and GitOps decision fragment writes."""

    def _handle_propose_deferral(self, args: Dict[str, Any]) -> Dict[str, Any]:
        asset_pattern = args.get("asset_pattern")
        cve_or_rule_id = args.get("cve_or_rule_id")
        status = args.get("status")
        rationale = args.get("rationale")
        owner = args.get("owner")
        expires_at = args.get("expires_at")
        raw_assumptions = args.get("assumptions")
        raw_output_fragment = args.get("output_fragment")
        raw_fragment_dir = args.get("fragment_dir")
        raw_exp_dec_sha = args.get("expected_decisions_sha256")
        raw_exp_sha = args.get("expected_sha256")
        forensic_evidence = _normalize_forensic_evidence_input(args.get("forensic_evidence"))

        for field_name, val in (
            ("asset_pattern", asset_pattern),
            ("cve_or_rule_id", cve_or_rule_id),
            ("rationale", rationale),
            ("owner", owner),
        ):
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"'{field_name}' is required and must be a non-empty string.")

        clean_asset_pattern = sanitize_terminal_text(asset_pattern, multiline=False).strip()
        clean_cve_or_rule_id = sanitize_terminal_text(cve_or_rule_id, multiline=False).strip()
        clean_rationale = sanitize_terminal_text(rationale, multiline=True).strip()
        clean_owner = sanitize_terminal_text(owner, multiline=False).strip()
        for field_name, clean_val in (
            ("asset_pattern", clean_asset_pattern),
            ("cve_or_rule_id", clean_cve_or_rule_id),
            ("rationale", clean_rationale),
            ("owner", clean_owner),
        ):
            if not clean_val:
                raise ValueError(f"'{field_name}' is required and must be a non-empty string.")

        status_norm = str(status or "").strip().lower()
        if status_norm not in _ALLOWED_STATUSES:
            raise ValueError(f"'status' must be one of: {', '.join(sorted(_ALLOWED_STATUSES))}.")

        expires_str, _ = _parse_future_iso_expiry(expires_at)
        assumptions = _normalize_assumptions(raw_assumptions)

        output_fragment: Optional[str] = None
        if raw_output_fragment is not None:
            if not isinstance(raw_output_fragment, str) or not raw_output_fragment.strip():
                raise ValueError("'output_fragment' must be a non-empty path string when provided.")
            if "\x00" in raw_output_fragment:
                raise ValueError("'output_fragment' contains forbidden NUL byte.")
            output_fragment = raw_output_fragment.strip()

        fragment_dir: Optional[str] = None
        if raw_fragment_dir is not None:
            if not isinstance(raw_fragment_dir, str) or not raw_fragment_dir.strip():
                raise ValueError("'fragment_dir' must be a non-empty directory path string when provided.")
            if "\x00" in raw_fragment_dir:
                raise ValueError("'fragment_dir' contains forbidden NUL byte.")
            fragment_dir = raw_fragment_dir.strip()

        if output_fragment is not None and fragment_dir is not None:
            raise ValueError("'output_fragment' and 'fragment_dir' are mutually exclusive.")

        occ_vals: List[str] = []
        for k_name, raw_occ in (("expected_decisions_sha256", raw_exp_dec_sha), ("expected_sha256", raw_exp_sha)):
            if raw_occ is None:
                continue
            if not isinstance(raw_occ, str) or not raw_occ.strip():
                raise ValueError(f"'{k_name}' must be a non-empty SHA-256 string when provided.")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_occ):
                raise ValueError(f"'{k_name}' contains forbidden control characters.")
            cleaned_occ = raw_occ.strip()
            if cleaned_occ.lower() == ABSENT_OCC_SENTINEL:
                occ_vals.append(ABSENT_OCC_SENTINEL)
                continue
            if cleaned_occ.lower().startswith("sha256:"):
                cleaned_occ = cleaned_occ[7:]
            cleaned_occ_low = cleaned_occ.lower()
            if not _OCC_SHA256_HEX_RE.fullmatch(cleaned_occ_low):
                raise ValueError(
                    f"'{k_name}' must be a 64-character hex SHA-256 digest (optional 'sha256:' prefix) or 'absent'."
                )
            occ_vals.append(f"sha256:{cleaned_occ_low}")
        if len(occ_vals) == 2 and not hmac.compare_digest(occ_vals[0], occ_vals[1]):
            raise ValueError("Conflicting OCC digests provided in 'expected_decisions_sha256' and 'expected_sha256'.")
        expected_occ_sha: Optional[str] = occ_vals[0] if occ_vals else None

        is_fragment_only = output_fragment is not None or fragment_dir is not None
        if is_fragment_only and expected_occ_sha is not None:
            raise ValueError(
                "'expected_decisions_sha256'/'expected_sha256' cannot be combined with "
                "'output_fragment'/'fragment_dir' because fragment export does not mutate decisions."
            )

        clean_decision_id = sanitize_terminal_text(
            make_deterministic_decision_id(clean_cve_or_rule_id, clean_asset_pattern),
            multiline=False,
        ).strip()
        entry: Dict[str, Any] = {
            "id": clean_decision_id,
            "asset_pattern": clean_asset_pattern,
            "cve_or_rule_id": clean_cve_or_rule_id,
            "status": status_norm,
            "rationale": clean_rationale,
            "owner": clean_owner,
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "expires_at": expires_str,
            "assumptions": assumptions,
        }
        if forensic_evidence is not None:
            entry["forensic_evidence"] = forensic_evidence

        ws_cfg_obj = getattr(self.config, "workspace_config", None)
        ws_cfg_path = getattr(self.config, "workspace_config_path", None)
        ws_p_paths, ws_p_dirs, ws_root_cfg = collect_workspace_config_protected_targets(
            ws_cfg_obj,
            ws_cfg_path,
            include_output_dir=False,
        )
        eff_ws_root = self.config.workspace_root if self.config.workspace_root is not None else ws_root_cfg
        eff_assets_path = (
            self.config.assets_path
            if self.config.assets_path is not None
            else getattr(ws_cfg_obj, "assets", None)
        )

        if is_fragment_only:
            ws_frag_paths, ws_frag_dirs, _ = collect_workspace_config_protected_targets(
                ws_cfg_obj,
                ws_cfg_path,
                include_output_dir=False,
                include_monolithic_decisions=True,
            )
            write_frag_fn = _tools_attr("write_decision_fragment", write_decision_fragment)
            write_frag_prot_candidates: Dict[str, Any] = {
                "protected_paths": ws_frag_paths,
                "protected_dirs": ws_frag_dirs,
                "db_path": self.config.db_path,
                "workspace_root": eff_ws_root,
                "assets_path": eff_assets_path,
                "config_dirs": (self._default_config_dir(), self._resolve_active_app_paths().config_dir),
                "workspace_config": ws_cfg_obj,
                "workspace_config_path": ws_cfg_path,
            }
            write_frag_extra = {
                k: v for k, v in write_frag_prot_candidates.items() if _fn_accepts_kwarg(write_frag_fn, k)
            }
            if output_fragment is not None:
                anchored_frag = self._anchor_mcp_path(output_fragment)
                _check_no_symlinks_or_loops(anchored_frag, label="Decision Fragment")
                _assert_not_hardlinked_regular_path(anchored_frag, label="Decision Fragment")
                self._assert_fragment_target_not_protected(
                    anchored_frag, label="Decision Fragment", allow_dir_target=False
                )
                frag_pfh = self._pfh_for_decisions(anchored_frag)
                written_path, saved, frag_hex = write_frag_fn(
                    anchored_frag,
                    entry,
                    pfh=frag_pfh,
                    overwrite=True,
                    **write_frag_extra,
                )
            else:
                assert fragment_dir is not None
                anchored_dir = self._anchor_mcp_path(fragment_dir)
                _check_no_symlinks_or_loops(anchored_dir, label="Decision Fragment Directory")
                if os.path.lexists(str(anchored_dir)) and not stat.S_ISDIR(os.lstat(anchored_dir).st_mode):
                    raise FilePathError(f"Decision Fragment Directory exists and is not a directory: {anchored_dir.name}")
                self._assert_fragment_target_not_protected(
                    anchored_dir, label="Decision Fragment Directory", allow_dir_target=True
                )
                planned_frag = anchored_dir / f"{entry['id']}.yaml"
                _assert_not_hardlinked_regular_path(planned_frag, label="Decision Fragment")
                self._assert_fragment_target_not_protected(
                    planned_frag, label="Decision Fragment", allow_dir_target=False
                )
                frag_pfh = self._pfh_for_decisions(anchored_dir)
                written_path, saved, frag_hex = write_frag_fn(
                    None,
                    entry,
                    fragment_dir=anchored_dir,
                    pfh=frag_pfh,
                    overwrite=True,
                    **write_frag_extra,
                )
            sha_prefixed = f"sha256:{frag_hex}"
            structured_frag = {
                "status": "fragment_written",
                "fragment_path": str(written_path),
                "decision": saved,
                "sha256": sha_prefixed,
                "db_mutated": False,
            }
            return _tool_result(
                f"Wrote GitOps decision fragment '{saved['id']}' ({saved['status']}) -> {written_path} ({sha_prefixed}).",
                structured_frag,
            )

        decisions_raw = self._resolve_default_decisions_path()
        _check_no_symlinks_or_loops(decisions_raw, label="Decisions Config")
        assert_decision_target_not_protected(
            decisions_raw,
            label="Decisions Config",
            allow_dir_target=True,
            protected_paths=ws_p_paths,
            protected_dirs=ws_p_dirs,
            db_path=self.config.db_path,
            workspace_root=eff_ws_root,
            assets_path=eff_assets_path,
            config_dirs=(self._default_config_dir(), self._resolve_active_app_paths().config_dir),
            workspace_config=ws_cfg_obj,
            workspace_config_path=ws_cfg_path,
        )
        dec_pfh = self._pfh_for_decisions(decisions_raw)
        is_existing_dir = os.path.lexists(str(decisions_raw)) and stat.S_ISDIR(os.lstat(decisions_raw).st_mode)
        is_uncreated_overlay = (not os.path.lexists(str(decisions_raw))) and decisions_raw.name.endswith(".d")
        if is_existing_dir:
            decisions_target = dec_pfh.ensure_readable_dir(decisions_raw, label="Decisions Config", log=False)
            _assert_not_hardlinked_regular_path(decisions_target / ".vpp.lock", label="Decisions Config lock file")
            _assert_not_hardlinked_regular_path(decisions_target / f"{entry['id']}.yaml", label="Decisions Config")
            for child_name in sorted(os.listdir(decisions_target)):
                if child_name.lower().endswith((".yaml", ".yml")):
                    _assert_not_hardlinked_regular_path(decisions_target / child_name, label="Decisions Config")
            dec_pfh.ensure_writable_file(
                decisions_target / ".vpp.lock",
                label="Decisions Config lock file",
                create_parents=False,
                overwrite=True,
                log=False,
            )
        elif is_uncreated_overlay:
            dec_pfh._assert_not_forbidden_symlink(decisions_raw, "Decisions Config", op="write")
            decisions_target = dec_pfh.normalize(decisions_raw)
            if isinstance(dec_pfh, _ExactTargetPermFileHandler):
                dec_pfh._assert_exact_dir(decisions_target, "Decisions Config")
            elif dec_pfh.enforce_roots_on_write:
                dec_pfh._assert_within_roots(decisions_target, "Decisions Config")
            validate_uncreated_ancestor(
                decisions_target,
                label="Decisions Config",
                require_write=True,
                forbid_symlinks=dec_pfh.forbid_symlinks_write,
                is_dir_target=True,
            )
        else:
            decisions_target = self._prevalidate_writable_target_no_mkdir(
                decisions_raw,
                label="Decisions Config",
                target_pfh=dec_pfh,
            )

        # Pre-validate DuckDB workspace/run_id and OCC BEFORE creating parent dirs or lockfiles
        requested_run = args.get("run_id")
        self._prevalidate_db_run(requested_run, require_runs=False)
        safe_decisions_label = _safe_mcp_target_basename(decisions_target)
        if (
            expected_occ_sha is not None
            and expected_occ_sha != ABSENT_OCC_SENTINEL
            and not os.path.lexists(str(decisions_target))
        ):
            conflict_msg = _redact_http_error_message(
                f"Optimistic concurrency conflict on Decisions Config: expected {expected_occ_sha}, "
                "current on-disk digest is absent.",
                config=self.config,
                pfh=self.pfh,
            )
            diag_payload = _redact_http_error_payload(
                diag_occ_conflict(
                    safe_decisions_label,
                    expected_sha256=expected_occ_sha,
                    current_sha256=None,
                    surface="mcp",
                ).to_dict(),
                config=self.config,
                pfh=self.pfh,
            )
            return _tool_result(
                f"Conflict (409): {conflict_msg}",
                {
                    "error": conflict_msg,
                    "status": "conflict",
                    "http_status": 409,
                    "expected_sha256": expected_occ_sha,
                    "current_sha256": None,
                    "diagnostic": diag_payload,
                },
                is_error=True,
            )
        bundle, paths = self._resolve_active_config_bundle_and_paths()

        discover_fn = _tools_attr("discover_yaml_overlay_files", discover_yaml_overlay_files)
        asset_matcher_cls = _tools_attr("AssetContextMatcher", AssetContextMatcher)

        def _load_inline_decisions() -> Optional[DecisionsRegistry]:
            raw_assets = self._resolve_existing_assets_path()
            if raw_assets is not None and os.path.lexists(str(raw_assets)):
                _assert_not_hardlinked_regular_path(raw_assets, label="Assets Config")
                assets_pfh = self._pfh_for_assets(raw_assets)
                _, overlay_paths = discover_fn(raw_assets, label="Assets Config", pfh=assets_pfh)
                for overlay_p in overlay_paths:
                    _assert_not_hardlinked_regular_path(Path(overlay_p), label="Assets Config")
                matcher = asset_matcher_cls.from_file(raw_assets, pfh=assets_pfh)
                if matcher.inline_decisions:
                    return matcher.inline_decisions_registry()
            return None

        ledger_append_fn = _tools_attr(
            "_append_rechained_ledger_events_to_db",
            _append_rechained_ledger_events_to_db,
        )
        exec_deferral_fn = _tools_attr("execute_transactional_deferral", execute_transactional_deferral)
        triage_pass_cls = _tools_attr("TriageDecisionPass", TriageDecisionPass)
        remediation_pass_cls = _tools_attr("RemediationPass", RemediationPass)

        try:
            tx_result = exec_deferral_fn(
                DeferralTxRequest(
                    decisions_path=decisions_target,
                    entry=entry,
                    decisions_pfh=dec_pfh,
                    ctx_pfh=self.pfh,
                    db_opener=self._open_db_rw,
                    requested_run_id=requested_run,
                    bundle=bundle,
                    paths=paths,
                    inline_decisions_loader=_load_inline_decisions,
                    logger=_build_silent_mcp_logger(),
                    label="Decisions Config",
                    ledger_component="MCP",
                    ledger_event_type="MCP_DEFERRAL_PROPOSED",
                    ledger_reason_text=lambda saved_dec: (
                        f"MCP proposed {saved_dec['status']} decision '{saved_dec['id']}' for "
                        f"{saved_dec['cve_or_rule_id']} on '{saved_dec['asset_pattern']}' "
                        f"(owner={saved_dec['owner']})."
                    ),
                    ledger_append_fn=ledger_append_fn,
                    triage_pass_cls=triage_pass_cls,
                    remediation_pass_cls=remediation_pass_cls,
                    expected_decisions_sha256=expected_occ_sha,
                    diagnostic_surface="mcp",
                    diagnostic_target=safe_decisions_label,
                    workspace_config=ws_cfg_obj,
                    workspace_config_path=Path(ws_cfg_path) if ws_cfg_path is not None else None,
                    assets_path=Path(eff_assets_path) if eff_assets_path is not None else None,
                    workspace_root=Path(eff_ws_root) if eff_ws_root is not None else None,
                    protected_paths=ws_p_paths,
                    protected_dirs=ws_p_dirs,
                )
            )
        except DeferralOccConflictError as exc:
            safe_err = _redact_http_error_message(
                str(exc), config=self.config, pfh=self.pfh
            )
            eff_exp = exc.expected_sha256 or expected_occ_sha
            diag_payload = _redact_http_error_payload(
                diag_occ_conflict(
                    safe_decisions_label,
                    expected_sha256=eff_exp,
                    current_sha256=exc.current_sha256,
                    surface="mcp",
                ).to_dict(),
                config=self.config,
                pfh=self.pfh,
            )
            return _tool_result(
                f"Conflict (409): {safe_err}",
                {
                    "error": safe_err,
                    "status": "conflict",
                    "http_status": 409,
                    "expected_sha256": eff_exp,
                    "current_sha256": exc.current_sha256,
                    "diagnostic": diag_payload,
                },
                is_error=True,
            )

        saved = tx_result.decision
        structured: Dict[str, Any] = {
            "decision": saved,
            "decisions_path": str(decisions_target),
            "decisions_sha256": tx_result.decisions_sha256,
            "run_id": tx_result.run_id,
            "ledger_event_type": "MCP_DEFERRAL_PROPOSED",
            "ledger_events_appended": tx_result.ledger_events_appended,
        }
        if tx_result.written_fragment_path is not None:
            structured["written_fragment_path"] = str(tx_result.written_fragment_path)
        dest_display = tx_result.written_fragment_path or decisions_target
        return _tool_result(
            f"Recorded {saved['status']} '{saved['id']}' for {saved['cve_or_rule_id']} "
            f"with {len(assumptions)} assumption(s) -> {dest_display}.",
            structured,
        )


__all__ = [
    "McpDeferHandlersMixin",
    "_assert_not_hardlinked_regular_path",
    "_reject_hardlinked_regular_stat",
    "_safe_mcp_target_basename",
]
