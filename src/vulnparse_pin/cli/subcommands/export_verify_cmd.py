# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import duckdb
from jinja2 import TemplateError

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.output import (
    _append_rechained_ledger_events_to_db, invoke_duckdb_csv_export, invoke_duckdb_json_export,
    rollback_safe_export_target, write_text_via_pfh,
)
from vulnparse_pin.app.runtime_helpers import (
    authorize_output_dir, authorize_output_path, authorize_uncreated_output_path,
    authorize_uncreated_overlay_dir,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import (
    _authorize_existing_db_path, _is_db_path_writable, _load_assets_target, _load_decisions_target,
    _resolve_cli_handoff_signing_value,
)
from vulnparse_pin.cli.subcommands.verify_cmd import (
    _VERIFY_ENV_NAME_RE, _build_verify_pfh, _looks_like_triage_archive, _peek_is_triage_manifest_json,
    _resolve_manifest_output_path, _st, _validate_cli_path, _verify_listed_manifest_outputs,
    run_verify_command,
)
from vulnparse_pin.core.assets_context import (
    DecisionsRegistry, assert_workspace_output_target_not_protected, merge_decisions_registries,
)
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.config_validator import validate_webhook_https_url
from vulnparse_pin.core.deferral_tx import (
    restore_db_run_snapshot, restore_db_run_snapshot_from_path, snapshot_db_run_state,
)
from vulnparse_pin.core.diff_engine import DiffEngine, NoBaselineRunError
from vulnparse_pin.core.handoff import (
    assert_dir_write_targets_within_snapshot_cap, build_remediation_handoff, dispatch_handoff_webhook,
    rollback_pack_fs_target_strict, write_agent_pr_bundle,
)
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import _table_exists, list_runs, save_remediation_handoff

def _validate_cli_run_id(raw: Any, flag_name: str = "--run-id") -> Optional[str]:
    """Reject empty/whitespace, NUL bytes, and C0/C1 control characters in run identifiers."""
    if raw is None:
        return None
    rid_str = str(raw)
    if not rid_str.strip() or any(ord(ch) < 0x20 or (0x7F <= ord(ch) <= 0x9F) for ch in rid_str):
        raise VppError(
            f"{flag_name} must be a non-empty identifier without NUL or control characters.",
            exit_code=2,
        )
    return rid_str.strip()


def _safe_filename_stem(raw_run_id: Any, fallback: str = "run") -> str:
    """Sanitize a run identifier into a traversal-free filename stem matching _sanitize_path_segment."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw_run_id or "").strip())
    cleaned = re.sub(r"\.{2,}", "_", cleaned).strip("._-")
    return cleaned[:96] if cleaned else fallback


_TEXT_STDOUT_EXPORT_FORMATS = frozenset(
    {
        "dossier-md",
        "dossier-html",
        "roadmap-md",
        "roadmap-html",
        "remediation-json",
        "remediation-md",
        "simulator-html",
        "handoff-json",
        "audit-packet",
    }
)


def _default_workspace_export_filename(fmt: str, run_id: str) -> str:
    """Return the canonical workspace output_dir filename for an export format and run_id."""
    rid = _safe_filename_stem(run_id)
    mapping = {
        "dossier-md": f"dossier_{rid}.md",
        "dossier-html": f"dossier_{rid}.html",
        "roadmap-md": f"roadmap_{rid}.md",
        "roadmap-html": f"roadmap_{rid}.html",
        "remediation-json": f"remediation_{rid}.json",
        "remediation-md": f"remediation_{rid}.md",
        "simulator-html": f"simulator_{rid}.html",
        "handoff-json": f"handoff_{rid}.json",
        "agent-pr-bundle": f"vpp_handoff_{rid}",
        "audit-packet": f"audit_packet_{rid}.html",
        "csv": f"vpp_{rid}.csv",
        "json": f"vpp_{rid}.json",
    }
    return mapping[fmt]


def _resolve_workspace_output_dir(args: Any) -> Optional[Path]:
    raw_ws_out = getattr(args, "_workspace_output_dir", None)
    if raw_ws_out is None:
        return None
    raw_str = os.fspath(raw_ws_out) if isinstance(raw_ws_out, os.PathLike) else str(raw_ws_out)
    if not raw_str.strip() or "\x00" in raw_str:
        raise VppError("Workspace output_dir must be a non-empty path without NUL bytes.", exit_code=2)
    return Path(raw_str.strip()).expanduser()


def run_export_command(args: Any) -> int:
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    load_decisions_fn = _cmd_attr("_load_decisions_target", _load_decisions_target)
    load_assets_fn = _cmd_attr("_load_assets_target", _load_assets_target)
    resolve_sig_fn = _cmd_attr("_resolve_cli_handoff_signing_value", _resolve_cli_handoff_signing_value)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    list_runs_fn = _cmd_attr("list_runs", list_runs)
    build_handoff_fn = _cmd_attr("build_remediation_handoff", build_remediation_handoff)
    write_text_fn = _cmd_attr("write_text_via_pfh", write_text_via_pfh)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    write_bundle_fn = _cmd_attr("write_agent_pr_bundle", write_agent_pr_bundle)
    is_writable_fn = _cmd_attr("_is_db_path_writable", _is_db_path_writable)
    save_handoff_fn = _cmd_attr("save_remediation_handoff", save_remediation_handoff)
    append_ledger_fn = _cmd_attr("_append_rechained_ledger_events_to_db", _append_rechained_ledger_events_to_db)
    dispatch_wh_fn = _cmd_attr("dispatch_handoff_webhook", dispatch_handoff_webhook)
    diff_engine_cls = _cmd_attr("DiffEngine", DiffEngine)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    invoke_csv_fn = _cmd_attr("invoke_duckdb_csv_export", invoke_duckdb_csv_export)
    invoke_json_fn = _cmd_attr("invoke_duckdb_json_export", invoke_duckdb_json_export)
    merge_dec_fn = _cmd_attr("merge_decisions_registries", merge_decisions_registries)
    validate_wh_url_fn = _cmd_attr("validate_webhook_https_url", validate_webhook_https_url)
    table_exists_fn = _cmd_attr("_table_exists", _table_exists)

    args._quiet_banner = True
    args._read_only_bootstrap = True
    args.no_nvd = True
    args._suppress_nvd_warning = True
    runtime = init_rt_fn(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    db_arg_str = _validate_cli_path(getattr(args, "db", None), "--db", required=True)
    assert db_arg_str is not None
    out_arg = _validate_cli_path(getattr(args, "output", None), "--output", required=False)
    cli_decisions_arg = _validate_cli_path(getattr(args, "decisions", None), "--decisions", required=False)
    cli_assets_arg = _validate_cli_path(getattr(args, "assets", None), "--assets", required=False)
    template_dir_arg = _validate_cli_path(getattr(args, "template_dir", None), "--template-dir", required=False)
    requested_run_id = _validate_cli_run_id(getattr(args, "run_id", None), "--run-id")

    db_path = auth_db_fn(pfh, db_arg_str, read_only=True)

    cfg_yaml = runtime.cfg_yaml if isinstance(runtime.cfg_yaml, dict) else {}
    cfg_decisions_blk = cfg_yaml.get("decisions") if isinstance(cfg_yaml.get("decisions"), dict) else {}
    cfg_assets_blk = cfg_yaml.get("assets") if isinstance(cfg_yaml.get("assets"), dict) else {}
    cfg_decisions_path = cfg_decisions_blk.get("path") if cfg_decisions_blk else None
    cfg_assets_path = cfg_assets_blk.get("path") if cfg_assets_blk else None

    decisions_reg: Optional[DecisionsRegistry] = None
    raw_dec_candidate: Any = cli_decisions_arg
    if raw_dec_candidate is None and isinstance(cfg_decisions_path, str) and cfg_decisions_path.strip():
        expanded_dec = Path(cfg_decisions_path.strip()).expanduser()
        if os.path.lexists(str(expanded_dec)):
            raw_dec_candidate = expanded_dec
    if raw_dec_candidate is not None:
        decisions_reg, _ = load_decisions_fn(pfh, raw_dec_candidate)

    raw_assets_candidate: Any = cli_assets_arg
    if raw_assets_candidate is None and isinstance(cfg_assets_path, str) and cfg_assets_path.strip():
        expanded_assets = Path(cfg_assets_path.strip()).expanduser()
        if os.path.lexists(str(expanded_assets)):
            raw_assets_candidate = expanded_assets
    if raw_assets_candidate is not None:
        asset_matcher, _ = load_assets_fn(pfh, raw_assets_candidate)
        if asset_matcher.inline_decisions:
            decisions_reg = merge_dec_fn(decisions_reg, asset_matcher.inline_decisions_registry())

    fmt = str(args.format)
    explicit_stdout = out_arg == "-"
    if explicit_stdout and fmt not in _TEXT_STDOUT_EXPORT_FORMATS:
        raise VppError(
            f"'-o -' (stdout) is only supported for text/HTML/JSON-text export formats, not '--format {fmt}'.",
            exit_code=2,
        )
    ws_output_dir = _resolve_workspace_output_dir(args)

    rt_paths = getattr(runtime, "paths", None)
    rt_cfg_dirs = (
        (rt_paths.config_dir,)
        if rt_paths is not None and getattr(rt_paths, "config_dir", None) is not None
        else ()
    )
    rt_cfg_files = (
        getattr(runtime, "cfg_yaml_path", None),
        getattr(runtime, "cfg_score_path", None),
        getattr(runtime, "cfg_topn_path", None),
    )

    def _assert_export_output_not_protected(
        target_p: Path | str,
        *,
        label: str,
        is_dir: bool = False,
        child_rel_paths: tuple[str, ...] = (),
    ) -> None:
        try:
            assert_workspace_output_target_not_protected(
                target_p,
                label=label,
                is_dir=is_dir,
                child_rel_paths=child_rel_paths,
                workspace_config=getattr(runtime, "workspace_config", None),
                workspace_config_path=getattr(runtime, "workspace_config_path", None),
                db_path=db_path,
                assets_path=raw_assets_candidate or cli_assets_arg,
                decisions_path=raw_dec_candidate or cli_decisions_arg,
                config_dirs=rt_cfg_dirs,
                config_files=rt_cfg_files,
                cfg_yaml=cfg_yaml,
            )
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc

    if fmt in ("handoff-json", "agent-pr-bundle"):
        webhook_url_raw = getattr(args, "webhook_url", None)
        webhook_url = (
            str(webhook_url_raw).strip()
            if webhook_url_raw is not None and str(webhook_url_raw).strip()
            else None
        )
        if webhook_url is not None:
            if bool(getattr(args, "offline", False)):
                raise VppError("Refusing to dispatch handoff webhook in --offline mode.", exit_code=2)
            try:
                webhook_url = validate_wh_url_fn(webhook_url)
            except ValueError as exc:
                raise VppError(f"Invalid --webhook-url: {exc}", exit_code=2) from exc

        signing_val = resolve_sig_fn(args)
        raw_action_ids = getattr(args, "action_id", None) or []
        action_ids: List[str] = []
        for raw_aid in raw_action_ids:
            aid = str(raw_aid or "").strip()
            if not aid or "\x00" in aid:
                raise VppError("--action-id must not be empty or whitespace.", exit_code=2)
            action_ids.append(aid)
        goal = getattr(args, "goal", None)
        top_n = getattr(args, "top", None)
        target_risk_pct = getattr(args, "target_risk_pct", None)
        no_record_handoff = bool(getattr(args, "no_record_handoff", False))

        try:
            with db_cls(db_path, read_only=True) as db:
                runs = list_runs_fn(db)
                if not runs:
                    raise VppError(f"No runs recorded in DuckDB workspace: {db_path}.", exit_code=1)
                run_id = requested_run_id or runs[0]["run_id"]
                if not any(r["run_id"] == run_id for r in runs):
                    raise VppError(f"Run '{run_id}' does not exist in {db_path}.", exit_code=1)
                handoff = build_handoff_fn(
                    db,
                    run_id=run_id,
                    action_ids=action_ids or None,
                    goal=goal,
                    top_n=top_n,
                    target_risk_pct=target_risk_pct,
                    hmac_key=signing_val,
                )
        except VppError:
            raise
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to build remediation handoff: {exc}", exit_code=1) from exc

        handoff_id = str(handoff["handoff_id"])
        integrity = handoff.get("integrity") if isinstance(handoff.get("integrity"), dict) else {}
        payload_sha256 = str(integrity.get("payload_sha256") or "")
        is_signed = "hmac_sha256" in integrity
        bundle_record_path: Optional[str] = None
        written_files: Dict[str, str] = {}
        status_stream = sys.stdout

        export_fs_snap: Optional[Dict[str, Any]] = None
        from vulnparse_pin.cli.subcommands.triage_cmd import _snapshot_pack_fs_target

        handoff_out_path: Optional[Path] = None
        if fmt == "handoff-json" and not explicit_stdout:
            if out_arg is not None:
                handoff_out_path = Path(out_arg).expanduser()
            elif ws_output_dir is not None:
                handoff_out_path = ws_output_dir / _default_workspace_export_filename(fmt, run_id)

        try:
            if fmt == "handoff-json":
                handoff_text = (
                    json.dumps(handoff, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
                )
                if handoff_out_path is not None:
                    _assert_export_output_not_protected(
                        handoff_out_path,
                        label="Remediation Handoff JSON",
                        is_dir=False,
                    )
                    export_fs_snap = _snapshot_pack_fs_target(
                        handoff_out_path,
                        is_dir=False,
                        label="Remediation Handoff JSON",
                        allow_oversized_identity_only=False,
                    )
                    norm_out = authorize_uncreated_output_path(
                        pfh, handoff_out_path, label="Remediation Handoff JSON"
                    )
                    written_file = write_text_fn(pfh, norm_out, handoff_text, label="Remediation Handoff JSON")
                    bundle_record_path = str(written_file)
                    written_files["handoff.json"] = str(written_file)
                else:
                    print(handoff_text, end="")
                    status_stream = sys.stderr
            else:
                if out_arg is not None:
                    bundle_target = Path(out_arg).expanduser()
                elif ws_output_dir is not None:
                    bundle_target = ws_output_dir / _default_workspace_export_filename(fmt, run_id)
                else:
                    bundle_target = Path(_default_workspace_export_filename(fmt, run_id)).expanduser()
                _assert_export_output_not_protected(
                    bundle_target,
                    label="Agent PR Bundle Directory",
                    is_dir=True,
                    child_rel_paths=(
                        "handoff.json",
                        "PR_BRIEF.md",
                        "CHECKLIST.md",
                        "SHA256SUMS",
                        "PR_DESCRIPTION.md",
                        "REMEDIATION_HANDOFF.json",
                    ),
                )
                export_fs_snap = _snapshot_pack_fs_target(bundle_target, is_dir=True, label="Agent PR Bundle Directory")
                assert_dir_write_targets_within_snapshot_cap(
                    export_fs_snap, ("handoff.json", "PR_BRIEF.md", "CHECKLIST.md", "SHA256SUMS"), label="Agent PR Bundle Directory"
                )
                bundle_dir = authorize_uncreated_overlay_dir(pfh, bundle_target, label="Agent PR Bundle Directory")
                bundle_written = write_bundle_fn(
                    handoff,
                    bundle_dir,
                    pfh=pfh,
                    db_hint=str(db_path),
                )
                bundle_record_path = str(bundle_dir)
                for fname, fpath in bundle_written.items():
                    written_files[fname] = str(fpath)
        except BaseException as exc:
            try:
                rollback_pack_fs_target_strict(export_fs_snap)
            except Exception as rb_exc:
                raise VppError(f"Failed to write '{fmt}' export ({exc}) and rollback failed: {rb_exc}", exit_code=1) from exc
            if isinstance(exc, VppError):
                raise
            if isinstance(exc, (FilePathError, FilePermissionError, ValueError, OSError)):
                raise VppError(f"Failed to write '{fmt}' export: {exc}", exit_code=1) from exc
            raise

        recorded_in_db = False
        if not no_record_handoff:
            if is_writable_fn(db_path):
                db_snapshot: Any = None
                rolled_back = False
                try:
                    rw_db_path = auth_db_fn(pfh, db_path, read_only=False)
                    try:
                        with db_cls(rw_db_path, read_only=False) as rw_db:
                            db_snapshot = snapshot_db_run_state(
                                rw_db, run_id, run_columns=(), tables=("remediation_handoffs", "ledger_events")
                            )
                            try:
                                save_handoff_fn(
                                    rw_db,
                                    handoff,
                                    bundle_path=bundle_record_path,
                                    metadata={
                                        "source": "cli_export",
                                        "format": fmt,
                                        "signed": is_signed,
                                        "written_paths": dict(written_files),
                                    },
                                )
                                ledger = LedgerService()
                                impact = handoff.get("projected_impact") or {}
                                ledger.append_event(
                                    component="CLI",
                                    event_type="REMEDIATION_HANDOFF_CREATED",
                                    subject_ref=f"handoff:{handoff_id}",
                                    reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                                    reason_text=(
                                        f"CLI exported RemediationHandoff@1.0 '{handoff_id}' ({fmt}) for run '{run_id}' "
                                        f"({len(handoff.get('actions') or [])} action(s), "
                                        f"{int(impact.get('findings_closed') or 0)} expected closed finding(s))."
                                    ),
                                    evidence={
                                        "handoff_id": handoff_id,
                                        "run_id": run_id,
                                        "format": fmt,
                                        "schema_version": handoff.get("schema_version"),
                                        "payload_sha256": payload_sha256,
                                        "signed": is_signed,
                                        "action_ids": [a["action_id"] for a in (handoff.get("actions") or [])],
                                        "projected_findings_closed": int(impact.get("findings_closed") or 0),
                                        "projected_risk_reduced": float(impact.get("risk_reduced") or 0.0),
                                        "written_paths": dict(written_files),
                                    },
                                )
                                ledger_ctx = SimpleNamespace(services=SimpleNamespace(ledger=ledger))
                                append_ledger_fn(rw_db, run_id, ledger_ctx)
                            except BaseException as orig_exc:
                                try:
                                    restore_db_run_snapshot(rw_db, db_snapshot)
                                    rolled_back = True
                                except Exception as db_rb_exc:
                                    raise RuntimeError(
                                        f"Handoff DB record failed ({orig_exc}) and DuckDB rollback failed: {db_rb_exc}"
                                    ) from orig_exc
                                raise
                    except BaseException as close_exc:
                        if db_snapshot is not None and not rolled_back:
                            try:
                                restore_db_run_snapshot_from_path(db_cls, rw_db_path, db_snapshot)
                            except Exception as db_rb_exc:
                                raise RuntimeError(
                                    f"Handoff DB close failed ({close_exc}) and DuckDB rollback failed: {db_rb_exc}"
                                ) from close_exc
                        raise
                    recorded_in_db = True
                except PermissionError:
                    print(
                        f"[WARN] DuckDB workspace is read-only; skipped recording handoff '{_st(handoff_id)}'.",
                        file=sys.stderr,
                    )
                except BaseException as exc:
                    if isinstance(exc, duckdb.IOException) and any(
                        tok in str(exc).lower() for tok in ("read-only", "permission")
                    ):
                        print(
                            f"[WARN] DuckDB workspace is read-only; skipped recording handoff '{_st(handoff_id)}'.",
                            file=sys.stderr,
                        )
                    else:
                        try:
                            rollback_pack_fs_target_strict(export_fs_snap)
                        except Exception as fs_rb_exc:
                            raise VppError(
                                f"Failed to record handoff '{handoff_id}' ({exc}) and export rollback failed: {fs_rb_exc}",
                                exit_code=1,
                            ) from exc
                        if isinstance(exc, VppError):
                            raise
                        if isinstance(exc, (duckdb.Error, OSError, ValueError)):
                            raise VppError(f"Failed to record handoff '{handoff_id}' in DuckDB: {exc}", exit_code=1) from exc
                        raise
            else:
                print(
                    f"[WARN] DuckDB workspace is read-only; skipped recording handoff '{_st(handoff_id)}'.",
                    file=sys.stderr,
                )

        if webhook_url is not None:
            try:
                delivery = dispatch_wh_fn(
                    handoff,
                    webhook_url=webhook_url,
                    hmac_key=signing_val,
                )
            except Exception as exc:
                raise VppError(f"Handoff webhook delivery failed: {exc}", exit_code=1) from exc
            print(
                f"[OK] Dispatched handoff webhook -> {_st(delivery['endpoint'])} "
                f"(HTTP {_st(delivery['status_code'])}, signed={_st(delivery['signed'])})",
                file=status_stream,
            )

        if fmt == "handoff-json" and handoff_out_path is not None:
            print(
                f"[OK] Exported {_st(fmt)} ({_st(handoff_id)}, sha256={_st(payload_sha256[:16])}..., "
                f"recorded={recorded_in_db}): {_st(written_files['handoff.json'])}",
                file=status_stream,
            )
        elif fmt == "agent-pr-bundle":
            print(
                f"[OK] Exported {_st(fmt)} ({_st(handoff_id)}, sha256={_st(payload_sha256[:16])}..., "
                f"recorded={recorded_in_db}): {_st(bundle_record_path)}",
                file=status_stream,
            )
        return 0

    try:
        db_ctx = db_cls(db_path, read_only=True)
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    with db_ctx as db:
        try:
            runs = list_runs_fn(db)
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to query DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc
        if not runs:
            raise VppError(f"No runs recorded in DuckDB workspace: {db_path}.", exit_code=1)
        run_id = requested_run_id or runs[0]["run_id"]
        if not any(r["run_id"] == run_id for r in runs):
            raise VppError(f"Run '{run_id}' does not exist in {db_path}.", exit_code=1)

        diff_report = None
        if len(runs) >= 2:
            try:
                diff_report = diff_engine_cls(db, decisions_registry=decisions_reg).compare(target_run_id=run_id)
            except NoBaselineRunError:
                diff_report = None

        template_dir = Path(template_dir_arg) if (template_dir_arg is not None and isinstance(getattr(args, "template_dir", None), Path)) else template_dir_arg
        finding_id = getattr(args, "finding_id", None)

        if fmt in ("dossier-md", "dossier-html", "roadmap-md", "roadmap-html"):
            from vulnparse_pin.reporting import renderer as _renderer

            try:
                if fmt == "dossier-md":
                    content = _renderer.render_dossier_markdown(
                        db, run_id, finding_id=finding_id, diff_report=diff_report, template_dir=template_dir
                    )
                elif fmt == "dossier-html":
                    content = _renderer.render_dossier_html(
                        db, run_id, finding_id=finding_id, diff_report=diff_report, template_dir=template_dir
                    )
                elif fmt == "roadmap-md":
                    content = _renderer.render_executive_roadmap_markdown(
                        db, run_id, diff_report=diff_report, template_dir=template_dir
                    )
                else:
                    content = _renderer.render_executive_roadmap_html(
                        db, run_id, diff_report=diff_report, template_dir=template_dir
                    )
            except (TemplateError, FileNotFoundError, ValueError, OSError, duckdb.Error) as exc:
                raise VppError(f"Failed to render '{fmt}' export: {exc}", exit_code=1) from exc

            effective_text_out: Optional[Path] = None
            if not explicit_stdout:
                if out_arg is not None:
                    effective_text_out = Path(out_arg)
                elif ws_output_dir is not None:
                    effective_text_out = ws_output_dir / _default_workspace_export_filename(fmt, run_id)

            if effective_text_out is not None:
                _assert_export_output_not_protected(
                    effective_text_out,
                    label=f"Export ({fmt})",
                    is_dir=False,
                )
                written = write_text_fn(pfh, effective_text_out, content, label=f"Export ({fmt})")
                print(f"[OK] Exported {_st(fmt)}: {_st(written)}")
            else:
                print(content)
            return 0

        if fmt == "audit-packet":
            from vulnparse_pin.reporting.audit_packet import render_audit_packet_html

            try:
                content = render_audit_packet_html(
                    db,
                    run_id,
                    diff_report=diff_report,
                    allow_private_jira=False,
                )
            except (TemplateError, FileNotFoundError, ValueError, OSError, duckdb.Error) as exc:
                raise VppError(f"Failed to render 'audit-packet' export: {exc}", exit_code=1) from exc

            effective_pkt_out: Optional[Path] = None
            if not explicit_stdout:
                if out_arg is not None:
                    effective_pkt_out = Path(out_arg)
                elif ws_output_dir is not None:
                    effective_pkt_out = ws_output_dir / _default_workspace_export_filename(fmt, run_id)

            if effective_pkt_out is not None:
                _assert_export_output_not_protected(
                    effective_pkt_out,
                    label="Export (audit-packet)",
                    is_dir=False,
                )
                written = write_text_fn(pfh, effective_pkt_out, content, label="Export (audit-packet)")
                print(f"[OK] Exported {_st(fmt)}: {_st(written)}")
            else:
                print(content)
            return 0

        if fmt in ("remediation-json", "remediation-md", "simulator-html"):
            from vulnparse_pin.reporting.renderer import (
                render_remediation_json,
                render_remediation_markdown,
                render_simulator_html,
            )

            try:
                if fmt == "remediation-json":
                    content = render_remediation_json(db, run_id)
                elif fmt == "remediation-md":
                    content = render_remediation_markdown(db, run_id)
                else:
                    content = render_simulator_html(db, run_id)
            except (TemplateError, FileNotFoundError, ValueError, OSError, duckdb.Error) as exc:
                raise VppError(f"Failed to render '{fmt}' export: {exc}", exit_code=1) from exc

            effective_rem_out: Optional[Path] = None
            if not explicit_stdout:
                if out_arg is not None:
                    effective_rem_out = Path(out_arg)
                elif ws_output_dir is not None:
                    effective_rem_out = ws_output_dir / _default_workspace_export_filename(fmt, run_id)

            if effective_rem_out is not None:
                _assert_export_output_not_protected(
                    effective_rem_out,
                    label=f"Export ({fmt})",
                    is_dir=False,
                )
                written = write_text_fn(pfh, effective_rem_out, content, label=f"Export ({fmt})")
                print(f"[OK] Exported {_st(fmt)}: {_st(written)}")
            else:
                print(content)
            return 0

        if fmt == "csv":
            csv_sanitization = not bool(getattr(args, "no_csv_sanitize", False))
            if not csv_sanitization and not bool(getattr(args, "confirm_unsafe_csv", False)):
                msg = (
                    "Refusing to disable CSV cell sanitization without explicit --confirm-unsafe-csv "
                    "(spreadsheet formula injection protection)."
                )
                raise VppError(msg, exit_code=2)
            from vulnparse_pin.utils import csv_exporter as _csv_exp

            default_csv_name = _default_workspace_export_filename("csv", run_id)
            csv_raw_target = (
                out_arg
                if out_arg is not None
                else (str(ws_output_dir / default_csv_name) if ws_output_dir is not None else default_csv_name)
            )
            _assert_export_output_not_protected(
                Path(csv_raw_target).expanduser(),
                label="CSV Export File",
                is_dir=False,
            )
            with rollback_safe_export_target(
                pfh, csv_raw_target, label="CSV Export File", auth_out_fn=auth_out_fn
            ) as target:
                invoke_csv_fn(
                    _csv_exp.export_duckdb_csv,
                    db,
                    run_id,
                    target,
                    profile=args.csv_profile,
                    pfh=pfh,
                    csv_sanitization=csv_sanitization,
                )
            print(f"[OK] Exported csv: {_st(target)}")
            return 0

        if fmt == "json":
            from vulnparse_pin.utils import reportgen as _reportgen

            default_json_name = _default_workspace_export_filename("json", run_id)
            json_raw_target = (
                out_arg
                if out_arg is not None
                else (str(ws_output_dir / default_json_name) if ws_output_dir is not None else default_json_name)
            )
            _assert_export_output_not_protected(
                Path(json_raw_target).expanduser(),
                label="JSON Export File",
                is_dir=False,
            )
            with rollback_safe_export_target(
                pfh, json_raw_target, label="JSON Export File", auth_out_fn=auth_out_fn
            ) as target:
                invoke_json_fn(
                    _reportgen.export_duckdb_json,
                    db,
                    run_id,
                    target,
                    presentation=args.overlay_mode,
                    pfh=pfh,
                    pretty_print=bool(getattr(args, "pretty_print", False)),
                )
            print(f"[OK] Exported json: {_st(target)}")
            return 0

    raise VppError(f"Unsupported export format: {args.format}", exit_code=2)
