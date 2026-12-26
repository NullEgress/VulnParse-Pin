# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""CLI subcommand #14: ``vpp triage {plan,pack,verify}`` for BOD 26-04 3-Day Forensic Triage."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import duckdb

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.app.runtime_helpers import authorize_output_dir
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import (
    _authorize_existing_db_path,
    _is_db_path_writable,
)
from vulnparse_pin.cli.subcommands.triage_pack_tx import (
    _MAX_PLAN_JSON_BYTES,
    _capture_pack_db_snapshot,
    _load_plan_for_pack,
    _prevalidate_emit_decision_target,
    _reject_non_finite_json,
    _restore_preexisting_regular_file,
    _rollback_pack_fs_target,
    _rollback_pack_transaction,
    _snapshot_pack_fs_target,
    _validate_triage_backfill_targets,
)
from vulnparse_pin.cli.subcommands.triage_pack_verify_cmd import (
    _load_custom_playbooks,
    _record_triage_evidence_to_db,
    _resolve_triage_mac_bytes,
    _run_triage_pack,
    _sanitize_path_segment,
)
from vulnparse_pin.core.assets_context import assert_workspace_output_target_not_protected
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.deferral_tx import (
    restore_db_run_snapshot,
    restore_db_run_snapshot_from_path,
    snapshot_db_run_state,
)
from vulnparse_pin.core.handoff import assert_dir_write_targets_within_snapshot_cap
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    _table_exists,
    list_runs,
    save_triage_run,
)
from vulnparse_pin.triage import (
    build_triage_plan,
    verify_triage_evidence_bundle,
    write_triage_plan_kit,
)
from vulnparse_pin.triage.playbook_loader import safe_read_regular_bytes
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

_MAX_HANDOFF_JSON_BYTES = 16 * 1024 * 1024


def _st(value: Any, *, multiline: bool = False) -> str:
    return sanitize_terminal_text(value, multiline=multiline)


def _resolve_latest_run_id(db: Any, requested_run_id: Optional[str]) -> str:
    if requested_run_id is not None and str(requested_run_id).strip():
        rid = str(requested_run_id).strip()
        row = db.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", [rid]).fetchone()
        if row is None:
            raise VppError(f"Run '{rid}' not found in DuckDB workspace.", exit_code=1)
        return rid
    runs = list_runs(db)
    if not runs:
        raise VppError(
            "No runs found in DuckDB workspace. Run 'vpp scan' first.",
            exit_code=1,
        )
    return str(runs[0]["run_id"])


def _resolve_handoff_arg(raw_handoff: Optional[str], pfh: Any) -> Optional[Any]:
    if not raw_handoff:
        return None
    text = str(raw_handoff).strip()
    cand = Path(text).expanduser()
    if os.path.lexists(str(cand)):
        try:
            raw_bytes = safe_read_regular_bytes(
                cand,
                max_bytes=_MAX_HANDOFF_JSON_BYTES,
                label="handoff JSON file",
                pfh=pfh,
            )
            parsed = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_non_finite_json)
        except Exception as exc:
            raise VppError(f"Failed to read --handoff file '{cand}': {exc}", exit_code=1) from exc
        if not isinstance(parsed, dict):
            raise VppError(f"--handoff file '{cand}' must contain a JSON object.", exit_code=1)
        return parsed
    return text


def _record_triage_plan_to_db(
    *,
    db_path: Path,
    run_id: str,
    plan: Dict[str, Any],
    bundle_dir: Path,
    written_files: Dict[str, str],
    pfh: Any,
) -> bool:
    is_writable_fn = _cmd_attr("_is_db_path_writable", _is_db_path_writable)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    table_exists_fn = _cmd_attr("_table_exists", _table_exists)
    save_tr_fn = _cmd_attr("save_triage_run", save_triage_run)
    append_ledger_fn = _cmd_attr("_append_rechained_ledger_events_to_db", _append_rechained_ledger_events_to_db)

    triage_id = str(plan.get("triage_id") or "")
    if not is_writable_fn(db_path):
        print(
            f"[WARN] DuckDB workspace is read-only; skipped recording triage plan '{_st(triage_id)}'.",
            file=sys.stderr,
        )
        return False

    db_snapshot: Any = None
    rolled_back = False
    try:
        rw_db_path = auth_db_fn(pfh, db_path, read_only=False)
        try:
            with db_cls(rw_db_path, read_only=False) as rw_db:
                db_snapshot = snapshot_db_run_state(
                    rw_db, run_id, run_columns=(), tables=("triage_runs", "ledger_events")
                )
                try:
                    save_tr_fn(
                        rw_db,
                        run_id=run_id,
                        plan=plan,
                        bundle_path=str(bundle_dir),
                        metadata={
                            "source": "cli_triage_plan",
                            "written_files": sorted(written_files.keys()),
                        },
                    )
                    ledger = LedgerService()
                    summary = plan.get("summary") or {}
                    ledger.append_event(
                        component="CLI",
                        event_type="TRIAGE_PLAN_CREATED",
                        subject_ref=f"triage:{triage_id}",
                        reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                        reason_text=(
                            f"CLI generated BOD 26-04 TriagePlan@1.0 '{triage_id}' for run '{run_id}' "
                            f"({int(summary.get('target_count') or 0)} asset target(s), "
                            f"{int(summary.get('finding_count') or 0)} finding(s))."
                        ),
                        evidence={
                            "triage_id": triage_id,
                            "run_id": run_id,
                            "plan_sha256": plan.get("plan_sha256"),
                            "status": plan.get("status"),
                            "target_count": int(summary.get("target_count") or 0),
                            "finding_count": int(summary.get("finding_count") or 0),
                            "playbook_ids": list(plan.get("playbook_ids") or []),
                            "bundle_dir": str(bundle_dir),
                        },
                    )
                    ledger_ctx = SimpleNamespace(services=SimpleNamespace(ledger=ledger))
                    append_ledger_fn(rw_db, run_id, ledger_ctx)
                except BaseException as orig_exc:
                    try:
                        restore_db_run_snapshot(rw_db, db_snapshot)
                        rolled_back = True
                    except Exception as rb_exc:
                        raise RuntimeError(
                            f"Triage plan DB record failed ({orig_exc}) and DuckDB rollback failed: {rb_exc}"
                        ) from orig_exc
                    raise
        except BaseException as close_exc:
            if db_snapshot is not None and not rolled_back:
                try:
                    restore_db_run_snapshot_from_path(db_cls, rw_db_path, db_snapshot)
                except Exception as rb_exc:
                    raise RuntimeError(
                        f"Triage plan DB close failed ({close_exc}) and DuckDB rollback failed: {rb_exc}"
                    ) from close_exc
            raise
        return True
    except PermissionError:
        print(
            f"[WARN] DuckDB workspace is read-only; skipped recording triage plan '{_st(triage_id)}'.",
            file=sys.stderr,
        )
        return False
    except VppError:
        raise
    except duckdb.IOException as exc:
        low_msg = str(exc).lower()
        if "read-only" in low_msg or "permission" in low_msg:
            print(
                f"[WARN] DuckDB workspace is read-only; skipped recording triage plan '{_st(triage_id)}'.",
                file=sys.stderr,
            )
            return False
        raise VppError(f"Failed to record triage plan '{triage_id}' in DuckDB: {exc}", exit_code=1) from exc
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to record triage plan '{triage_id}' in DuckDB: {exc}", exit_code=1) from exc


def _run_triage_plan(args: Any, runtime: Any) -> int:
    pfh = runtime.pfh
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    build_plan_fn = _cmd_attr("build_triage_plan", build_triage_plan)
    write_kit_fn = _cmd_attr("write_triage_plan_kit", write_triage_plan_kit)

    db_path = auth_db_fn(pfh, args.db, read_only=True)
    custom_playbooks = _load_custom_playbooks(getattr(args, "playbook_dir", None), pfh)
    handoff_arg = _resolve_handoff_arg(getattr(args, "handoff", None), pfh)

    try:
        with db_cls(db_path, read_only=True) as ro_db:
            run_id = _resolve_latest_run_id(ro_db, getattr(args, "run_id", None))
            plan = build_plan_fn(
                ro_db,
                run_id=run_id,
                strict_4factor=bool(getattr(args, "strict_4factor", False)),
                include_14day=bool(getattr(args, "include_14day", False)),
                cves=getattr(args, "cves", None),
                asset_ids=getattr(args, "assets", None),
                handoff_id_or_payload=handoff_arg,
                custom_playbooks=custom_playbooks,
                collection_workspace=getattr(args, "collection_workspace", None),
                min_free_mb=int(getattr(args, "min_free_mb", 512)),
                max_artifact_mb=int(getattr(args, "max_artifact_mb", 64)),
                max_bundle_mb=int(getattr(args, "max_bundle_mb", 256)),
                ml_mode=str(getattr(args, "ml_mode", "active")),
                allow_handoff_file_fallback=False,
                pfh=pfh,
            )
    except VppError:
        raise
    except (duckdb.Error, OSError, ValueError, FilePathError, FilePermissionError) as exc:
        raise VppError(f"Failed to build triage plan: {exc}", exit_code=1) from exc

    ws_out_dir = getattr(args, "_workspace_output_dir", None)
    explicit_dests = getattr(args, "_explicit_cli_dests", frozenset()) or frozenset()
    if ws_out_dir is not None and "output_dir" not in explicit_dests:
        ws_out_str = os.fspath(ws_out_dir) if isinstance(ws_out_dir, os.PathLike) else str(ws_out_dir)
        if not ws_out_str.strip() or "\x00" in ws_out_str:
            raise VppError("Workspace output_dir must be a non-empty path without NUL bytes.", exit_code=2)
        raw_out_path = Path(ws_out_str.strip()).expanduser() / f"vpp_triage_plan_{_sanitize_path_segment(run_id)}"
    else:
        raw_out_dir = getattr(args, "output_dir", None) or f"vpp_triage_plan_{_sanitize_path_segment(run_id)}"
        raw_out_path = Path(raw_out_dir).expanduser()

    from vulnparse_pin.triage import compile_triage_plan_kit_blobs

    kit_blob_keys = tuple(sorted(compile_triage_plan_kit_blobs(plan, playbooks=custom_playbooks).keys()))
    plan_child_rels: List[str] = ["triage_plan.json", "PLAYBOOK.md", "SHA256SUMS", "scripts", "guides"]
    for rel_k in kit_blob_keys:
        if rel_k not in plan_child_rels:
            plan_child_rels.append(rel_k)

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
    try:
        assert_workspace_output_target_not_protected(
            raw_out_path,
            label="Triage plan output directory",
            is_dir=True,
            child_rel_paths=plan_child_rels,
            workspace_config=getattr(runtime, "workspace_config", None),
            workspace_config_path=getattr(runtime, "workspace_config_path", None),
            db_path=db_path,
            config_dirs=rt_cfg_dirs,
            config_files=rt_cfg_files,
            cfg_yaml=getattr(runtime, "cfg_yaml", None),
        )
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc

    plan_fs_snap: Optional[Dict[str, Any]] = None
    try:
        plan_fs_snap = _snapshot_pack_fs_target(
            raw_out_path, is_dir=True, label="Triage plan output directory"
        )
        assert_dir_write_targets_within_snapshot_cap(
            plan_fs_snap,
            kit_blob_keys,
            label="Triage plan output directory",
        )
        out_dir = auth_dir_fn(pfh, raw_out_path, label="Triage plan output directory")
        written = write_kit_fn(plan, out_dir, pfh=pfh, playbooks=custom_playbooks)
    except BaseException as exc:
        if plan_fs_snap is not None:
            try:
                _rollback_pack_fs_target(plan_fs_snap)
            except Exception as rb_exc:
                raise VppError(
                    f"Failed to write triage plan kit ({exc}) and kit rollback failed: {rb_exc}",
                    exit_code=1,
                ) from exc
        if isinstance(exc, VppError):
            raise
        if isinstance(exc, (OSError, ValueError, FilePathError, FilePermissionError)):
            raise VppError(f"Failed to write triage plan kit: {exc}", exit_code=1) from exc
        raise

    recorded = False
    if not bool(getattr(args, "no_record", False)):
        try:
            recorded = _record_triage_plan_to_db(
                db_path=db_path, run_id=run_id, plan=plan, bundle_dir=out_dir, written_files=written, pfh=pfh
            )
        except BaseException as rec_exc:
            try:
                _rollback_pack_fs_target(plan_fs_snap)
            except Exception as fs_rb_exc:
                raise VppError(
                    f"Failed to record triage plan ({rec_exc}) and kit rollback failed: {fs_rb_exc}", exit_code=1
                ) from rec_exc
            raise

    summary = plan.get("summary") or {}
    print(
        f"[OK] TriagePlan@1.0 generated: triage_id={_st(plan['triage_id'])} run_id={_st(run_id)} "
        f"targets={int(summary.get('target_count') or 0)} "
        f"findings={int(summary.get('finding_count') or 0)} "
        f"status={_st(plan.get('status'))} output_dir={_st(out_dir)} recorded_in_db={recorded}"
    )
    return 0


def _run_triage_verify(args: Any, runtime: Any) -> int:
    pfh = runtime.pfh
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    verify_fn = _cmd_attr("verify_triage_evidence_bundle", verify_triage_evidence_bundle)

    require_hmac = bool(getattr(args, "require_hmac", False))
    fail_on = str(getattr(args, "fail_on", "tamper") or "tamper").strip().lower()
    mac_bytes = _resolve_triage_mac_bytes(
        getattr(args, "triage_hmac_env", None),
        require=False,
        default_env_if_unset=True,
    )

    target_path = Path(args.target).expanduser()
    try:
        result = verify_fn(
            target_path,
            pfh=pfh,
            hmac_key=mac_bytes,
            require_hmac=require_hmac,
            fail_on=fail_on,
        )
    except (OSError, ValueError, FilePathError, FilePermissionError) as exc:
        print(
            f"[FAIL] Triage evidence verification failed: {_st(target_path)}: {_st(exc, multiline=True)}",
            file=sys.stderr,
        )
        return 1

    integrity_ok = bool(result.get("integrity_ok"))
    verified = bool(result.get("verified"))
    verdict = str(result.get("verdict") or "")
    triage_id = str(result.get("triage_id") or "")
    run_id = str(result.get("run_id") or "")

    if not integrity_ok:
        errs = "; ".join(str(e) for e in (result.get("errors") or [])) or "integrity check failed"
        print(
            f"[FAIL] TriageEvidenceManifest integrity check failed: {_st(target_path)}: {_st(errs)}",
            file=sys.stderr,
        )
        return 1

    if not verified:
        reason = str(result.get("failure_reason") or fail_on)
        print(
            f"[GATE] TriageEvidenceManifest policy gate failed (--fail-on {_st(fail_on)}): "
            f"triage_id={_st(triage_id)} verdict={_st(verdict)} reason={_st(reason)}",
            file=sys.stderr,
        )
        return 2

    db_arg = getattr(args, "db", None)
    manifest_obj = result.get("manifest") if isinstance(result.get("manifest"), dict) else None
    plan_obj = result.get("plan") if isinstance(result.get("plan"), dict) else None
    if db_arg is not None:
        if manifest_obj is None or not triage_id or not run_id:
            raise VppError(
                f"Refusing to record verified triage evidence in '{db_arg}': "
                "verified bundle is missing manifest, triage_id, or run_id.",
                exit_code=1,
            )
        db_path = auth_db_fn(pfh, db_arg, read_only=True)
        recorded = _record_triage_evidence_to_db(
            db_path=db_path,
            run_id=run_id,
            triage_id=triage_id,
            plan=plan_obj,
            manifest=manifest_obj,
            status="VERIFIED",
            event_type="TRIAGE_EVIDENCE_VERIFIED",
            bundle_path=str(target_path),
            pfh=pfh,
            require_existing_digest_match=True,
            hmac_verified=bool(result.get("hmac_verified")),
        )
        if not recorded:
            raise VppError(
                f"Failed to record VERIFIED triage evidence for '{triage_id}' (run '{run_id}') "
                f"in DuckDB '{db_path}': database is read-only or triage plan could not be backfilled.",
                exit_code=1,
            )

    print(
        f"[OK] TriageEvidenceManifest verified: {_st(target_path)} "
        f"(triage_id={_st(triage_id)}, run_id={_st(run_id)}, verdict={_st(verdict)}, "
        f"files={int(result.get('files_verified') or 0)}, hmac={bool(result.get('hmac_verified'))})"
    )
    return 0


def run_triage_command(args: Any) -> int:
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    args._quiet_banner = True
    runtime = init_rt_fn(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0

    action = str(getattr(args, "triage_action", "") or "").strip().lower()
    if action == "plan":
        return _run_triage_plan(args, runtime)
    if action == "pack":
        return _run_triage_pack(args, runtime)
    if action == "verify":
        return _run_triage_verify(args, runtime)
    raise VppError(f"Unsupported triage subcommand: {action!r}", exit_code=2)


__all__ = [
    "_MAX_PLAN_JSON_BYTES",
    "_capture_pack_db_snapshot",
    "_load_plan_for_pack",
    "_prevalidate_emit_decision_target",
    "_reject_non_finite_json",
    "_resolve_triage_mac_bytes",
    "_restore_preexisting_regular_file",
    "_rollback_pack_fs_target",
    "_rollback_pack_transaction",
    "_run_triage_pack",
    "_run_triage_plan",
    "_run_triage_verify",
    "_snapshot_pack_fs_target",
    "_validate_triage_backfill_targets",
    "run_triage_command",
]
