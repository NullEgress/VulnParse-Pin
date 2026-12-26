# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Evidence DB recording and fail-closed decision fragment emission for ``vpp triage``."""

from __future__ import annotations

from datetime import datetime, timezone
import hmac
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import duckdb

from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.app.runtime_helpers import authorize_output_dir, authorize_output_path
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import _authorize_existing_db_path, _is_db_path_writable
from vulnparse_pin.core.assets_context import (
    _fn_accepts_kwarg, assert_fragment_target_not_protected, make_deterministic_decision_id,
    upsert_decision, validate_safe_fragment_id, write_decision_fragment,
)
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.deferral_tx import (
    restore_db_run_snapshot, restore_db_run_snapshot_from_path, snapshot_db_run_state,
)
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import (
    get_triage_run, save_triage_run, update_triage_run_evidence,
)
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

_MISSING = object()


def _tpv_attr(name: str, default: Any) -> Any:
    """Resolve monkeypatches on triage_pack_verify_cmd first, then cli.commands."""
    mod = sys.modules.get("vulnparse_pin.cli.subcommands.triage_pack_verify_cmd")
    if mod is not None:
        val = getattr(mod, name, _MISSING)
        if val is not _MISSING and val is not default:
            return val
    return _cmd_attr(name, default)


def _st(value: Any, *, multiline: bool = False) -> str:
    return sanitize_terminal_text(value, multiline=multiline)


def _normalize_digest_hex(val: Any) -> str:
    if not isinstance(val, str):
        return ""
    s = val.strip().lower()
    if s.startswith("sha256:"):
        s = s[7:].strip()
    return s


def _record_triage_evidence_to_db(
    *,
    db_path: Path,
    run_id: str,
    triage_id: str,
    plan: Optional[Dict[str, Any]],
    manifest: Dict[str, Any],
    status: str,
    event_type: str,
    bundle_path: Optional[str],
    pfh: Any,
    require_existing_digest_match: bool = False,
    hmac_verified: bool = False,
) -> bool:
    is_writable_fn = _tpv_attr("_is_db_path_writable", _is_db_path_writable)
    auth_db_fn = _tpv_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    db_cls = _tpv_attr("VppDatabase", VppDatabase)
    get_tr_fn = _tpv_attr("get_triage_run", get_triage_run)
    save_tr_fn = _tpv_attr("save_triage_run", save_triage_run)
    update_tr_fn = _tpv_attr("update_triage_run_evidence", update_triage_run_evidence)
    append_ledger_fn = _tpv_attr("_append_rechained_ledger_events_to_db", _append_rechained_ledger_events_to_db)

    if not is_writable_fn(db_path):
        print(f"[WARN] DuckDB workspace is read-only; skipped recording {_st(event_type)} for '{_st(triage_id)}'.", file=sys.stderr)
        return False

    status_u = str(status or "").strip().upper()
    db_snapshot: Any = None
    mutated_in_db = False
    rolled_back = False
    try:
        rw_db_path = auth_db_fn(pfh, db_path, read_only=False)
        try:
            with db_cls(rw_db_path, read_only=False) as rw_db:
                db_snapshot = snapshot_db_run_state(rw_db, run_id, run_columns=(), tables=("triage_runs", "ledger_events"))
                incoming_integrity = manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}
                existing = get_tr_fn(rw_db, triage_id=triage_id, run_id=run_id)
                if existing is None:
                    if plan is None:
                        print(f"[WARN] Triage run '{_st(triage_id)}' (run '{_st(run_id)}') not found in DuckDB; skipped {_st(event_type)} update.", file=sys.stderr)
                        return False
                    if status_u == "VERIFIED" and incoming_integrity.get("signature_alg") == "hmac-sha256" and not hmac_verified:
                        raise VppError(
                            f"Refusing to record VERIFIED status for HMAC-signed triage run '{triage_id}' "
                            f"(run '{run_id}') without verifying its HMAC signature.",
                            exit_code=1,
                        )
                    from vulnparse_pin.cli.subcommands.triage_cmd import _validate_triage_backfill_targets

                    _validate_triage_backfill_targets(rw_db, run_id=run_id, triage_id=triage_id, plan=plan, manifest=manifest)
                else:
                    if status_u == "VERIFIED" and not isinstance(plan, dict):
                        raise VppError(
                            f"Refusing to record VERIFIED status for triage run '{triage_id}' "
                            f"(run '{run_id}'): verified bundle is missing sealed triage_plan.json.",
                            exit_code=1,
                        )
                    stored_assets = {str(x).strip() for x in (existing.get("target_asset_ids") or []) if str(x or "").strip()}
                    stored_findings = {str(x).strip() for x in (existing.get("target_finding_ids") or []) if str(x or "").strip()}
                    incoming_scope = manifest.get("scope") if isinstance(manifest.get("scope"), dict) else {}
                    incoming_assets = {str(x).strip() for x in (incoming_scope.get("asset_ids") or []) if str(x or "").strip()}
                    incoming_findings = {str(x).strip() for x in (incoming_scope.get("finding_ids") or []) if str(x or "").strip()}
                    if incoming_assets != stored_assets or incoming_findings != stored_findings:
                        raise VppError(
                            f"Refusing to update triage run '{triage_id}' (run '{run_id}'): "
                            "manifest scope asset_ids/finding_ids do not match stored triage plan scope.",
                            exit_code=1,
                        )
                    existing_status = str(existing.get("status") or "").strip().upper()
                    if status_u == "PACKED" and existing_status in ("PACKED", "VERIFIED"):
                        raise VppError(
                            f"Refusing to overwrite already-{existing_status} triage run '{triage_id}' "
                            f"(run '{run_id}'): generate a new triage plan for subsequent collection waves.",
                            exit_code=1,
                        )
                    if require_existing_digest_match or status_u == "VERIFIED":
                        stored_sha = _normalize_digest_hex(existing.get("manifest_sha256"))
                        incoming_sha = _normalize_digest_hex(incoming_integrity.get("payload_sha256"))
                        if stored_sha and (not incoming_sha or not hmac.compare_digest(stored_sha, incoming_sha)):
                            raise VppError(
                                f"Refusing to overwrite already-packed triage run '{triage_id}' "
                                f"(run '{run_id}'): verified manifest payload_sha256 disagrees with stored manifest_sha256.",
                                exit_code=1,
                            )
                        existing_manifest = existing.get("manifest") if isinstance(existing.get("manifest"), dict) else {}
                        existing_integrity = existing_manifest.get("integrity") if isinstance(existing_manifest.get("integrity"), dict) else {}
                        if existing_integrity.get("signature_alg") == "hmac-sha256" and incoming_integrity.get("signature_alg") != "hmac-sha256":
                            raise VppError(
                                f"Refusing to overwrite signed triage run '{triage_id}' (run '{run_id}') with an unsigned manifest.",
                                exit_code=1,
                            )
                        if existing_integrity.get("signature_alg") == "hmac-sha256" or incoming_integrity.get("signature_alg") == "hmac-sha256":
                            if not hmac_verified:
                                raise VppError(
                                    f"Refusing to record VERIFIED status for HMAC-signed triage run '{triage_id}' "
                                    f"(run '{run_id}') without verifying its HMAC signature.",
                                    exit_code=1,
                                )
                            existing_mac = _normalize_digest_hex(existing_integrity.get("hmac_sha256"))
                            incoming_mac = _normalize_digest_hex(incoming_integrity.get("hmac_sha256"))
                            if existing_mac and (not incoming_mac or not hmac.compare_digest(existing_mac, incoming_mac)):
                                raise VppError(
                                    f"Refusing to overwrite signed triage run '{triage_id}' (run '{run_id}'): HMAC digest mismatch.",
                                    exit_code=1,
                                )

                try:
                    mutated_in_db = True
                    if existing is None:
                        save_tr_fn(rw_db, run_id=run_id, plan=plan, bundle_path=bundle_path, metadata={"source": "cli_triage_verify_backfill" if status_u == "VERIFIED" else "cli_triage_pack_backfill"})
                    update_tr_fn(rw_db, run_id=run_id, triage_id=triage_id, manifest=manifest, status=status, bundle_path=bundle_path)

                    analysis = manifest.get("analysis") if isinstance(manifest.get("analysis"), dict) else {}
                    integrity = manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}
                    verdict = str(analysis.get("verdict") or "")
                    hits = analysis.get("hits") if isinstance(analysis.get("hits"), list) else []

                    ledger = LedgerService()
                    ledger.append_event(
                        component="CLI",
                        event_type=event_type,
                        subject_ref=f"triage:{triage_id}",
                        reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                        reason_text=(
                            f"CLI recorded {event_type} for triage '{triage_id}' (run '{run_id}', "
                            f"status={status}, verdict={verdict or 'UNKNOWN'}, hits={len(hits)})."
                        ),
                        evidence={
                            "triage_id": triage_id,
                            "run_id": run_id,
                            "status": status,
                            "verdict": verdict,
                            "ioc_hit_count": len(hits),
                            "manifest_sha256": integrity.get("payload_sha256"),
                            "bundle_path": bundle_path,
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
                            f"Triage DB update failed ({orig_exc}) and DuckDB rollback failed: {rb_exc}"
                        ) from orig_exc
                    raise
        except BaseException as close_exc:
            if mutated_in_db and db_snapshot is not None and not rolled_back:
                try:
                    restore_db_run_snapshot_from_path(db_cls, rw_db_path, db_snapshot)
                except Exception as rb_exc:
                    raise RuntimeError(
                        f"Triage DB close failed ({close_exc}) and DuckDB rollback failed: {rb_exc}"
                    ) from close_exc
            raise
        return True
    except PermissionError:
        print(
            f"[WARN] DuckDB workspace is read-only; skipped recording {_st(event_type)} for '{_st(triage_id)}'.",
            file=sys.stderr,
        )
        return False
    except VppError:
        raise
    except duckdb.IOException as exc:
        low_msg = str(exc).lower()
        if "read-only" in low_msg or "permission" in low_msg:
            print(
                f"[WARN] DuckDB workspace is read-only; skipped recording {_st(event_type)} for '{_st(triage_id)}'.",
                file=sys.stderr,
            )
            return False
        raise VppError(f"Failed to update triage run '{triage_id}' in DuckDB: {exc}", exit_code=1) from exc
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to update triage run '{triage_id}' in DuckDB: {exc}", exit_code=1) from exc


def _build_decision_entries_from_clean_bundle(
    *,
    plan: Dict[str, Any],
    manifest: Dict[str, Any],
    bundle_ref: str,
    decision_status: str,
    decision_owner: Optional[str],
    decision_rationale: Optional[str],
    decision_expires_at: Optional[str],
) -> List[Dict[str, Any]]:
    triage_id = str(manifest.get("triage_id") or plan.get("triage_id") or "").strip()
    integrity = manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}
    payload_sha256 = str(integrity.get("payload_sha256") or "").strip()
    analysis = manifest.get("analysis") if isinstance(manifest.get("analysis"), dict) else {}
    verdict = str(analysis.get("verdict") or "").strip()

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat().replace("+00:00", "Z")
    today_iso = now_dt.strftime("%Y-%m-%d")

    owner_val = str(decision_owner).strip() if decision_owner and str(decision_owner).strip() else "secops-triage"
    rationale_val = (
        str(decision_rationale).strip()
        if decision_rationale and str(decision_rationale).strip()
        else f"Verified BOD 26-04 forensic triage {triage_id} ({verdict})."
    )
    forensic_ev: Dict[str, Any] = {
        "triage_id": triage_id,
        "manifest_sha256": payload_sha256,
        "verdict": verdict,
        "verified_at_utc": now_iso,
        "bundle_ref": str(bundle_ref)[:512],
    }

    entries: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()
    for tgt in plan.get("targets") or []:
        if not isinstance(tgt, dict):
            continue
        asset_id = str(tgt.get("asset_id") or "").strip() or None
        asset_pat = str(tgt.get("hostname") or tgt.get("ip_address") or asset_id or "").strip()
        if not asset_pat:
            raise VppError(
                "Refusing to emit wildcard decision fragment: triage target is missing asset_id, hostname, and ip_address.",
                exit_code=2,
            )
        cves = [str(c).strip() for c in (tgt.get("cves") or []) if str(c or "").strip()]
        if not cves:
            fallback_ids = [str(f).strip() for f in (tgt.get("finding_ids") or []) if str(f or "").strip()]
            cves = fallback_ids[:1] if fallback_ids else []
        for vuln_id in cves:
            selector_key = asset_id or asset_pat
            dec_id = make_deterministic_decision_id(vuln_id, selector_key)
            if dec_id in seen_ids:
                continue
            seen_ids.add(dec_id)
            entry: Dict[str, Any] = {
                "id": dec_id,
                "asset_pattern": asset_pat,
                "cve_or_rule_id": vuln_id,
                "status": decision_status,
                "rationale": rationale_val,
                "owner": owner_val,
                "created_at": today_iso,
                "forensic_evidence": dict(forensic_ev),
            }
            if asset_id:
                entry["asset_id"] = asset_id
            if decision_expires_at:
                entry["expires_at"] = str(decision_expires_at).strip()
            entries.append(entry)

    return entries


def _emit_decision_fragments_fail_closed(
    *,
    emit_target: str,
    entries: List[Dict[str, Any]],
    runtime: Any,
    pfh: Any,
    db_arg: Optional[str],
) -> List[Path]:
    check_sym_fn = _tpv_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    assert_frag_fn = _tpv_attr("assert_fragment_target_not_protected", assert_fragment_target_not_protected)
    auth_out_fn = _tpv_attr("authorize_output_path", authorize_output_path)
    auth_dir_fn = _tpv_attr("authorize_output_dir", authorize_output_dir)
    validate_frag_fn = _tpv_attr("validate_safe_fragment_id", validate_safe_fragment_id)
    write_frag_fn = _tpv_attr("write_decision_fragment", write_decision_fragment)
    upsert_dec_fn = _tpv_attr("upsert_decision", upsert_decision)

    from vulnparse_pin.cli.subcommands.triage_cmd import _prevalidate_emit_decision_target

    if not entries:
        raise VppError(
            "Cannot emit decision fragment: triage plan contains no targeted assets/CVEs.",
            exit_code=2,
        )

    ws_cfg_obj = getattr(runtime, "workspace_config", None)
    ws_cfg_path = getattr(runtime, "workspace_config_path", None)

    raw_target, is_dir_target, protected_paths, protected_dirs, base_dir = (
        _prevalidate_emit_decision_target(
            emit_target,
            runtime=runtime,
            pfh=pfh,
            db_arg=db_arg,
            check_sym_fn=check_sym_fn,
            assert_frag_fn=assert_frag_fn,
            authorize_write=False,
            workspace_config=ws_cfg_obj,
            workspace_config_path=ws_cfg_path,
        )
    )

    def _extra_supported_kwargs(fn: Any, candidates: Dict[str, Any]) -> Dict[str, Any]:
        return {k: v for k, v in candidates.items() if _fn_accepts_kwarg(fn, k)}

    rt_paths = getattr(runtime, "paths", None)
    emit_cfg_dirs = (
        (rt_paths.config_dir,)
        if rt_paths is not None and getattr(rt_paths, "config_dir", None) is not None
        else ()
    )
    emit_prot_candidates: Dict[str, Any] = {
        "protected_paths": protected_paths,
        "protected_dirs": protected_dirs,
        "db_path": db_arg,
        "workspace_root": getattr(pfh, "root_dir", None),
        "assets_path": getattr(ws_cfg_obj, "assets", None),
        "config_dirs": emit_cfg_dirs,
        "workspace_config": ws_cfg_obj,
        "workspace_config_path": ws_cfg_path,
    }

    written_paths: List[Path] = []
    if is_dir_target:
        frag_ws_extra = _extra_supported_kwargs(
            assert_frag_fn,
            {"workspace_config": ws_cfg_obj, "workspace_config_path": ws_cfg_path},
        )
        for entry in entries:
            safe_id = validate_frag_fn(entry["id"])
            assert_frag_fn(
                raw_target / f"{safe_id}.yaml",
                label="Decision Fragment",
                protected_paths=protected_paths,
                protected_dirs=protected_dirs,
                base_dir=base_dir,
                allow_dir_target=False,
                **frag_ws_extra,
            )
        auth_dir = auth_dir_fn(pfh, raw_target, label="Decision Fragment Directory")
        write_extra = _extra_supported_kwargs(write_frag_fn, emit_prot_candidates)
        for entry in entries:
            wpath, _, _ = write_frag_fn(
                None,
                entry,
                fragment_dir=auth_dir,
                pfh=pfh,
                overwrite=True,
                **write_extra,
            )
            written_paths.append(Path(wpath))
    else:
        auth_file = auth_out_fn(pfh, raw_target, label="Decision Fragment")
        if len(entries) == 1:
            write_extra = _extra_supported_kwargs(write_frag_fn, emit_prot_candidates)
            wpath, _, _ = write_frag_fn(auth_file, entries[0], pfh=pfh, overwrite=True, **write_extra)
            written_paths.append(Path(wpath))
        else:
            upsert_extra = _extra_supported_kwargs(upsert_dec_fn, emit_prot_candidates)
            for entry in entries:
                upsert_dec_fn(auth_file, entry, pfh=pfh, **upsert_extra)
            written_paths.append(Path(auth_file))

    return written_paths


__all__ = [
    "_build_decision_entries_from_clean_bundle",
    "_emit_decision_fragments_fail_closed",
    "_normalize_digest_hex",
    "_record_triage_evidence_to_db",
    "_tpv_attr",
]
