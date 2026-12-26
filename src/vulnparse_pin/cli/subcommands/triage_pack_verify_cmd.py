# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""CLI subcommand #14 pack & verify workflows for ``vpp triage {pack,verify}``."""

from __future__ import annotations

import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional

from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.app.runtime_helpers import authorize_output_dir, authorize_output_path
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import (
    _authorize_existing_db_path,
    _is_db_path_writable,
)
from vulnparse_pin.cli.subcommands.triage_pack_emit import (
    _build_decision_entries_from_clean_bundle,
    _emit_decision_fragments_fail_closed,
    _normalize_digest_hex,
    _record_triage_evidence_to_db,
)
from vulnparse_pin.core.assets_context import (
    assert_fragment_target_not_protected,
    assert_workspace_output_target_not_protected,
    upsert_decision,
    validate_safe_fragment_id,
    write_decision_fragment,
)
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import (
    get_triage_run,
    save_triage_run,
    update_triage_run_evidence,
)
from vulnparse_pin.triage import (
    TRIAGE_HMAC_ENV,
    VERDICT_CLEAN,
    VERDICT_INCONCLUSIVE,
    VERDICT_SUSPICIOUS,
    load_playbooks_from_dir,
    pack_triage_evidence,
    verify_triage_evidence_bundle,
)
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

_TRIAGE_ID_RE = re.compile(r"\Atrg_v1_[0-9a-f]{16}\Z")
_ENV_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")


def _st(value: Any, *, multiline: bool = False) -> str:
    return sanitize_terminal_text(value, multiline=multiline)


def _sanitize_path_segment(raw: str, fallback: str = "run") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw or "").strip())
    cleaned = re.sub(r"\.{2,}", "_", cleaned).strip("._-")
    return cleaned[:96] if cleaned else fallback


def _resolve_triage_mac_bytes(
    env_var_name: Optional[str],
    *,
    require: bool = False,
    default_env_if_unset: bool = False,
) -> Optional[bytes]:
    """Resolve optional HMAC-SHA256 signing/verification bytes from an environment variable."""
    if env_var_name is not None:
        cleaned_name = str(env_var_name).strip()
        if not cleaned_name or not _ENV_NAME_RE.fullmatch(cleaned_name):
            raise VppError(
                "--triage-hmac-env must be a valid environment variable name.",
                exit_code=2,
            )
        raw_val = os.environ.get(cleaned_name)
        if not raw_val or not raw_val.strip():
            raise VppError(
                f"Environment variable '{cleaned_name}' referenced by --triage-hmac-env is unset or empty.",
                exit_code=2,
            )
        return raw_val.encode("utf-8")

    if require:
        raw_val = os.environ.get(TRIAGE_HMAC_ENV)
        if not raw_val or not raw_val.strip():
            raise VppError(
                f"--require-hmac requires signing credential in {TRIAGE_HMAC_ENV} or --triage-hmac-env.",
                exit_code=2,
            )
        return raw_val.encode("utf-8")

    if default_env_if_unset:
        raw_val = os.environ.get(TRIAGE_HMAC_ENV)
        if raw_val and raw_val.strip():
            return raw_val.encode("utf-8")

    return None


def _load_custom_playbooks(playbook_dir: Optional[str], pfh: Any) -> Optional[Dict[str, Dict[str, Any]]]:
    if not playbook_dir:
        return None
    load_pb_fn = _cmd_attr("load_playbooks_from_dir", load_playbooks_from_dir)
    try:
        return load_pb_fn(Path(playbook_dir).expanduser(), pfh=pfh)
    except Exception as exc:
        raise VppError(f"Failed to load custom playbooks from '{playbook_dir}': {exc}", exit_code=1) from exc


def _run_triage_pack(args: Any, runtime: Any) -> int:
    pfh = runtime.pfh
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    pack_fn = _cmd_attr("pack_triage_evidence", pack_triage_evidence)

    from vulnparse_pin.cli.subcommands.triage_cmd import (
        _capture_pack_db_snapshot,
        _load_plan_for_pack,
        _prevalidate_emit_decision_target,
        _rollback_pack_transaction,
        _snapshot_pack_fs_target,
    )

    db_arg = getattr(args, "db", None)
    plan = _load_plan_for_pack(
        args.plan,
        db_arg=db_arg,
        pfh=pfh,
        auth_db_fn=auth_db_fn,
        db_cls=db_cls,
        triage_id_re=_TRIAGE_ID_RE,
        get_triage_run_fn=get_triage_run,
    )
    triage_id = str(plan.get("triage_id") or "").strip()
    run_id = str(plan.get("run_id") or "").strip()
    if not triage_id or not run_id:
        raise VppError("Loaded triage plan is missing required 'triage_id' or 'run_id'.", exit_code=1)

    if db_arg is not None:
        ro_db_path = auth_db_fn(pfh, db_arg, read_only=True)
        get_tr_fn = _cmd_attr("get_triage_run", get_triage_run)
        with db_cls(ro_db_path, read_only=True) as ro_db:
            pre_row = get_tr_fn(ro_db, triage_id=triage_id, run_id=run_id)
        if pre_row is not None:
            pre_status = str(pre_row.get("status") or "").strip().upper()
            if pre_status in ("PACKED", "VERIFIED"):
                raise VppError(
                    f"Refusing to overwrite already-{pre_status} triage run '{triage_id}' "
                    f"(run '{run_id}'): generate a new triage plan for subsequent collection waves.",
                    exit_code=1,
                )

    custom_playbooks = _load_custom_playbooks(getattr(args, "playbook_dir", None), pfh)
    mac_bytes = _resolve_triage_mac_bytes(
        getattr(args, "triage_hmac_env", None),
        require=False,
        default_env_if_unset=True,
    )

    ws_out_dir = getattr(args, "_workspace_output_dir", None)
    explicit_dests = getattr(args, "_explicit_cli_dests", frozenset()) or frozenset()
    if ws_out_dir is not None and "output_dir" not in explicit_dests:
        ws_out_str = os.fspath(ws_out_dir) if isinstance(ws_out_dir, os.PathLike) else str(ws_out_dir)
        if not ws_out_str.strip() or "\x00" in ws_out_str:
            raise VppError("Workspace output_dir must be a non-empty path without NUL bytes.", exit_code=2)
        raw_out_path = Path(ws_out_str.strip()).expanduser() / (
            f"vpp_triage_evidence_{_sanitize_path_segment(triage_id, fallback='triage')}"
        )
    else:
        raw_out_dir = getattr(args, "output_dir", None) or (
            f"vpp_triage_evidence_{_sanitize_path_segment(triage_id, fallback='triage')}"
        )
        raw_out_path = Path(raw_out_dir).expanduser()
    raw_archive = getattr(args, "archive", None)
    raw_archive_path = Path(raw_archive).expanduser() if raw_archive is not None else None

    from vulnparse_pin.triage import compile_triage_plan_kit_blobs

    pack_child_rels: List[str] = [
        "triage_plan.json",
        "PLAYBOOK.md",
        "TRIAGE_REPORT.md",
        "TRIAGE_REPORT.html",
        "triage_evidence_manifest.json",
        "SHA256SUMS",
        "scripts",
        "guides",
        "artifacts",
    ]
    for kit_rel in sorted(compile_triage_plan_kit_blobs(plan, playbooks=custom_playbooks).keys()):
        if kit_rel not in pack_child_rels:
            pack_child_rels.append(kit_rel)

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
            label="Triage evidence output directory",
            is_dir=True,
            child_rel_paths=pack_child_rels,
            workspace_config=getattr(runtime, "workspace_config", None),
            workspace_config_path=getattr(runtime, "workspace_config_path", None),
            db_path=db_arg,
            config_dirs=rt_cfg_dirs,
            config_files=rt_cfg_files,
            cfg_yaml=getattr(runtime, "cfg_yaml", None),
        )
        if raw_archive_path is not None:
            assert_workspace_output_target_not_protected(
                raw_archive_path,
                label="Triage evidence archive",
                is_dir=False,
                workspace_config=getattr(runtime, "workspace_config", None),
                workspace_config_path=getattr(runtime, "workspace_config_path", None),
                db_path=db_arg,
                config_dirs=rt_cfg_dirs,
                config_files=rt_cfg_files,
                cfg_yaml=getattr(runtime, "cfg_yaml", None),
            )
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc

    emit_target = getattr(args, "emit_decision_fragment", None)
    emit_snap: Optional[Dict[str, Any]] = None
    if emit_target is not None:
        check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
        assert_frag_fn = _cmd_attr("assert_fragment_target_not_protected", assert_fragment_target_not_protected)
        raw_emit, emit_is_dir, _, _, _ = _prevalidate_emit_decision_target(
            emit_target,
            runtime=runtime,
            pfh=pfh,
            db_arg=db_arg,
            check_sym_fn=check_sym_fn,
            assert_frag_fn=assert_frag_fn,
            authorize_write=True,
            workspace_config=getattr(runtime, "workspace_config", None),
            workspace_config_path=getattr(runtime, "workspace_config_path", None),
        )
        try:
            emit_snap = _snapshot_pack_fs_target(
                raw_emit,
                is_dir=emit_is_dir,
                label="Decision Fragment Target",
                track_lock=True,
                allow_oversized_identity_only=bool(emit_is_dir),
            )
        except (OSError, ValueError, FilePathError, FilePermissionError) as exc:
            raise VppError(f"Invalid --emit-decision-fragment target: {exc}", exit_code=1) from exc

    out_snap: Optional[Dict[str, Any]] = None
    archive_snap: Optional[Dict[str, Any]] = None
    try:
        from vulnparse_pin.core.handoff import assert_dir_write_targets_within_snapshot_cap

        out_snap = _snapshot_pack_fs_target(raw_out_path, is_dir=True, label="Triage evidence output directory")
        assert_dir_write_targets_within_snapshot_cap(
            out_snap,
            (
                "triage_evidence_manifest.json",
                "TRIAGE_REPORT.md",
                "TRIAGE_REPORT.html",
                "SHA256SUMS",
                "triage_plan.json",
            ),
            label="Triage evidence output directory",
        )
        archive_snap = (
            _snapshot_pack_fs_target(
                raw_archive_path,
                is_dir=False,
                label="Triage evidence archive",
                allow_oversized_identity_only=False,
            )
            if raw_archive_path is not None
            else None
        )
        out_dir = auth_dir_fn(pfh, raw_out_path, label="Triage evidence output directory")
        archive_path: Optional[Path] = (
            auth_out_fn(pfh, raw_archive_path, label="Triage evidence archive")
            if raw_archive_path is not None
            else None
        )
        manifest = pack_fn(
            plan=plan,
            artifacts_source=Path(args.artifacts_dir).expanduser(),
            output_dir=out_dir,
            pfh=pfh,
            playbooks=custom_playbooks,
            archive_path=archive_path,
            hash_only_artifacts=bool(getattr(args, "hash_only_artifacts", False)),
            collected_before_patch=bool(getattr(args, "collected_before_patch", True)),
            hmac_key=mac_bytes,
        )
    except BaseException as exc:
        active_snaps = tuple(s for s in (archive_snap, out_snap) if s is not None)
        if active_snaps:
            _rollback_pack_transaction(
                fs_snaps=active_snaps, db_path=None, db_snapshot=None,
                pfh=pfh, auth_db_fn=auth_db_fn, db_cls=db_cls, orig_exc=exc,
            )
        if isinstance(exc, VppError):
            raise
        if isinstance(exc, (OSError, ValueError, FilePathError, FilePermissionError)):
            raise VppError(f"Failed to pack triage evidence bundle: {exc}", exit_code=1) from exc
        raise

    analysis = manifest.get("analysis") if isinstance(manifest.get("analysis"), dict) else {}
    verdict = str(analysis.get("verdict") or "").strip()
    hits = analysis.get("hits") if isinstance(analysis.get("hits"), list) else []
    integrity = manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}

    if emit_target is not None and verdict != VERDICT_CLEAN:
        refusal_exc = VppError(
            f"Refusing --emit-decision-fragment: forensic verdict is '{verdict or 'UNKNOWN'}' "
            f"(must be {VERDICT_CLEAN} to emit BOD 26-04 decision fragments).",
            exit_code=2,
        )
        _rollback_pack_transaction(
            fs_snaps=(archive_snap, out_snap), db_path=None, db_snapshot=None,
            pfh=pfh, auth_db_fn=auth_db_fn, db_cls=db_cls, orig_exc=refusal_exc,
        )
        raise refusal_exc

    recorded = False
    db_path: Optional[Path] = None
    db_snapshot: Any = None
    if db_arg is not None:
        db_mutated_candidate = False
        try:
            db_path = auth_db_fn(pfh, db_arg, read_only=True)
            db_snapshot = _capture_pack_db_snapshot(db_path, run_id, db_cls=db_cls)
            db_mutated_candidate = True
            recorded = _record_triage_evidence_to_db(
                db_path=db_path, run_id=run_id, triage_id=triage_id, plan=plan, manifest=manifest,
                status="PACKED", event_type="TRIAGE_EVIDENCE_PACKED",
                bundle_path=str(archive_path or out_dir), pfh=pfh,
            )
            if not recorded:
                db_mutated_candidate = False
                raise VppError(
                    f"Failed to record PACKED triage evidence for '{triage_id}' (run '{run_id}') "
                    f"in DuckDB '{db_path}': database is read-only or not writable.",
                    exit_code=1,
                )
        except BaseException as exc:
            _rollback_pack_transaction(
                fs_snaps=(archive_snap, out_snap),
                db_path=db_path if db_mutated_candidate else None,
                db_snapshot=db_snapshot if db_mutated_candidate else None,
                pfh=pfh, auth_db_fn=auth_db_fn, db_cls=db_cls, orig_exc=exc,
            )
            raise

    emitted_paths: List[Path] = []
    if emit_target is not None:
        try:
            entries = _build_decision_entries_from_clean_bundle(
                plan=plan, manifest=manifest, bundle_ref=str(archive_path or out_dir),
                decision_status=str(getattr(args, "decision_status", "deferred")),
                decision_owner=getattr(args, "decision_owner", None),
                decision_rationale=getattr(args, "decision_rationale", None),
                decision_expires_at=getattr(args, "decision_expires_at", None),
            )
            emitted_paths = _emit_decision_fragments_fail_closed(
                emit_target=emit_target, entries=entries, runtime=runtime, pfh=pfh, db_arg=db_arg,
            )
        except BaseException as exc:
            _rollback_pack_transaction(
                fs_snaps=(emit_snap, archive_snap, out_snap),
                db_path=db_path if recorded else None,
                db_snapshot=db_snapshot if recorded else None,
                pfh=pfh, auth_db_fn=auth_db_fn, db_cls=db_cls, orig_exc=exc,
            )
            if isinstance(exc, VppError):
                raise
            if isinstance(exc, (OSError, ValueError, FilePathError, FilePermissionError)):
                raise VppError(f"Failed to emit decision fragment: {exc}", exit_code=1) from exc
            raise

    print(
        f"[OK] TriageEvidenceManifest@1.0 packed: triage_id={_st(triage_id)} run_id={_st(run_id)} "
        f"verdict={_st(verdict)} ioc_hits={len(hits)} payload_sha256={_st(integrity.get('payload_sha256'))} "
        f"output_dir={_st(out_dir)} recorded_in_db={recorded}"
    )
    if emitted_paths:
        print(
            f"[OK] Emitted {len(emitted_paths)} decision fragment file(s): "
            f"{', '.join(_st(p) for p in emitted_paths)}"
        )

    fail_on = str(getattr(args, "fail_on", "none") or "none").strip().lower()
    if fail_on == "suspicious" and verdict == VERDICT_SUSPICIOUS:
        print(
            f"[GATE] --fail-on suspicious triggered: verdict={_st(verdict)} (triage_id={_st(triage_id)})",
            file=sys.stderr,
        )
        return 2
    if fail_on == "inconclusive" and verdict in (VERDICT_SUSPICIOUS, VERDICT_INCONCLUSIVE):
        print(
            f"[GATE] --fail-on inconclusive triggered: verdict={_st(verdict)} (triage_id={_st(triage_id)})",
            file=sys.stderr,
        )
        return 2
    return 0


__all__ = [
    "_build_decision_entries_from_clean_bundle",
    "_emit_decision_fragments_fail_closed",
    "_load_custom_playbooks",
    "_normalize_digest_hex",
    "_record_triage_evidence_to_db",
    "_resolve_triage_mac_bytes",
    "_run_triage_pack",
    "_sanitize_path_segment",
]
