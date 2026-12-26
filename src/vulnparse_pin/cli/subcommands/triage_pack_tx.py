# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Transactional filesystem/DB snapshot, prevalidation, and rollback helpers for ``vpp triage``."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

import duckdb

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.core.deferral_tx import restore_db_run_snapshot, snapshot_db_run_state
from vulnparse_pin.core.handoff import (
    _cleanup_shared_missing_dirs,
    _collect_missing_dirs,
    _snapshot_existing_regular_bytes,
    restore_preexisting_regular_file_strict,
    rollback_pack_fs_target_strict,
)
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.triage.playbook_loader import safe_read_regular_bytes

_MAX_PLAN_JSON_BYTES = 16 * 1024 * 1024


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant: {token}")


def _load_plan_for_pack(
    plan_ref: str,
    *,
    db_arg: Optional[str],
    pfh: Any,
    auth_db_fn: Any,
    db_cls: Any,
    triage_id_re: Any,
    get_triage_run_fn: Any,
) -> Dict[str, Any]:
    ref_str = str(plan_ref).strip()
    cand = Path(ref_str).expanduser()
    if os.path.lexists(str(cand)):
        try:
            raw_bytes = safe_read_regular_bytes(
                cand,
                max_bytes=_MAX_PLAN_JSON_BYTES,
                label="triage_plan.json",
                pfh=pfh,
            )
            parsed = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_non_finite_json)
        except Exception as exc:
            raise VppError(f"Failed to read --plan file '{cand}': {exc}", exit_code=1) from exc
        if not isinstance(parsed, dict):
            raise VppError(f"--plan file '{cand}' must contain a JSON object.", exit_code=1)
        return parsed

    if triage_id_re.fullmatch(ref_str):
        if not db_arg:
            raise VppError(
                f"--plan '{ref_str}' looks like a triage_id; pass --db <workspace.vpp.db> to resolve it.",
                exit_code=2,
            )
        ro_db_path = auth_db_fn(pfh, db_arg, read_only=True)
        get_tr_fn = _cmd_attr("get_triage_run", get_triage_run_fn)
        try:
            with db_cls(ro_db_path, read_only=True) as ro_db:
                row = get_tr_fn(ro_db, triage_id=ref_str)
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to load triage_id '{ref_str}' from '{ro_db_path}': {exc}", exit_code=1) from exc
        if row is None or not isinstance(row.get("plan"), dict):
            raise VppError(f"Triage plan '{ref_str}' not found in DuckDB '{ro_db_path}'.", exit_code=1)
        return dict(row["plan"])

    raise VppError(f"--plan target does not exist and is not a valid triage_id: {ref_str}", exit_code=1)


def _validate_triage_backfill_targets(
    rw_db: Any,
    *,
    run_id: str,
    triage_id: str,
    plan: Dict[str, Any],
    manifest: Dict[str, Any],
) -> None:
    """Validate run_id and every (asset_id, finding_id) target exist in DuckDB before CLI backfill."""
    plan_run_id = str(plan.get("run_id") or "").strip()
    plan_tid = str(plan.get("triage_id") or "").strip()
    if plan_run_id != run_id or plan_tid != triage_id:
        raise VppError(
            f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
            f"sealed plan metadata (triage_id={plan_tid!r}, run_id={plan_run_id!r}) disagrees with manifest.",
            exit_code=1,
        )
    run_row = rw_db.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", [run_id]).fetchone()
    if run_row is None:
        raise VppError(
            f"Refusing to backfill triage run '{triage_id}': run_id '{run_id}' does not exist in DuckDB.",
            exit_code=1,
        )
    raw_targets = plan.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise VppError(
            f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): sealed plan has no targets.",
            exit_code=1,
        )
    target_pairs: Set[Tuple[str, str]] = set()
    plan_aids: Set[str] = set()
    plan_fids: Set[str] = set()
    for tgt in raw_targets:
        if not isinstance(tgt, dict):
            raise VppError(
                f"Refusing to backfill triage run '{triage_id}': malformed target entry in sealed plan.",
                exit_code=1,
            )
        aid = str(tgt.get("asset_id") or "").strip()
        fids = [str(f).strip() for f in (tgt.get("finding_ids") or ()) if str(f or "").strip()]
        if not aid or not fids:
            raise VppError(
                f"Refusing to backfill triage run '{triage_id}': target is missing asset_id or finding_ids.",
                exit_code=1,
            )
        plan_aids.add(aid)
        for fid in fids:
            plan_fids.add(fid)
            target_pairs.add((aid, fid))

    if plan.get("target_asset_ids") is not None:
        raw_top_aids = plan.get("target_asset_ids")
        if not isinstance(raw_top_aids, list) or {
            str(a).strip() for a in raw_top_aids if str(a or "").strip()
        } != plan_aids:
            raise VppError(
                f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
                "plan target_asset_ids disagree with plan targets.",
                exit_code=1,
            )
    if plan.get("target_finding_ids") is not None:
        raw_top_fids = plan.get("target_finding_ids")
        if not isinstance(raw_top_fids, list) or {
            str(f).strip() for f in raw_top_fids if str(f or "").strip()
        } != plan_fids:
            raise VppError(
                f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
                "plan target_finding_ids disagree with plan targets.",
                exit_code=1,
            )

    scope = manifest.get("scope") if isinstance(manifest.get("scope"), dict) else {}
    scope_aids = {str(a).strip() for a in (scope.get("asset_ids") or ()) if str(a or "").strip()}
    scope_fids = {str(f).strip() for f in (scope.get("finding_ids") or ()) if str(f or "").strip()}
    if (scope_aids and scope_aids != plan_aids) or (scope_fids and scope_fids != plan_fids):
        raise VppError(
            f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
            "manifest scope asset_ids/finding_ids disagree with sealed plan targets.",
            exit_code=1,
        )

    found_pairs: Set[Tuple[str, str]] = set()
    unique_fids = sorted(plan_fids)
    for off in range(0, len(unique_fids), 500):
        chunk = unique_fids[off : off + 500]
        ph = ", ".join("?" for _ in chunk)
        for r_fid, r_aid in rw_db.execute(
            f"SELECT finding_id, asset_id FROM findings WHERE run_id = ? AND finding_id IN ({ph})",
            [run_id, *chunk],
        ).fetchall():
            found_pairs.add((str(r_aid or "").strip(), str(r_fid or "").strip()))
    missing_pairs = sorted(target_pairs - found_pairs)
    if missing_pairs:
        sample = ", ".join(f"{a}:{f}" for a, f in missing_pairs[:5])
        raise VppError(
            f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
            f"{len(missing_pairs)} target (asset_id, finding_id) pair(s) absent from DuckDB findings ({sample}).",
            exit_code=1,
        )


def _prevalidate_emit_decision_target(
    emit_target: Any,
    *,
    runtime: Any,
    pfh: Any,
    db_arg: Optional[str],
    check_sym_fn: Any,
    assert_frag_fn: Any,
    authorize_write: bool = True,
    workspace_config: Any = None,
    workspace_config_path: Optional[Union[str, Path]] = None,
) -> Tuple[Path, bool, List[Any], List[Any], Optional[Path]]:
    from vulnparse_pin.core.assets_context import prevalidate_emit_decision_target

    eff_ws_cfg = (
        workspace_config
        if workspace_config is not None
        else getattr(runtime, "workspace_config", None)
    )
    eff_ws_cfg_path = (
        workspace_config_path
        if workspace_config_path is not None
        else getattr(runtime, "workspace_config_path", None)
    )
    try:
        return prevalidate_emit_decision_target(
            emit_target,
            runtime=runtime,
            pfh=pfh,
            db_arg=db_arg,
            check_sym_fn=check_sym_fn,
            assert_frag_fn=assert_frag_fn,
            authorize_write=authorize_write,
            workspace_config=eff_ws_cfg,
            workspace_config_path=eff_ws_cfg_path,
        )
    except VppError:
        raise
    except (OSError, ValueError, FilePathError, FilePermissionError) as exc:
        raise VppError(f"Invalid --emit-decision-fragment target: {exc}", exit_code=1) from exc


def _snapshot_pack_fs_target(
    raw_path: Path,
    *,
    is_dir: bool,
    label: str,
    track_lock: bool = False,
    allow_oversized_identity_only: bool = True,
) -> Dict[str, Any]:
    """Capture pre-mutation filesystem state for a directory or regular file without following symlinks."""
    from vulnparse_pin.storage.db import _check_no_symlinks_or_loops

    abs_p = raw_path if raw_path.is_absolute() else (Path.cwd() / raw_path)
    root = Path(os.path.normpath(str(abs_p)))
    try:
        _check_no_symlinks_or_loops(root, label=label)
    except ValueError as exc:
        raise FilePathError(str(exc)) from exc
    try:
        st_root: Optional[os.stat_result] = os.lstat(str(root))
    except FileNotFoundError:
        st_root = None
    except OSError as exc:
        raise FilePathError(f"Could not inspect {label}: {root} ({exc})") from exc
    if st_root is not None:
        if stat.S_ISLNK(st_root.st_mode):
            raise FilePathError(f"Refusing symlink {label}: {root}")
        if is_dir and not stat.S_ISDIR(st_root.st_mode):
            raise FilePathError(f"Refusing non-directory {label}: {root}")
        if (not is_dir) and not stat.S_ISREG(st_root.st_mode):
            raise FilePathError(f"Refusing non-regular file for {label}: {root}")

    pre_dirs: Set[Path] = set()
    pre_files: Set[Path] = set()
    pre_bytes: Dict[Path, Tuple[Optional[bytes], int]] = {}
    pre_identities: Dict[Path, Tuple[int, int, int, int]] = {}
    if is_dir:
        missing_dirs = _collect_missing_dirs(root)
        if st_root is not None:
            def _raise_walk_err(exc: OSError) -> None:
                raise FilePathError(f"Could not inspect {label} directory: {exc}") from exc

            for dirpath, dnames, fnames in os.walk(root, followlinks=False, onerror=_raise_walk_err):
                dp = Path(dirpath)
                for dn in dnames:
                    cand_d = dp / dn
                    try:
                        st_d = os.lstat(str(cand_d))
                    except OSError as exc:
                        raise FilePathError(f"Could not inspect subdirectory in {label}: {cand_d} ({exc})") from exc
                    if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                        raise FilePathError(f"Refusing symlink or non-directory subdirectory in {label}: {cand_d}")
                    pre_dirs.add(cand_d)
                for fn in fnames:
                    cand_f = dp / fn
                    try:
                        st_f = os.lstat(str(cand_f))
                    except OSError as exc:
                        raise FilePathError(f"Could not inspect file in {label}: {cand_f} ({exc})") from exc
                    if stat.S_ISLNK(st_f.st_mode) or not stat.S_ISREG(st_f.st_mode):
                        raise FilePathError(f"Refusing symlink or non-regular file in {label}: {cand_f}")
                    pre_files.add(cand_f)
                    _, orig_b = _snapshot_existing_regular_bytes(cand_f, allow_oversized_identity_only=True)
                    pre_bytes[cand_f] = (orig_b, stat.S_IMODE(st_f.st_mode))
                    if orig_b is None:
                        pre_identities[cand_f] = (st_f.st_dev, st_f.st_ino, st_f.st_size, st_f.st_mtime_ns)
    else:
        missing_dirs = _collect_missing_dirs(root.parent)
        if st_root is not None:
            pre_files.add(root)
            _, orig_b = _snapshot_existing_regular_bytes(
                root, allow_oversized_identity_only=allow_oversized_identity_only
            )
            pre_bytes[root] = (orig_b, stat.S_IMODE(st_root.st_mode))
            if orig_b is None:
                pre_identities[root] = (st_root.st_dev, st_root.st_ino, st_root.st_size, st_root.st_mtime_ns)

    lock_path = ((root / ".vpp.lock") if is_dir else (root.parent / f".{root.name}.lock")) if track_lock else None
    lock_existed = bool(lock_path is not None and os.path.lexists(str(lock_path)))
    return {
        "skip": False, "root": root, "is_dir": is_dir, "label": label,
        "missing_dirs": missing_dirs, "pre_dirs": pre_dirs, "pre_files": pre_files,
        "pre_bytes": pre_bytes, "pre_identities": pre_identities,
        "lock_path": lock_path, "lock_existed": lock_existed,
    }


def _restore_preexisting_regular_file(
    orig_path: Path,
    orig_b: Optional[bytes],
    orig_mode: int,
    orig_ident: Optional[Tuple[int, int, int, int]],
    label: str,
) -> None:
    """Restore a pre-existing regular file fail-closed via shared handoff rollback helper."""
    restore_preexisting_regular_file_strict(orig_path, orig_b, orig_mode, orig_ident, label)


def _rollback_pack_fs_target(
    snap: Optional[Dict[str, Any]],
    *,
    defer_dir_cleanup: bool = False,
) -> None:
    """Strict symlink/FIFO/hardlink-rejecting rollback for snapshotted file or directory targets."""
    rollback_pack_fs_target_strict(snap, defer_dir_cleanup=defer_dir_cleanup)


def _capture_pack_db_snapshot(db_path: Path, run_id: str, *, db_cls: Any) -> Any:
    """Capture a read-only DuckDB snapshot of triage_runs and ledger_events for rollback."""
    with db_cls(db_path, read_only=True) as ro_db:
        return snapshot_db_run_state(
            ro_db,
            run_id,
            run_columns=(),
            tables=("triage_runs", "ledger_events"),
        )


def _rollback_pack_transaction(
    *,
    fs_snaps: Sequence[Optional[Dict[str, Any]]],
    db_path: Optional[Path],
    db_snapshot: Any,
    pfh: Any,
    auth_db_fn: Any,
    db_cls: Any,
    orig_exc: BaseException,
) -> None:
    """Atomically roll back packed bundle outputs, partial fragments, and DuckDB triage_runs/ledger_events."""
    rb_errors: List[str] = []
    shared_dir_lists: List[Sequence[Path]] = []
    for snap in fs_snaps:
        try:
            _rollback_pack_fs_target(snap, defer_dir_cleanup=True)
            if snap and not snap.get("skip") and snap.get("missing_dirs"):
                shared_dir_lists.append(snap["missing_dirs"])
        except Exception as fs_exc:
            rb_errors.append(f"Filesystem rollback failed: {fs_exc}")
    if shared_dir_lists:
        try:
            _cleanup_shared_missing_dirs(shared_dir_lists)
        except Exception as dir_exc:
            rb_errors.append(f"Directory rollback failed: {dir_exc}")
    if db_path is not None and db_snapshot is not None:
        try:
            rw_db_path = auth_db_fn(pfh, db_path, read_only=False)
            with db_cls(rw_db_path, read_only=False) as rw_db:
                restore_db_run_snapshot(rw_db, db_snapshot)
        except Exception as db_exc:
            rb_errors.append(f"DuckDB rollback failed: {db_exc}")
    if rb_errors:
        raise RuntimeError(
            f"Triage pack failed ({orig_exc}) and rollback encountered error(s): {'; '.join(rb_errors)}"
        ) from orig_exc


__all__ = [
    "_MAX_PLAN_JSON_BYTES",
    "_capture_pack_db_snapshot",
    "_load_plan_for_pack",
    "_prevalidate_emit_decision_target",
    "_reject_non_finite_json",
    "_restore_preexisting_regular_file",
    "_rollback_pack_fs_target",
    "_rollback_pack_transaction",
    "_snapshot_pack_fs_target",
    "_validate_triage_backfill_targets",
]
