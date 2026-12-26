# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""BOD 26-04 3-Day Forensic Triage MCP tool handler mixin."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.app.runtime_helpers import validate_uncreated_ancestor
from vulnparse_pin.core.assets_context import (
    _norm_path_for_compare,
    collect_workspace_config_protected_targets,
)
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.deferral_tx import restore_db_run_snapshot, snapshot_db_run_state
from vulnparse_pin.core.handoff import (
    _atomic_restore_bytes,
    _collect_missing_dirs,
    _safe_unlink_regular_file,
    _snapshot_existing_regular_bytes,
    regular_file_matches_snapshot_strict,
    safe_rmdir_pinned,
)
from vulnparse_pin.io.pfhandler import _UMASK_LOCK, FilePathError
from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.mcp.handlers.common import (
    _HANDOFF_ID_RE,
    _parse_bool_strict,
    _parse_bounded_int,
    _resolve_run_id,
    _tool_result,
)
from vulnparse_pin.mcp.handlers.defer_export_handlers import _assert_not_hardlinked_regular_path
from vulnparse_pin.mcp.handlers.triage_payload import (
    _FORENSIC_SHA256_RE,
    compute_triage_runs_payload,
)
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops, mkdir_parents_pinned
from vulnparse_pin.storage.repositories import (
    _table_exists,
    list_triage_runs,
    save_triage_run,
)
from vulnparse_pin.triage import (
    VERDICT_CLEAN,
    VERDICT_SUSPICIOUS,
    build_triage_plan,
    compile_triage_plan_kit_blobs,
    write_triage_plan_kit,
)
from vulnparse_pin.utils.prompt_sanitization import frame_untrusted_payload

_ALLOWED_ML_MODES = frozenset({"off", "shadow", "active"})
_MAX_ROLLBACK_SNAPSHOT_BYTES = 16 * 1024 * 1024
_KIT_TOP_FILES = ("triage_plan.json", "PLAYBOOK.md", "SHA256SUMS")
_KIT_SUBDIRS = ("scripts", "guides")


class McpTriageHandlersMixin:
    """Mixin implementing ``vpp_list_triage_runs`` (read) and ``vpp_create_triage_plan`` (triage write)."""

    def _collect_ws_protected_for_triage(self) -> Tuple[Path, ...]:
        ws_cfg = getattr(self.config, "workspace_config", None)
        ws_cfg_path = getattr(self.config, "workspace_config_path", None)
        ws_p_paths, ws_p_dirs, ws_root = collect_workspace_config_protected_targets(
            ws_cfg,
            ws_cfg_path,
            include_output_dir=False,
        )
        out: List[Path] = [*ws_p_paths, *ws_p_dirs]
        if ws_cfg is not None:
            raw_ws_dec = getattr(ws_cfg, "decisions", None)
            if raw_ws_dec is not None and str(raw_ws_dec).strip():
                dec_exp = Path(str(raw_ws_dec)).expanduser()
                if ws_root is not None and not dec_exp.is_absolute():
                    dec_exp = ws_root / dec_exp
                out.append(Path(os.path.normpath(os.path.abspath(str(dec_exp)))))
                out.append(dec_exp.resolve(strict=False))
        return tuple(out)

    def _assert_triage_target_not_ws_protected(
        self,
        candidate: Path,
        *,
        is_dir: bool,
        label: str,
    ) -> None:
        ws_prots = self._collect_ws_protected_for_triage()
        if not ws_prots:
            return
        cand_exp = candidate.expanduser()
        cand_cands = (
            _norm_path_for_compare(cand_exp.resolve(strict=False)),
            _norm_path_for_compare(Path(os.path.normpath(os.path.abspath(str(cand_exp))))),
        )
        for ws_prot in ws_prots:
            ws_cmp = _norm_path_for_compare(ws_prot)
            for cand_cmp in cand_cands:
                if (
                    cand_cmp == ws_cmp
                    or cand_cmp.is_relative_to(ws_cmp)
                    or (is_dir and ws_cmp.is_relative_to(cand_cmp))
                ):
                    raise FilePathError(
                        f"Refusing {label} conflicting with protected workspace path: {ws_prot.name}"
                    )

    def _prevalidate_triage_output_dir(self, raw_output_dir: Any) -> Optional[Path]:
        """Validate optional output_dir against PFH jail before creating directories or mutating DB."""
        if raw_output_dir is None:
            return None
        if not isinstance(raw_output_dir, str) or not raw_output_dir.strip():
            raise ValueError("'output_dir' must be a non-empty directory path string.")
        out_str = raw_output_dir.strip()
        if "\x00" in out_str:
            raise ValueError("'output_dir' contains forbidden NUL byte.")
        raw_dir = self._anchor_mcp_path(out_str)
        _check_no_symlinks_or_loops(raw_dir, label="Triage plan output directory")
        self.pfh._assert_not_forbidden_symlink(raw_dir, "Triage plan output directory", op="write")
        norm_dir = self.pfh.normalize(raw_dir)
        if self.pfh.enforce_roots_on_write:
            self.pfh._assert_within_roots(norm_dir, "Triage plan output directory")
        self._assert_export_target_not_protected(norm_dir)
        self._assert_triage_target_not_ws_protected(
            norm_dir, is_dir=True, label="triage plan output directory"
        )
        validate_uncreated_ancestor(
            norm_dir,
            label="Triage plan output directory",
            require_write=True,
            forbid_symlinks=self.pfh.forbid_symlinks_write,
            is_dir_target=True,
        )
        if os.path.lexists(str(norm_dir)) and not norm_dir.is_dir():
            raise FilePathError(
                f"Triage plan output directory path exists and is not a directory: {norm_dir.name}"
            )
        for probe_name in _KIT_TOP_FILES:
            cand = norm_dir / probe_name
            _check_no_symlinks_or_loops(cand, label=f"Triage plan {probe_name}")
            self.pfh._assert_not_forbidden_symlink(cand, f"Triage plan {probe_name}", op="write")
            if self.pfh.enforce_roots_on_write:
                self.pfh._assert_within_roots(cand, f"Triage plan {probe_name}")
            if os.path.lexists(str(cand)):
                st_c = os.lstat(str(cand))
                if stat.S_ISLNK(st_c.st_mode) or not stat.S_ISREG(st_c.st_mode):
                    raise FilePathError(
                        f"Refusing non-regular or symlink triage kit file: {probe_name}"
                    )
                _assert_not_hardlinked_regular_path(cand, label=f"Triage plan {probe_name}")
            self._assert_export_target_not_protected(cand)
            self._assert_triage_target_not_ws_protected(
                cand, is_dir=False, label=f"triage plan file '{probe_name}'"
            )

        for sub_name in _KIT_SUBDIRS:
            sub_dir = norm_dir / sub_name
            _check_no_symlinks_or_loops(sub_dir, label=f"Triage kit '{sub_name}' directory")
            self.pfh._assert_not_forbidden_symlink(
                sub_dir, f"Triage kit '{sub_name}' directory", op="write"
            )
            if self.pfh.enforce_roots_on_write:
                self.pfh._assert_within_roots(sub_dir, f"Triage kit '{sub_name}' directory")
            self._assert_export_target_not_protected(sub_dir)
            self._assert_triage_target_not_ws_protected(
                sub_dir, is_dir=True, label=f"triage kit '{sub_name}' directory"
            )
            if os.path.lexists(str(sub_dir)):
                st_sub = os.lstat(str(sub_dir))
                if stat.S_ISLNK(st_sub.st_mode) or not stat.S_ISDIR(st_sub.st_mode):
                    raise FilePathError(
                        f"Refusing symlink or non-directory at triage kit '{sub_name}': {sub_dir.name}"
                    )
                for child_name in sorted(os.listdir(sub_dir)):
                    child = sub_dir / child_name
                    _check_no_symlinks_or_loops(child, label=f"Triage kit '{sub_name}/{child_name}'")
                    self.pfh._assert_not_forbidden_symlink(
                        child, f"Triage kit '{sub_name}/{child_name}'", op="write"
                    )
                    if self.pfh.enforce_roots_on_write:
                        self.pfh._assert_within_roots(
                            child, f"Triage kit '{sub_name}/{child_name}'"
                        )
                    st_ch = os.lstat(str(child))
                    if stat.S_ISLNK(st_ch.st_mode) or not stat.S_ISREG(st_ch.st_mode):
                        raise FilePathError(
                            f"Refusing non-regular or symlink file inside triage kit '{sub_name}': {child_name}"
                        )
                    _assert_not_hardlinked_regular_path(child, label=f"Triage kit '{sub_name}/{child_name}'")
                    self._assert_export_target_not_protected(child)
                    self._assert_triage_target_not_ws_protected(
                        child, is_dir=False, label=f"triage kit '{sub_name}/{child_name}'"
                    )
        return norm_dir

    def _handle_list_triage_runs(self, args: Dict[str, Any]) -> Dict[str, Any]:
        req_run = args.get("run_id")
        if req_run is not None and (not isinstance(req_run, str) or not req_run.strip()):
            raise ValueError("'run_id' must be a non-empty string when provided.")
        limit = _parse_bounded_int(args.get("limit"), field_name="limit", default=50, low=1, high=200)

        with self._open_db_ro() as db:
            run_id, _, _ = _resolve_run_id(db, req_run)
            payload = compute_triage_runs_payload(db, run_id, limit=limit)

        return _tool_result(
            f"Run '{run_id}': {payload['triage_run_count']} forensic triage run(s), "
            f"{payload['verified_clean_3day_findings']}/{payload['three_day_total']} "
            f"3-day tier finding(s) verified clean.",
            frame_untrusted_payload(payload),
        )

    def _handle_create_triage_plan(
        self,
        args: Dict[str, Any],
        *,
        _extra_target_validator: Optional[Callable[[Path, str], None]] = None,
    ) -> Dict[str, Any]:
        with self._exec_lock:
            req_run = args.get("run_id")
            if req_run is not None and (not isinstance(req_run, str) or not req_run.strip()):
                raise ValueError("'run_id' must be a non-empty string when provided.")

            strict_4factor = (
                False
                if args.get("strict_4factor") is None
                else _parse_bool_strict(args.get("strict_4factor"), field_name="strict_4factor")
            )
            include_14day = (
                False
                if args.get("include_14day") is None
                else _parse_bool_strict(args.get("include_14day"), field_name="include_14day")
            )
            record_in_db = (
                True
                if args.get("record_in_db") is None
                else _parse_bool_strict(args.get("record_in_db"), field_name="record_in_db")
            )

            raw_cves = args.get("cves")
            parsed_cves: Optional[List[str]] = None
            if raw_cves is not None:
                if not isinstance(raw_cves, list) or not all(isinstance(x, str) and x.strip() for x in raw_cves):
                    raise ValueError("'cves' must be a list of non-empty CVE strings.")
                if len(raw_cves) > 200:
                    raise ValueError("'cves' must contain at most 200 items.")
                parsed_cves = [x.strip() for x in raw_cves]

            raw_assets = args.get("asset_ids")
            parsed_assets: Optional[List[str]] = None
            if raw_assets is not None:
                if not isinstance(raw_assets, list) or not all(isinstance(x, str) and x.strip() for x in raw_assets):
                    raise ValueError("'asset_ids' must be a list of non-empty asset selector strings.")
                if len(raw_assets) > 200:
                    raise ValueError("'asset_ids' must contain at most 200 items.")
                parsed_assets = [x.strip() for x in raw_assets]

            raw_handoff_id = args.get("handoff_id")
            handoff_id: Optional[str] = None
            if raw_handoff_id is not None:
                if not isinstance(raw_handoff_id, str) or not raw_handoff_id.strip():
                    raise ValueError("'handoff_id' must be a non-empty handoff ID string when provided.")
                cand_hid = raw_handoff_id.strip()
                if not _HANDOFF_ID_RE.fullmatch(cand_hid):
                    raise ValueError(
                        f"Invalid 'handoff_id' {cand_hid!r}: must match ^hof_v1_[0-9a-f]{{16}}$ "
                        "(filesystem paths are forbidden in MCP)."
                    )
                handoff_id = cand_hid

            raw_ws = args.get("collection_workspace")
            collection_workspace: Optional[str] = None
            if raw_ws is not None:
                if not isinstance(raw_ws, str) or not raw_ws.strip() or "\x00" in raw_ws:
                    raise ValueError("'collection_workspace' must be a non-empty path string without NUL bytes.")
                collection_workspace = raw_ws.strip()

            min_free_mb = _parse_bounded_int(
                args.get("min_free_mb"), field_name="min_free_mb", default=512, low=1, high=1_048_576
            )
            max_artifact_mb = _parse_bounded_int(
                args.get("max_artifact_mb"), field_name="max_artifact_mb", default=64, low=1, high=4096
            )
            max_bundle_mb = _parse_bounded_int(
                args.get("max_bundle_mb"), field_name="max_bundle_mb", default=256, low=1, high=16_384
            )
            if max_artifact_mb > max_bundle_mb:
                raise ValueError("'max_artifact_mb' must not exceed 'max_bundle_mb'.")

            raw_ml_mode = args.get("ml_mode", "active")
            if not isinstance(raw_ml_mode, str) or raw_ml_mode.strip().lower() not in _ALLOWED_ML_MODES:
                raise ValueError(f"'ml_mode' must be one of: {', '.join(sorted(_ALLOWED_ML_MODES))}.")
            ml_mode = raw_ml_mode.strip().lower()

            norm_out_dir = self._prevalidate_triage_output_dir(args.get("output_dir"))

            build_plan_fn = _tools_attr("build_triage_plan", build_triage_plan)
            write_kit_fn = _tools_attr("write_triage_plan_kit", write_triage_plan_kit)
            save_tr_fn = _tools_attr("save_triage_run", save_triage_run)
            snapshot_db_fn = _tools_attr("snapshot_db_run_state", snapshot_db_run_state)
            restore_db_fn = _tools_attr("restore_db_run_snapshot", restore_db_run_snapshot)
            ledger_append_fn = _tools_attr(
                "_append_rechained_ledger_events_to_db",
                _append_rechained_ledger_events_to_db,
            )
            table_exists_fn = _tools_attr("_table_exists", _table_exists)

            self._prevalidate_db_run(req_run, require_runs=True)
            db_ctx = self._open_db_rw() if record_in_db else self._open_db_ro()
            written_paths: Dict[str, str] = {}
            ledger_events_appended = 0

            fmode = int(self.pfh.file_mode) if self.pfh.file_mode is not None else 0o600
            out_missing_dirs: List[Path] = []
            out_preexisting_paths: set[Path] = set()
            out_preexisting_dirs: set[Path] = set()
            out_preexisting_bytes: Dict[Path, Tuple[Optional[bytes], int]] = {}
            db_snapshot = None
            mutated = False
            rolled_back = False

            def _rollback_triage_kit_fs(rb_errors: List[str]) -> None:
                if norm_out_dir is None:
                    return
                try:
                    _check_no_symlinks_or_loops(norm_out_dir, label="triage kit output_dir")
                    dir_ok = os.path.lexists(str(norm_out_dir))
                    if dir_ok:
                        st_top_rb = os.lstat(str(norm_out_dir))
                        if stat.S_ISLNK(st_top_rb.st_mode) or not stat.S_ISDIR(st_top_rb.st_mode):
                            raise FilePathError(f"Refusing symlink or non-directory output_dir during rollback: {norm_out_dir.name}")
                except Exception as top_rb_exc:
                    rb_errors.append(f"Triage kit filesystem rollback failed: {top_rb_exc}")
                    dir_ok = False
                if dir_ok:
                    for root_s, dirs, fnames in os.walk(norm_out_dir, topdown=False, followlinks=False):
                        for fn in fnames:
                            fpath = Path(root_s) / fn
                            if fpath not in out_preexisting_paths and os.path.lexists(str(fpath)):
                                try:
                                    st_f = os.lstat(str(fpath))
                                    if stat.S_ISLNK(st_f.st_mode) or not stat.S_ISREG(st_f.st_mode):
                                        raise FilePathError(f"Refusing symlink or non-regular entry during triage kit rollback: {fn}")
                                    if os.name == "posix" and int(getattr(st_f, "st_nlink", 1)) > 1:
                                        raise FilePathError(f"Refusing hardlinked file during triage kit rollback (st_nlink={st_f.st_nlink}): {fn}")
                                    _safe_unlink_regular_file(fpath, label=f"triage kit '{fn}'")
                                except Exception as fn_rb_exc:
                                    rb_errors.append(f"Triage kit rollback failed ({fn}): {fn_rb_exc}")
                        for dname in dirs:
                            dpath = Path(root_s) / dname
                            if os.path.lexists(str(dpath)):
                                try:
                                    st_d = os.lstat(str(dpath))
                                    if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                                        raise FilePathError(f"Refusing symlink or non-directory subdirectory during triage kit rollback: {dname}")
                                    if dpath not in out_preexisting_dirs:
                                        safe_rmdir_pinned(dpath, allow_concurrent_nonempty=False, label="triage kit subdirectory")
                                except Exception as dn_rb_exc:
                                    rb_errors.append(f"Triage kit subdir rollback failed ({dname}): {dn_rb_exc}")
                    for orig_path, (orig_b, orig_mode) in out_preexisting_bytes.items():
                        try:
                            if orig_b is None:
                                raise ValueError(f"Missing rollback snapshot bytes for pre-existing kit file: {orig_path.name}")
                            if not regular_file_matches_snapshot_strict(orig_path, orig_b, label=f"triage kit '{orig_path.name}'"):
                                dmode = int(self.pfh.dir_mode) if self.pfh.dir_mode is not None else 0o700
                                mkdir_parents_pinned(orig_path.parent, mode=dmode if os.name == "posix" else None, label=f"triage kit '{orig_path.name}' parent", error_cls=FilePathError)
                                _atomic_restore_bytes(orig_path, orig_b, fmode=orig_mode, label=f"triage kit '{orig_path.name}'")
                        except Exception as orig_rb_exc:
                            rb_errors.append(f"Triage kit restore failed ({orig_path.name}): {orig_rb_exc}")
                for dpath in out_missing_dirs:
                    try:
                        safe_rmdir_pinned(dpath, allow_concurrent_nonempty=False, label="triage kit directory")
                    except Exception as md_rb_exc:
                        rb_errors.append(f"Triage kit dir cleanup failed ({dpath.name}): {md_rb_exc}")

            try:
                with db_ctx as db:
                    run_id, _, _ = _resolve_run_id(db, req_run)
                    plan = build_plan_fn(
                        db,
                        run_id=run_id,
                        strict_4factor=strict_4factor,
                        include_14day=include_14day,
                        cves=parsed_cves,
                        asset_ids=parsed_assets,
                        handoff_id_or_payload=handoff_id,
                        allow_handoff_file_fallback=False,
                        collection_workspace=collection_workspace,
                        min_free_mb=min_free_mb,
                        max_artifact_mb=max_artifact_mb,
                        max_bundle_mb=max_bundle_mb,
                        ml_mode=ml_mode,
                    )

                    triage_id = str(plan["triage_id"])
                    plan_sha256 = str(plan.get("plan_sha256") or "")
                    summary = plan.get("summary") if isinstance(plan.get("summary"), dict) else {}

                    if norm_out_dir is not None:
                        planned_kit_blobs = compile_triage_plan_kit_blobs(plan)
                        for rel_k in sorted(planned_kit_blobs.keys()):
                            rel_parts = [
                                seg
                                for seg in str(rel_k).replace("\\", "/").split("/")
                                if seg and seg != "."
                            ]
                            if not rel_parts or any(seg == ".." for seg in rel_parts):
                                raise FilePathError(f"Refusing unsafe triage kit relative path: {rel_k!r}")
                            blob_target = norm_out_dir / Path(*rel_parts)
                            _check_no_symlinks_or_loops(blob_target, label=f"Triage kit '{rel_k}'")
                            self.pfh._assert_not_forbidden_symlink(
                                blob_target, f"Triage kit '{rel_k}'", op="write"
                            )
                            if self.pfh.enforce_roots_on_write:
                                self.pfh._assert_within_roots(blob_target, f"Triage kit '{rel_k}'")
                            self._assert_export_target_not_protected(blob_target)
                            self._assert_triage_target_not_ws_protected(
                                blob_target, is_dir=False, label=f"triage kit '{rel_k}'"
                            )
                            if _extra_target_validator is not None:
                                _extra_target_validator(blob_target, f"triage plan file '{rel_k}'")

                        _check_no_symlinks_or_loops(norm_out_dir, label="triage kit output_dir")
                        out_missing_dirs = _collect_missing_dirs(norm_out_dir)
                        try:
                            st_out_top: Optional[os.stat_result] = os.lstat(str(norm_out_dir))
                        except FileNotFoundError:
                            st_out_top = None
                        except OSError as exc:
                            raise FilePathError(
                                f"Could not inspect triage kit output_dir '{norm_out_dir.name}': {exc}"
                            ) from exc
                        if st_out_top is not None:
                            if stat.S_ISLNK(st_out_top.st_mode) or not stat.S_ISDIR(st_out_top.st_mode):
                                raise FilePathError(
                                    f"Refusing symlink or non-directory triage kit output_dir: {norm_out_dir.name}"
                                )

                            def _raise_kit_walk_err(walk_exc: OSError) -> None:
                                raise FilePathError(
                                    f"Could not walk triage kit output_dir '{norm_out_dir.name}': {walk_exc}"
                                ) from walk_exc

                            for root_s, dnames, fnames in os.walk(
                                norm_out_dir, followlinks=False, onerror=_raise_kit_walk_err
                            ):
                                for dn in dnames:
                                    dp_pre = Path(root_s) / dn
                                    try:
                                        st_dp = os.lstat(str(dp_pre))
                                    except OSError as exc:
                                        raise FilePathError(
                                            f"Could not inspect triage kit subdirectory '{dn}': {exc}"
                                        ) from exc
                                    if stat.S_ISLNK(st_dp.st_mode) or not stat.S_ISDIR(st_dp.st_mode):
                                        raise FilePathError(
                                            f"Refusing pre-existing symlink directory in triage kit output_dir: {dn}"
                                        )
                                    out_preexisting_dirs.add(dp_pre)
                                for fn in fnames:
                                    fp_pre = Path(root_s) / fn
                                    try:
                                        st_fp = os.lstat(str(fp_pre))
                                    except OSError as exc:
                                        raise FilePathError(
                                            f"Could not inspect triage kit file '{fn}': {exc}"
                                        ) from exc
                                    if stat.S_ISLNK(st_fp.st_mode) or not stat.S_ISREG(st_fp.st_mode):
                                        raise FilePathError(
                                            f"Refusing pre-existing symlink or non-regular file in triage kit output_dir: {fn}"
                                        )
                                    out_preexisting_paths.add(fp_pre)
                            snap_total = 0
                            snap_candidates: List[Path] = [norm_out_dir / fn for fn in _KIT_TOP_FILES]
                            for sub_name in _KIT_SUBDIRS:
                                sub_d = norm_out_dir / sub_name
                                if sub_d.is_dir() and not sub_d.is_symlink():
                                    for child_name in sorted(os.listdir(sub_d)):
                                        snap_candidates.append(sub_d / child_name)
                            for cand_p in snap_candidates:
                                if not os.path.lexists(str(cand_p)):
                                    continue
                                st_p = os.lstat(str(cand_p))
                                if stat.S_ISLNK(st_p.st_mode) or not stat.S_ISREG(st_p.st_mode):
                                    raise FilePathError(
                                        f"Refusing non-regular or symlink pre-existing triage kit file: {cand_p.name}"
                                    )
                                if snap_total + st_p.st_size > _MAX_ROLLBACK_SNAPSHOT_BYTES:
                                    raise ValueError(
                                        f"Pre-existing files in '{norm_out_dir.name}' exceed rollback snapshot budget."
                                    )
                                existed, orig_b = _snapshot_existing_regular_bytes(cand_p)
                                if existed:
                                    if orig_b is None:
                                        raise ValueError(
                                            f"Pre-existing file '{cand_p.name}' exceeds 16 MiB rollback snapshot cap; "
                                            "refusing to overwrite without restorable snapshot."
                                        )
                                    snap_total += len(orig_b)
                                    out_preexisting_bytes[cand_p] = (orig_b, stat.S_IMODE(st_p.st_mode) or fmode)

                    if record_in_db:
                        db_snapshot = snapshot_db_fn(
                            db,
                            run_id,
                            run_columns=(),
                            tables=("triage_runs", "ledger_events"),
                        )

                    try:
                        mutated = True
                        if record_in_db:
                            save_tr_fn(
                                db,
                                run_id=run_id,
                                plan=plan,
                                bundle_path=str(norm_out_dir) if norm_out_dir is not None else None,
                                metadata={
                                    "source": "mcp",
                                    "output_dir": str(norm_out_dir) if norm_out_dir is not None else None,
                                },
                            )
                            ledger = LedgerService()
                            ledger.append_event(
                                component="MCP",
                                event_type="MCP_TRIAGE_PLAN_CREATED",
                                subject_ref=f"triage:{triage_id}",
                                reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                                reason_text=(
                                    f"MCP created BOD 26-04 TriagePlan@1.0 '{triage_id}' for run '{run_id}' "
                                    f"({int(summary.get('target_count') or 0)} asset target(s), "
                                    f"{int(summary.get('finding_count') or 0)} finding(s))."
                                ),
                                evidence={
                                    "triage_id": triage_id,
                                    "run_id": run_id,
                                    "plan_sha256": plan_sha256,
                                    "status": plan.get("status"),
                                    "target_count": int(summary.get("target_count") or 0),
                                    "finding_count": int(summary.get("finding_count") or 0),
                                    "playbook_ids": list(plan.get("playbook_ids") or []),
                                    "output_dir": str(norm_out_dir) if norm_out_dir is not None else None,
                                },
                            )
                            ledger_ctx = SimpleNamespace(services=SimpleNamespace(ledger=ledger))
                            ledger_events_appended = int(ledger_append_fn(db, run_id, ledger_ctx) or 0)

                        if norm_out_dir is not None:
                            kit_written = write_kit_fn(plan, norm_out_dir, pfh=self.pfh)
                            for rel_k, abs_v in kit_written.items():
                                written_paths[str(rel_k)] = str(abs_v)
                    except BaseException as orig_exc:
                        rb_errors: List[str] = []
                        _rollback_triage_kit_fs(rb_errors)
                        if record_in_db and db_snapshot is not None:
                            try:
                                restore_db_fn(db, db_snapshot)
                            except Exception as db_rb_exc:
                                rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                        rolled_back = True
                        if rb_errors:
                            raise RuntimeError(
                                f"Triage plan creation failed ({orig_exc}) and rollback encountered error(s): "
                                f"{'; '.join(rb_errors)}"
                            ) from orig_exc
                        raise
            except BaseException as close_exc:
                if mutated and not rolled_back:
                    close_rb_errors: List[str] = []
                    _rollback_triage_kit_fs(close_rb_errors)
                    if record_in_db and db_snapshot is not None:
                        try:
                            with self._open_db_rw() as rb_db:
                                restore_db_fn(rb_db, db_snapshot)
                        except Exception as db_rb_exc:
                            close_rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                    if close_rb_errors:
                        raise RuntimeError(
                            f"Triage plan DB close failed ({close_exc}) and rollback encountered error(s): "
                            f"{'; '.join(close_rb_errors)}"
                        ) from close_exc
                raise

            structured: Dict[str, Any] = {
                "triage_id": triage_id,
                "run_id": run_id,
                "plan_sha256": plan_sha256,
                "status": plan.get("status"),
                "playbook_ids": list(plan.get("playbook_ids") or []),
                "target_asset_ids": list(plan.get("target_asset_ids") or []),
                "target_finding_ids": list(plan.get("target_finding_ids") or []),
                "summary": summary,
                "plan": plan,
                "written_paths": written_paths,
                "recorded_in_db": record_in_db,
                "ledger_events_appended": ledger_events_appended,
            }
            if record_in_db:
                structured["ledger_event_type"] = "MCP_TRIAGE_PLAN_CREATED"

            return _tool_result(
                f"Created BOD 26-04 triage plan '{triage_id}' for run '{run_id}' "
                f"({int(summary.get('target_count') or 0)} asset target(s), "
                f"{int(summary.get('finding_count') or 0)} finding(s), "
                f"recorded_in_db={record_in_db}).",
                frame_untrusted_payload(structured),
            )
