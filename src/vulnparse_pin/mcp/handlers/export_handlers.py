# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Path anchoring, protected-target guards, and dossier export mixin for MCP handlers."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from vulnparse_pin import __version__
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    _fn_accepts_kwarg,
    _norm_path_for_compare,
    assert_fragment_target_not_protected,
    collect_workspace_config_protected_targets,
    load_cfg_yaml_protected_targets_from_dir,
)
from vulnparse_pin.core.diff_engine import DiffEngine, NoBaselineRunError
from vulnparse_pin.core.handoff import build_remediation_handoff
from vulnparse_pin.io.pfhandler import FilePathError
from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.mcp.handlers.common import _ALLOWED_EXPORT_FORMATS, _resolve_run_id, _tool_result
from vulnparse_pin.mcp.handlers.defer_handlers import _assert_not_hardlinked_regular_path
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops


class McpExportHandlersMixin:
    """Mixin implementing path anchoring, protected-target checks, and dossier exports."""

    def _anchor_mcp_path(self, raw_path: str) -> Path:
        if "\x00" in raw_path:
            raise ValueError("Path contains forbidden NUL byte.")
        raw_p = Path(raw_path).expanduser()
        if not raw_p.is_absolute() and self.config.workspace_root is not None:
            return Path(self.config.workspace_root).expanduser() / raw_p
        return raw_p

    def _atomic_write_text_pfh(self, target_path: Path, content: str, *, label: str) -> Path:
        """Atomically and symlink-safely write UTF-8 text via PFH with O_NOFOLLOW + fchmod."""
        _check_no_symlinks_or_loops(target_path, label=label)
        self.pfh._assert_not_forbidden_symlink(target_path, label, op="write")
        norm_target = self.pfh.normalize(target_path)
        _check_no_symlinks_or_loops(norm_target, label=label)
        if self.pfh.enforce_roots_on_write:
            self.pfh._assert_within_roots(norm_target, label)
            self.pfh._assert_parent_within_roots(norm_target, label)
        self._assert_export_target_not_protected(norm_target)
        _assert_not_hardlinked_regular_path(norm_target, label=label)
        authorized = self.pfh.ensure_writable_file(
            norm_target,
            label=label,
            create_parents=True,
            overwrite=True,
        )
        _check_no_symlinks_or_loops(authorized, label=label)
        self._assert_export_target_not_protected(authorized)
        from vulnparse_pin.core.handoff import atomic_write_bytes_pinned

        fmode = int(self.pfh.file_mode) if self.pfh.file_mode is not None else 0o600
        return atomic_write_bytes_pinned(
            authorized,
            content.encode("utf-8"),
            file_mode=fmode,
            label=label,
            pfh=self.pfh,
            error_cls=FilePathError,
        )

    def _assert_fragment_target_not_protected(
        self,
        target: Path,
        *,
        label: str = "Decision Fragment",
        allow_dir_target: bool = False,
    ) -> Path:
        db_res = self.config.db_path.expanduser().resolve()
        protected_paths: List[Path] = [
            db_res,
            Path(f"{db_res}.wal"),
            Path(f"{db_res}.tmp"),
            db_res.parent / "decisions.yaml",
            db_res.parent / "assets.yaml",
            db_res.parent / "config.yaml",
            db_res.parent / "vpp.toml",
            db_res.parent / "scoring.json",
            db_res.parent / "tn_triage.json",
        ]
        protected_dirs: List[Path] = [db_res.parent / "assets.d"]
        app_paths_cls = _tools_attr("AppPaths", AppPaths)
        protected_cfg_dirs: set[Path] = {
            app_paths_cls.resolve(portable=self.config.portable).config_dir.expanduser().resolve(),
            app_paths_cls.resolve(portable=True).config_dir.expanduser().resolve(),
            self._resolve_active_app_paths().config_dir.expanduser().resolve(),
            (db_res.parent / "data" / "versions" / __version__ / "config").expanduser().resolve(),
        }
        if self.config.workspace_root is not None:
            ws_res = self.config.workspace_root.expanduser().resolve()
            for fname in ("decisions.yaml", "assets.yaml", "config.yaml", "vpp.toml", "scoring.json", "tn_triage.json"):
                protected_paths.append(ws_res / fname)
            protected_dirs.append(ws_res / "assets.d")
            protected_cfg_dirs.add((ws_res / "data" / "versions" / __version__ / "config").expanduser().resolve())
        for cfg_dir in protected_cfg_dirs:
            for fname in ("config.yaml", "vpp.toml", "scoring.json", "tn_triage.json"):
                protected_paths.append(cfg_dir / fname)
        ws_cfg_obj = getattr(self.config, "workspace_config", None)
        ws_cfg_path = getattr(self.config, "workspace_config_path", None)
        ws_p_paths, ws_p_dirs, _ = collect_workspace_config_protected_targets(
            ws_cfg_obj,
            ws_cfg_path,
            include_output_dir=False,
            include_monolithic_decisions=True,
        )
        protected_paths.extend(ws_p_paths)
        protected_dirs.extend(ws_p_dirs)
        if self.config.assets_path is not None:
            ap_res = self.config.assets_path.expanduser().resolve()
            protected_paths.append(ap_res)
            if ap_res.is_dir():
                protected_dirs.append(ap_res)
        if self.config.decisions_path is not None:
            dp_res = self.config.decisions_path.expanduser().resolve()
            if not dp_res.is_dir() and not dp_res.name.lower().endswith(".d"):
                protected_paths.append(dp_res)
        cfg_p_paths, cfg_p_dirs, _ = load_cfg_yaml_protected_targets_from_dir(
            search_dirs=(db_res.parent, self.config.workspace_root, self._default_config_dir(), *protected_cfg_dirs),
            anchor_bases=(db_res.parent, self.config.workspace_root, self._default_config_dir(), *protected_cfg_dirs),
        )
        protected_paths.extend(cfg_p_paths)
        protected_dirs.extend(cfg_p_dirs)

        abs_probe = target.expanduser().resolve(strict=False)
        for anc in (abs_probe, *abs_probe.parents):
            if anc.name.lower() == "assets.d":
                protected_dirs.append(anc)
                break

        base_dir: Optional[Path] = None
        cand_base = self.config.workspace_root or self._default_config_dir()
        if cand_base is not None:
            cand_base_res = cand_base.expanduser().resolve(strict=False)
            if abs_probe.is_relative_to(cand_base_res):
                base_dir = cand_base_res

        assert_fn = _tools_attr("assert_fragment_target_not_protected", assert_fragment_target_not_protected)
        frag_assert_kwargs: Dict[str, Any] = {
            "label": label,
            "protected_paths": protected_paths,
            "protected_dirs": protected_dirs,
            "base_dir": base_dir,
            "allow_dir_target": allow_dir_target,
        }
        if _fn_accepts_kwarg(assert_fn, "workspace_config"):
            frag_assert_kwargs["workspace_config"] = ws_cfg_obj
        if _fn_accepts_kwarg(assert_fn, "workspace_config_path"):
            frag_assert_kwargs["workspace_config_path"] = ws_cfg_path
        try:
            return assert_fn(target, **frag_assert_kwargs)
        except ValueError as exc:
            raise FilePathError(str(exc)) from exc

    def _assert_export_target_not_protected(self, target: Path) -> None:
        resolved = target.resolve()
        db_res = self.config.db_path.expanduser().resolve()
        protected_paths: set[Path] = {
            db_res,
            Path(f"{db_res}.wal"),
            Path(f"{db_res}.tmp"),
            db_res.parent / "decisions.yaml",
            db_res.parent / "assets.yaml",
            db_res.parent / "config.yaml",
            db_res.parent / "vpp.toml",
            db_res.parent / "scoring.json",
            db_res.parent / "tn_triage.json",
        }
        protected_dirs: set[Path] = {
            db_res.parent / "assets.d",
            db_res.parent / "decisions.d",
        }
        app_paths_cls = _tools_attr("AppPaths", AppPaths)
        protected_cfg_dirs: set[Path] = {
            app_paths_cls.resolve(portable=self.config.portable).config_dir.expanduser().resolve(),
            app_paths_cls.resolve(portable=True).config_dir.expanduser().resolve(),
            self._resolve_active_app_paths().config_dir.expanduser().resolve(),
            (db_res.parent / "data" / "versions" / __version__ / "config").expanduser().resolve(),
        }
        if self.config.workspace_root is not None:
            ws_res = self.config.workspace_root.expanduser().resolve()
            for fname in ("decisions.yaml", "assets.yaml", "config.yaml", "vpp.toml", "scoring.json", "tn_triage.json"):
                protected_paths.add(ws_res / fname)
            protected_dirs.add(ws_res / "assets.d")
            protected_dirs.add(ws_res / "decisions.d")
            protected_cfg_dirs.add((ws_res / "data" / "versions" / __version__ / "config").expanduser().resolve())
        for cfg_dir in protected_cfg_dirs:
            for fname in ("config.yaml", "vpp.toml", "scoring.json", "tn_triage.json"):
                protected_paths.add(cfg_dir / fname)
        ws_p_paths, ws_p_dirs, _ = collect_workspace_config_protected_targets(
            getattr(self.config, "workspace_config", None),
            getattr(self.config, "workspace_config_path", None),
            include_output_dir=False,
            include_decisions=True,
        )
        protected_paths.update(ws_p_paths)
        protected_dirs.update(ws_p_dirs)
        if self.config.assets_path is not None:
            ap_res = self.config.assets_path.expanduser().resolve()
            protected_paths.add(ap_res)
            if (
                ap_res.is_dir()
                or ap_res.name.lower().endswith(".d")
                or (not ap_res.exists() and not ap_res.name.lower().endswith((".yaml", ".yml")))
            ):
                protected_dirs.add(ap_res)
        if self.config.decisions_path is not None:
            dp_res = self.config.decisions_path.expanduser().resolve()
            protected_paths.add(dp_res)
            if (
                dp_res.is_dir()
                or dp_res.name.lower().endswith(".d")
                or (not dp_res.exists() and not dp_res.name.lower().endswith((".yaml", ".yml")))
            ):
                protected_dirs.add(dp_res)
        cfg_p_paths, cfg_p_dirs, cfg_dec_dirs = load_cfg_yaml_protected_targets_from_dir(
            search_dirs=(db_res.parent, self.config.workspace_root, self._default_config_dir(), *protected_cfg_dirs),
            anchor_bases=(db_res.parent, self.config.workspace_root, self._default_config_dir(), *protected_cfg_dirs),
        )
        protected_paths.update(cfg_p_paths)
        protected_dirs.update(cfg_p_dirs)
        protected_dirs.update(cfg_dec_dirs)

        norm_abs = Path(os.path.normpath(os.path.abspath(str(target.expanduser()))))
        norm_protected_paths = {_norm_path_for_compare(p) for p in protected_paths}
        for cand_t in (resolved, norm_abs):
            for anc in (cand_t, *cand_t.parents):
                anc_cmp = _norm_path_for_compare(anc)
                anc_low = anc.name.lower()
                if anc_cmp in norm_protected_paths or anc_low == "vpp.toml" or anc.suffix.lower() == ".toml":
                    raise FilePathError(f"Refusing to overwrite protected workspace file: {anc.name}")
                if anc_low in ("assets.d", "decisions.d"):
                    raise FilePathError(f"Refusing to export inside protected overlay directory: {anc.name}")
            cand_cmp = _norm_path_for_compare(cand_t)
            for pp_cmp in norm_protected_paths:
                if cand_cmp == pp_cmp or cand_cmp.is_relative_to(pp_cmp) or pp_cmp.is_relative_to(cand_cmp):
                    raise FilePathError(f"Refusing to overwrite protected workspace path: {pp_cmp.name}")
            for pdir in protected_dirs:
                pdir_cmp = _norm_path_for_compare(pdir)
                if cand_cmp == pdir_cmp or cand_cmp.is_relative_to(pdir_cmp) or pdir_cmp.is_relative_to(cand_cmp):
                    raise FilePathError(f"Refusing to export inside protected overlay directory: {pdir.name}")
        low_suffix = resolved.suffix.lower()
        if low_suffix in {".db", ".duckdb", ".wal", ".sqlite", ".sqlite3", ".yaml", ".yml", ".toml"}:
            raise FilePathError(f"Refusing to export over protected extension '{low_suffix}': {resolved.name}")

    def _handle_export_dossier(self, args: Dict[str, Any]) -> Dict[str, Any]:
        raw_out = args.get("output_path")
        raw_fmt = args.get("format")
        if not isinstance(raw_out, str) or not raw_out.strip():
            raise ValueError("'output_path' is required and must be a non-empty path string.")
        if "\x00" in raw_out:
            raise ValueError("'output_path' contains forbidden NUL byte.")
        fmt = str(raw_fmt or "").strip().lower()
        if fmt not in _ALLOWED_EXPORT_FORMATS:
            raise ValueError(
                f"Unsupported format '{raw_fmt}'. Allowed: {', '.join(sorted(_ALLOWED_EXPORT_FORMATS))}."
            )
        finding_id = args.get("finding_id")
        if finding_id is not None:
            finding_id = str(finding_id).strip() or None
        if finding_id and fmt not in ("dossier-md", "dossier-html"):
            raise ValueError("'finding_id' only applies to dossier-md and dossier-html formats.")

        # Strict PFH confinement without widening allowed_roots on untrusted client path
        export_label = f"MCP Export ({fmt})"
        anchored_out = self._anchor_mcp_path(raw_out.strip())
        norm_out = self._prevalidate_writable_target_no_mkdir(anchored_out, label=export_label)
        self._assert_export_target_not_protected(norm_out)
        _assert_not_hardlinked_regular_path(norm_out, label=export_label)

        diff_engine_cls = _tools_attr("DiffEngine", DiffEngine)
        build_handoff_fn = _tools_attr("build_remediation_handoff", build_remediation_handoff)

        from vulnparse_pin.core.handoff import (
            _atomic_restore_bytes,
            _cleanup_missing_dirs,
            _collect_missing_dirs,
            _safe_unlink_regular_file,
            _snapshot_existing_regular_bytes,
            regular_file_matches_snapshot_strict,
        )

        with self._open_db_ro() as db:
            run_id, _, runs = _resolve_run_id(db, args.get("run_id"))
            diff_report = None
            if fmt in ("dossier-md", "dossier-html", "roadmap-md", "roadmap-html") and len(runs) >= 2:
                eff_reg = self._load_effective_decisions_registry()
                try:
                    diff_report = diff_engine_cls(db, decisions_registry=eff_reg).compare(
                        target_run_id=run_id,
                        persist=False,
                        db_path_hint=self._mcp_diff_db_hint(),
                    )
                except NoBaselineRunError:
                    diff_report = None

            rendered_text: Optional[str] = None
            if fmt in ("dossier-md", "dossier-html", "roadmap-md", "roadmap-html"):
                from vulnparse_pin.reporting import renderer as _renderer

                if fmt == "dossier-md":
                    rendered_text = _renderer.render_dossier_markdown(db, run_id, finding_id=finding_id, diff_report=diff_report)
                elif fmt == "dossier-html":
                    rendered_text = _renderer.render_dossier_html(db, run_id, finding_id=finding_id, diff_report=diff_report)
                elif fmt == "roadmap-md":
                    rendered_text = _renderer.render_executive_roadmap_markdown(db, run_id, diff_report=diff_report)
                else:
                    rendered_text = _renderer.render_executive_roadmap_html(db, run_id, diff_report=diff_report)
            elif fmt in ("remediation-json", "remediation-md"):
                from vulnparse_pin.reporting.renderer import render_remediation_json, render_remediation_markdown

                rendered_text = (
                    render_remediation_json(db, run_id)
                    if fmt == "remediation-json"
                    else render_remediation_markdown(db, run_id)
                )
            elif fmt == "handoff-json":
                handoff = build_handoff_fn(db, run_id=run_id)
                rendered_text = (
                    json.dumps(handoff, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
                )

            missing_dirs = _collect_missing_dirs(norm_out.parent)
            pre_existed, pre_bytes = (
                _snapshot_existing_regular_bytes(norm_out)
                if os.path.lexists(str(norm_out))
                else (False, None)
            )
            fmode = int(self.pfh.file_mode) if self.pfh.file_mode is not None else 0o600
            try:
                target = self.pfh.ensure_writable_file(
                    norm_out,
                    label=export_label,
                    create_parents=True,
                    overwrite=True,
                )
                _check_no_symlinks_or_loops(target, label=export_label)
                self._assert_export_target_not_protected(target)
                _assert_not_hardlinked_regular_path(target, label=export_label)
                if rendered_text is not None:
                    self._atomic_write_text_pfh(target, rendered_text, label=export_label)
                elif fmt == "csv":
                    from vulnparse_pin.utils import csv_exporter as _csv_exp

                    _csv_exp.export_duckdb_csv(db, run_id, target, profile="full", pfh=self.pfh, csv_sanitization=True)
                else:
                    from vulnparse_pin.utils import reportgen as _reportgen

                    _reportgen.export_duckdb_json(db, run_id, target, presentation="namespace", pfh=self.pfh, pretty_print=True)
            except BaseException as orig_exc:
                rb_errs: List[tuple[Exception, str]] = []
                try:
                    if pre_existed and pre_bytes is not None:
                        if not regular_file_matches_snapshot_strict(norm_out, pre_bytes, label=export_label):
                            _atomic_restore_bytes(norm_out, pre_bytes, fmode=fmode, label=export_label)
                    elif (not pre_existed) and os.path.lexists(str(norm_out)):
                        _safe_unlink_regular_file(norm_out, label=export_label)
                except Exception as file_rb_exc:
                    rb_errs.append((file_rb_exc, f"file rollback failed: {file_rb_exc}"))
                if missing_dirs:
                    try:
                        _cleanup_missing_dirs(missing_dirs)
                    except Exception as dir_rb_exc:
                        rb_errs.append((dir_rb_exc, f"dir rollback failed: {dir_rb_exc}"))
                if rb_errs:
                    if len(rb_errs) == 1 and isinstance(rb_errs[0][0], FilePathError):
                        raise rb_errs[0][0] from orig_exc
                    msg = f"Export failed ({orig_exc}); rollback errors: {'; '.join(m for _, m in rb_errs)}"
                    raise (FilePathError(msg) if any(isinstance(e, FilePathError) for e, _ in rb_errs) else RuntimeError(msg)) from orig_exc
                raise

        size_bytes = target.stat().st_size if target.exists() else 0
        structured = {
            "run_id": run_id,
            "format": fmt,
            "output_path": str(target),
            "bytes_written": size_bytes,
        }
        return _tool_result(
            f"Exported {fmt} for run '{run_id}' to {target} ({size_bytes} bytes).",
            structured,
        )


__all__ = ["McpExportHandlersMixin"]
