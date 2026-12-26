# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Workspace bootstrap (`vpp init`) and configuration inspection (`vpp config show`) subcommands."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
from typing import Any, Dict, List, Optional, Tuple

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    discover_yaml_overlay_files,
)
from vulnparse_pin.core.diagnostics import (
    diag_non_tty_interactive_blocked,
    diag_overlay_symlink_rejected,
    diag_workspace_config_invalid,
)
from vulnparse_pin.core.workspace_config import (
    ALLOWED_EXPORT_FORMATS,
    ALLOWED_ML_MODES,
    ALLOWED_PROFILES,
    MAX_WORKSPACE_CONFIG_BYTES,
    WORKSPACE_CONFIG_FILENAME,
    _find_first_path_collision,
    _has_forbidden_control_chars,
    _path_collision_relation,
    _validate_contained_workspace_path,
    load_workspace_config,
)
from vulnparse_pin.storage.db import (
    _dir_fd_supported,
    _replace_supports_dir_fd,
    _validate_duckdb_paths,
    mkdir_parents_pinned,
    open_dir_pinned_nofollow,
)
from vulnparse_pin.cli.subcommands.init_fs_tx import (
    _MAX_YAML_ROLLBACK_SNAPSHOT_BYTES,
    _atomic_write_workspace_file,
    _rollback_init_mutations,
    _snapshot_regular_file_for_rollback,
)
from vulnparse_pin.cli.subcommands.init_fs_validate import (
    _assert_regular_non_symlink_if_exists,
    _assert_stat_regular_single_link,
    _fsync_fd_best_effort,
    _is_overlay_layout,
    _normalize_relative_posix_str,
    _print_debug_path_policy,
    _render_vpp_toml,
    _st,
    _stdin_is_interactive_tty,
    _toml_str,
    _validate_target_dir_path,
)
from vulnparse_pin.cli.subcommands.init_prompts import (
    INIT_PERSONAS,
    _NEXT_COMMANDS,
    _STARTER_ASSETS_YAML,
    _STARTER_DECISIONS_YAML,
    _parse_interactive_layout_choice,
    _parse_interactive_profile_and_offline,
    _run_init_check,
    _run_interactive_init_prompts,
    run_config_command,
)


def run_init_command(args: Any) -> int:
    if bool(getattr(args, "debug_path_policy", False)):
        return _print_debug_path_policy(args)

    if bool(getattr(args, "check", False)):
        return _run_init_check(args)

    if getattr(args, "config", None) is not None:
        diag = diag_workspace_config_invalid(
            "--config is only supported with 'vpp init --check'.",
            "'vpp init' creates vpp.toml inside the target directory (use '--dir <DIR>' to pick a directory).",
            "Run 'vpp init --dir <DIR>' to initialize another directory, or 'vpp init --check --config <PATH>' to validate.",
            error_code="VPP_INIT_INVALID_OPTION",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

    non_interactive = bool(getattr(args, "non_interactive", False))
    persona_arg = getattr(args, "persona", None)
    force = bool(getattr(args, "force", False))

    # Interactive mode check FIRST: fail closed immediately on non-TTY/None/closed stdin with zero input() calls!
    if not non_interactive and persona_arg is None:
        if not _stdin_is_interactive_tty():
            diag = diag_non_tty_interactive_blocked(
                "vpp init",
                ["--non-interactive", "--persona <sysadmin|msp|devsecops|fceb>"],
                "vpp init --non-interactive --persona sysadmin",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
        chosen = _run_interactive_init_prompts(args)
    else:
        raw_persona = "sysadmin" if persona_arg is None else str(persona_arg)
        if "\x00" in raw_persona or _has_forbidden_control_chars(raw_persona):
            diag = diag_workspace_config_invalid(
                f"Invalid persona '{_st(raw_persona)}'.",
                "Control, BiDi, or NUL characters are forbidden in persona selection.",
                "Pass one of: --persona sysadmin, --persona msp, --persona devsecops, or --persona fceb.",
                error_code="VPP_INIT_INVALID_PERSONA",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
        persona = raw_persona.strip().lower()
        if persona not in INIT_PERSONAS:
            diag = diag_workspace_config_invalid(
                f"Unknown persona '{_st(persona)}'.",
                f"Supported personas are: {', '.join(sorted(INIT_PERSONAS))}.",
                "Pass one of: --persona sysadmin, --persona msp, --persona devsecops, or --persona fceb.",
                error_code="VPP_INIT_INVALID_PERSONA",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
        preset = INIT_PERSONAS[persona]
        chosen = {
            "persona": persona,
            "db": str(getattr(args, "db", None) or ".vpp.db"),
            "assets": str(getattr(args, "assets", None) or preset["assets"]),
            "decisions": str(getattr(args, "decisions", None) or preset["decisions"]),
            "profile": str(getattr(args, "profile", None) or preset["profile"]),
            "ml_mode": str(getattr(args, "ml_mode", None) or preset["ml_mode"]),
            "offline": bool(getattr(args, "offline", False) or preset["offline"]),
            "output_dir": str(getattr(args, "output_dir", None) or preset["output_dir"]),
            "default_export_format": str(
                getattr(args, "default_export_format", None) or preset["default_export_format"]
            ),
            "gui_port": int(
                getattr(args, "gui_port")
                if getattr(args, "gui_port", None) is not None
                else preset["gui_port"]
            ),
            "intel_cache_dir": getattr(args, "intel_cache_dir", None),
        }

    # Validate scalar fields before creating/mutating any target directory or file
    if (
        not isinstance(chosen["profile"], str)
        or "\x00" in chosen["profile"]
        or _has_forbidden_control_chars(chosen["profile"])
        or chosen["profile"] not in ALLOWED_PROFILES
    ):
        diag = diag_workspace_config_invalid(
            f"Invalid profile '{_st(chosen['profile'])}'.",
            f"Allowed profiles: {', '.join(sorted(ALLOWED_PROFILES))}.",
            "Pass --profile default or --profile bod-26-04.",
            error_code="VPP_INIT_INVALID_VALUE",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    if (
        not isinstance(chosen["ml_mode"], str)
        or "\x00" in chosen["ml_mode"]
        or _has_forbidden_control_chars(chosen["ml_mode"])
        or chosen["ml_mode"] not in ALLOWED_ML_MODES
    ):
        diag = diag_workspace_config_invalid(
            f"Invalid ml_mode '{_st(chosen['ml_mode'])}'.",
            f"Allowed ML modes: {', '.join(sorted(ALLOWED_ML_MODES))}.",
            "Pass --ml-mode off, --ml-mode shadow, or --ml-mode active.",
            error_code="VPP_INIT_INVALID_VALUE",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    if (
        not isinstance(chosen["default_export_format"], str)
        or "\x00" in chosen["default_export_format"]
        or _has_forbidden_control_chars(chosen["default_export_format"])
        or chosen["default_export_format"] not in ALLOWED_EXPORT_FORMATS
    ):
        diag = diag_workspace_config_invalid(
            f"Invalid default_export_format '{_st(chosen['default_export_format'])}'.",
            f"Allowed export formats: {', '.join(sorted(ALLOWED_EXPORT_FORMATS))}.",
            "Pass a supported format to --default-export-format (e.g. dossier-html).",
            error_code="VPP_INIT_INVALID_VALUE",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    gui_port = chosen["gui_port"]
    if isinstance(gui_port, bool) or not isinstance(gui_port, int) or not (0 <= gui_port <= 65535):
        diag = diag_workspace_config_invalid(
            f"Invalid gui_port '{_st(gui_port)}'.",
            "gui_port must be an integer TCP port between 0 and 65535.",
            "Pass an integer port 0..65535 to --gui-port (default: 8787).",
            error_code="VPP_INIT_INVALID_VALUE",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

    created_dirs: List[Path] = []
    created_files: List[Path] = []
    overwritten_backups: List[Tuple[Path, bytes, int]] = []
    workspace_root: Optional[Path] = None

    try:
        # Validate target workspace directory fail-closed before writing files
        target_dir_raw = getattr(args, "target_dir", None)
        workspace_root = _validate_target_dir_path(
            target_dir_raw,
            must_exist=False,
            created_dirs_out=created_dirs,
        )
        config_path = workspace_root / WORKSPACE_CONFIG_FILENAME
        config_display = _st(config_path)

        # Normalize & strictly validate all relative workspace paths BEFORE writing anything
        db_raw = _normalize_relative_posix_str(chosen["db"], field_name="db")
        assets_raw_unstripped = "" if chosen["assets"] is None else str(chosen["assets"])
        decisions_raw_unstripped = "" if chosen["decisions"] is None else str(chosen["decisions"])
        assets_input = _normalize_relative_posix_str(assets_raw_unstripped, field_name="assets")
        decisions_input = _normalize_relative_posix_str(decisions_raw_unstripped, field_name="decisions")
        assets_raw = assets_raw_unstripped.strip()
        decisions_raw = decisions_raw_unstripped.strip()
        output_dir_input = _normalize_relative_posix_str(chosen["output_dir"], field_name="output_dir")
        intel_cache_input: Optional[str] = None
        if chosen["intel_cache_dir"] is not None:
            intel_cache_input = _normalize_relative_posix_str(
                str(chosen["intel_cache_dir"]), field_name="intel_cache_dir"
            )

        db_target = _validate_contained_workspace_path(
            db_raw,
            field_name="db",
            workspace_root=workspace_root,
            config_display=config_display,
            target_kind="file",
        )
        assets_target = _validate_contained_workspace_path(
            assets_input,
            field_name="assets",
            workspace_root=workspace_root,
            config_display=config_display,
            target_kind="file_or_dir",
        )
        decisions_target = _validate_contained_workspace_path(
            decisions_input,
            field_name="decisions",
            workspace_root=workspace_root,
            config_display=config_display,
            target_kind="file_or_dir",
        )
        output_dir_target = _validate_contained_workspace_path(
            output_dir_input,
            field_name="output_dir",
            workspace_root=workspace_root,
            config_display=config_display,
            target_kind="dir",
        )
        intel_cache_target: Optional[Path] = None
        if intel_cache_input is not None:
            intel_cache_target = _validate_contained_workspace_path(
                intel_cache_input,
                field_name="intel_cache_dir",
                workspace_root=workspace_root,
                config_display=config_display,
                target_kind="dir",
            )

        # Canonical normalized relative paths written into vpp.toml
        db_rel = db_target.relative_to(workspace_root).as_posix()
        assets_rel = assets_target.relative_to(workspace_root).as_posix()
        decisions_rel = decisions_target.relative_to(workspace_root).as_posix()
        output_dir_rel = output_dir_target.relative_to(workspace_root).as_posix()
        intel_cache_rel: Optional[str] = (
            intel_cache_target.relative_to(workspace_root).as_posix()
            if intel_cache_target is not None
            else None
        )

        # Reject exact & nested containment collisions across vpp.toml, db (+ .wal/.tmp), assets, decisions, output_dir, intel_cache_dir
        init_targets: List[Tuple[str, Path]] = [
            (WORKSPACE_CONFIG_FILENAME, config_path),
            ("db", db_target),
            ("db.wal", Path(f"{db_target}.wal")),
            ("db.tmp", Path(f"{db_target}.tmp")),
            ("assets", assets_target),
            ("decisions", decisions_target),
            ("output_dir", output_dir_target),
        ]
        if intel_cache_target is not None:
            init_targets.append(("intel_cache_dir", intel_cache_target))

        init_collision = _find_first_path_collision(init_targets)
        if init_collision is not None:
            first_name, second_name, relation = init_collision
            diag = diag_workspace_config_invalid(
                f"Path collision ({relation}) between '{first_name}' and '{second_name}' in workspace init.",
                "All workspace targets (vpp.toml, db, db.wal, db.tmp, assets, decisions, output_dir, intel_cache_dir) must be distinct and non-overlapping.",
                f"Choose distinct non-overlapping relative paths for '{first_name}' and '{second_name}' inside the workspace.",
                error_code="VPP_INIT_PATH_COLLISION",
                details={"field": second_name, "collides_with": first_name, "relation": relation},
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

        # Verify DuckDB target & sidecars (.wal/.tmp) against pre-planted symlinks
        try:
            _validate_duckdb_paths(db_target)
        except ValueError as exc:
            diag = diag_overlay_symlink_rejected("DuckDB Workspace", str(db_target))
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc

        # Pre-check existing vpp.toml fail-closed before creating any starter directories or files
        vpp_toml_exists = _assert_regular_non_symlink_if_exists(config_path, label="Workspace Config")
        if vpp_toml_exists and not force:
            diag = diag_workspace_config_invalid(
                f"Workspace config already exists: {config_display}.",
                "Refusing to overwrite an existing vpp.toml without explicit '--force'.",
                "Re-run with 'vpp init --force' to replace vpp.toml, or validate it with 'vpp init --check'.",
                error_code="VPP_INIT_ALREADY_EXISTS",
                details={"config_path": config_display},
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

        # Pre-check starter paths against type conflicts, collisions, or symlinks before mutating disk
        assets_is_dir = _is_overlay_layout(assets_raw, resolved_path=assets_target)
        decisions_is_dir = _is_overlay_layout(decisions_raw, resolved_path=decisions_target)
        if assets_is_dir:
            if os.path.lexists(str(assets_target)):
                if not stat.S_ISDIR(os.lstat(assets_target).st_mode):
                    diag = diag_workspace_config_invalid(
                        f"Assets directory target '{assets_rel}' already exists as a non-directory.",
                        "Cannot initialize assets.d/ overlay directory over an existing file.",
                        f"Use '--assets assets.yaml' or remove {_st(assets_target)} before re-running 'vpp init'.",
                        error_code="VPP_INIT_TYPE_CONFLICT",
                    )
                    raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
                try:
                    discover_yaml_overlay_files(assets_target, label="Assets Config")
                except (ValueError, OSError) as exc:
                    diag = (
                        diag_overlay_symlink_rejected("Assets Config", str(assets_target))
                        if "symlink" in str(exc).lower()
                        else diag_workspace_config_invalid(
                            f"Existing assets directory '{assets_rel}' contains invalid entries: {_st(exc)}",
                            "Refusing to initialize workspace over an overlay directory with unsafe entries.",
                            f"Inspect {_st(assets_target)} and fix or remove unsafe entries before retrying.",
                            error_code="VPP_INIT_INVALID_PATH",
                        )
                    )
                    raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
            assets_starter_path = assets_target / "00-starter.yaml"
            _assert_regular_non_symlink_if_exists(assets_starter_path, label="Assets Starter YAML")
        else:
            assets_starter_path = assets_target
            _assert_regular_non_symlink_if_exists(assets_starter_path, label="Assets YAML")

        if decisions_is_dir:
            if os.path.lexists(str(decisions_target)):
                if not stat.S_ISDIR(os.lstat(decisions_target).st_mode):
                    diag = diag_workspace_config_invalid(
                        f"Decisions directory target '{decisions_rel}' already exists as a non-directory.",
                        "Cannot initialize decisions.d/ overlay directory over an existing file.",
                        f"Use '--decisions decisions.yaml' or remove {_st(decisions_target)} before re-running 'vpp init'.",
                        error_code="VPP_INIT_TYPE_CONFLICT",
                    )
                    raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
                try:
                    discover_yaml_overlay_files(decisions_target, label="Decisions Config")
                except (ValueError, OSError) as exc:
                    diag = (
                        diag_overlay_symlink_rejected("Decisions Config", str(decisions_target))
                        if "symlink" in str(exc).lower()
                        else diag_workspace_config_invalid(
                            f"Existing decisions directory '{decisions_rel}' contains invalid entries: {_st(exc)}",
                            "Refusing to initialize workspace over an overlay directory with unsafe entries.",
                            f"Inspect {_st(decisions_target)} and fix or remove unsafe entries before retrying.",
                            error_code="VPP_INIT_INVALID_PATH",
                        )
                    )
                    raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
            decisions_starter_path = decisions_target / ".gitkeep"
            _assert_regular_non_symlink_if_exists(decisions_starter_path, label="Decisions Overlay Marker")
        else:
            decisions_starter_path = decisions_target
            _assert_regular_non_symlink_if_exists(decisions_starter_path, label="Decisions YAML")

        if _path_collision_relation(assets_starter_path, decisions_starter_path) is not None:
            diag = diag_workspace_config_invalid(
                "Assets starter file and decisions starter file collide on the same path.",
                "Workspace init starter files must be distinct and non-overlapping.",
                "Choose non-overlapping '--assets' and '--decisions' paths.",
                error_code="VPP_INIT_PATH_COLLISION",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

        for starter_label, own_field, starter_path in (
            ("assets starter", "assets", assets_starter_path),
            ("decisions starter", "decisions", decisions_starter_path),
        ):
            for other_field, other_path in init_targets:
                if other_field == own_field:
                    continue
                rel = _path_collision_relation(starter_path, other_path)
                if rel is not None:
                    diag = diag_workspace_config_invalid(
                        f"Path collision ({rel}) between '{starter_label}' and '{other_field}' in workspace init.",
                        "Generated starter files must not collide with or nest inside vpp.toml or other workspace targets.",
                        f"Choose distinct non-overlapping paths for '--{own_field}' and '{other_field}'.",
                        error_code="VPP_INIT_PATH_COLLISION",
                        details={"field": own_field, "collides_with": other_field, "relation": rel},
                    )
                    raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

        # Render vpp.toml and write all files safely (with full rollback tracking)
        toml_text = _render_vpp_toml(
            db_rel=db_rel,
            assets_rel=assets_rel,
            decisions_rel=decisions_rel,
            profile=chosen["profile"],
            ml_mode=chosen["ml_mode"],
            offline=bool(chosen["offline"]),
            output_dir_rel=output_dir_rel,
            default_export_format=chosen["default_export_format"],
            gui_port=gui_port,
            intel_cache_dir_rel=intel_cache_rel,
        )

        created: List[str] = []
        preserved: List[str] = []

        # Fail-closed pre-snapshot of ALL existing --force overwrite targets BEFORE mutating disk
        staged_backups: Dict[Path, Tuple[Path, bytes, int]] = {}
        if force:
            if vpp_toml_exists:
                cfg_snap = _snapshot_regular_file_for_rollback(
                    config_path,
                    max_bytes=MAX_WORKSPACE_CONFIG_BYTES,
                    fail_closed_if_unbackupable=True,
                    label="Workspace Config",
                )
                if cfg_snap is not None:
                    staged_backups[config_path] = cfg_snap
            if os.path.lexists(str(assets_starter_path)):
                assets_snap = _snapshot_regular_file_for_rollback(
                    assets_starter_path,
                    max_bytes=_MAX_YAML_ROLLBACK_SNAPSHOT_BYTES,
                    fail_closed_if_unbackupable=True,
                    label="Assets Starter YAML" if assets_is_dir else "Assets YAML",
                )
                if assets_snap is not None:
                    staged_backups[assets_starter_path] = assets_snap
            if os.path.lexists(str(decisions_starter_path)):
                dec_snap = _snapshot_regular_file_for_rollback(
                    decisions_starter_path,
                    max_bytes=_MAX_YAML_ROLLBACK_SNAPSHOT_BYTES,
                    fail_closed_if_unbackupable=True,
                    label="Decisions Overlay Marker" if decisions_is_dir else "Decisions YAML",
                )
                if dec_snap is not None:
                    staged_backups[decisions_starter_path] = dec_snap

        if vpp_toml_exists and force:
            backup = staged_backups.get(config_path) or _snapshot_regular_file_for_rollback(
                config_path,
                max_bytes=MAX_WORKSPACE_CONFIG_BYTES,
                fail_closed_if_unbackupable=True,
                label="Workspace Config",
            )
            if backup is not None:
                overwritten_backups.append(backup)

        wrote_toml = _atomic_write_workspace_file(
            config_path,
            toml_text.encode("utf-8"),
            workspace_root=workspace_root,
            label="Workspace Config",
            overwrite=force,
            file_mode=0o644,
            created_dirs_out=created_dirs,
        )
        if not wrote_toml:
            diag = diag_workspace_config_invalid(
                f"Workspace config already exists: {config_display}.",
                "Refusing to overwrite an existing vpp.toml without explicit '--force'.",
                "Re-run with 'vpp init --force' to replace vpp.toml, or validate it with 'vpp init --check'.",
                error_code="VPP_INIT_ALREADY_EXISTS",
                details={"config_path": config_display},
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
        if not vpp_toml_exists:
            created_files.append(config_path)
        created.append(str(config_path.relative_to(workspace_root)))

        # Write starter assets file/dir
        if assets_is_dir:
            try:
                mkdir_parents_pinned(
                    assets_target,
                    mode=0o755,
                    label="Assets Overlay Directory",
                    created_out=created_dirs,
                )
            except (ValueError, OSError) as exc:
                diag = diag_workspace_config_invalid(
                    f"Failed to create assets directory '{assets_rel}': {_st(exc)}",
                    "Assets overlay directory creation failed symlink or permission checks.",
                    f"Ensure {_st(assets_target.parent)} is writable and contains no symlinks.",
                    error_code="VPP_INIT_IO_ERROR",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
            has_existing_fragments = False
            if not force:
                _, existing_frags = discover_yaml_overlay_files(assets_target, label="Assets Config")
                has_existing_fragments = bool(existing_frags)
            if has_existing_fragments and not os.path.lexists(str(assets_starter_path)):
                preserved.append(str(assets_target.relative_to(workspace_root)) + "/")
            else:
                starter_existed = os.path.lexists(str(assets_starter_path))
                if starter_existed and force:
                    backup = staged_backups.get(assets_starter_path) or _snapshot_regular_file_for_rollback(
                        assets_starter_path,
                        max_bytes=_MAX_YAML_ROLLBACK_SNAPSHOT_BYTES,
                        fail_closed_if_unbackupable=True,
                        label="Assets Starter YAML",
                    )
                    if backup is not None:
                        overwritten_backups.append(backup)
                wrote_assets = _atomic_write_workspace_file(
                    assets_starter_path,
                    _STARTER_ASSETS_YAML.encode("utf-8"),
                    workspace_root=workspace_root,
                    label="Assets Starter YAML",
                    overwrite=force,
                    file_mode=0o644,
                    created_dirs_out=created_dirs,
                )
                if wrote_assets and not starter_existed:
                    created_files.append(assets_starter_path)
                rel_assets_starter = str(assets_starter_path.relative_to(workspace_root))
                (created if wrote_assets else preserved).append(rel_assets_starter)
        else:
            starter_existed = os.path.lexists(str(assets_starter_path))
            if starter_existed and force:
                backup = staged_backups.get(assets_starter_path) or _snapshot_regular_file_for_rollback(
                    assets_starter_path,
                    max_bytes=_MAX_YAML_ROLLBACK_SNAPSHOT_BYTES,
                    fail_closed_if_unbackupable=True,
                    label="Assets YAML",
                )
                if backup is not None:
                    overwritten_backups.append(backup)
            wrote_assets = _atomic_write_workspace_file(
                assets_starter_path,
                _STARTER_ASSETS_YAML.encode("utf-8"),
                workspace_root=workspace_root,
                label="Assets YAML",
                overwrite=force,
                file_mode=0o644,
                created_dirs_out=created_dirs,
            )
            if wrote_assets and not starter_existed:
                created_files.append(assets_starter_path)
            rel_assets_starter = str(assets_starter_path.relative_to(workspace_root))
            (created if wrote_assets else preserved).append(rel_assets_starter)

        # Write starter decisions file/dir
        if decisions_is_dir:
            try:
                mkdir_parents_pinned(
                    decisions_target,
                    mode=0o755,
                    label="Decisions Overlay Directory",
                    created_out=created_dirs,
                )
            except (ValueError, OSError) as exc:
                diag = diag_workspace_config_invalid(
                    f"Failed to create decisions directory '{decisions_rel}': {_st(exc)}",
                    "Decisions overlay directory creation failed symlink or permission checks.",
                    f"Ensure {_st(decisions_target.parent)} is writable and contains no symlinks.",
                    error_code="VPP_INIT_IO_ERROR",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
            dec_existed = os.path.lexists(str(decisions_starter_path))
            if dec_existed and force:
                backup = staged_backups.get(decisions_starter_path) or _snapshot_regular_file_for_rollback(
                    decisions_starter_path,
                    max_bytes=_MAX_YAML_ROLLBACK_SNAPSHOT_BYTES,
                    fail_closed_if_unbackupable=True,
                    label="Decisions Overlay Marker",
                )
                if backup is not None:
                    overwritten_backups.append(backup)
            wrote_dec = _atomic_write_workspace_file(
                decisions_starter_path,
                b"",
                workspace_root=workspace_root,
                label="Decisions Overlay Marker",
                overwrite=force,
                file_mode=0o644,
                created_dirs_out=created_dirs,
            )
            if wrote_dec and not dec_existed:
                created_files.append(decisions_starter_path)
            rel_dec_starter = str(decisions_starter_path.relative_to(workspace_root))
            (created if wrote_dec else preserved).append(rel_dec_starter)
        else:
            dec_existed = os.path.lexists(str(decisions_starter_path))
            if dec_existed and force:
                backup = staged_backups.get(decisions_starter_path) or _snapshot_regular_file_for_rollback(
                    decisions_starter_path,
                    max_bytes=_MAX_YAML_ROLLBACK_SNAPSHOT_BYTES,
                    fail_closed_if_unbackupable=True,
                    label="Decisions YAML",
                )
                if backup is not None:
                    overwritten_backups.append(backup)
            wrote_dec = _atomic_write_workspace_file(
                decisions_starter_path,
                _STARTER_DECISIONS_YAML.encode("utf-8"),
                workspace_root=workspace_root,
                label="Decisions YAML",
                overwrite=force,
                file_mode=0o644,
                created_dirs_out=created_dirs,
            )
            if wrote_dec and not dec_existed:
                created_files.append(decisions_starter_path)
            rel_dec_starter = str(decisions_starter_path.relative_to(workspace_root))
            (created if wrote_dec else preserved).append(rel_dec_starter)

        # Self-verify generated vpp.toml and starter YAML against live loaders/schemas immediately
        validated_cfg = load_workspace_config(config_path)
        try:
            AssetContextMatcher.from_file_with_sha256(assets_target)
            DecisionsRegistry.from_file_with_sha256(decisions_target)
        except (ValueError, OSError) as exc:
            diag = diag_workspace_config_invalid(
                f"Generated starter YAML failed schema validation: {_st(exc)}",
                "Starter files produced by 'vpp init' must strictly pass assets/decisions schema validation.",
                "Inspect existing YAML files in the workspace or re-run 'vpp init --force'.",
                error_code="VPP_INIT_VALIDATION_FAILED",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
    except BaseException:
        _rollback_init_mutations(
            created_files=created_files,
            created_dirs=created_dirs,
            overwritten_backups=overwritten_backups,
            workspace_root=workspace_root,
        )
        raise

    if bool(getattr(args, "json_output", False)):
        payload = {
            "ok": True,
            "action": "init",
            "persona": chosen["persona"],
            "workspace_root": str(workspace_root),
            "config_path": str(config_path),
            "created": created,
            "preserved": preserved,
            "config": validated_cfg.to_summary_dict(),
            "next_commands": list(_NEXT_COMMANDS),
        }
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True))
        return 0

    print(
        f"[OK] Initialized VulnParse-Pin workspace in {_st(workspace_root)} "
        f"(persona: {_st(chosen['persona'])})"
    )
    for item in created:
        print(f"  Created  : {_st(item)}")
    for item in preserved:
        print(f"  Preserved: {_st(item)}")
    print("Next steps:")
    print(f"  1. {_NEXT_COMMANDS[0]}")
    print(f"  2. {_NEXT_COMMANDS[1]}")
    return 0

__all__ = [
    "INIT_PERSONAS",
    "run_config_command",
    "run_init_command",
]
