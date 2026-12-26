# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Filesystem validation, pinning, and TOML rendering helpers for ``vpp init``."""

from __future__ import annotations

import errno
import json
import logging
import os
from pathlib import Path
import stat
import sys
from typing import Any, List, Optional

from vulnparse_pin.app.bootstrap import build_pfh
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.diagnostics import diag_overlay_symlink_rejected, diag_workspace_config_invalid
from vulnparse_pin.core.workspace_config import (
    SUPPORTED_WORKSPACE_CONFIG_VERSION,
    _check_no_symlinks_stdlib,
    _has_forbidden_control_chars,
)
from vulnparse_pin.io.pfhandler import _is_trusted_darwin_root_symlink
from vulnparse_pin.storage.db import mkdir_parents_pinned, open_dir_pinned_nofollow
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text


def _init_attr(name: str, default: Any) -> Any:
    """Resolve an attribute from init_config_cmd first so test monkeypatches intercept cleanly."""
    mod = sys.modules.get("vulnparse_pin.cli.subcommands.init_config_cmd")
    if mod is not None and hasattr(mod, name):
        return getattr(mod, name)
    return default


def _st(value: Any, *, max_chars: int = 256) -> str:
    return sanitize_terminal_text("" if value is None else str(value), max_chars=max_chars, multiline=False)


def _toml_str(value: str) -> str:
    """Serialize a clean validated UTF-8 string as a TOML basic string literal."""
    return json.dumps(value, ensure_ascii=False)


def _print_debug_path_policy(args: Any) -> int:
    paths = AppPaths.resolve(
        portable=getattr(args, "portable", None),
        cache_dir_override=getattr(args, "intel_cache_dir", None),
    )
    silent_logger = logging.getLogger("vulnparse_pin.init_config")
    if not silent_logger.handlers:
        silent_logger.addHandler(logging.NullHandler())
    silent_logger.propagate = False
    pfh = build_pfh(paths, silent_logger, args)
    print(f"\n[Path Policy]\n{sanitize_terminal_text(pfh.describe_policy(), multiline=True)}", file=sys.stderr)
    return 0


def _normalize_relative_posix_str(raw: str, *, field_name: str, strip_trailing_slash: bool = True) -> str:
    raw_str = "" if raw is None else str(raw)
    if "\x00" in raw_str or _has_forbidden_control_chars(raw_str):
        diag = diag_workspace_config_invalid(
            f"Invalid '{field_name}': path must not contain control, BiDi, or NUL characters.",
            "Control, BiDi, or NUL characters in workspace init paths are rejected fail-closed.",
            f"Provide a clean relative path for '--{field_name.replace('_', '-')}' inside the workspace.",
            error_code="VPP_INIT_INVALID_PATH",
            details={"field": field_name},
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    cleaned = raw_str.strip().replace("\\", "/")
    if strip_trailing_slash:
        cleaned = cleaned.rstrip("/")
    if not cleaned:
        diag = diag_workspace_config_invalid(
            f"Invalid '{field_name}': path must not be empty.",
            "Workspace init requires non-empty relative paths inside the target workspace.",
            f"Provide a relative path for '--{field_name.replace('_', '-')}' inside the workspace.",
            error_code="VPP_INIT_INVALID_PATH",
            details={"field": field_name},
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    return cleaned


def _is_overlay_layout(raw_rel: str, *, resolved_path: Path) -> bool:
    if os.path.lexists(str(resolved_path)):
        st = os.lstat(resolved_path)
        if stat.S_ISDIR(st.st_mode):
            return True
        if stat.S_ISREG(st.st_mode):
            return False
    stripped = raw_rel.strip().replace("\\", "/")
    return stripped.endswith("/") or Path(stripped.rstrip("/")).name.endswith(".d")


def _fsync_fd_best_effort(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError:
        pass


def _stdin_is_interactive_tty() -> bool:
    stream = sys.stdin
    if stream is None:
        return False
    if getattr(stream, "closed", False):
        return False
    isatty_fn = getattr(stream, "isatty", None)
    if not callable(isatty_fn):
        return False
    try:
        return bool(isatty_fn())
    except (ValueError, OSError):
        return False


def _validate_target_dir_path(
    target_dir_raw: Optional[str],
    *,
    must_exist: bool,
    created_dirs_out: Optional[List[Path]] = None,
) -> Path:
    """Validate `--dir` (or CWD) fail-closed: reject root, symlinks, non-directories, and (for --check) missing dirs."""
    if target_dir_raw is not None:
        raw_target_str = str(target_dir_raw)
        if "\x00" in raw_target_str or _has_forbidden_control_chars(raw_target_str) or not raw_target_str.strip():
            diag = diag_workspace_config_invalid(
                "Invalid '--dir': path must be non-empty without control, BiDi, or NUL characters.",
                "Workspace directory path cannot be empty or contain control, BiDi, or NUL characters.",
                "Pass a valid directory path to '--dir <DIR>'.",
                error_code="VPP_INIT_INVALID_DIR",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
        cleaned = raw_target_str.strip()
        raw_dir = Path(cleaned).expanduser()
    else:
        raw_dir = Path.cwd()

    if not raw_dir.is_absolute():
        raw_dir = Path(os.getcwd()) / raw_dir

    try:
        _check_no_symlinks_stdlib(raw_dir, label="Workspace Directory")
    except ValueError as exc:
        if "symlink" in str(exc).lower():
            diag = diag_overlay_symlink_rejected("Workspace Directory", str(raw_dir))
        else:
            diag = diag_workspace_config_invalid(
                f"Invalid workspace directory path: {_st(raw_dir)} ({_st(exc)}).",
                "Target workspace directory path contains an invalid or non-directory intermediate component.",
                "Pass a valid directory path to '--dir <DIR>'.",
                error_code="VPP_INIT_INVALID_DIR",
            )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc

    # Reject '..' after non-existent segments BEFORE lexical normalization (e.g. <existing>/ghost/..)
    raw_anchor = Path(raw_dir.anchor) if raw_dir.anchor else Path("/")
    raw_parts = raw_dir.parts[1:] if raw_dir.anchor else raw_dir.parts
    cur_raw = raw_anchor
    for seg in raw_parts:
        if seg in ("", "."):
            continue
        if seg == "..":
            try:
                st_prev = os.lstat(cur_raw)
            except FileNotFoundError as exc:
                diag = diag_workspace_config_invalid(
                    f"Invalid workspace directory path: {_st(raw_dir)} (non-existent segment before '..': {_st(cur_raw)}).",
                    "Parent traversal ('..') after a non-existent directory segment is rejected fail-closed.",
                    "Pass a clean directory path to '--dir <DIR>' without traversing non-existent '..' segments.",
                    error_code="VPP_INIT_INVALID_DIR",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
            except NotADirectoryError as exc:
                diag = diag_workspace_config_invalid(
                    f"Invalid workspace directory path: {_st(raw_dir)} (non-directory segment before '..': {_st(cur_raw)}).",
                    "Target workspace directory path contains a non-directory intermediate component.",
                    "Pass a valid directory path to '--dir <DIR>'.",
                    error_code="VPP_INIT_INVALID_DIR",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                    diag = diag_overlay_symlink_rejected("Workspace Directory", str(raw_dir))
                else:
                    diag = diag_workspace_config_invalid(
                        f"Unable to inspect workspace directory path {_st(raw_dir)}: {_st(exc)}.",
                        "Target workspace directory path could not be inspected safely.",
                        "Pass a valid directory path to '--dir <DIR>'.",
                        error_code="VPP_INIT_INVALID_DIR",
                    )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
            if stat.S_ISLNK(st_prev.st_mode):
                darwin_t = _is_trusted_darwin_root_symlink(cur_raw, st_prev)
                if darwin_t is not None:
                    cur_raw = darwin_t.parent
                    continue
                diag = diag_overlay_symlink_rejected("Workspace Directory", str(raw_dir))
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
            if not stat.S_ISDIR(st_prev.st_mode):
                diag = diag_workspace_config_invalid(
                    f"Invalid workspace directory path: {_st(raw_dir)} (non-directory segment before '..': {_st(cur_raw)}).",
                    "Target workspace directory path contains a non-directory intermediate component.",
                    "Pass a valid directory path to '--dir <DIR>'.",
                    error_code="VPP_INIT_INVALID_DIR",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
            cur_raw = cur_raw.parent
            continue
        cur_raw = cur_raw / seg
        try:
            st_seg = os.lstat(cur_raw)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            diag = diag_workspace_config_invalid(
                f"Invalid workspace directory path: {_st(raw_dir)} (non-directory intermediate component: {_st(cur_raw)}).",
                "Target workspace directory path contains a non-directory intermediate component.",
                "Pass a valid directory path to '--dir <DIR>'.",
                error_code="VPP_INIT_INVALID_DIR",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                diag = diag_overlay_symlink_rejected("Workspace Directory", str(raw_dir))
            else:
                diag = diag_workspace_config_invalid(
                    f"Unable to inspect workspace directory path {_st(raw_dir)}: {_st(exc)}.",
                    "Target workspace directory path could not be inspected safely.",
                    "Pass a valid directory path to '--dir <DIR>'.",
                    error_code="VPP_INIT_INVALID_DIR",
                )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
        if stat.S_ISLNK(st_seg.st_mode):
            darwin_t = _is_trusted_darwin_root_symlink(cur_raw, st_seg)
            if darwin_t is not None:
                cur_raw = darwin_t
                continue
            diag = diag_overlay_symlink_rejected("Workspace Directory", str(raw_dir))
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

    # Normalize trusted Darwin SSV root symlink prefix without calling Path.resolve()
    norm_dir = Path(os.path.normpath(str(raw_dir)))
    if sys.platform == "darwin":
        anchor = Path(norm_dir.anchor) if norm_dir.anchor else Path("/")
        parts = norm_dir.parts[1:] if norm_dir.anchor else norm_dir.parts
        cur = anchor
        for idx, part in enumerate(parts):
            if part in ("", "."):
                continue
            cur = cur / part
            try:
                st_c = os.lstat(cur)
            except OSError:
                break
            if stat.S_ISLNK(st_c.st_mode):
                darwin_t = _is_trusted_darwin_root_symlink(cur, st_c)
                if darwin_t is not None:
                    cur = darwin_t
                    norm_dir = cur.joinpath(*parts[idx + 1 :])
                    break
        norm_dir = Path(os.path.normpath(str(norm_dir)))

    if norm_dir == norm_dir.parent:
        diag = diag_workspace_config_invalid(
            f"Refusing filesystem root as workspace directory: {_st(norm_dir)}.",
            "'vpp init' cannot target the filesystem root directory.",
            "Run from a project directory or pass '--dir <PROJECT_DIR>'.",
            error_code="VPP_INIT_INVALID_DIR",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

    if os.path.lexists(str(norm_dir)):
        try:
            st_dir = os.lstat(norm_dir)
        except OSError as exc:
            diag = diag_workspace_config_invalid(
                f"Unable to inspect workspace directory {_st(norm_dir)}: {_st(exc)}",
                "Target workspace directory could not be inspected safely.",
                "Verify directory permissions and retry.",
                error_code="VPP_INIT_INVALID_DIR",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
        if stat.S_ISLNK(st_dir.st_mode):
            diag = diag_overlay_symlink_rejected("Workspace Directory", str(norm_dir))
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
        if not stat.S_ISDIR(st_dir.st_mode):
            diag = diag_workspace_config_invalid(
                f"Target path is not a directory: {_st(norm_dir)}.",
                "'vpp init' requires a regular directory as the workspace root.",
                "Pass a directory path to '--dir <DIR>'.",
                error_code="VPP_INIT_INVALID_DIR",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    elif must_exist:
        diag = diag_workspace_config_invalid(
            f"Workspace directory does not exist: {_st(norm_dir)}.",
            "'vpp init --check --dir <DIR>' requires an existing, non-symlink directory.",
            "Pass an existing directory to '--dir <DIR>' or run 'vpp init --dir <DIR>' first.",
            error_code="VPP_INIT_INVALID_DIR",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    else:
        try:
            _init_attr("mkdir_parents_pinned", mkdir_parents_pinned)(
                norm_dir,
                mode=0o755,
                label="Workspace Directory",
                created_out=created_dirs_out,
            )
        except (ValueError, OSError) as exc:
            diag = diag_workspace_config_invalid(
                f"Could not create workspace directory {_st(norm_dir)}: {_st(exc)}",
                "Target directory creation failed symlink or permission checks.",
                f"Ensure {_st(norm_dir.parent)} is writable and contains no symlinks.",
                error_code="VPP_INIT_IO_ERROR",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc

    if os.name == "posix":
        try:
            dir_fd = _init_attr("open_dir_pinned_nofollow", open_dir_pinned_nofollow)(norm_dir, label="Workspace Directory")
        except ValueError as exc:
            if "symlink" in str(exc).lower():
                diag = diag_overlay_symlink_rejected("Workspace Directory", str(norm_dir))
            else:
                diag = diag_workspace_config_invalid(
                    f"Refusing unsafe workspace directory {_st(norm_dir)}: {_st(exc)}",
                    "Workspace directory failed pinned O_DIRECTORY | O_NOFOLLOW verification.",
                    "Pass a regular non-symlink directory to '--dir <DIR>'.",
                    error_code="VPP_INIT_INVALID_DIR",
                )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
        except OSError as exc:
            diag = diag_workspace_config_invalid(
                f"Unable to open workspace directory {_st(norm_dir)}: {_st(exc)}",
                "Target workspace directory could not be opened safely.",
                "Verify directory permissions and retry.",
                error_code="VPP_INIT_INVALID_DIR",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
        try:
            try:
                st_pinned = os.fstat(dir_fd)
            except OSError as exc:
                diag = diag_workspace_config_invalid(
                    f"Unable to inspect pinned workspace directory {_st(norm_dir)}: {_st(exc)}",
                    "Target workspace directory could not be inspected safely.",
                    "Verify directory permissions and retry.",
                    error_code="VPP_INIT_INVALID_DIR",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
            if not stat.S_ISDIR(st_pinned.st_mode):
                diag = diag_workspace_config_invalid(
                    f"Target path is not a directory: {_st(norm_dir)}.",
                    "'vpp init' requires a regular directory as the workspace root.",
                    "Pass a directory path to '--dir <DIR>'.",
                    error_code="VPP_INIT_INVALID_DIR",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
            if bool(st_pinned.st_mode & stat.S_IWOTH):
                dir_display = _st(norm_dir)
                diag = diag_workspace_config_invalid(
                    f"Refusing world-writable workspace directory: {dir_display}.",
                    "World-writable directories (including sticky directories such as /tmp) allow other local users to plant or swap vpp.toml and starter files.",
                    f"Initialize inside a private project subdirectory or tighten permissions (e.g. chmod o-w {dir_display}).",
                    error_code="VPP_CONFIG_UNSAFE_PARENT_DIR",
                    details={"parent_dir": dir_display},
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

            # Keep dir_fd open across pre-close lstat verification to detect TOCTOU swaps
            try:
                st_lstat = os.lstat(norm_dir)
            except OSError as exc:
                diag = diag_workspace_config_invalid(
                    f"Workspace directory changed during validation: {_st(norm_dir)} ({_st(exc)}).",
                    "Concurrent filesystem modification detected while validating workspace directory (TOCTOU protection).",
                    "Retry after filesystem modifications settle.",
                    error_code="VPP_INIT_TOCTOU",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc

            if (
                stat.S_ISLNK(st_lstat.st_mode)
                or not stat.S_ISDIR(st_lstat.st_mode)
                or bool(st_lstat.st_mode & stat.S_IWOTH)
                or (st_lstat.st_dev, st_lstat.st_ino) != (st_pinned.st_dev, st_pinned.st_ino)
            ):
                diag = diag_workspace_config_invalid(
                    f"Workspace directory changed or became unsafe during validation: {_st(norm_dir)}.",
                    "Concurrent directory swap, symlink replacement, or permission change detected (TOCTOU protection).",
                    "Retry after filesystem modifications settle.",
                    error_code="VPP_INIT_TOCTOU",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

            try:
                _check_no_symlinks_stdlib(norm_dir, label="Workspace Directory")
            except ValueError as exc:
                diag = diag_workspace_config_invalid(
                    f"Workspace directory ancestor changed during validation: {_st(norm_dir)} ({_st(exc)}).",
                    "Concurrent ancestor symlink swap detected while validating workspace directory (TOCTOU protection).",
                    "Retry after filesystem modifications settle.",
                    error_code="VPP_INIT_TOCTOU",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
        finally:
            os.close(dir_fd)

    return norm_dir


def _assert_stat_regular_single_link(st: os.stat_result, target_path: Path, *, label: str) -> None:
    if stat.S_ISLNK(st.st_mode):
        diag = diag_overlay_symlink_rejected(label, str(target_path))
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    if not stat.S_ISREG(st.st_mode):
        diag = diag_workspace_config_invalid(
            f"Refusing non-regular target for {label}: {_st(target_path)}.",
            "Directories, FIFOs, sockets, and special device files cannot be treated as config files.",
            f"Remove or move {_st(target_path)} before running 'vpp init'.",
            error_code="VPP_INIT_NOT_REGULAR",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    if os.name == "posix" and int(getattr(st, "st_nlink", 1)) != 1:
        diag = diag_workspace_config_invalid(
            f"Refusing hardlinked target for {label} (st_nlink={st.st_nlink}): {_st(target_path)}.",
            "Hardlinked files can mirror writes to unintended paths outside the workspace.",
            f"Replace {_st(target_path)} with a standalone regular file before running 'vpp init'.",
            error_code="VPP_INIT_HARDLINK_REJECTED",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)


def _assert_regular_non_symlink_if_exists(path: Path, *, label: str) -> bool:
    """Return True if path exists as a non-hardlinked regular file; fail closed on symlinks/hardlinks/non-regular."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            diag = diag_overlay_symlink_rejected(label, str(path))
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
        diag = diag_workspace_config_invalid(
            f"Unable to inspect {label}: {_st(path)} ({_st(exc)}).",
            "Target path could not be inspected safely.",
            f"Verify permissions on {_st(path)} and retry.",
            error_code="VPP_INIT_IO_ERROR",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc

    _assert_stat_regular_single_link(st, path, label=label)
    return True


def _render_vpp_toml(
    *,
    db_rel: str,
    assets_rel: str,
    decisions_rel: str,
    profile: str,
    ml_mode: str,
    offline: bool,
    output_dir_rel: str,
    default_export_format: str,
    gui_port: int,
    intel_cache_dir_rel: Optional[str] = None,
) -> str:
    lines = [
        "# VulnParse-Pin Workspace Configuration (vpp.toml)",
        "# Precedence: Explicit CLI Flag > vpp.toml > Built-in Default",
        "# Bypass on any command with: --no-config",
        "# Security: Privileged flags (--allow-write, --mcp-scopes, --host, --auth-token-env,",
        "# --allow-large, etc.) are intentionally CLI-only and refused in vpp.toml.",
        "",
        f"version = {SUPPORTED_WORKSPACE_CONFIG_VERSION}",
        f"db = {_toml_str(db_rel)}",
        f"assets = {_toml_str(assets_rel)}",
        f"decisions = {_toml_str(decisions_rel)}",
        f"profile = {_toml_str(profile)}",
        f"ml_mode = {_toml_str(ml_mode)}",
        f"offline = {'true' if offline else 'false'}",
        f"output_dir = {_toml_str(output_dir_rel)}",
        f"default_export_format = {_toml_str(default_export_format)}",
        f"gui_port = {int(gui_port)}",
    ]
    if intel_cache_dir_rel:
        lines.append(f"intel_cache_dir = {_toml_str(intel_cache_dir_rel)}")
    else:
        lines.append('# intel_cache_dir = ".vpp-cache"')
    lines.append("# vex = []")
    return "\n".join(lines) + "\n"
