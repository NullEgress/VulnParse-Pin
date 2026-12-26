# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Atomic write, rollback snapshot, and transaction helpers for ``vpp init``."""

from __future__ import annotations

import os
from pathlib import Path
import secrets
import stat
import threading
from typing import List, Optional, Tuple

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.assets_context import _MAX_YAML_CONFIG_BYTES
from vulnparse_pin.core.diagnostics import diag_overlay_symlink_rejected, diag_workspace_config_invalid
from vulnparse_pin.core.workspace_config import MAX_WORKSPACE_CONFIG_BYTES, _check_no_symlinks_stdlib
from vulnparse_pin.io.pfhandler import _UMASK_LOCK
from vulnparse_pin.storage.db import (
    _check_no_symlinks_or_loops,
    _dir_fd_supported,
    _replace_supports_dir_fd,
    mkdir_parents_pinned,
    open_dir_pinned_nofollow,
)
from vulnparse_pin.cli.subcommands.init_fs_validate import (
    _assert_regular_non_symlink_if_exists,
    _assert_stat_regular_single_link,
    _fsync_fd_best_effort,
    _init_attr,
    _st,
)


_MAX_YAML_ROLLBACK_SNAPSHOT_BYTES: int = _MAX_YAML_CONFIG_BYTES


def _snapshot_regular_file_for_rollback(
    path: Path,
    *,
    max_bytes: int = MAX_WORKSPACE_CONFIG_BYTES,
    fail_closed_if_unbackupable: bool = False,
    label: str = "Workspace Rollback target",
) -> Optional[Tuple[Path, bytes, int]]:
    """
    Snapshot an existing regular non-hardlinked file (<= max_bytes) before --force overwrite
    so rollback can restore it byte-for-byte.

    Returns ``None`` when ``path`` does not exist. When ``fail_closed_if_unbackupable=True``
    and an existing file cannot be safely snapshotted (exceeds cap, hardlink, non-regular,
    symlink ancestor, TOCTOU swap, or unreadable), raises ``VppError(exit_code=2)`` BEFORE
    any overwrite proceeds.
    """
    def _reject_or_none(summary: str, why: str, error_code: str) -> None:
        if fail_closed_if_unbackupable:
            diag = diag_workspace_config_invalid(
                summary,
                why,
                f"Back up or inspect {_st(path)} manually before re-running 'vpp init --force'.",
                error_code=error_code,
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

    if path.name in ("", ".", ".."):
        _reject_or_none(
            f"Refusing to overwrite invalid {label} path: {_st(path)}.",
            "Target path has an invalid filename and cannot be snapshotted for rollback.",
            "VPP_INIT_BACKUP_FAILED",
        )
        return None
    if os.name == "posix":
        parent_fd = -1
        try:
            parent_fd = _init_attr("open_dir_pinned_nofollow", open_dir_pinned_nofollow)(
                path.parent,
                label="Workspace Rollback snapshot parent",
            )
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            _reject_or_none(
                f"Refusing --force overwrite of {label} '{_st(path)}': unsafe or unreadable parent directory ({_st(exc)}).",
                "Cannot create a verified rollback snapshot through an unsafe or unreadable parent directory.",
                "VPP_INIT_BACKUP_FAILED",
            )
            return None
        fd = -1
        try:
            use_open_dir_fd = _init_attr("_dir_fd_supported", _dir_fd_supported)(os.open)
            use_lstat_dir_fd = _init_attr("_dir_fd_supported", _dir_fd_supported)(os.lstat)
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            try:
                if use_open_dir_fd:
                    fd = os.open(path.name, flags, dir_fd=parent_fd)
                else:
                    fd = os.open(str(path), flags)
            except FileNotFoundError:
                return None
            except OSError as exc:
                _reject_or_none(
                    f"Refusing --force overwrite of {label} '{_st(path)}': cannot open existing file for rollback snapshot ({_st(exc)}).",
                    "Pre-existing targets must be readable standalone regular files before --force overwrites them.",
                    "VPP_INIT_BACKUP_FAILED",
                )
                return None
            st_fd = os.fstat(fd)
            if not stat.S_ISREG(st_fd.st_mode):
                _reject_or_none(
                    f"Refusing --force overwrite of non-regular {label}: {_st(path)}.",
                    "Only regular files can be safely snapshotted for rollback before --force overwrite.",
                    "VPP_INIT_NOT_REGULAR",
                )
                return None
            if int(getattr(st_fd, "st_nlink", 1)) != 1:
                _reject_or_none(
                    f"Refusing --force overwrite of hardlinked {label} (st_nlink={st_fd.st_nlink}): {_st(path)}.",
                    "Hardlinked targets cannot be safely snapshotted and overwritten.",
                    "VPP_INIT_HARDLINK_REJECTED",
                )
                return None
            if st_fd.st_size > max_bytes:
                _reject_or_none(
                    f"Refusing --force overwrite of {label} '{_st(path)}': file size ({st_fd.st_size:,} bytes) exceeds rollback snapshot cap ({max_bytes:,} bytes).",
                    "Refusing to overwrite an existing file whose contents cannot be snapshotted in memory for atomic rollback.",
                    "VPP_INIT_BACKUP_TOO_LARGE",
                )
                return None
            data = bytearray()
            cap_plus_one = max_bytes + 1
            while len(data) < cap_plus_one:
                chunk = os.read(fd, min(65536, cap_plus_one - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            if len(data) > max_bytes:
                _reject_or_none(
                    f"Refusing --force overwrite of {label} '{_st(path)}': file exceeds rollback snapshot cap ({max_bytes:,} bytes).",
                    "Refusing to overwrite an existing file whose contents cannot be snapshotted in memory for atomic rollback.",
                    "VPP_INIT_BACKUP_TOO_LARGE",
                )
                return None
            st_lstat = (
                os.lstat(path.name, dir_fd=parent_fd)
                if use_lstat_dir_fd
                else os.lstat(path)
            )
            if (
                stat.S_ISLNK(st_lstat.st_mode)
                or not stat.S_ISREG(st_lstat.st_mode)
                or int(getattr(st_lstat, "st_nlink", 1)) != 1
                or (st_lstat.st_dev, st_lstat.st_ino) != (st_fd.st_dev, st_fd.st_ino)
            ):
                _reject_or_none(
                    f"Refusing --force overwrite of {label} '{_st(path)}': concurrent modification detected during rollback snapshot.",
                    "Concurrent symlink replacement or inode swap detected while snapshotting target file.",
                    "VPP_INIT_TOCTOU",
                )
                return None
            return (path, bytes(data), stat.S_IMODE(st_fd.st_mode) or 0o644)
        except VppError:
            raise
        except OSError as exc:
            _reject_or_none(
                f"Refusing --force overwrite of {label} '{_st(path)}': rollback snapshot failed ({_st(exc)}).",
                "Unable to capture a verified rollback snapshot before overwriting existing file.",
                "VPP_INIT_BACKUP_FAILED",
            )
            return None
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.close(parent_fd)
            except OSError:
                pass
    try:
        _check_no_symlinks_stdlib(path, label="Workspace Rollback snapshot")
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        _reject_or_none(
            f"Refusing --force overwrite of {label} '{_st(path)}': rollback snapshot inspection failed ({_st(exc)}).",
            "Unable to inspect existing target safely before --force overwrite.",
            "VPP_INIT_BACKUP_FAILED",
        )
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        _reject_or_none(
            f"Refusing --force overwrite of non-regular {label}: {_st(path)}.",
            "Only regular files can be safely snapshotted for rollback before --force overwrite.",
            "VPP_INIT_NOT_REGULAR",
        )
        return None
    if st.st_size > max_bytes:
        _reject_or_none(
            f"Refusing --force overwrite of {label} '{_st(path)}': file size ({st.st_size:,} bytes) exceeds rollback snapshot cap ({max_bytes:,} bytes).",
            "Refusing to overwrite an existing file whose contents cannot be snapshotted in memory for atomic rollback.",
            "VPP_INIT_BACKUP_TOO_LARGE",
        )
        return None
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            _reject_or_none(
                f"Refusing --force overwrite of {label} '{_st(path)}': file exceeds rollback snapshot cap ({max_bytes:,} bytes).",
                "Refusing to overwrite an existing file whose contents cannot be snapshotted in memory for atomic rollback.",
                "VPP_INIT_BACKUP_TOO_LARGE",
            )
            return None
        return (path, raw, 0o644)
    except VppError:
        raise
    except OSError as exc:
        _reject_or_none(
            f"Refusing --force overwrite of {label} '{_st(path)}': rollback snapshot read failed ({_st(exc)}).",
            "Unable to read existing file for rollback snapshot before --force overwrite.",
            "VPP_INIT_BACKUP_FAILED",
        )
        return None


def _rollback_init_mutations(
    *,
    created_files: List[Path],
    created_dirs: List[Path],
    overwritten_backups: List[Tuple[Path, bytes, int]],
    workspace_root: Optional[Path],
) -> None:
    """Best-effort rollback of newly created files/dirs and overwritten files on init failure."""
    use_lstat_dir_fd = _init_attr("_dir_fd_supported", _dir_fd_supported)(os.lstat)
    use_unlink_dir_fd = _init_attr("_dir_fd_supported", _dir_fd_supported)(os.unlink)
    use_rmdir_dir_fd = _init_attr("_dir_fd_supported", _dir_fd_supported)(os.rmdir)

    for fpath in reversed(created_files):
        if fpath.name in ("", ".", ".."):
            continue
        if os.name == "posix":
            parent_fd = -1
            try:
                parent_fd = _init_attr("open_dir_pinned_nofollow", open_dir_pinned_nofollow)(fpath.parent, label="Workspace Rollback parent")
                st = (
                    os.lstat(fpath.name, dir_fd=parent_fd)
                    if use_lstat_dir_fd
                    else os.lstat(fpath)
                )
                if (
                    not stat.S_ISLNK(st.st_mode)
                    and stat.S_ISREG(st.st_mode)
                    and int(getattr(st, "st_nlink", 1)) == 1
                ):
                    if use_unlink_dir_fd:
                        os.unlink(fpath.name, dir_fd=parent_fd)
                    else:
                        os.unlink(fpath)
            except (OSError, ValueError):
                pass
            finally:
                if parent_fd >= 0:
                    try:
                        os.close(parent_fd)
                    except OSError:
                        pass
        else:
            try:
                st = os.lstat(fpath)
                if (
                    not stat.S_ISLNK(st.st_mode)
                    and stat.S_ISREG(st.st_mode)
                    and int(getattr(st, "st_nlink", 1)) == 1
                ):
                    os.unlink(fpath)
            except OSError:
                pass
    if workspace_root is not None:
        for fpath, old_bytes, old_mode in reversed(overwritten_backups):
            try:
                _init_attr("_atomic_write_workspace_file", _atomic_write_workspace_file)(
                    fpath,
                    old_bytes,
                    workspace_root=workspace_root,
                    label="Workspace Rollback",
                    overwrite=True,
                    file_mode=old_mode,
                )
            except (OSError, ValueError, VppError):
                pass
    seen_dirs: set[Path] = set()
    for dpath in reversed(created_dirs):
        if dpath in seen_dirs:
            continue
        seen_dirs.add(dpath)
        if dpath == dpath.parent or dpath.name in ("", ".", ".."):
            continue
        if os.name == "posix":
            parent_fd = -1
            try:
                parent_fd = _init_attr("open_dir_pinned_nofollow", open_dir_pinned_nofollow)(dpath.parent, label="Workspace Rollback parent")
                st = (
                    os.lstat(dpath.name, dir_fd=parent_fd)
                    if use_lstat_dir_fd
                    else os.lstat(dpath)
                )
                if not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode):
                    if use_rmdir_dir_fd:
                        os.rmdir(dpath.name, dir_fd=parent_fd)
                    else:
                        os.rmdir(dpath)
            except (OSError, ValueError):
                pass
            finally:
                if parent_fd >= 0:
                    try:
                        os.close(parent_fd)
                    except OSError:
                        pass
        else:
            try:
                st = os.lstat(dpath)
                if not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode):
                    os.rmdir(dpath)
            except OSError:
                pass


def _atomic_write_workspace_file(
    target_path: Path,
    payload: bytes,
    *,
    workspace_root: Path,
    label: str,
    overwrite: bool,
    file_mode: int = 0o644,
    dir_mode: int = 0o755,
    created_dirs_out: Optional[List[Path]] = None,
) -> bool:
    """
    Atomically write a workspace file with `O_NOFOLLOW | O_CREAT | O_EXCL` and pinned `dir_fd`,
    returning True if written or False if preserved (existing file when overwrite=False).
    """
    try:
        _check_no_symlinks_or_loops(target_path, label=label)
    except ValueError as exc:
        diag = diag_overlay_symlink_rejected(label, str(target_path))
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc

    norm_workspace_root = Path(os.path.normpath(str(workspace_root)))
    norm_parent_check = Path(os.path.normpath(str(target_path.parent)))
    norm_target_check = Path(os.path.normpath(str(target_path)))
    if (
        not norm_parent_check.is_relative_to(norm_workspace_root)
        or not norm_target_check.is_relative_to(norm_workspace_root)
        or norm_target_check == norm_workspace_root
        or target_path.name in ("", ".", "..")
    ):
        diag = diag_workspace_config_invalid(
            f"Refusing write outside workspace root for {label}: {_st(target_path)}.",
            "All files generated by 'vpp init' must remain strictly contained inside the workspace directory.",
            "Use relative paths contained inside the workspace directory.",
            error_code="VPP_INIT_PATH_ESCAPE",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

    if not os.path.lexists(str(target_path.parent)):
        try:
            _init_attr("mkdir_parents_pinned", mkdir_parents_pinned)(
                target_path.parent,
                mode=dir_mode,
                label=f"{label} parent",
                created_out=created_dirs_out,
            )
        except (ValueError, OSError) as exc:
            diag = diag_workspace_config_invalid(
                f"Failed to create parent directory for {label}: {_st(exc)}",
                "Parent directory creation failed symlink or permission checks.",
                f"Ensure {_st(target_path.parent)} is a writable non-symlink directory.",
                error_code="VPP_INIT_IO_ERROR",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc

    existed = _assert_regular_non_symlink_if_exists(target_path, label=label)
    if existed and not overwrite:
        return False

    if os.name == "posix":
        try:
            parent_fd = _init_attr("open_dir_pinned_nofollow", open_dir_pinned_nofollow)(target_path.parent, label=f"{label} parent")
        except (ValueError, OSError) as exc:
            diag = diag_workspace_config_invalid(
                f"Refusing unsafe parent directory for {label}: {_st(exc)}",
                "Parent directory failed pinned O_DIRECTORY | O_NOFOLLOW verification.",
                f"Verify {_st(target_path.parent)} contains no symlinks and retry.",
                error_code="VPP_INIT_IO_ERROR",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc

        use_dir_fd = _init_attr("_dir_fd_supported", _dir_fd_supported)(os.open)
        use_lstat_dir_fd = _init_attr("_dir_fd_supported", _dir_fd_supported)(os.lstat)
        use_replace_dir_fd = _init_attr("_replace_supports_dir_fd", _replace_supports_dir_fd)(os.replace)
        open_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        tmp_name: Optional[str] = None
        fd = -1
        try:
            st_parent = os.fstat(parent_fd)
            if not overwrite:
                # Direct O_CREAT | O_EXCL | O_NOFOLLOW eliminates any TOCTOU clobber window
                already_existed = False
                with _UMASK_LOCK:
                    prev_umask = os.umask(0o022)
                    try:
                        try:
                            if use_dir_fd:
                                fd = os.open(target_path.name, open_flags, file_mode, dir_fd=parent_fd)
                            else:
                                fd = os.open(str(target_path), open_flags, file_mode)
                        except FileExistsError:
                            already_existed = True
                    finally:
                        os.umask(prev_umask)
                if already_existed:
                    try:
                        st_exist = (
                            os.lstat(target_path.name, dir_fd=parent_fd)
                            if use_dir_fd and use_lstat_dir_fd
                            else os.lstat(target_path)
                        )
                    except OSError as exc:
                        diag = diag_workspace_config_invalid(
                            f"Unable to verify existing {label}: {_st(target_path)} ({_st(exc)}).",
                            "Target path appeared concurrently and could not be inspected safely.",
                            f"Inspect {_st(target_path)} and retry 'vpp init'.",
                            error_code="VPP_INIT_IO_ERROR",
                        )
                        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
                    _assert_stat_regular_single_link(st_exist, target_path, label=label)
                    return False

                try:
                    st_fd = os.fstat(fd)
                    if not stat.S_ISREG(st_fd.st_mode):
                        raise ValueError(f"Refusing non-regular file descriptor for {label}: {target_path}")
                    view = memoryview(payload)
                    written = 0
                    while written < len(view):
                        n = os.write(fd, view[written:])
                        if n <= 0:
                            raise OSError("Short write while creating workspace file.")
                        written += n
                    os.fchmod(fd, file_mode)
                    _fsync_fd_best_effort(fd)
                except BaseException:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    fd = -1
                    try:
                        if use_dir_fd and _init_attr("_dir_fd_supported", _dir_fd_supported)(os.unlink):
                            os.unlink(target_path.name, dir_fd=parent_fd)
                        else:
                            os.unlink(str(target_path))
                    except OSError:
                        pass
                    raise
                os.close(fd)
                fd = -1
                _fsync_fd_best_effort(parent_fd)
                return True

            # overwrite=True: write to unique sibling temp file and atomically os.replace
            tmp_name = f".{target_path.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(6)}.tmp"
            with _UMASK_LOCK:
                prev_umask = os.umask(0o077)
                try:
                    if use_dir_fd:
                        fd = os.open(tmp_name, open_flags, 0o600, dir_fd=parent_fd)
                    else:
                        fd = os.open(str(target_path.parent / tmp_name), open_flags, 0o600)
                finally:
                    os.umask(prev_umask)
            try:
                st_tmp = os.fstat(fd)
                if not stat.S_ISREG(st_tmp.st_mode) or int(getattr(st_tmp, "st_nlink", 1)) > 1:
                    raise ValueError(f"Refusing unsafe temp file for {label}: {tmp_name}")
                view = memoryview(payload)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("Short write while staging atomic workspace file.")
                    written += n
                os.fchmod(fd, file_mode)
                _fsync_fd_best_effort(fd)
            finally:
                os.close(fd)
                fd = -1

            # Pin-stat destination via dir_fd AND re-verify parent (st_dev, st_ino) before os.replace
            try:
                st_dst = (
                    os.lstat(target_path.name, dir_fd=parent_fd)
                    if use_dir_fd and use_lstat_dir_fd
                    else os.lstat(target_path)
                )
            except FileNotFoundError:
                st_dst = None
            except OSError as exc:
                diag = diag_workspace_config_invalid(
                    f"Unable to inspect destination {label}: {_st(target_path)} ({_st(exc)}).",
                    "Destination failed pinned verification before atomic replace.",
                    f"Inspect {_st(target_path)} and retry 'vpp init --force'.",
                    error_code="VPP_INIT_IO_ERROR",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
            if st_dst is not None:
                _assert_stat_regular_single_link(st_dst, target_path, label=label)

            try:
                chk_parent_fd = _init_attr("open_dir_pinned_nofollow", open_dir_pinned_nofollow)(target_path.parent, label=f"{label} parent")
            except (ValueError, OSError) as exc:
                diag = diag_workspace_config_invalid(
                    f"Parent directory changed or became unsafe for {label}: {_st(exc)}",
                    "Parent directory failed pinned TOCTOU re-verification before atomic replace.",
                    "Retry after filesystem modifications settle.",
                    error_code="VPP_INIT_TOCTOU",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
            try:
                st_parent_cur = os.fstat(chk_parent_fd)
            finally:
                os.close(chk_parent_fd)
            if (st_parent_cur.st_dev, st_parent_cur.st_ino) != (st_parent.st_dev, st_parent.st_ino):
                diag = diag_workspace_config_invalid(
                    f"Parent directory swapped during atomic write for {label}: {_st(target_path.parent)}.",
                    "Concurrent directory swap detected before atomic replace (TOCTOU protection).",
                    "Retry after filesystem modifications settle.",
                    error_code="VPP_INIT_TOCTOU",
                )
                raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

            if use_replace_dir_fd:
                os.replace(tmp_name, target_path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            else:
                os.replace(str(target_path.parent / tmp_name), str(target_path))
            tmp_name = None
            _fsync_fd_best_effort(parent_fd)
            return True
        except VppError:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_name is not None:
                try:
                    if use_dir_fd and _init_attr("_dir_fd_supported", _dir_fd_supported)(os.unlink):
                        os.unlink(tmp_name, dir_fd=parent_fd)
                    else:
                        os.unlink(str(target_path.parent / tmp_name))
                except OSError:
                    pass
            raise
        except (OSError, ValueError) as exc:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_name is not None:
                try:
                    if use_dir_fd and _init_attr("_dir_fd_supported", _dir_fd_supported)(os.unlink):
                        os.unlink(tmp_name, dir_fd=parent_fd)
                    else:
                        os.unlink(str(target_path.parent / tmp_name))
                except OSError:
                    pass
            diag = diag_workspace_config_invalid(
                f"Failed writing {label}: {_st(target_path)} ({_st(exc)}).",
                "Atomic workspace file creation failed OS or symlink safety checks.",
                f"Verify permissions and directory integrity for {_st(target_path.parent)} and retry.",
                error_code="VPP_INIT_IO_ERROR",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc
        except BaseException:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_name is not None:
                try:
                    if use_dir_fd and _init_attr("_dir_fd_supported", _dir_fd_supported)(os.unlink):
                        os.unlink(tmp_name, dir_fd=parent_fd)
                    else:
                        os.unlink(str(target_path.parent / tmp_name))
                except OSError:
                    pass
            raise
        finally:
            os.close(parent_fd)

    # Non-POSIX fallback (Windows): O_CREAT | O_EXCL temp + os.replace
    if not overwrite:
        try:
            fd = os.open(str(target_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, file_mode)
        except FileExistsError:
            _assert_regular_non_symlink_if_exists(target_path, label=label)
            return False
        try:
            os.write(fd, payload)
            _fsync_fd_best_effort(fd)
        except BaseException:
            os.close(fd)
            try:
                os.unlink(str(target_path))
            except OSError:
                pass
            raise
        os.close(fd)
        return True

    tmp_path = target_path.parent / f".{target_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, file_mode)
    try:
        os.write(fd, payload)
        _fsync_fd_best_effort(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(str(tmp_path))
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        _assert_regular_non_symlink_if_exists(target_path, label=label)
        os.replace(str(tmp_path), str(target_path))
    except BaseException:
        try:
            os.unlink(str(tmp_path))
        except OSError:
            pass
        raise
    return True
