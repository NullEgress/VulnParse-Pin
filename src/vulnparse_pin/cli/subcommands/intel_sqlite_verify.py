# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import errno
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any, Dict, Optional, Set, Tuple
from urllib.parse import quote as _url_quote

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.intel_freshness import (
    _ORPHAN_REASON_PRIORITY, _attach_intel_freshness_fields, _classify_cache_io_exception,
    _compute_file_sha256_ro, _inspect_orphan_sqlite_sidecars, _inspect_orphan_sqlite_sidecars_detail,
    _is_posix_hardlink, _open_regular_ro_stream,
)
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops

_MAX_SQLITE_SIG_BYTES = 65_536


def _is_sqlite_wal_header(header: bytes) -> bool:
    """Return True when a SQLite 3 database header declares WAL write or read format version 2."""
    return (
        len(header) >= 20
        and header[:16] == b"SQLite format 3\x00"
        and (header[18] == 2 or header[19] == 2)
    )


def _sqlite_ro_immutable_uri(db_path: Path) -> str:
    """Build a strictly read-only immutable SQLite URI so inspection never creates -wal/-shm sidecars."""
    abs_db = os.path.abspath(str(db_path))
    if os.name == "nt":
        return f"{Path(abs_db).as_uri()}?mode=ro&immutable=1"
    return f"file:{_url_quote(abs_db)}?mode=ro&immutable=1"


def _verify_sqlite_path_identity(
    db_path: Path,
    expected_identity: Tuple[int, int],
    check_sym_fn: Any,
) -> Optional[str]:
    """Re-verify db_path via symlink check + os.lstat matches expected (st_dev, st_ino) with st_nlink == 1."""
    try:
        check_sym_fn(db_path, label="SQLite Index")
    except ValueError:
        return "symlink"
    try:
        st_cur = os.lstat(db_path)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return "symlink"
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "unreadable"
        return "tampered"
    if stat.S_ISLNK(st_cur.st_mode):
        return "symlink"
    if not stat.S_ISREG(st_cur.st_mode) or _is_posix_hardlink(st_cur):
        return "non-regular"
    if os.name == "posix":
        if bool(st_cur.st_mode & stat.S_IWOTH):
            return "world-writable"
        if (st_cur.st_mode & 0o444) == 0:
            return "unreadable"
    if (st_cur.st_dev, st_cur.st_ino) != expected_identity:
        return "tampered"
    for sfx in ("-wal", "-shm", "-journal"):
        sc = Path(f"{db_path}{sfx}")
        if os.path.lexists(str(sc)):
            try:
                check_sym_fn(sc, label=f"SQLite sidecar ({sfx})")
                st_sc = os.lstat(sc)
            except ValueError:
                return "symlink"
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    return "symlink"
                if exc.errno in (errno.EACCES, errno.EPERM):
                    return "unreadable"
                return "tampered"
            if stat.S_ISLNK(st_sc.st_mode):
                return "symlink"
            if not stat.S_ISREG(st_sc.st_mode) or _is_posix_hardlink(st_sc):
                return "non-regular"
            if os.name == "posix" and bool(st_sc.st_mode & stat.S_IWOTH):
                return "world-writable"
            if os.name == "posix" and (st_sc.st_mode & 0o444) == 0:
                return "unreadable"
            return "unexpected-sidecar"
    return None


def _inspect_sqlite_header_ro(
    db_path: Path,
    *,
    pfh: Any = None,
    expected_identity: Optional[Tuple[int, int]] = None,
) -> Optional[str]:
    """Read the first 20 bytes via a pinned O_NOFOLLOW fd and reject WAL headers, hardlinks, or swaps."""
    open_ro_fn = _cmd_attr("_open_regular_ro_stream", _open_regular_ro_stream)
    db_cm = (
        pfh.open_for_read(db_path, mode="rb", label="SQLite Index", log=False)
        if (pfh is not None and hasattr(pfh, "open_for_read"))
        else open_ro_fn(db_path)
    )
    with db_cm as hdr_fh:
        if hasattr(hdr_fh, "fileno"):
            try:
                st_fd = os.fstat(hdr_fh.fileno())
            except (OSError, ValueError, io.UnsupportedOperation):
                st_fd = None
            if st_fd is not None:
                if not stat.S_ISREG(st_fd.st_mode) or _is_posix_hardlink(st_fd):
                    return "non-regular"
                if os.name == "posix":
                    if bool(st_fd.st_mode & stat.S_IWOTH):
                        return "world-writable"
                    if (st_fd.st_mode & 0o444) == 0:
                        return "unreadable"
                if expected_identity is not None and (st_fd.st_dev, st_fd.st_ino) != expected_identity:
                    return "tampered"
        raw_hdr = hdr_fh.read(20)
    hdr_bytes = raw_hdr.encode("latin-1", errors="ignore") if isinstance(raw_hdr, str) else bytes(raw_hdr)
    if _is_sqlite_wal_header(hdr_bytes):
        return "unexpected-sidecar"
    return None

def _verify_sqlite_sig_ro(db_path: Path, sig_path: Path, pfh: Any = None) -> str:
    """Strictly read-only SQLite signature, FIFO/symlink, permission, and quick_check verification."""
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    open_ro_fn = _cmd_attr("_open_regular_ro_stream", _open_regular_ro_stream)
    compute_sha_fn = _cmd_attr("_compute_file_sha256_ro", _compute_file_sha256_ro)
    try:
        check_sym_fn(db_path, label="SQLite Index")
        for suffix in (".sig.json", "-wal", "-shm", "-journal"):
            sidecar = Path(f"{db_path}{suffix}")
            if os.path.lexists(str(sidecar)):
                check_sym_fn(sidecar, label=f"SQLite sidecar ({suffix})")
    except ValueError:
        return "symlink"

    try:
        st_db = os.lstat(db_path)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return "symlink"
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "unreadable"
        return "tampered"
    if stat.S_ISLNK(st_db.st_mode):
        return "symlink"
    if not stat.S_ISREG(st_db.st_mode) or _is_posix_hardlink(st_db):
        return "non-regular"
    if os.name == "posix":
        if bool(st_db.st_mode & stat.S_IWOTH):
            return "world-writable"
        if (st_db.st_mode & 0o444) == 0:
            return "unreadable"
    initial_db_identity: Tuple[int, int] = (st_db.st_dev, st_db.st_ino)
    pinned_identity: Tuple[int, int] = initial_db_identity

    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{db_path}{suffix}")
        if os.path.lexists(str(sidecar)):
            try:
                st_sc = os.lstat(sidecar)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    return "symlink"
                if exc.errno in (errno.EACCES, errno.EPERM):
                    return "unreadable"
                return "tampered"
            if stat.S_ISLNK(st_sc.st_mode):
                return "symlink"
            if not stat.S_ISREG(st_sc.st_mode) or _is_posix_hardlink(st_sc):
                return "non-regular"
            if os.name == "posix" and bool(st_sc.st_mode & stat.S_IWOTH):
                return "world-writable"
            if os.name == "posix" and (st_sc.st_mode & 0o444) == 0:
                return "unreadable"
            return "unexpected-sidecar"

    if not os.path.lexists(str(sig_path)):
        try:
            hdr_err = _inspect_sqlite_header_ro(db_path, pfh=pfh, expected_identity=initial_db_identity)
            if hdr_err is not None:
                return hdr_err
        except (PermissionError, FilePermissionError, FilePathError) as exc:
            sidecars = [Path(f"{db_path}{sfx}") for sfx in (".sig.json", "-wal", "-shm", "-journal")]
            return (
                _classify_cache_io_exception(
                    exc,
                    [db_path, *sidecars],
                    parent_dirs=[db_path.parent],
                )
                or "unreadable"
            )
        except (OSError, ValueError) as exc:
            sidecars = [Path(f"{db_path}{sfx}") for sfx in (".sig.json", "-wal", "-shm", "-journal")]
            classified = _classify_cache_io_exception(
                exc,
                [db_path, *sidecars],
                parent_dirs=[db_path.parent],
            )
            if classified in ("symlink", "non-regular", "world-writable", "unreadable", "path-policy-error"):
                return classified
        return "no-signature"

    try:
        st_sig = os.lstat(sig_path)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return "symlink"
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "unreadable"
        return "tampered"
    if stat.S_ISLNK(st_sig.st_mode):
        return "symlink"
    if not stat.S_ISREG(st_sig.st_mode) or _is_posix_hardlink(st_sig):
        return "non-regular"
    if os.name == "posix":
        if bool(st_sig.st_mode & stat.S_IWOTH):
            return "world-writable"
        if (st_sig.st_mode & 0o444) == 0:
            return "unreadable"
    if st_sig.st_size > _MAX_SQLITE_SIG_BYTES:
        return "tampered"

    try:
        sig_cm = (
            pfh.open_for_read(sig_path, mode="rb", label="SQLite Signature", log=False)
            if (pfh is not None and hasattr(pfh, "open_for_read"))
            else open_ro_fn(sig_path)
        )
        with sig_cm as fh:
            if hasattr(fh, "fileno"):
                try:
                    st_sig_fd = os.fstat(fh.fileno())
                except (OSError, ValueError, io.UnsupportedOperation):
                    st_sig_fd = None
                if st_sig_fd is not None:
                    if not stat.S_ISREG(st_sig_fd.st_mode) or _is_posix_hardlink(st_sig_fd):
                        return "non-regular"
                    if os.name == "posix":
                        if bool(st_sig_fd.st_mode & stat.S_IWOTH):
                            return "world-writable"
                        if (st_sig_fd.st_mode & 0o444) == 0:
                            return "unreadable"
                    if (st_sig_fd.st_dev, st_sig_fd.st_ino) != (st_sig.st_dev, st_sig.st_ino):
                        return "tampered"
                    if st_sig_fd.st_size > _MAX_SQLITE_SIG_BYTES:
                        return "tampered"
            raw_sig_chunk = fh.read(_MAX_SQLITE_SIG_BYTES + 1)
        raw_sig_bytes = raw_sig_chunk.encode("utf-8") if isinstance(raw_sig_chunk, str) else bytes(raw_sig_chunk)
        if len(raw_sig_bytes) > _MAX_SQLITE_SIG_BYTES:
            return "tampered"
        payload = json.loads(raw_sig_bytes.decode("utf-8"))
        if not isinstance(payload, dict):
            return "tampered"

        mode = str(payload.get("mode", "sha256"))
        expected_sig = str(payload.get("signature", ""))
        expected_digest = str(payload.get("digest", ""))

        if compute_sha_fn is not _compute_file_sha256_ro:
            hdr_err = _inspect_sqlite_header_ro(db_path, pfh=pfh, expected_identity=initial_db_identity)
            if hdr_err is not None:
                return hdr_err
            current_digest = compute_sha_fn(db_path, pfh=pfh)
        else:
            db_cm = (
                pfh.open_for_read(db_path, mode="rb", label="SQLite Index", log=False)
                if (pfh is not None and hasattr(pfh, "open_for_read"))
                else open_ro_fn(db_path)
            )
            digest_obj = hashlib.sha256()
            header_buf = bytearray()
            with db_cm as db_fh:
                if hasattr(db_fh, "fileno"):
                    try:
                        st_db_fd = os.fstat(db_fh.fileno())
                    except (OSError, ValueError, io.UnsupportedOperation):
                        st_db_fd = None
                    if st_db_fd is not None:
                        if not stat.S_ISREG(st_db_fd.st_mode) or _is_posix_hardlink(st_db_fd):
                            return "non-regular"
                        if os.name == "posix":
                            if bool(st_db_fd.st_mode & stat.S_IWOTH):
                                return "world-writable"
                            if (st_db_fd.st_mode & 0o444) == 0:
                                return "unreadable"
                        pinned_identity = (st_db_fd.st_dev, st_db_fd.st_ino)
                        if pinned_identity != initial_db_identity:
                            return "tampered"
                for chunk in iter(lambda: db_fh.read(1024 * 1024), b""):
                    chunk_b = chunk.encode("latin-1", errors="ignore") if isinstance(chunk, str) else bytes(chunk)
                    if len(header_buf) < 20:
                        header_buf.extend(chunk_b[: 20 - len(header_buf)])
                    digest_obj.update(chunk_b)
            if _is_sqlite_wal_header(bytes(header_buf)):
                return "unexpected-sidecar"
            current_digest = digest_obj.hexdigest()

        if not current_digest or not hmac.compare_digest(expected_digest, current_digest):
            return "tampered"

        secret_raw = os.getenv("VP_SQLITE_HMAC_KEY")
        if secret_raw:
            if mode != "hmac-sha256":
                return "tampered"
            expected_hmac = hmac.new(
                secret_raw.encode("utf-8"), current_digest.encode("utf-8"), hashlib.sha256
            ).hexdigest()
            sig_ok = hmac.compare_digest(expected_sig, expected_hmac)
        else:
            if mode == "hmac-sha256":
                return "tampered"
            sig_ok = mode == "sha256" and hmac.compare_digest(expected_sig, current_digest)
        if not sig_ok:
            return "tampered"

        pre_conn_err = _verify_sqlite_path_identity(db_path, pinned_identity, check_sym_fn)
        if pre_conn_err is not None:
            return pre_conn_err

        ro_uri = _sqlite_ro_immutable_uri(db_path)
        qc_ok = False
        conn = sqlite3.connect(ro_uri, uri=True)
        try:
            conn.execute("PRAGMA query_only = ON")
            qc_row = conn.execute("PRAGMA quick_check").fetchone()
            qc_ok = bool(qc_row) and str(qc_row[0]).lower() == "ok"
        finally:
            conn.close()

        post_conn_err = _verify_sqlite_path_identity(db_path, pinned_identity, check_sym_fn)
        if post_conn_err is not None:
            return post_conn_err
        if not qc_ok:
            return "corrupt"
        return "valid"
    except (PermissionError, FilePermissionError, FilePathError) as exc:
        sidecars = [Path(f"{db_path}{sfx}") for sfx in (".sig.json", "-wal", "-shm", "-journal")]
        return (
            _classify_cache_io_exception(
                exc,
                [db_path, *sidecars],
                parent_dirs=[db_path.parent],
            )
            or "unreadable"
        )
    except sqlite3.DatabaseError:
        post_err = _verify_sqlite_path_identity(db_path, pinned_identity, check_sym_fn)
        if post_err is not None:
            return post_err
        return "corrupt"
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        sidecars = [Path(f"{db_path}{sfx}") for sfx in (".sig.json", "-wal", "-shm", "-journal")]
        classified = _classify_cache_io_exception(
            exc,
            [db_path, *sidecars],
            parent_dirs=[db_path.parent],
        )
        if classified in ("symlink", "non-regular", "world-writable", "unreadable", "path-policy-error"):
            return classified
        return "tampered"


def _stat_vc_regular_artifact(
    path: Path,
    check_sym_fn: Any,
    *,
    label: str,
    strict_owner_only: bool = True,
) -> Tuple[Optional[str], Optional[str], Optional[os.stat_result]]:
    """Inspect a regular VulnCheck/EUVD artifact without following symlinks; returns (hazard, err, stat)."""
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None, None, None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return "symlink", str(exc), None
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "unreadable", str(exc), None
        return "tampered", str(exc), None
    try:
        check_sym_fn(path, label=label)
    except ValueError as exc:
        return "symlink", str(exc), None
    if stat.S_ISLNK(st.st_mode):
        return "symlink", None, None
    if not stat.S_ISREG(st.st_mode) or _is_posix_hardlink(st):
        return "non-regular", None, None
    if os.name == "posix":
        perm_bad = (st.st_mode & 0o077) != 0 if strict_owner_only else bool(st.st_mode & stat.S_IWOTH)
        if perm_bad:
            return "world-writable", None, None
        if (st.st_mode & 0o444) == 0:
            return "unreadable", None, None
    return None, None, st


def _preflight_vulncheck_euvd_artifacts(
    cache_dir: Path,
    db_path: Path,
    check_sym_fn: Any,
    *,
    pfh: Any = None,
) -> Tuple[str, Optional[Path], bool, Optional[str], Optional[Tuple[int, int]]]:
    """Read-only preflight for vulncheck_euvd_cache.sqlite3 and sidecars before VulnCheckEuvdCache init."""
    sig_path = Path(f"{db_path}.sig.json")
    lock_path = Path(f"{db_path}.lock")
    journal_paths = [Path(f"{db_path}{sfx}") for sfx in ("-wal", "-shm", "-journal")]

    try:
        check_sym_fn(cache_dir, label="VulnCheck/EUVD cache directory")
        st_dir = os.lstat(cache_dir)
    except ValueError as exc:
        return "symlink", cache_dir, False, str(exc), None
    except (FileNotFoundError, NotADirectoryError):
        return "missing", None, False, None, None
    except OSError as exc:
        h = "symlink" if exc.errno == errno.ELOOP else ("unreadable" if exc.errno in (errno.EACCES, errno.EPERM) else "error")
        return h, cache_dir, False, str(exc), None
    if stat.S_ISLNK(st_dir.st_mode):
        return "symlink", cache_dir, False, None, None
    if not stat.S_ISDIR(st_dir.st_mode):
        return "non-regular", cache_dir, False, None, None

    lock_hazard, lock_err, _ = _stat_vc_regular_artifact(
        lock_path, check_sym_fn, label="VulnCheck/EUVD SQLite lockfile", strict_owner_only=False
    )
    db_hazard, db_err, st_db = _stat_vc_regular_artifact(
        db_path, check_sym_fn, label="VulnCheck/EUVD SQLite cache", strict_owner_only=True
    )
    if db_hazard is None and st_db is None:
        worst, worst_path = _inspect_orphan_sqlite_sidecars_detail(db_path, check_sym_fn)
        worst_err: Optional[str] = None
        if lock_hazard is not None and (
            _ORPHAN_REASON_PRIORITY.get(lock_hazard, 5) > (_ORPHAN_REASON_PRIORITY.get(worst, 0) if worst else -1)
        ):
            worst, worst_path, worst_err = lock_hazard, lock_path, lock_err
        if worst is not None:
            return worst, worst_path, True, worst_err, None
        return "missing", None, False, None, None

    if lock_hazard is not None:
        return lock_hazard, lock_path, False, lock_err, None
    if db_hazard is not None or st_db is None:
        return db_hazard or "tampered", db_path, False, db_err, None
    db_identity: Tuple[int, int] = (st_db.st_dev, st_db.st_ino)

    for sc in journal_paths:
        sc_haz, sc_err, st_sc = _stat_vc_regular_artifact(
            sc, check_sym_fn, label=f"VulnCheck/EUVD SQLite sidecar ({sc.name})", strict_owner_only=True
        )
        if sc_haz is not None:
            return sc_haz, sc, False, sc_err, None
        if st_sc is not None:
            return "unexpected-sidecar", sc, False, None, None

    try:
        hdr_err = _inspect_sqlite_header_ro(db_path, pfh=pfh, expected_identity=db_identity)
        if hdr_err is not None:
            return hdr_err, db_path, False, None, None
    except (PermissionError, FilePermissionError, FilePathError, OSError, ValueError) as exc:
        classified = (
            _classify_cache_io_exception(
                exc, [db_path, sig_path, lock_path, *journal_paths], parent_dirs=[cache_dir], strict_owner_only=True
            )
            or "unreadable"
        )
        return classified, db_path, False, str(exc), None

    sig_haz, sig_err, st_sig = _stat_vc_regular_artifact(
        sig_path, check_sym_fn, label="VulnCheck/EUVD SQLite signature", strict_owner_only=True
    )
    if sig_haz is not None:
        return sig_haz, sig_path, False, sig_err, None
    if st_sig is None:
        return "no-signature", db_path, False, None, None
    if st_sig.st_size > _MAX_SQLITE_SIG_BYTES:
        return "tampered", sig_path, False, None, None

    return "ok", None, False, None, db_identity


def _verify_sqlite_caches_fail_closed(
    paths: AppPaths,
    *,
    skip_dbs: Optional[Set[str]] = None,
    allow_stale_sig: bool = False,
) -> None:
    """Verify existing threat-intel SQLite caches read-only and fail closed before runtime init."""
    verify_sig_fn = _cmd_attr("_verify_sqlite_sig_ro", _verify_sqlite_sig_ro)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    skipped = set(skip_dbs or ())
    _all_managed_dbs = {
        "nvd_cache.sqlite3",
        "kev_cache.sqlite3",
        "epss_cache.sqlite3",
        "ghsa_cache.sqlite3",
        "osv_cache.sqlite3",
        "vulncheck_euvd_cache.sqlite3",
    }
    if _all_managed_dbs - skipped:
        try:
            check_sym_fn(paths.cache_dir, label="Threat-intel cache directory")
        except ValueError as exc:
            raise VppError(
                f"Threat-intel SQLite cache integrity check failed for '{paths.cache_dir}': symlink",
                exit_code=1,
            ) from exc

    _hard_fail_states = frozenset(
        {"symlink", "non-regular", "world-writable", "unreadable", "unexpected-sidecar", "path-policy-error"}
    )
    for sq_name in (
        "nvd_cache.sqlite3",
        "kev_cache.sqlite3",
        "epss_cache.sqlite3",
        "ghsa_cache.sqlite3",
        "osv_cache.sqlite3",
    ):
        if sq_name in skipped:
            continue
        sq_path = paths.cache_dir / sq_name
        try:
            st_sq: Optional[os.stat_result] = os.lstat(sq_path)
        except (FileNotFoundError, NotADirectoryError):
            st_sq = None
        except OSError as exc:
            err_reason = (
                "symlink"
                if exc.errno == errno.ELOOP
                else ("unreadable" if exc.errno in (errno.EACCES, errno.EPERM) else "tampered")
            )
            raise VppError(
                f"Threat-intel SQLite cache integrity check failed for '{sq_name}': {err_reason}",
                exit_code=1,
            ) from exc

        if st_sq is not None:
            health = verify_sig_fn(sq_path, Path(f"{sq_path}.sig.json"))
            if health != "valid":
                if allow_stale_sig and health not in _hard_fail_states:
                    continue
                raise VppError(
                    f"Threat-intel SQLite cache integrity check failed for '{sq_name}': {health}",
                    exit_code=1,
                )
            continue

        orphan_reason, offending_sidecar = _inspect_orphan_sqlite_sidecars_detail(sq_path, check_sym_fn)
        if orphan_reason is not None:
            if allow_stale_sig and orphan_reason not in _hard_fail_states:
                continue
            offender_name = offending_sidecar.name if offending_sidecar is not None else sq_name
            raise VppError(
                f"Threat-intel SQLite cache integrity check failed for '{offender_name}': {orphan_reason}",
                exit_code=1,
            )

    if "vulncheck_euvd_cache.sqlite3" not in skipped:
        from vulnparse_pin.utils.vulncheck_euvd import DEFAULT_CACHE_FILENAME, VulnCheckEuvdCache

        vc_path = paths.cache_dir / DEFAULT_CACHE_FILENAME
        vc_state, vc_offender, _, vc_err, vc_identity = _preflight_vulncheck_euvd_artifacts(
            paths.cache_dir, vc_path, check_sym_fn
        )
        if vc_state != "missing":
            if vc_state != "ok":
                target_lbl = vc_offender if vc_offender is not None else vc_path
                detail = f"{vc_state} ({vc_err})" if vc_err else vc_state
                raise VppError(
                    f"Local VulnCheck/EUVD SQLite cache integrity or load failure ({target_lbl}): {detail}",
                    exit_code=1,
                )
            try:
                VulnCheckEuvdCache(cache_dir=paths.cache_dir, create_if_missing=False)
            except (FilePathError, FilePermissionError, FileNotFoundError, OSError, ValueError) as exc:
                raise VppError(
                    f"Local VulnCheck/EUVD SQLite cache integrity or load failure ({vc_path}): {exc}",
                    exit_code=1,
                ) from exc
            if vc_identity is not None:
                post_err = _verify_sqlite_path_identity(vc_path, vc_identity, check_sym_fn)
                if post_err is not None:
                    raise VppError(
                        f"Local VulnCheck/EUVD SQLite cache integrity or load failure ({vc_path}): {post_err}",
                        exit_code=1,
                    )


def _inspect_vulncheck_euvd_cache_status(
    cache_dir: Path,
    *,
    pfh: Optional[PermFileHandler] = None,
    offline: bool = False,
) -> Dict[str, Any]:
    """Read-only integrity and metadata inspection for VulnCheckEuvdCache (never creates files)."""
    from vulnparse_pin.utils.vulncheck_euvd import DEFAULT_CACHE_FILENAME, VulnCheckEuvdCache

    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    db_path = cache_dir / DEFAULT_CACHE_FILENAME
    sig_path = Path(f"{db_path}.sig.json")
    lock_path = Path(f"{db_path}.lock")
    sidecar_paths = [Path(f"{db_path}{sfx}") for sfx in ("-wal", "-shm", "-journal")]

    def _fin(res: Dict[str, Any]) -> Dict[str, Any]:
        return _attach_intel_freshness_fields("vulncheck_euvd", res, offline=offline)

    def _fail_status(
        health_val: str,
        *,
        err_msg: Optional[str] = None,
        offending_path: Optional[Path] = None,
        orphan_sidecar: bool = False,
        sidecar_hazard: bool = False,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "present": True,
            "path": str(db_path),
            "health": health_val,
            "rows": 0,
            "vulncheck_kev_count": 0,
            "euvd_count": 0,
            "euvd_exploited_count": 0,
        }
        if err_msg is not None:
            payload["error"] = err_msg
        if offending_path is not None and offending_path != db_path:
            payload["offending_path"] = str(offending_path)
            payload["orphan_sidecar"] = bool(orphan_sidecar)
            if sidecar_hazard and not orphan_sidecar:
                payload["sidecar_hazard"] = True
        return _fin(payload)

    vc_state, vc_offender, vc_is_orphan, vc_err, vc_identity = _preflight_vulncheck_euvd_artifacts(
        cache_dir, db_path, check_sym_fn, pfh=pfh
    )
    if vc_state == "missing":
        return _fin({
            "present": False,
            "path": str(db_path),
            "health": "missing",
            "rows": 0,
            "vulncheck_kev_count": 0,
            "euvd_count": 0,
            "euvd_exploited_count": 0,
        })
    if vc_state != "ok":
        is_sc_haz = (
            not vc_is_orphan
            and vc_offender is not None
            and vc_offender != db_path
            and vc_state in ("symlink", "non-regular", "world-writable", "unreadable")
        )
        reported_health = "tampered" if vc_state == "orphan-signature" else vc_state
        return _fail_status(
            reported_health,
            err_msg=vc_err,
            offending_path=vc_offender,
            orphan_sidecar=vc_is_orphan,
            sidecar_hazard=is_sc_haz,
        )

    try:
        cache = VulnCheckEuvdCache(cache_dir=cache_dir, pfh=pfh, create_if_missing=False)
        meta = cache.metadata()
        if vc_identity is not None:
            post_err = _verify_sqlite_path_identity(db_path, vc_identity, check_sym_fn)
            if post_err is not None:
                return _fail_status(post_err)
        vc_rows = int(meta.get("vulncheck_kev_count") or 0)
        euvd_rows = int(meta.get("euvd_count") or 0)
        out = dict(meta)
        out["present"] = True
        out["path"] = str(db_path)
        out["health"] = "valid"
        out["rows"] = vc_rows + euvd_rows
        return _fin(out)
    except (FilePathError, FilePermissionError, PermissionError, OSError, ValueError) as exc:
        health = (
            _classify_cache_io_exception(
                exc,
                [db_path, sig_path, lock_path, *sidecar_paths],
                parent_dirs=[cache_dir],
                strict_owner_only=True,
            )
            or "error"
        )
        return _fail_status(health, err_msg=str(exc))
