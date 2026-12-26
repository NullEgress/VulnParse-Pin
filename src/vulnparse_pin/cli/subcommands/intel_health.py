# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import errno
import math
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any, Dict, List, Optional, Set, Tuple

from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.intel_freshness import (
    _ALLOWED_SQLITE_TABLES, _FS_HAZARD_PRIORITY, _INTEL_ENV_NAME_RE, _INTEL_FEED_SQLITE_MAP,
    _INTEL_OFFLINE_AIRGAP_HINT, _INTEL_ONLINE_SYNC_CMD, _ORPHAN_REASON_PRIORITY, _SQLITE_TABLE_FEED_KEY,
    _attach_intel_freshness_fields, _classify_cache_io_exception, _compute_age_metadata,
    _compute_file_sha256_ro, _find_present_sqlite_sidecar_hazard, _inspect_orphan_sqlite_sidecars,
    _inspect_orphan_sqlite_sidecars_detail, _is_posix_hardlink, _open_regular_ro_stream,
    _parse_iso_utc_timestamp, _parse_nvd_years, _quote_clean_cache_path, _recommended_intel_action,
    _strip_paths_from_message,
)
from vulnparse_pin.cli.subcommands.intel_sqlite_verify import (
    _inspect_sqlite_header_ro, _inspect_vulncheck_euvd_cache_status, _sqlite_ro_immutable_uri,
    _verify_sqlite_caches_fail_closed, _verify_sqlite_path_identity, _verify_sqlite_sig_ro,
)
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.utils.feed_cache import FeedCacheManager

def _inspect_sqlite_health(
    db_path: Path,
    table_name: str,
    *,
    sig_fn: Any = None,
    pfh: Any = None,
    offline: bool = False,
) -> Dict[str, Any]:
    if table_name not in _ALLOWED_SQLITE_TABLES:
        raise ValueError(f"Unsupported SQLite table name: {table_name}")

    feed_key = _SQLITE_TABLE_FEED_KEY.get(table_name, "all")
    verify_sig_fn = _cmd_attr("_verify_sqlite_sig_ro", _verify_sqlite_sig_ro)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    sig_path = Path(f"{db_path}.sig.json")
    sidecar_paths = [Path(f"{db_path}{sfx}") for sfx in (".sig.json", "-wal", "-shm", "-journal")]

    def _fin(res: Dict[str, Any]) -> Dict[str, Any]:
        return _attach_intel_freshness_fields(feed_key, res, offline=offline)

    try:
        check_sym_fn(db_path.parent, label="SQLite Cache Directory")
    except ValueError as exc:
        return _fin({"present": True, "health": "symlink", "rows": 0, "path": str(db_path), "error": str(exc)})

    try:
        st_db = os.lstat(db_path)
    except (FileNotFoundError, NotADirectoryError):
        orphan_reason, offending_sidecar = _inspect_orphan_sqlite_sidecars_detail(db_path, check_sym_fn)
        if orphan_reason is not None:
            orphan_res: Dict[str, Any] = {
                "present": True,
                "health": orphan_reason,
                "rows": 0,
                "path": str(db_path),
                "orphan_sidecar": True,
            }
            if offending_sidecar is not None:
                orphan_res["offending_path"] = str(offending_sidecar)
            return _fin(orphan_res)
        return _fin({"present": False, "health": "missing", "rows": 0, "path": str(db_path)})
    except OSError as exc:
        err_health = (
            "symlink"
            if exc.errno == errno.ELOOP
            else ("unreadable" if exc.errno in (errno.EACCES, errno.EPERM) else "error")
        )
        return _fin({"present": True, "health": err_health, "rows": 0, "path": str(db_path), "error": str(exc)})

    try:
        check_sym_fn(db_path, label="SQLite Index")
    except ValueError:
        return _fin({"present": True, "health": "symlink", "rows": 0, "path": str(db_path)})

    if stat.S_ISLNK(st_db.st_mode):
        return _fin({"present": True, "health": "symlink", "rows": 0, "path": str(db_path)})
    if not stat.S_ISREG(st_db.st_mode) or _is_posix_hardlink(st_db):
        return _fin({"present": True, "health": "non-regular", "rows": 0, "path": str(db_path)})
    db_identity: Tuple[int, int] = (st_db.st_dev, st_db.st_ino)

    offending_sidecar: Optional[Path] = None
    if callable(sig_fn):
        pre_health: Optional[str] = None
        if os.name == "posix":
            if bool(st_db.st_mode & stat.S_IWOTH):
                pre_health = "world-writable"
            elif (st_db.st_mode & 0o444) == 0:
                pre_health = "unreadable"
        if pre_health is None:
            for sfx in (".sig.json", "-wal", "-shm", "-journal"):
                sc = Path(f"{db_path}{sfx}")
                if not os.path.lexists(str(sc)):
                    continue
                try:
                    check_sym_fn(sc, label=f"SQLite sidecar ({sfx})")
                    st_sc = os.lstat(sc)
                except ValueError:
                    pre_health = "symlink"
                    offending_sidecar = sc
                    break
                except OSError as sc_exc:
                    pre_health = (
                        "symlink"
                        if sc_exc.errno == errno.ELOOP
                        else ("unreadable" if sc_exc.errno in (errno.EACCES, errno.EPERM) else "error")
                    )
                    if pre_health in ("symlink", "unreadable"):
                        offending_sidecar = sc
                    break
                if stat.S_ISLNK(st_sc.st_mode):
                    pre_health = "symlink"
                    offending_sidecar = sc
                    break
                if not stat.S_ISREG(st_sc.st_mode) or _is_posix_hardlink(st_sc):
                    pre_health = "non-regular"
                    offending_sidecar = sc
                    break
                if os.name == "posix" and bool(st_sc.st_mode & stat.S_IWOTH):
                    pre_health = "world-writable"
                    offending_sidecar = sc
                    break
                if os.name == "posix" and (st_sc.st_mode & 0o444) == 0:
                    pre_health = "unreadable"
                    offending_sidecar = sc
                    break
                if sfx != ".sig.json":
                    pre_health = "unexpected-sidecar"
                    break

        if pre_health is not None:
            health = pre_health
        elif not os.path.lexists(str(sig_path)):
            try:
                hdr_err = _inspect_sqlite_header_ro(db_path, pfh=pfh, expected_identity=db_identity)
                health = hdr_err if hdr_err is not None else "no-signature"
            except (PermissionError, FilePermissionError, FilePathError, OSError, ValueError) as exc:
                health = (
                    _classify_cache_io_exception(
                        exc,
                        [db_path, *sidecar_paths],
                        parent_dirs=[db_path.parent],
                    )
                    or "no-signature"
                )
        else:
            try:
                health = "valid" if sig_fn() else "tampered"
            except (PermissionError, FilePermissionError, FilePathError, OSError, ValueError) as exc:
                health = (
                    _classify_cache_io_exception(
                        exc,
                        [db_path, *sidecar_paths],
                        parent_dirs=[db_path.parent],
                    )
                    or "error"
                )
            except Exception:
                health = "error"
    else:
        health = verify_sig_fn(db_path, sig_path, pfh=pfh)
        db_self_perm_hazard = os.name == "posix" and (
            bool(st_db.st_mode & stat.S_IWOTH) or (st_db.st_mode & 0o444) == 0
        )
        if health in ("symlink", "non-regular", "world-writable", "unreadable") and not db_self_perm_hazard:
            offending_sidecar = _find_present_sqlite_sidecar_hazard(db_path, health, check_sym_fn)

    rows = 0
    if health == "valid" and callable(sig_fn):
        try:
            hdr_err = _inspect_sqlite_header_ro(db_path, pfh=pfh, expected_identity=db_identity)
            if hdr_err is not None:
                health = hdr_err
        except (PermissionError, FilePermissionError, FilePathError, OSError, ValueError) as exc:
            health = (
                _classify_cache_io_exception(
                    exc,
                    [db_path, *sidecar_paths],
                    parent_dirs=[db_path.parent],
                )
                or "unreadable"
            )

    if health == "valid":
        pre_conn_err = _verify_sqlite_path_identity(db_path, db_identity, check_sym_fn)
        if pre_conn_err is not None:
            health = pre_conn_err
        else:
            try:
                ro_uri = _sqlite_ro_immutable_uri(db_path)
                with closing(sqlite3.connect(ro_uri, uri=True)) as conn:
                    conn.execute("PRAGMA query_only = ON")
                    rows = int(conn.execute(f"SELECT COUNT(*) FROM {table_name}").fetchone()[0])
            except Exception:
                post_exc_err = _verify_sqlite_path_identity(db_path, db_identity, check_sym_fn)
                health = post_exc_err if post_exc_err is not None else "corrupt"
                rows = 0
            else:
                post_conn_err = _verify_sqlite_path_identity(db_path, db_identity, check_sym_fn)
                if post_conn_err is not None:
                    health = post_conn_err
                    rows = 0

    res_payload: Dict[str, Any] = {
        "present": True,
        "health": health,
        "rows": rows,
        "path": str(db_path),
        "updated_at": datetime.fromtimestamp(st_db.st_mtime, tz=timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
    }
    if offending_sidecar is not None:
        res_payload["offending_path"] = str(offending_sidecar)
        res_payload["orphan_sidecar"] = False
        res_payload["sidecar_hazard"] = True
    return _fin(res_payload)


def _check_feed_health(fc: FeedCacheManager, key: str, *, offline: bool = False) -> Dict[str, Any]:
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    ttl_hours = 168.0
    if hasattr(fc, "_ttl_hours") and callable(fc._ttl_hours):
        try:
            cand_ttl = float(fc._ttl_hours(key))
            if math.isfinite(cand_ttl) and cand_ttl > 0.0:
                ttl_hours = cand_ttl
        except Exception:
            ttl_hours = 168.0

    def _fin(res: Dict[str, Any]) -> Dict[str, Any]:
        return _attach_intel_freshness_fields(
            key,
            res,
            stale_after_hours=ttl_hours,
            offline=offline,
        )

    data_path, sha_path, meta_path = fc.resolve(key)
    integrity_path = (
        fc._feed_integrity_path(data_path)
        if hasattr(fc, "_feed_integrity_path") and callable(fc._feed_integrity_path)
        else Path(f"{data_path}.integrity.json")
    )
    if hasattr(fc, "sidecar_paths") and callable(fc.sidecar_paths):
        sidecars: List[Path] = list(fc.sidecar_paths(key))
    else:
        raw_sidecars = [
            sha_path if sha_path is not None else Path(f"{data_path}.sha256"),
            meta_path if meta_path is not None else Path(f"{data_path}.meta.json"),
            Path(f"{data_path}.meta"),
            integrity_path,
        ]
        seen_sc: Set[str] = set()
        sidecars = []
        for cand_sc in raw_sidecars:
            s_raw = str(cand_sc)
            if s_raw not in seen_sc:
                seen_sc.add(s_raw)
                sidecars.append(cand_sc)

    parent_dirs: List[Optional[Path]] = [data_path.parent]
    fc_cache_dir = getattr(fc, "cache_dir", None)
    if isinstance(fc_cache_dir, Path):
        parent_dirs.insert(0, fc_cache_dir)

    for pdir in parent_dirs:
        if pdir is None:
            continue
        try:
            check_sym_fn(pdir, label=f"{key} Feed Cache Directory")
        except ValueError as exc:
            return _fin({
                "present": True,
                "fresh": False,
                "health": "symlink",
                "last_updated": None,
                "path": str(data_path),
                "error": str(exc),
            })

    def _inspect_feed_sidecars(*, orphan_mode: bool) -> Tuple[Optional[str], Optional[Path]]:
        worst: Optional[str] = None
        worst_path: Optional[Path] = None
        for sc in sidecars:
            try:
                st_sc = os.lstat(sc)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as sc_exc:
                reason = (
                    "symlink"
                    if sc_exc.errno == errno.ELOOP
                    else ("unreadable" if sc_exc.errno in (errno.EACCES, errno.EPERM) else "unexpected-sidecar")
                )
                if worst is None or _ORPHAN_REASON_PRIORITY[reason] > _ORPHAN_REASON_PRIORITY[worst]:
                    worst = reason
                    worst_path = sc
                continue
            try:
                check_sym_fn(sc, label=f"{key} Feed Sidecar ({sc.name})")
            except ValueError:
                return "symlink", sc
            if stat.S_ISLNK(st_sc.st_mode):
                return "symlink", sc
            if not stat.S_ISREG(st_sc.st_mode) or _is_posix_hardlink(st_sc):
                reason = "non-regular"
            elif os.name == "posix" and bool(st_sc.st_mode & stat.S_IWOTH):
                reason = "world-writable"
            elif os.name == "posix" and (st_sc.st_mode & 0o444) == 0:
                reason = "unreadable"
            elif orphan_mode:
                reason = "unexpected-sidecar"
            else:
                continue
            if worst is None or _ORPHAN_REASON_PRIORITY[reason] > _ORPHAN_REASON_PRIORITY[worst]:
                worst = reason
                worst_path = sc
        return worst, worst_path

    try:
        st_data = os.lstat(data_path)
    except (FileNotFoundError, NotADirectoryError):
        orphan_sc_health, orphan_sc_path = _inspect_feed_sidecars(orphan_mode=True)
        if orphan_sc_health is not None:
            orphan_feed_res: Dict[str, Any] = {
                "present": True,
                "fresh": False,
                "health": orphan_sc_health,
                "last_updated": None,
                "path": str(data_path),
                "orphan_sidecar": True,
            }
            if orphan_sc_path is not None:
                orphan_feed_res["offending_path"] = str(orphan_sc_path)
            return _fin(orphan_feed_res)
        return _fin({
            "present": False,
            "fresh": False,
            "health": "missing",
            "last_updated": None,
            "path": str(data_path),
        })
    except OSError as exc:
        err_health = (
            "symlink"
            if exc.errno == errno.ELOOP
            else ("unreadable" if exc.errno in (errno.EACCES, errno.EPERM) else "error")
        )
        return _fin({
            "present": True,
            "fresh": False,
            "health": err_health,
            "last_updated": None,
            "path": str(data_path),
            "error": str(exc),
        })

    try:
        check_sym_fn(data_path, label=f"{key} Feed Cache")
    except ValueError as exc:
        return _fin({
            "present": True,
            "fresh": False,
            "health": "symlink",
            "last_updated": None,
            "path": str(data_path),
            "error": str(exc),
        })

    if stat.S_ISLNK(st_data.st_mode):
        return _fin({
            "present": True,
            "fresh": False,
            "health": "symlink",
            "last_updated": None,
            "path": str(data_path),
        })
    if not stat.S_ISREG(st_data.st_mode) or _is_posix_hardlink(st_data):
        return _fin({
            "present": True,
            "fresh": False,
            "health": "non-regular",
            "last_updated": None,
            "path": str(data_path),
        })
    if os.name == "posix":
        if bool(st_data.st_mode & stat.S_IWOTH):
            return _fin({
                "present": True,
                "fresh": False,
                "health": "world-writable",
                "last_updated": None,
                "path": str(data_path),
            })
        if (st_data.st_mode & 0o444) == 0:
            return _fin({
                "present": True,
                "fresh": False,
                "health": "unreadable",
                "last_updated": None,
                "path": str(data_path),
            })

    sc_pre_health, sc_pre_path = _inspect_feed_sidecars(orphan_mode=False)
    if sc_pre_health is not None:
        sc_feed_res: Dict[str, Any] = {
            "present": True,
            "fresh": False,
            "health": sc_pre_health,
            "last_updated": None,
            "path": str(data_path),
        }
        if sc_pre_path is not None:
            sc_feed_res["offending_path"] = str(sc_pre_path)
            sc_feed_res["orphan_sidecar"] = False
            sc_feed_res["sidecar_hazard"] = True
        return _fin(sc_feed_res)

    meta: Dict[str, Any] = {}
    fresh = False
    meta_err_health: Optional[str] = None
    try:
        meta = fc.load_meta(key) or {}
        fresh = bool(fc.is_fresh(key))
    except (PermissionError, FilePermissionError, FilePathError, OSError, ValueError) as exc:
        meta_err_health = (
            _classify_cache_io_exception(
                exc,
                [data_path, *sidecars],
                parent_dirs=parent_dirs,
            )
            or "error"
        )
    except Exception:
        meta_err_health = "error"

    had_sha_before = False
    if sha_path is not None:
        try:
            os.lstat(sha_path)
            had_sha_before = True
        except OSError:
            had_sha_before = False

    health = "valid"
    try:
        if hasattr(fc, "verify_feed_checksum_ro"):
            fc.verify_feed_checksum_ro(key)
        else:
            fc.ensure_feed_checksum(key, allow_regen=False)
    except (PermissionError, FilePermissionError, FilePathError) as exc:
        health = (
            _classify_cache_io_exception(
                exc,
                [data_path, *sidecars],
                parent_dirs=parent_dirs,
            )
            or "unreadable"
        )
    except Exception as exc:
        classified = _classify_cache_io_exception(
            exc,
            [data_path, *sidecars],
            parent_dirs=parent_dirs,
        )
        if classified in ("symlink", "non-regular", "world-writable", "unreadable", "path-policy-error"):
            health = classified
        else:
            health = "tampered" if had_sha_before else "missing-checksum"

    if health == "valid" and meta_err_health is not None:
        health = meta_err_health
        fresh = False

    return _fin({
        "present": True,
        "fresh": fresh,
        "health": health,
        "last_updated": meta.get("last_updated") or meta.get("created_at"),
        "path": str(data_path),
    })
