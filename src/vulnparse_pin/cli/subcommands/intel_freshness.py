# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from datetime import date, datetime, timezone
import errno
from hashlib import sha256
import math
import os
from pathlib import Path
import re
import shlex
import stat
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from vulnparse_pin.cli.args import parse_nvd_years_spec
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.io.pfhandler import FilePathError
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

_ALLOWED_SQLITE_TABLES = frozenset(
    {"nvd_records", "epss_records", "kev_records", "ghsa_cve_index", "osv_advisories"}
)

_INTEL_FEED_SQLITE_MAP: Dict[str, str] = {
    "nvd": "nvd_cache.sqlite3",
    "epss": "epss_cache.sqlite3",
    "kev": "kev_cache.sqlite3",
    "ghsa": "ghsa_cache.sqlite3",
    "osv": "osv_cache.sqlite3",
}

_INTEL_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")

_ORPHAN_REASON_PRIORITY: Dict[str, int] = {
    "symlink": 60,
    "non-regular": 50,
    "world-writable": 40,
    "unreadable": 30,
    "unexpected-sidecar": 20,
    "orphan-signature": 10,
}

_FS_HAZARD_PRIORITY: Dict[str, int] = {
    "symlink": 60,
    "non-regular": 50,
    "world-writable": 40,
    "unreadable": 30,
    "path-policy-error": 25,
}

_ORPHAN_SIDECAR_SUFFIXES: Tuple[str, ...] = (
    ".sig.json",
    "-wal",
    "-shm",
    "-journal",
    ".lock",
    ".sha256",
    ".meta.json",
    ".meta",
    ".integrity.json",
)

_SQLITE_TABLE_FEED_KEY: Dict[str, str] = {
    "nvd_records": "nvd",
    "epss_records": "epss",
    "kev_records": "kev",
    "ghsa_cve_index": "ghsa",
    "osv_advisories": "osv",
}

_INTEL_ONLINE_SYNC_CMD: Dict[str, str] = {
    "nvd": "vpp intel sync --feed nvd",
    "epss": "vpp intel sync --feed epss",
    "kev": "vpp intel sync --feed kev",
    "exploit_db": "vpp intel sync --feed exploit_db",
    "ghsa": "vpp intel sync --feed ghsa --ghsa /path/to/ghsa_dir/",
    "osv": "vpp intel sync --feed osv --osv /path/to/osv_bundle.zip",
    "vulncheck_euvd": "vpp intel sync --feed euvd --euvd-online",
    "vulncheck": "vpp intel sync --feed vulncheck --vulncheck-online",
    "euvd": "vpp intel sync --feed euvd --euvd-online",
}

_INTEL_OFFLINE_AIRGAP_HINT: Dict[str, Tuple[str, str]] = {
    "nvd": ("vpp intel sync --feed nvd", "--nvd /path/to/nvd_feeds/"),
    "epss": ("vpp intel sync --feed epss", "--epss-feed /path/to/epss.csv.gz"),
    "kev": ("vpp intel sync --feed kev", "--kev-feed /path/to/kev.json"),
    "exploit_db": ("vpp intel sync --feed exploit_db", "--exploit-db /path/to/files_exploits.csv"),
    "ghsa": ("vpp intel sync --feed ghsa --ghsa /path/to/ghsa_dir/", "--ghsa /path/to/ghsa_dir/"),
    "osv": ("vpp intel sync --feed osv --osv /path/to/osv_bundle.zip", "--osv /path/to/osv_bundle.zip"),
    "vulncheck_euvd": (
        "vpp intel sync --feed euvd --euvd-online",
        "--vulncheck-kev /path/to/vulncheck_kev.json or --euvd /path/to/euvd.json",
    ),
    "vulncheck": (
        "vpp intel sync --feed vulncheck --vulncheck-online",
        "--vulncheck-kev /path/to/vulncheck_kev.json",
    ),
    "euvd": (
        "vpp intel sync --feed euvd --euvd-online",
        "--euvd /path/to/euvd.json",
    ),
}


def _parse_iso_utc_timestamp(ts_iso: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp or YYYY-MM-DD date string into an aware UTC datetime."""
    if ts_iso is None or not isinstance(ts_iso, str):
        return None
    raw = ts_iso.strip()
    if not raw:
        return None
    try:
        if len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
            d_val = date.fromisoformat(raw)
            return datetime(d_val.year, d_val.month, d_val.day, tzinfo=timezone.utc)
        norm = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        parsed = datetime.fromisoformat(norm)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def _compute_age_metadata(
    ts_iso: Optional[str],
    *,
    now_utc: Optional[datetime] = None,
    stale_after_hours: float = 168.0,
) -> Dict[str, Any]:
    """Compute human-friendly age display and staleness metadata from an ISO-8601 timestamp."""
    parsed_utc = _parse_iso_utc_timestamp(ts_iso)
    if parsed_utc is None:
        return {"age_hours": None, "age_display": "n/a", "stale": None}

    if isinstance(now_utc, datetime):
        ref_now = (
            now_utc.astimezone(timezone.utc)
            if now_utc.tzinfo is not None
            else now_utc.replace(tzinfo=timezone.utc)
        )
    else:
        ref_now = datetime.now(timezone.utc)

    delta_hours_raw = max(0.0, (ref_now - parsed_utc).total_seconds() / 3600.0)
    if not math.isfinite(delta_hours_raw):
        return {"age_hours": None, "age_display": "n/a", "stale": None}

    age_hours = round(delta_hours_raw, 1)
    if delta_hours_raw < 1.0:
        age_display = "<1h"
    elif delta_hours_raw < 24.0:
        age_display = f"{max(1, int(delta_hours_raw))}h"
    else:
        age_display = f"{max(1, int(delta_hours_raw // 24.0))}d"

    threshold = float(stale_after_hours) if math.isfinite(float(stale_after_hours)) else 168.0
    stale = bool(age_hours > threshold)
    return {
        "age_hours": age_hours,
        "age_display": age_display,
        "stale": stale,
    }


def _quote_clean_cache_path(raw_path: Any) -> str:
    cleaned = sanitize_terminal_text("" if raw_path is None else str(raw_path), max_chars=256, multiline=False).strip()
    if not cleaned:
        return "<cache_path>"
    return shlex.quote(cleaned)


def _recommended_intel_action(
    feed_key: str,
    entry: Mapping[str, Any],
    *,
    offline: bool = False,
    target_path_override: Optional[Any] = None,
) -> str:
    """Return an exact, safety-conscious recovery or refresh action for a threat-intel feed status entry."""
    norm_key = sanitize_terminal_text(feed_key or "all", max_chars=64, multiline=False).strip().lower()
    norm_key = norm_key.replace("-", "_").replace(" ", "_")

    present = bool(entry.get("present"))
    health = str(entry.get("health") or "unknown").strip().lower()

    sq = entry.get("sqlite")
    sq_map = sq if isinstance(sq, Mapping) else None
    sq_present = bool(sq_map.get("present")) if sq_map is not None else False
    sq_health = str(sq_map.get("health") or "missing").strip().lower() if sq_map is not None else "valid"
    sq_unhealthy = sq_map is not None and sq_present and sq_health != "valid"

    # Prioritize filesystem/confinement hazards across primary feed and nested SQLite index.
    # NEVER suggest --allow-regen when nested SQLite index is unhealthy or for filesystem hazards.
    eff_health = health
    src_map: Mapping[str, Any] = entry
    if sq_unhealthy and sq_health in _FS_HAZARD_PRIORITY:
        if _FS_HAZARD_PRIORITY[sq_health] > _FS_HAZARD_PRIORITY.get(eff_health, 0):
            eff_health = sq_health
            src_map = sq_map
    elif sq_unhealthy and (
        eff_health in ("valid", "missing", "missing-checksum", "no-signature")
        or (bool(sq_map.get("orphan_sidecar")) and eff_health not in _FS_HAZARD_PRIORITY)
    ):
        eff_health = sq_health
        src_map = sq_map

    is_orphan_sidecar = False
    is_sidecar_hazard = False
    if target_path_override is not None:
        target_path: Any = target_path_override
    else:
        offending_raw = src_map.get("offending_path")
        base_raw = src_map.get("path") or entry.get("path")
        target_path = offending_raw if offending_raw is not None else base_raw
        explicit_orphan = src_map.get("orphan_sidecar")
        if explicit_orphan is not None:
            is_orphan_sidecar = bool(explicit_orphan)
        elif offending_raw is not None and base_raw is not None:
            off_s = str(offending_raw)
            base_s = str(base_raw)
            if (
                off_s != base_s
                and off_s.startswith(base_s)
                and off_s[len(base_s):] in _ORPHAN_SIDECAR_SUFFIXES
            ):
                is_orphan_sidecar = True
        if not is_orphan_sidecar:
            is_sidecar_hazard = bool(src_map.get("sidecar_hazard"))
        if not is_orphan_sidecar and eff_health == "orphan-signature":
            is_orphan_sidecar = True
            if offending_raw is None and base_raw is not None:
                target_path = f"{base_raw}.sig.json"

    quoted_path = _quote_clean_cache_path(target_path)
    base_cmd = _INTEL_ONLINE_SYNC_CMD.get(norm_key, "vpp intel sync --feed all")
    staging_cmd, import_flag = _INTEL_OFFLINE_AIRGAP_HINT.get(
        norm_key,
        ("vpp intel sync --feed all", "--kev-feed <path> --epss-feed <path>"),
    )

    if is_orphan_sidecar and eff_health in (
        "symlink",
        "non-regular",
        "world-writable",
        "unreadable",
        "unexpected-sidecar",
        "orphan-signature",
        "tampered",
    ):
        if eff_health == "symlink":
            obj_desc = "orphan symlink sidecar"
        elif eff_health == "non-regular":
            obj_desc = "non-regular orphan sidecar"
        elif eff_health in ("world-writable", "unreadable"):
            obj_desc = f"orphan sidecar with unsafe permissions ({eff_health})"
        else:
            obj_desc = "orphan sidecar"
        if offline:
            return (
                f"Remove {obj_desc} at {quoted_path}, then run '{staging_cmd}' on a connected host "
                f"and transfer cache, or import via '{import_flag}'"
            )
        return f"Remove {obj_desc} at {quoted_path} and re-sync with: {base_cmd} --refresh"

    if is_sidecar_hazard and eff_health in ("symlink", "non-regular", "world-writable", "unreadable"):
        raw_t = "" if target_path is None else str(target_path)
        sidecar_kind = "SQLite sidecar" if ".sqlite" in raw_t else "cache sidecar"
        if eff_health == "symlink":
            sc_desc = f"symlinked {sidecar_kind}"
        elif eff_health == "non-regular":
            sc_desc = f"non-regular {sidecar_kind}"
        elif raw_t.endswith(("-wal", "-shm", "-journal")):
            sc_desc = f"{sidecar_kind} with unsafe permissions ({eff_health})"
        else:
            return f"Fix cache file permissions with: chmod 0600 {quoted_path}"
        if offline:
            return (
                f"Remove {sc_desc} at {quoted_path}, then run '{staging_cmd}' on a connected host "
                f"and transfer cache, or import via '{import_flag}'"
            )
        return f"Remove {sc_desc} at {quoted_path} and re-sync with: {base_cmd} --refresh"

    if eff_health == "symlink":
        return f"Replace symlink at {quoted_path} with a regular file copy (symlinks are refused in threat-intel cache)."
    if eff_health in ("world-writable", "unreadable"):
        return f"Fix cache file permissions with: chmod 0600 {quoted_path}"
    if eff_health == "non-regular":
        return f"Remove non-regular filesystem object at {quoted_path} and re-sync feed."
    if eff_health == "path-policy-error":
        return f"Verify cache directory root confinement policy for {quoted_path}."

    fresh_flag = entry.get("fresh")
    stale_flag = entry.get("stale")
    is_stale = (fresh_flag is False and present) or (stale_flag is True)
    sq_ok = (sq_map is None) or (not sq_present) or (sq_health == "valid")

    if present and health == "valid" and sq_ok and not is_stale:
        return "Up to date"

    if offline:
        return (
            f"Run '{staging_cmd}' on a connected host and transfer cache, "
            f"or import via '{import_flag}'"
        )

    if (not present and not sq_unhealthy) or eff_health == "missing":
        return base_cmd
    if not sq_unhealthy and eff_health in ("missing-checksum", "no-signature"):
        return f"{base_cmd} --refresh (or {base_cmd} --allow-regen if local cache is trusted)"
    if sq_unhealthy or eff_health in (
        "tampered",
        "corrupt",
        "unexpected-sidecar",
        "orphan-signature",
        "error",
        "no-signature",
        "missing-checksum",
    ):
        return f"{base_cmd} --refresh"
    if is_stale:
        return f"{base_cmd} --refresh"
    return base_cmd


def _attach_intel_freshness_fields(
    feed_key: str,
    payload: Dict[str, Any],
    *,
    ts_iso: Optional[str] = None,
    stale_after_hours: float = 168.0,
    offline: bool = False,
    target_path_override: Optional[Any] = None,
) -> Dict[str, Any]:
    """Attach additive age_hours, age_display, stale, and recommended_action metadata in place."""
    resolved_ts = (
        ts_iso
        or payload.get("last_updated")
        or payload.get("updated_at")
        or payload.get("vulncheck_last_updated")
        or payload.get("euvd_last_updated")
        or payload.get("created_at")
    )
    age_meta = _compute_age_metadata(
        resolved_ts if isinstance(resolved_ts, str) else None,
        stale_after_hours=stale_after_hours,
    )
    payload["age_hours"] = age_meta["age_hours"]
    payload["age_display"] = age_meta["age_display"]
    if "fresh" in payload and payload.get("fresh") is not None:
        payload["stale"] = (not bool(payload["fresh"])) if bool(payload.get("present")) else None
    else:
        payload["stale"] = age_meta["stale"]
    payload["recommended_action"] = _recommended_intel_action(
        feed_key,
        payload,
        offline=offline,
        target_path_override=target_path_override,
    )
    return payload


def _strip_paths_from_message(msg: str, paths: Sequence[Optional[Path]]) -> str:
    """Strip candidate paths, parent paths, and basenames from an exception string to prevent path-substring spoofing."""
    cleaned = msg
    tokens: Set[str] = set()
    for p in paths:
        if p is None:
            continue
        raw = str(p)
        if raw:
            tokens.add(raw)
        abs_raw = os.path.abspath(raw)
        if abs_raw:
            tokens.add(abs_raw)
        parent_raw = str(p.parent)
        if parent_raw and parent_raw not in (".", "/"):
            tokens.add(parent_raw)
        abs_parent = os.path.abspath(parent_raw)
        if abs_parent and abs_parent != "/":
            tokens.add(abs_parent)
        if p.name:
            tokens.add(p.name)
    for tok in sorted(tokens, key=len, reverse=True):
        cleaned = cleaned.replace(tok, "<path>")
    return cleaned.lower()


def _classify_cache_io_exception(
    exc: BaseException,
    candidate_paths: Sequence[Optional[Path]],
    *,
    parent_dirs: Sequence[Optional[Path]] = (),
    strict_owner_only: bool = False,
) -> Optional[str]:
    """
    Classify cache inspection exceptions strictly by os.lstat mode bits, errno, and exception type
    without generic 'permission'/'group' substring spoofing.
    """
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)

    for pdir in parent_dirs:
        if pdir is None:
            continue
        try:
            check_sym_fn(pdir, label="Cache Directory")
        except ValueError:
            return "symlink"
        try:
            os.lstat(pdir)
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError as st_exc:
            if st_exc.errno == errno.ELOOP:
                return "symlink"
            if st_exc.errno in (errno.EACCES, errno.EPERM):
                return "unreadable"

    for cand in candidate_paths:
        if cand is None:
            continue
        try:
            check_sym_fn(cand, label="Cache File")
        except ValueError:
            return "symlink"
        try:
            st = os.lstat(cand)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as st_exc:
            if st_exc.errno == errno.ELOOP:
                return "symlink"
            if st_exc.errno in (errno.EACCES, errno.EPERM):
                return "unreadable"
            continue
        if stat.S_ISLNK(st.st_mode):
            return "symlink"
        if not stat.S_ISREG(st.st_mode) or _is_posix_hardlink(st):
            return "non-regular"
        if os.name == "posix":
            if bool(st.st_mode & stat.S_IWOTH):
                return "world-writable"
            if strict_owner_only and (st.st_mode & 0o077) != 0:
                return "world-writable"
            if (st.st_mode & 0o444) == 0:
                return "unreadable"

    chain: List[BaseException] = []
    cur: Optional[BaseException] = exc
    seen_ids: Set[int] = set()
    while cur is not None and id(cur) not in seen_ids:
        seen_ids.add(id(cur))
        chain.append(cur)
        cur = cur.__cause__ if cur.__cause__ is not None else cur.__context__

    for item in chain:
        err_no = getattr(item, "errno", None)
        if err_no == errno.ELOOP:
            return "symlink"
        if err_no in (errno.EACCES, errno.EPERM):
            return "unreadable"
        if err_no == errno.EISDIR:
            return "non-regular"

    all_paths: List[Optional[Path]] = [*parent_dirs, *candidate_paths]
    _symlink_phrases = (
        "forbidden symlink",
        "symlink loop",
        "refusing symlink",
        "is a symlink",
    )
    for item in chain:
        if isinstance(item, FilePathError):
            stripped_fp = _strip_paths_from_message(str(item), all_paths)
            if (
                "outside allowed directories" in stripped_fp
                or "outside allowed roots" in stripped_fp
                or "violates allowed roots" in stripped_fp
            ):
                return "path-policy-error"
            if any(phrase in stripped_fp for phrase in _symlink_phrases):
                return "symlink"
            return "path-policy-error"

    stripped_msg = _strip_paths_from_message(str(exc), all_paths)
    if (
        "outside allowed directories" in stripped_msg
        or "outside allowed roots" in stripped_msg
        or "violates allowed roots" in stripped_msg
        or "allowed roots" in stripped_msg
        or "outside root" in stripped_msg
        or "escapes root" in stripped_msg
    ):
        return "path-policy-error"
    if any(phrase in stripped_msg for phrase in _symlink_phrases):
        return "symlink"
    if "non-regular" in stripped_msg or "hardlink" in stripped_msg:
        return "non-regular"
    if "not readable" in stripped_msg or "unreadable" in stripped_msg:
        return "unreadable"
    if "world-writable" in stripped_msg or (
        strict_owner_only and "refusing permissive permissions" in stripped_msg
    ):
        return "world-writable"
    if "journal/wal sidecar" in stripped_msg or "unexpected sqlite journal" in stripped_msg:
        return "unexpected-sidecar"
    if "missing" in stripped_msg and "signature" in stripped_msg:
        return "no-signature"
    if any(
        tok in stripped_msg
        for tok in ("signature", "digest", "hmac", "mismatch", "tamper", "corrupt", "orphan")
    ):
        return "tampered"
    return None


def _is_posix_hardlink(st: os.stat_result) -> bool:
    """Return True when a POSIX file stat result has multiple hard links (st_nlink > 1)."""
    return os.name == "posix" and int(getattr(st, "st_nlink", 1)) > 1


def _inspect_orphan_sqlite_sidecars_detail(
    db_path: Path, check_sym_fn: Any
) -> Tuple[Optional[str], Optional[Path]]:
    """Inspect orphan SQLite sidecars (.sig.json, -wal, -shm, -journal) returning (worst_reason, offending_path)."""
    worst: Optional[str] = None
    worst_path: Optional[Path] = None
    for sfx in (".sig.json", "-wal", "-shm", "-journal"):
        sc = Path(f"{db_path}{sfx}")
        try:
            st_sc = os.lstat(sc)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            reason = (
                "symlink"
                if exc.errno == errno.ELOOP
                else ("unreadable" if exc.errno in (errno.EACCES, errno.EPERM) else "unexpected-sidecar")
            )
            if worst is None or _ORPHAN_REASON_PRIORITY[reason] > _ORPHAN_REASON_PRIORITY[worst]:
                worst = reason
                worst_path = sc
            continue
        try:
            check_sym_fn(sc, label=f"SQLite sidecar ({sfx})")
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
        elif sfx == ".sig.json":
            reason = "orphan-signature"
        else:
            reason = "unexpected-sidecar"
        if worst is None or _ORPHAN_REASON_PRIORITY[reason] > _ORPHAN_REASON_PRIORITY[worst]:
            worst = reason
            worst_path = sc
    return worst, worst_path


def _inspect_orphan_sqlite_sidecars(db_path: Path, check_sym_fn: Any) -> Optional[str]:
    """Inspect orphan SQLite sidecars (.sig.json, -wal, -shm, -journal) when primary DB is absent."""
    worst, _ = _inspect_orphan_sqlite_sidecars_detail(db_path, check_sym_fn)
    return worst


def _find_present_sqlite_sidecar_hazard(
    db_path: Path,
    expected_health: str,
    check_sym_fn: Any,
) -> Optional[Path]:
    """Locate the specific SQLite sidecar causing a filesystem hazard when the primary DB itself is clean."""
    for sfx in ("-wal", "-shm", "-journal", ".sig.json"):
        sc = Path(f"{db_path}{sfx}")
        try:
            st_sc = os.lstat(sc)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            reason = (
                "symlink"
                if exc.errno == errno.ELOOP
                else ("unreadable" if exc.errno in (errno.EACCES, errno.EPERM) else None)
            )
            if reason == expected_health:
                return sc
            continue
        try:
            check_sym_fn(sc, label=f"SQLite sidecar ({sfx})")
        except ValueError:
            if expected_health == "symlink":
                return sc
            continue
        if stat.S_ISLNK(st_sc.st_mode):
            if expected_health == "symlink":
                return sc
            continue
        if not stat.S_ISREG(st_sc.st_mode) or _is_posix_hardlink(st_sc):
            if expected_health == "non-regular":
                return sc
            continue
        if os.name == "posix" and bool(st_sc.st_mode & stat.S_IWOTH):
            if expected_health == "world-writable":
                return sc
            continue
        if os.name == "posix" and (st_sc.st_mode & 0o444) == 0:
            if expected_health == "unreadable":
                return sc
    return None


def _open_regular_ro_stream(path: Path) -> Any:
    """Open a regular file read-only without blocking on FIFOs, symlinks, or POSIX hardlinks."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Non-regular file refused: {path}")
        if _is_posix_hardlink(st):
            raise ValueError(f"Hardlinked non-regular file refused (st_nlink={st.st_nlink}): {path}")
        if os.name == "posix" and (st.st_mode & 0o444) == 0:
            raise PermissionError(f"File is not readable: {path}")
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb")


def _compute_file_sha256_ro(path: Path, pfh: Any = None) -> str:
    open_ro_fn = _cmd_attr("_open_regular_ro_stream", _open_regular_ro_stream)
    digest = sha256()
    if pfh is not None and hasattr(pfh, "open_for_read"):
        with pfh.open_for_read(path, mode="rb", label="SQLite Index", log=False) as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    else:
        with open_ro_fn(path) as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest()


def _parse_nvd_years(raw_years: Optional[str]) -> Optional[Set[int]]:
    """Parse --years (single year, range, or comma list) into a validated set of ints."""
    if raw_years is None:
        return None
    try:
        return parse_nvd_years_spec(raw_years)
    except ValueError as exc:
        raise VppError(str(exc), exit_code=2) from exc
