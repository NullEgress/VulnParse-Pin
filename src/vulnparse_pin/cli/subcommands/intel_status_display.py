# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import errno
import inspect
import os
from pathlib import Path
import stat
from typing import Any, Dict, List, Mapping, Optional, Tuple

from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.intel_freshness import _ORPHAN_REASON_PRIORITY
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.storage.db import (
    _check_no_symlinks_or_loops, _lstat_supports_dir_fd, open_dir_pinned_nofollow,
)

def _sanitize_intel_terminal_text(
    value: Any,
    *,
    max_chars: Optional[int] = None,
    multiline: bool = False,
) -> str:
    if value is None:
        return ""
    from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

    return sanitize_terminal_text(value, max_chars=max_chars, multiline=multiline)


def _resolve_intel_app_paths(app_paths_cls: Any, args: Any) -> AppPaths:
    """Resolve AppPaths while safely forwarding optional cache_dir_override when supported."""
    portable = getattr(args, "portable", None)
    cache_override = getattr(args, "intel_cache_dir", None)
    resolve_fn = app_paths_cls.resolve
    if cache_override is not None:
        try:
            sig = inspect.signature(resolve_fn)
            accepts_override = any(
                p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "cache_dir_override"
                for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            accepts_override = False
        if accepts_override:
            return resolve_fn(portable=portable, cache_dir_override=cache_override)
    return resolve_fn(portable=portable)


def _derive_freshness_label(entry: Mapping[str, Any]) -> str:
    present = bool(entry.get("present"))
    health = str(entry.get("health") or "unknown").strip().lower()
    sq = entry.get("sqlite")
    sq_map = sq if isinstance(sq, Mapping) else None
    sq_health = str(sq_map.get("health") or "missing").strip().lower() if sq_map is not None else "valid"
    sq_unhealthy = (
        sq_map is not None
        and sq_health not in ("valid", "missing", "")
        and (bool(sq_map.get("present")) or sq_health != "unknown")
    )
    if sq_unhealthy:
        return "unhealthy"
    if not present or health == "missing":
        return "missing"
    if health != "valid":
        return "unhealthy"
    if entry.get("fresh") is False or entry.get("stale") is True:
        return "stale"
    if entry.get("fresh") is True or entry.get("stale") is False:
        return "fresh"
    return "unknown"


def _render_intel_status_table(
    report: Mapping[str, Dict[str, Any]],
    *,
    cache_dir: Path,
    offline: bool,
) -> None:
    safe_cache_dir = _sanitize_intel_terminal_text(cache_dir)
    mode_tag = " [offline]" if offline else ""
    print(f"Threat-Intel Cache Status ({safe_cache_dir}){mode_tag}:")
    print(
        f"  {'Feed':<15} {'Status':<8} {'Integrity':<18} {'Age':<6} {'Freshness':<10} {'Rows':<9} Details"
    )
    print(
        f"  {'-' * 15} {'-' * 8} {'-' * 18} {'-' * 6} {'-' * 10} {'-' * 9} {'-' * 24}"
    )

    next_steps: List[Tuple[str, str]] = []
    for k, v in report.items():
        safe_feed = _sanitize_intel_terminal_text(k)
        status_str = "present" if v.get("present") else "missing"
        health = _sanitize_intel_terminal_text(v.get("health", "unknown"))
        age_str = _sanitize_intel_terminal_text(v.get("age_display") or "n/a") or "n/a"
        freshness_str = _derive_freshness_label(v)

        if "rows" in v and v.get("rows") is not None:
            rows_val = str(int(v["rows"]))
        elif isinstance(v.get("sqlite"), Mapping) and v["sqlite"].get("rows") is not None:
            rows_val = str(int(v["sqlite"]["rows"]))
        else:
            rows_val = "-"

        detail_parts: List[str] = [f"integrity={health}"]
        if v.get("fresh") is not None:
            detail_parts.append(f"fresh={bool(v['fresh'])}")
        if "feed_files" in v:
            detail_parts.append(f"feed_files={int(v['feed_files'])}")
        if v.get("updated_at"):
            detail_parts.append(f"updated_at={_sanitize_intel_terminal_text(v['updated_at'])}")
        elif v.get("last_updated"):
            detail_parts.append(f"last_updated={_sanitize_intel_terminal_text(v['last_updated'])}")
        elif v.get("vulncheck_last_updated") or v.get("euvd_last_updated"):
            vc_ts = v.get("vulncheck_last_updated") or v.get("euvd_last_updated")
            detail_parts.append(f"last_updated={_sanitize_intel_terminal_text(vc_ts)}")

        if k == "vulncheck_euvd" and v.get("present"):
            detail_parts.append(
                f"(vulncheck_kev={int(v.get('vulncheck_kev_count') or 0)}, "
                f"euvd={int(v.get('euvd_count') or 0)}, "
                f"euvd_exploited={int(v.get('euvd_exploited_count') or 0)})"
            )

        sq = v.get("sqlite")
        if isinstance(sq, Mapping):
            sq_health = _sanitize_intel_terminal_text(sq.get("health", "unknown"))
            sq_ts = (
                f", updated_at={_sanitize_intel_terminal_text(sq['updated_at'])}"
                if sq.get("updated_at")
                else ""
            )
            sq_err = (
                f", error={_sanitize_intel_terminal_text(sq['error'], max_chars=240)}"
                if sq.get("error")
                else ""
            )
            detail_parts.append(f"sqlite={sq_health}(rows={sq.get('rows', 0)}{sq_ts}{sq_err})")

        err_val = v.get("error")
        if err_val:
            detail_parts.append(f"error={_sanitize_intel_terminal_text(err_val, max_chars=240)}")

        details_str = " | ".join(detail_parts) if detail_parts else "-"
        print(
            f"  {safe_feed:<15} {status_str:<8} {health:<18} {age_str:<6} "
            f"{freshness_str:<10} {rows_val:<9} {details_str}"
        )

        rec_action = _sanitize_intel_terminal_text(v.get("recommended_action") or "")
        if rec_action and rec_action != "Up to date":
            next_steps.append((safe_feed, rec_action))

    if next_steps:
        print("\nNext Steps:")
        for feed_label, action_hint in next_steps:
            print(f"  - {feed_label}: {action_hint}")


def _nvd_health_priority(reason: Optional[str]) -> int:
    norm = str(reason or "").strip().lower()
    if norm in _ORPHAN_REASON_PRIORITY:
        return _ORPHAN_REASON_PRIORITY[norm]
    if norm == "path-policy-error":
        return 25
    if norm in ("tampered", "corrupt"):
        return 15
    if norm == "error":
        return 5
    return 0


def _count_nvd_feed_files_pinned_ro(
    paths: AppPaths,
) -> Tuple[int, Optional[str], Optional[str], Optional[Path]]:
    """
    Enumerate `paths.nvd_feeds_dir` read-only via `open_dir_pinned_nofollow` + `os.listdir(fd)`
    + `os.lstat(entry, dir_fd=fd)`, gracefully returning `(0, None, None, None)` when the cold cache
    directory does not yet exist and rejecting symlinks / FIFOs / world-writable entries fail-closed.
    """
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    for dpath, dlabel in (
        (paths.cache_dir, "Cache Directory"),
        (paths.nvd_dir, "NVD Cache Directory"),
        (paths.nvd_feeds_dir, "NVD Feeds Directory"),
    ):
        try:
            check_sym_fn(dpath, label=dlabel)
        except ValueError as exc:
            return 0, "symlink", str(exc), dpath

    try:
        fd = open_dir_pinned_nofollow(
            paths.nvd_feeds_dir,
            label="NVD Feeds Directory",
            error_cls=ValueError,
        )
    except (FileNotFoundError, NotADirectoryError):
        return 0, None, None, None
    except ValueError as exc:
        msg_l = str(exc).lower()
        return 0, ("symlink" if "symlink" in msg_l else "non-regular"), str(exc), paths.nvd_feeds_dir
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return 0, "symlink", str(exc), paths.nvd_feeds_dir
        if exc.errno == errno.ENOTDIR:
            return 0, "non-regular", str(exc), paths.nvd_feeds_dir
        if exc.errno in (errno.EACCES, errno.EPERM):
            return 0, "unreadable", str(exc), paths.nvd_feeds_dir
        return 0, "error", str(exc), paths.nvd_feeds_dir

    use_dir_fd = _lstat_supports_dir_fd(os.lstat)
    count = 0
    worst_health: Optional[str] = None
    worst_err: Optional[str] = None
    worst_path: Optional[Path] = None

    def _record_hazard(reason: str, err_msg: str, ent_path: Path) -> None:
        nonlocal worst_health, worst_err, worst_path
        if worst_health is None or _nvd_health_priority(reason) > _nvd_health_priority(worst_health):
            worst_health = reason
            worst_err = err_msg
            worst_path = ent_path

    try:
        entries = sorted(os.listdir(fd))
        for entry in entries:
            if entry in ("", ".", ".."):
                continue
            ent_path = paths.nvd_feeds_dir / entry
            try:
                st_ent = (
                    os.lstat(entry, dir_fd=fd)
                    if use_dir_fd
                    else os.lstat(ent_path)
                )
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    _record_hazard("symlink", str(exc), ent_path)
                elif exc.errno in (errno.EACCES, errno.EPERM):
                    _record_hazard("unreadable", str(exc), ent_path)
                else:
                    _record_hazard("error", str(exc), ent_path)
                continue

            if stat.S_ISLNK(st_ent.st_mode):
                _record_hazard("symlink", f"Refusing symlink NVD feed entry: {entry}", ent_path)
                continue
            if not stat.S_ISREG(st_ent.st_mode):
                _record_hazard("non-regular", f"Refusing non-regular NVD feed entry: {entry}", ent_path)
                continue
            if os.name == "posix":
                if bool(st_ent.st_mode & stat.S_IWOTH):
                    _record_hazard("world-writable", f"World-writable NVD feed entry: {entry}", ent_path)
                    continue
                if (st_ent.st_mode & 0o444) == 0:
                    _record_hazard("unreadable", f"Unreadable NVD feed entry: {entry}", ent_path)
                    continue
            if entry.endswith(".json.gz"):
                count += 1
    finally:
        os.close(fd)
    if worst_health is not None:
        return 0, worst_health, worst_err, worst_path
    return count, None, None, None
