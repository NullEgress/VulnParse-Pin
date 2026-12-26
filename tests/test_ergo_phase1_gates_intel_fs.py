# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 1 v2.2.1/ergo adversarial gate tests for intel health/scope, pinned FS/logging, and RO diff --re-enrich."""

from __future__ import annotations

import errno
import gzip
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import sqlite3
import stat
from types import SimpleNamespace
from typing import Any, Dict
from unittest.mock import patch

import pytest

from vulnparse_pin.app.bootstrap import _StderrOnlyLogger, initialize_runtime
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands.diff_cmd import run_diff_command
from vulnparse_pin.cli.subcommands.intel_cmd import run_intel_command
from vulnparse_pin.cli.subcommands.intel_health import (
    _check_feed_health,
    _inspect_sqlite_health,
    _inspect_vulncheck_euvd_cache_status,
    _verify_sqlite_caches_fail_closed,
    _verify_sqlite_sig_ro,
)
from vulnparse_pin.core.apppaths import AppPaths, _assert_no_symlink_components, _harden_dir
from vulnparse_pin.core.classes.dataclass import FeedCachePolicy, FeedSpec, RunContext, Services
from vulnparse_pin.core.diff_engine import (
    DiffReport,
    DiffSummary,
    HandoffVerificationResult,
    RunMetadataDelta,
    ShadowAssetsDelta,
)
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import ensure_run
from vulnparse_pin.utils.feed_cache import FeedCacheManager
from vulnparse_pin.utils.logger import ConsoleFormatter, FileFormatter, LoggerWrapper
from vulnparse_pin.utils.vulncheck_euvd import DEFAULT_CACHE_FILENAME, VulnCheckEuvdCache, VulnCheckKevRecord


def _isolated_paths(root: Path) -> AppPaths:
    cache_dir = root / "cache"
    return AppPaths(
        portable=True,
        base_dir=root,
        config_dir=root / "config",
        data_dir=root / "data",
        cache_dir=cache_dir,
        log_dir=root / "logs",
        output_dir=root / "outputs",
        nvd_dir=cache_dir / "nvd",
        nvd_feeds_dir=cache_dir / "nvd" / "feeds",
        kev_dir=cache_dir / "kev",
        epss_dir=cache_dir / "epss",
        exploitdb_dir=cache_dir / "exploit_db",
    )


def _feed_specs() -> Dict[str, FeedSpec]:
    return {
        "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
        "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
        "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
    }


def _make_feed_cache(root: Path, paths: AppPaths, *, enforce_roots_on_read: bool = False, allowed_roots: list[Path] | None = None) -> FeedCacheManager:
    paths.ensure_dirs()
    logger = _StderrOnlyLogger("ERROR")
    eff_root = allowed_roots[0] if allowed_roots else root
    pfh = PermFileHandler(
        logger=logger,
        root_dir=eff_root,
        allowed_roots=allowed_roots if allowed_roots is not None else [root],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=enforce_roots_on_read,
        enforce_roots_on_write=True,
    )
    return FeedCacheManager(
        cache_dir=paths.cache_dir,
        pfh=pfh,
        logger=logger,
        specs=_feed_specs(),
        policy=FeedCachePolicy(default_ttl_hours=24, ttl_hours={}),
        nvd_feeds_dir=paths.nvd_feeds_dir,
    )


def _create_signed_sqlite(db_path: Path, table_name: str = "nvd_records") -> Path:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(f"CREATE TABLE IF NOT EXISTS {table_name} (id TEXT PRIMARY KEY)")
        conn.execute(f"INSERT OR REPLACE INTO {table_name} VALUES ('CVE-2025-0001')")
        conn.commit()
    finally:
        conn.close()
    os.chmod(db_path, 0o600)
    digest = hashlib.sha256(db_path.read_bytes()).hexdigest()
    sig_path = Path(f"{db_path}.sig.json")
    sig_path.write_text(
        json.dumps({"mode": "sha256", "digest": digest, "signature": digest}),
        encoding="utf-8",
    )
    os.chmod(sig_path, 0o600)
    return sig_path


def test_intel_health_and_status_reject_symlinks_and_orphan_sidecars(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if os.name == "nt":
        return

    monkeypatch.delenv("VP_SQLITE_HMAC_KEY", raising=False)
    monkeypatch.delenv("VP_FEED_CACHE_HMAC_KEY", raising=False)

    # 1. Cold read-only `intel status` gracefully reports feed_files=0 without creating directories/DBs
    cold_ws = tmp_path / "cold_ws"
    cold_ws.mkdir(mode=0o700)
    monkeypatch.chdir(cold_ws)
    assert cli_main(["intel", "status", "--portable", "--json"]) == 0
    cold_json = json.loads(capsys.readouterr().out)
    assert cold_json["nvd"]["health"] == "missing"
    assert cold_json["nvd"]["feed_files"] == 0
    assert not list(cold_ws.rglob("*.sqlite3"))

    # 2. Pinned NVD feed directory enumeration counts regular .json.gz and rejects symlink/FIFO entries & ancestor symlinks
    p_paths = AppPaths.resolve(portable=True)
    p_paths.ensure_dirs()
    gz_path = p_paths.nvd_feeds_dir / "2025.json.gz"
    with gzip.open(gz_path, "wb") as gz_fh:
        gz_fh.write(b'{"vulnerabilities": []}')
    os.chmod(gz_path, 0o600)
    _create_signed_sqlite(p_paths.cache_dir / "nvd_cache.sqlite3", "nvd_records")

    assert cli_main(["intel", "status", "--portable", "--feed", "nvd", "--json"]) == 0
    nvd_valid = json.loads(capsys.readouterr().out)["nvd"]
    assert nvd_valid["health"] == "valid"
    assert nvd_valid["feed_files"] == 1

    outside_gz = tmp_path / "outside.json.gz"
    outside_gz.write_bytes(gz_path.read_bytes())
    sym_gz = p_paths.nvd_feeds_dir / "2026.json.gz"
    sym_gz.symlink_to(outside_gz)
    assert cli_main(["intel", "status", "--portable", "--feed", "nvd", "--json"]) == 0
    nvd_sym_entry = json.loads(capsys.readouterr().out)["nvd"]
    assert nvd_sym_entry["health"] == "symlink"
    assert nvd_sym_entry["feed_files"] == 0
    sym_gz.unlink()

    fifo_gz = p_paths.nvd_feeds_dir / "fifo.json.gz"
    os.mkfifo(fifo_gz)
    try:
        assert cli_main(["intel", "status", "--portable", "--feed", "nvd", "--json"]) == 0
        nvd_fifo = json.loads(capsys.readouterr().out)["nvd"]
        assert nvd_fifo["health"] == "non-regular"
    finally:
        fifo_gz.unlink()

    # Symlinked nvd_feeds_dir itself is rejected fail-closed as symlink
    from vulnparse_pin.cli.subcommands.intel_cmd import _count_nvd_feed_files_pinned_ro

    real_feeds_backup = tmp_path / "real_feeds_backup"
    p_paths.nvd_feeds_dir.rename(real_feeds_backup)
    p_paths.nvd_feeds_dir.symlink_to(real_feeds_backup)
    assert _count_nvd_feed_files_pinned_ro(p_paths)[1] == "symlink"
    assert cli_main(["intel", "status", "--portable", "--feed", "nvd", "--json"]) == 1
    p_paths.nvd_feeds_dir.unlink()
    real_feeds_backup.rename(p_paths.nvd_feeds_dir)

    # 3. Orphan SQLite sidecars (.sig.json, -wal, -shm, -journal) when primary .sqlite3 is absent
    sq_dir = tmp_path / "orphan_sq"
    sq_paths = _isolated_paths(sq_dir)
    sq_paths.ensure_dirs()
    kev_sq = sq_paths.cache_dir / "kev_cache.sqlite3"
    kev_sig = Path(f"{kev_sq}.sig.json")

    # 3a. Regular orphan .sig.json -> _inspect_sqlite_health="orphan-signature", fail-closed when allow_stale_sig=False
    kev_sig.write_text('{"mode": "sha256", "digest": "00", "signature": "00"}', encoding="utf-8")
    os.chmod(kev_sig, 0o600)
    insp_orphan_sig = _inspect_sqlite_health(kev_sq, "kev_records")
    assert insp_orphan_sig["present"] is True
    assert insp_orphan_sig["health"] == "orphan-signature"
    with pytest.raises(VppError, match="orphan-signature"):
        _verify_sqlite_caches_fail_closed(sq_paths, allow_stale_sig=False)
    # allow_stale_sig=True permits clean regular orphan .sig.json for regeneration...
    _verify_sqlite_caches_fail_closed(sq_paths, allow_stale_sig=True)

    # 3b. ...but EVEN under allow_stale_sig=True, world-writable, FIFO, and symlink orphan .sig.json hard-fail!
    os.chmod(kev_sig, 0o666)
    try:
        assert _inspect_sqlite_health(kev_sq, "kev_records")["health"] == "world-writable"
        with pytest.raises(VppError, match="world-writable"):
            _verify_sqlite_caches_fail_closed(sq_paths, allow_stale_sig=True)
    finally:
        kev_sig.unlink()

    os.mkfifo(kev_sig)
    try:
        assert _inspect_sqlite_health(kev_sq, "kev_records")["health"] == "non-regular"
        with pytest.raises(VppError, match="non-regular"):
            _verify_sqlite_caches_fail_closed(sq_paths, allow_stale_sig=True)
    finally:
        kev_sig.unlink()

    kev_sig.symlink_to(outside_gz)
    try:
        assert _inspect_sqlite_health(kev_sq, "kev_records")["health"] == "symlink"
        with pytest.raises(VppError, match="symlink"):
            _verify_sqlite_caches_fail_closed(sq_paths, allow_stale_sig=True)
    finally:
        kev_sig.unlink()

    # 3c. Orphan -wal/-shm/-journal sidecars classify and hard-fail even under allow_stale_sig=True
    kev_wal = Path(f"{kev_sq}-wal")
    kev_wal.write_bytes(b"wal")
    os.chmod(kev_wal, 0o600)
    try:
        assert _inspect_sqlite_health(kev_sq, "kev_records")["health"] == "unexpected-sidecar"
        with pytest.raises(VppError, match="unexpected-sidecar"):
            _verify_sqlite_caches_fail_closed(sq_paths, allow_stale_sig=True)
    finally:
        kev_wal.unlink()

    # 4. _check_feed_health inspects parent symlinks, non-regular FIFOs, and orphan sidecars (.sha256, .meta, .integrity.json)
    fc_root = tmp_path / "fc_health"
    fc_paths = _isolated_paths(fc_root)
    fc = _make_feed_cache(fc_root, fc_paths)
    kev_data, kev_sha, kev_meta = fc.resolve("kev")
    kev_data.parent.mkdir(parents=True, exist_ok=True)
    kev_integrity = Path(f"{kev_data}.integrity.json")
    kev_legacy_meta = Path(f"{kev_data}.meta")

    for orphan_sc in (kev_sha, kev_meta, kev_legacy_meta, kev_integrity):
        assert orphan_sc is not None
        orphan_sc.symlink_to(outside_gz)
        res_sym = _check_feed_health(fc, "kev")
        assert res_sym["present"] is True
        assert res_sym["health"] == "symlink"
        orphan_sc.unlink()

        os.mkfifo(orphan_sc)
        res_fifo = _check_feed_health(fc, "kev")
        assert res_fifo["present"] is True
        assert res_fifo["health"] == "non-regular"
        orphan_sc.unlink()

    # FIFO at data_path rejected without hanging; load_meta PermissionError never crashes unhandled
    os.mkfifo(kev_data)
    try:
        assert _check_feed_health(fc, "kev")["health"] == "non-regular"
    finally:
        kev_data.unlink()

    fc.write_atomic(
        "kev",
        b'{"vulnerabilities": []}',
        source_url="https://example.test/kev.json",
        mode="Offline",
        validated=True,
        checksum_src="local",
    )
    with patch.object(fc, "load_meta", side_effect=PermissionError(errno.EACCES, "Permission denied")):
        res_perm = _check_feed_health(fc, "kev")
        assert res_perm["health"] == "unreadable"

    # 5. _inspect_vulncheck_euvd_cache_status checks parent cache_dir symlinks and <db>.lock symlinks
    vc_dir = tmp_path / "vc_dir"
    vc_dir.mkdir(mode=0o700)
    vc_cache = VulnCheckEuvdCache(cache_dir=vc_dir)
    vc_cache.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-1111")], source="unit.json")

    lock_file = vc_dir / f"{DEFAULT_CACHE_FILENAME}.lock"
    if os.path.lexists(str(lock_file)):
        lock_file.unlink()
    lock_file.symlink_to(outside_gz)
    assert _inspect_vulncheck_euvd_cache_status(vc_dir)["health"] == "symlink"
    lock_file.unlink()

    sym_vc_dir = tmp_path / "sym_vc_dir"
    sym_vc_dir.symlink_to(vc_dir)
    assert _inspect_vulncheck_euvd_cache_status(sym_vc_dir)["health"] == "symlink"


def test_intel_health_classifies_eacces_path_policy_and_world_writable_without_substring_spoofing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if os.name == "nt":
        return

    monkeypatch.delenv("VP_SQLITE_HMAC_KEY", raising=False)
    monkeypatch.delenv("VP_FEED_CACHE_HMAC_KEY", raising=False)

    # Adversarial parent path containing every historical substring spoof token
    spoof_root = tmp_path / "permission_dir" / "group_dir" / "world-writable_spoof" / "symlink_spoof"
    paths = _isolated_paths(spoof_root)
    paths.ensure_dirs()

    # 1. Missing signature in spoofed directory -> "no-signature" (never spoofed as "world-writable" or "symlink")
    sq = paths.cache_dir / "nvd_cache.sqlite3"
    sig = _create_signed_sqlite(sq, "nvd_records")
    sig.unlink()
    assert _verify_sqlite_sig_ro(sq, sig) == "no-signature"
    assert _inspect_sqlite_health(sq, "nvd_records")["health"] == "no-signature"

    vc_cache = VulnCheckEuvdCache(cache_dir=paths.cache_dir)
    vc_cache.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-2222")], source="s.json")
    vc_cache.sig_path.unlink()
    assert _inspect_vulncheck_euvd_cache_status(paths.cache_dir)["health"] == "no-signature"

    # Rebuild signed SQLite & VulnCheck caches in spoofed path
    sig = _create_signed_sqlite(sq, "nvd_records")
    if vc_cache.db_path.exists():
        vc_cache.db_path.unlink()
    vc_cache = VulnCheckEuvdCache(cache_dir=paths.cache_dir)
    vc_cache.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-2222")], source="s.json")

    fc = _make_feed_cache(spoof_root, paths)
    fc.write_atomic(
        "epss",
        b"cve,epss,percentile\nCVE-2025-2222,0.5,0.9\n",
        source_url="https://example.test/epss.csv",
        mode="Offline",
        validated=True,
        checksum_src="local",
    )
    assert _inspect_sqlite_health(sq, "nvd_records")["health"] == "valid"
    assert _check_feed_health(fc, "epss")["health"] == "valid"
    assert _inspect_vulncheck_euvd_cache_status(paths.cache_dir)["health"] == "valid"

    # 2. EACCES (even when file mode is 0o600, e.g. UID mismatch simulated via open_for_read EACCES) -> "unreadable"
    other_root = tmp_path / "disjoint_allowed_root"
    other_root.mkdir(mode=0o700)
    restricted_pfh = PermFileHandler(
        logger=_StderrOnlyLogger("ERROR"),
        root_dir=other_root,
        allowed_roots=[other_root],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
    )
    # FilePathError (root policy confinement, NOT a symlink) -> "path-policy-error"
    assert _verify_sqlite_sig_ro(sq, sig, pfh=restricted_pfh) == "path-policy-error"
    assert _inspect_sqlite_health(sq, "nvd_records", pfh=restricted_pfh)["health"] == "path-policy-error"

    fc_restricted = _make_feed_cache(
        spoof_root,
        paths,
        enforce_roots_on_read=True,
        allowed_roots=[other_root],
    )
    assert _check_feed_health(fc_restricted, "epss")["health"] == "path-policy-error"

    restricted_write_pfh = PermFileHandler(
        logger=_StderrOnlyLogger("ERROR"),
        root_dir=other_root,
        allowed_roots=[other_root],
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
    )
    assert _inspect_vulncheck_euvd_cache_status(paths.cache_dir, pfh=restricted_write_pfh)["health"] == "path-policy-error"

    # EACCES via OS PermissionError(errno.EACCES, ...) -> "unreadable" (never "world-writable")
    eacces_err = PermissionError(errno.EACCES, "Permission denied", str(sq))
    with patch.object(fc.pfh, "open_for_read", side_effect=eacces_err):
        assert _verify_sqlite_sig_ro(sq, sig, pfh=fc.pfh) == "unreadable"
        assert _check_feed_health(fc, "epss")["health"] == "unreadable"
    assert (
        _inspect_sqlite_health(
            sq,
            "nvd_records",
            sig_fn=lambda: (_ for _ in ()).throw(eacces_err),
        )["health"]
        == "unreadable"
    )

    # 3. Genuine S_IWOTH (0o666) still classifies as "world-writable"
    epss_data, _, _ = fc.resolve("epss")
    os.chmod(sq, 0o666)
    os.chmod(epss_data, 0o666)
    try:
        assert _inspect_sqlite_health(sq, "nvd_records")["health"] == "world-writable"
        assert _check_feed_health(fc, "epss")["health"] == "world-writable"
    finally:
        os.chmod(sq, 0o600)
        os.chmod(epss_data, 0o600)

    # 4. Plain-text `intel status` surfaces feed_files, updated_at/last_updated, and sanitizes `error`
    monkeypatch.chdir(spoof_root)
    injected_err = "bad\x1b[31mRED\x1b[0m\x1b]0;OWNED\x07\x9b32mC1\u202eBIDI\nNEXT"
    injected_vc_resp = {
        "present": True,
        "path": str(paths.cache_dir / DEFAULT_CACHE_FILENAME),
        "health": "unreadable",
        "rows": 0,
        "vulncheck_kev_count": 0,
        "euvd_count": 0,
        "euvd_exploited_count": 0,
        "vulncheck_last_updated": "2026-04-01T00:00:00Z",
        "error": injected_err,
    }
    with patch(
        "vulnparse_pin.cli.commands._inspect_vulncheck_euvd_cache_status",
        return_value=injected_vc_resp,
    ), patch(
        "vulnparse_pin.cli.subcommands.intel_cmd._inspect_vulncheck_euvd_cache_status",
        return_value=injected_vc_resp,
    ), patch(
        "vulnparse_pin.cli.commands.AppPaths.resolve",
        return_value=paths,
    ), patch(
        "vulnparse_pin.cli.subcommands.intel_cmd.AppPaths.resolve",
        return_value=paths,
    ):
        rc = run_intel_command(SimpleNamespace(action="status", feed="all", json_output=False, portable=True))
    assert rc == 0
    plain_out = capsys.readouterr().out
    assert "feed_files=0" in plain_out
    assert "updated_at=" in plain_out
    assert "last_updated=" in plain_out
    assert "error=badREDC1BIDI NEXT" in plain_out
    assert "\x1b" not in plain_out
    assert "\x9b" not in plain_out
    assert "\u202e" not in plain_out


def test_intel_sync_feed_scope_rejects_mismatched_external_and_cross_feed_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "scope_ws"
    ws.mkdir(mode=0o700)
    monkeypatch.chdir(ws)

    vc_snap = ws / "vc.json"
    vc_snap.write_text(json.dumps([{"cve": "CVE-2025-3001", "vulncheck_ransomware": True}]), encoding="utf-8")
    euvd_snap = ws / "euvd.json"
    euvd_snap.write_text(
        json.dumps([{"id": "EUVD-2025-3001", "aliases": "CVE-2025-3001", "exploited": True, "baseScore": 8.8}]),
        encoding="utf-8",
    )
    stub_file = ws / "stub.json"
    stub_file.write_text("{}", encoding="utf-8")

    mismatched_argvs = [
        # External flags with mismatched --feed
        ["intel", "sync", "--portable", "--feed", "kev", "--vulncheck-kev", str(vc_snap)],
        ["intel", "sync", "--portable", "--feed", "euvd", "--vulncheck-kev", str(vc_snap)],
        ["intel", "sync", "--portable", "--feed", "nvd", "--vulncheck-online"],
        ["intel", "sync", "--portable", "--feed", "euvd", "--vulncheck-online"],
        ["intel", "sync", "--portable", "--feed", "kev", "--euvd", str(euvd_snap)],
        ["intel", "sync", "--portable", "--feed", "vulncheck", "--euvd", str(euvd_snap)],
        ["intel", "sync", "--portable", "--feed", "nvd", "--euvd-online"],
        ["intel", "sync", "--portable", "--feed", "vulncheck", "--euvd-online"],
        # Legacy source flags with mismatched --feed
        ["intel", "sync", "--portable", "--feed", "kev", "--nvd", str(stub_file)],
        ["intel", "sync", "--portable", "--feed", "kev", "--years", "2025"],
        ["intel", "sync", "--portable", "--feed", "nvd", "--ghsa", str(stub_file)],
        ["intel", "sync", "--portable", "--feed", "ghsa", "--osv", str(stub_file)],
        ["intel", "sync", "--portable", "--feed", "epss", "--kev-feed", str(stub_file)],
        ["intel", "sync", "--portable", "--feed", "kev", "--epss-feed", str(stub_file)],
        ["intel", "sync", "--portable", "--feed", "kev", "--exploit-db", str(stub_file)],
    ]

    with patch("vulnparse_pin.cli.subcommands.intel_cmd.initialize_runtime") as init_spy:
        for argv in mismatched_argvs:
            rc = cli_main(argv)
            assert rc == 2, f"Expected exit code 2 for mismatched argv={argv}, got {rc}"
        # Direct run_intel_command invocation (bypassing argparse) also enforces closed feed allowlist
        with pytest.raises(VppError) as exc_bad_feed:
            run_intel_command(SimpleNamespace(action="sync", feed="unknown_feed", portable=True))
        assert exc_bad_feed.value.exit_code == 2

        with pytest.raises(VppError) as exc_cross:
            run_intel_command(
                SimpleNamespace(
                    action="sync",
                    feed="vulncheck",
                    vulncheck_kev=str(vc_snap),
                    euvd=str(euvd_snap),
                    portable=True,
                )
            )
        assert exc_cross.value.exit_code == 2
        assert init_spy.call_count == 0

    capsys.readouterr()
    # Scoped --feed vulncheck and --feed euvd and --feed all ext-only shorthand all succeed cleanly
    assert cli_main(["intel", "sync", "--portable", "--feed", "vulncheck", "--vulncheck-kev", str(vc_snap)]) == 0
    out_vc = capsys.readouterr().out
    assert "vulncheck_kev" in out_vc and "euvd" not in out_vc

    assert cli_main(["intel", "sync", "--portable", "--feed", "euvd", "--euvd", str(euvd_snap)]) == 0
    out_euvd = capsys.readouterr().out
    assert "euvd" in out_euvd and "vulncheck_kev" not in out_euvd

    assert (
        cli_main(
            [
                "intel",
                "sync",
                "--portable",
                "--feed",
                "all",
                "--vulncheck-kev",
                str(vc_snap),
                "--euvd",
                str(euvd_snap),
            ]
        )
        == 0
    )
    out_both = capsys.readouterr().out
    assert "vulncheck_kev" in out_both and "euvd" in out_both


def test_pinned_apppaths_logger_and_deferral_tx_reject_symlink_ancestors_and_hardlinks(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if os.name == "nt":
        return

    # 1. AppPaths.ensure_dirs & _harden_dir pinned traversal rejects symlink ancestors & leaves targets untouched
    real_outside = tmp_path / "real_outside"
    real_outside.mkdir(mode=0o755)
    os.chmod(real_outside, 0o755)
    sym_anc = tmp_path / "sym_ancestor"
    sym_anc.symlink_to(real_outside)

    bad_paths = _isolated_paths(sym_anc / "vpp_app")
    with pytest.raises(ValueError, match="symlink"):
        bad_paths.ensure_dirs()
    assert stat.S_IMODE(os.lstat(real_outside).st_mode) == 0o755

    with pytest.raises(ValueError, match="symlink"):
        _harden_dir(sym_anc, 0o700)
    assert stat.S_IMODE(os.lstat(real_outside).st_mode) == 0o755

    with pytest.raises(ValueError, match="symlink"):
        _assert_no_symlink_components(sym_anc / "child")

    good_paths = _isolated_paths(tmp_path / "clean_app")
    good_paths.ensure_dirs()
    assert stat.S_IMODE(os.lstat(good_paths.config_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(good_paths.log_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(good_paths.output_dir).st_mode) == 0o750

    # FeedCacheManager.from_ctx also uses mkdir_parents_pinned and rejects symlinked cache_dir ancestor
    bad_ctx = RunContext(
        paths=bad_paths,
        pfh=SimpleNamespace(dir_mode=0o700),
        logger=_StderrOnlyLogger("ERROR"),
        services=None,
    )
    with pytest.raises(ValueError, match="symlink"):
        FeedCacheManager.from_ctx(bad_ctx, specs=_feed_specs(), policy=FeedCachePolicy(24, {}))

    # 2. LoggerWrapper + _PinnedNoFollowFileHandler reject symlink ancestors, symlink leaves, hardlinks, and FIFOs
    with pytest.raises(ValueError, match="symlink"):
        LoggerWrapper(str(sym_anc / "logs" / "app.log"))

    log_dir = tmp_path / "pinned_logs"
    log_dir.mkdir(mode=0o700)

    victim_file = tmp_path / "victim.txt"
    victim_file.write_text("UNTOUCHED\n", encoding="utf-8")

    # 2a. Symlink leaf log file
    sym_log = log_dir / "sym.log"
    sym_log.symlink_to(victim_file)
    with pytest.raises(ValueError, match="symlink"):
        LoggerWrapper(str(sym_log))
    assert victim_file.read_text(encoding="utf-8") == "UNTOUCHED\n"

    # 2b. Dangling symlink leaf log file
    ghost_target = tmp_path / "ghost.txt"
    dangling_log = log_dir / "dangling.log"
    dangling_log.symlink_to(ghost_target)
    with pytest.raises(ValueError, match="symlink"):
        LoggerWrapper(str(dangling_log))
    assert not ghost_target.exists()

    # 2c. Hardlinked leaf log file (st_nlink == 2) rejected fail-closed
    hardlink_log = log_dir / "hardlinked.log"
    os.link(victim_file, hardlink_log)
    with pytest.raises(ValueError, match="hardlink"):
        LoggerWrapper(str(hardlink_log))
    assert victim_file.read_text(encoding="utf-8") == "UNTOUCHED\n"

    # 2d. Pre-planted FIFO log file rejected without blocking
    fifo_log = log_dir / "fifo.log"
    os.mkfifo(fifo_log)
    try:
        with pytest.raises(ValueError, match="non-regular"):
            LoggerWrapper(str(fifo_log))
    finally:
        fifo_log.unlink()

    # 2e. Clean log file is created 0o600, and ConsoleFormatter/FileFormatter strip ANSI/OSC/C1/BiDi
    clean_log = log_dir / "clean.log"
    lw = LoggerWrapper(str(clean_log), log_level="INFO")
    try:
        st_log = os.lstat(clean_log)
        assert stat.S_ISREG(st_log.st_mode)
        assert stat.S_IMODE(st_log.st_mode) == 0o600

        hostile_msg = "alert \x1b[31mCSI\x1b]52;c;ZWNobw==\x07\x9b33mC1\u202eBIDI\x00END"
        hostile_label = "LBL\x1b[35m\u202e\nFORGED"
        rec = logging.LogRecord(
            name="vulnparse",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg=hostile_msg,
            args=(),
            exc_info=None,
        )
        rec.label = hostile_label
        file_rendered = FileFormatter().format(rec)
        console_rendered = ConsoleFormatter().format(rec)
        assert "\x1b]" not in console_rendered
        assert "\x9b" not in console_rendered
        assert "\u202e" not in console_rendered
        assert "\x00" not in console_rendered
        assert "[LBL FORGED]" in file_rendered
        assert "\x1b" not in file_rendered
        assert "\x9b" not in file_rendered
        assert "\u202e" not in file_rendered

        lw.print_info(hostile_msg, label=hostile_label)
    finally:
        for h in list(lw.logall.handlers) + list(lw.log_file.handlers):
            h.close()
    disk_log = clean_log.read_text(encoding="utf-8")
    assert "\x1b" not in disk_log and "\x9b" not in disk_log and "\u202e" not in disk_log

    # 3. Genuine EROFS on LoggerWrapper propagates unchanged so RO initialize_runtime falls back to _StderrOnlyLogger
    ro_paths = _isolated_paths(tmp_path / "ro_boot")
    with patch(
        "vulnparse_pin.app.bootstrap.ConfigSource.ensure_files",
        side_effect=OSError(errno.EROFS, "Read-only file system"),
    ), patch(
        "vulnparse_pin.app.bootstrap.LoggerWrapper",
        side_effect=OSError(errno.EROFS, "Read-only file system"),
    ), patch(
        "vulnparse_pin.app.bootstrap.FeedCacheManager.from_ctx",
        side_effect=OSError(errno.EROFS, "Read-only file system"),
    ):
        ro_state = initialize_runtime(
            SimpleNamespace(command="intel", action="status", no_nvd=True, _quiet_banner=True),
            quiet_banner=True,
            paths_override=ro_paths,
        )
    assert isinstance(ro_state.logger, _StderrOnlyLogger)
    capsys.readouterr()


def test_diff_re_enrich_verifies_feeds_read_only_without_quarantine_or_orphan_bypass(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if os.name == "nt":
        return

    monkeypatch.delenv("VP_SQLITE_HMAC_KEY", raising=False)
    monkeypatch.delenv("VP_FEED_CACHE_HMAC_KEY", raising=False)

    ws = tmp_path / "diff_ro_ws"
    ws.mkdir(mode=0o700)
    monkeypatch.chdir(ws)

    db_path = ws / "runs.vpp.db"
    with VppDatabase(db_path) as db:
        ensure_run(db, "run-base", created_at_utc="2026-04-01T00:00:00Z", profile="default", input_files=[])
        ensure_run(db, "run-target", created_at_utc="2026-04-02T00:00:00Z", profile="default", input_files=[])

    paths = AppPaths.resolve(portable=True)
    fc = _make_feed_cache(ws, paths)
    kev_payload = json.dumps({"vulnerabilities": []}).encode("utf-8")
    kev_data_path = fc.write_atomic(
        "kev",
        kev_payload,
        source_url="https://example.test/kev.json",
        mode="Offline",
        validated=True,
        checksum_src="local",
    )

    # 1. Tampered KEV cache fails closed (exit 1) during `diff --re-enrich` WITHOUT quarantining or mutating files,
    #    even when the KEV cache directory is read-only (0o500)!
    kev_data_path.write_bytes(b'{"vulnerabilities": ["TAMPERED"]}')
    os.chmod(kev_data_path, 0o600)
    kev_dir = kev_data_path.parent
    os.chmod(kev_dir, 0o500)
    try:
        rc_tampered = cli_main(
            [
                "diff",
                "run-base",
                "run-target",
                "--portable",
                "--db",
                str(db_path),
                "--re-enrich",
            ]
        )
        assert rc_tampered == 1
        assert kev_data_path.exists()
        assert not list(kev_dir.glob("*.tampered.*"))
    finally:
        os.chmod(kev_dir, 0o700)

    # 2. Remove primary `kev_cache.json` and verify orphan sidecars (.sha256, .meta, .meta.json, .integrity.json)
    #    cannot bypass the `diff --re-enrich` pre-check (symlink, FIFO, world-writable, or unexpected orphan)!
    for p in list(kev_dir.iterdir()):
        p.unlink()

    outside_target = tmp_path / "outside_sidecar.txt"
    outside_target.write_text("secret", encoding="utf-8")

    _, kev_sha, kev_meta_json = fc.resolve("kev")
    kev_meta_short = Path(f"{kev_data_path}.meta")
    kev_integrity = Path(f"{kev_data_path}.integrity.json")

    for sidecar in (kev_sha, kev_meta_short, kev_meta_json, kev_integrity):
        assert sidecar is not None
        # 2a. Symlink orphan sidecar
        sidecar.symlink_to(outside_target)
        assert (
            cli_main(
                ["diff", "run-base", "run-target", "--portable", "--db", str(db_path), "--re-enrich"]
            )
            == 1
        )
        sidecar.unlink()

        # 2b. Non-regular FIFO orphan sidecar
        os.mkfifo(sidecar)
        assert (
            cli_main(
                ["diff", "run-base", "run-target", "--portable", "--db", str(db_path), "--re-enrich"]
            )
            == 1
        )
        sidecar.unlink()

        # 2c. World-writable orphan sidecar
        sidecar.write_text("{}", encoding="utf-8")
        os.chmod(sidecar, 0o666)
        assert (
            cli_main(
                ["diff", "run-base", "run-target", "--portable", "--db", str(db_path), "--re-enrich"]
            )
            == 1
        )
        sidecar.unlink()

    # 3. Terminal sanitization in `diff_cmd.py` strips ANSI/OSC/C1/BiDi from run IDs and handoff verification fields
    capsys.readouterr()
    fake_report = DiffReport(
        diff_id="diff_test_1",
        base_run_id="base\x1b[31m\u202eID",
        target_run_id="target\x9b32m\x1b]0;PWN\x07ID",
        generated_at_utc="2026-04-02T00:00:00Z",
        newly_introduced_high_risk=[],
        newly_introduced_all=0,
        newly_introduced_active_kev_count=0,
        threat_intel_escalated=[],
        verified_remediated=[],
        invalidated_assumptions=[],
        shadow_assets_delta=ShadowAssetsDelta(newly_observed=[], resolved=[], became_shadow=[]),
        metadata_delta=RunMetadataDelta(
            base_run_id="base",
            target_run_id="target",
            base_created_at_utc="2026-04-01T00:00:00Z",
            target_created_at_utc="2026-04-02T00:00:00Z",
            vpp_version_changed=False,
            profile_changed=False,
            config_changed=False,
            assets_changed=False,
            decisions_changed=False,
            manifest_changed=False,
            intel_changed=False,
            field_changes={},
            intel_changes={},
            base_intel_metadata={},
            target_intel_metadata={},
        ),
        summary=DiffSummary(
            base_run_id="base",
            target_run_id="target",
            base_total_findings=0,
            target_total_findings=0,
            persisting_findings=0,
            newly_introduced_all=0,
            newly_introduced_high_risk=0,
            threat_intel_escalated=0,
            verified_remediated=0,
            verified_remediated_confirmed=0,
            verified_remediated_asset_missing=0,
            invalidated_assumptions=0,
            shadow_assets_new=0,
            shadow_assets_resolved=0,
            handoffs_verified=1,
            handoffs_closed=0,
            handoffs_unverified=1,
        ),
        handoff_verifications=[
            HandoffVerificationResult(
                handoff_id="HO-\x1b[33m1\u202e",
                source="src\x1b]52;c;YWJj\x07",
                base_run_id="base",
                target_run_id="target",
                status="UNVERIFIED\x9b31m",
                expected_findings_count=1,
                closed_finding_ids=[],
                remaining_finding_ids=["f1"],
                new_p1_or_kev_finding_ids=[],
                projected_risk_reduced=10.0,
                observed_risk_reduced=0.0,
                integrity_verified=True,
                summary="sum\x1b[7m\u2066mary",
            )
        ],
    )
    with patch("vulnparse_pin.cli.commands._authorize_existing_db_path", return_value=db_path), patch(
        "vulnparse_pin.cli.subcommands.diff_cmd._authorize_existing_db_path", return_value=db_path
    ), patch("vulnparse_pin.cli.commands.DiffEngine") as de_cmd_mock, patch(
        "vulnparse_pin.cli.subcommands.diff_cmd.DiffEngine"
    ) as de_mock:
        de_cmd_mock.return_value.compare.return_value = fake_report
        de_mock.return_value.compare.return_value = fake_report
        rc_ok = run_diff_command(
            SimpleNamespace(
                command="diff",
                base="run-base",
                target="run-target",
                db=str(db_path),
                re_enrich=False,
                no_nvd=True,
                portable=True,
                fail_on="none",
            )
        )
    assert rc_ok == 0
    diff_out = capsys.readouterr().out
    assert "VPP Diff: baseID -> targetID" in diff_out
    assert "[UNVERIFIED] HO-1 (src):" in diff_out
    assert "\x1b" not in diff_out
    assert "\x9b" not in diff_out
    assert "\u202e" not in diff_out
    assert "\u2066" not in diff_out


# Phase 4 Finding #1: Oversized .sig.json, WAL-header, hardlinks, and TOCTOU swaps
def test_sqlite_verify_enforces_sig_byte_cap_wal_header_immutable_hardlinks_and_toctou(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name == "nt":
        return

    from vulnparse_pin.cli.subcommands import intel_sqlite_verify as isv_mod

    monkeypatch.delenv("VP_SQLITE_HMAC_KEY", raising=False)
    monkeypatch.delenv("VP_FEED_CACHE_HMAC_KEY", raising=False)

    root = tmp_path / "sig_cap_ws"
    paths = _isolated_paths(root)
    paths.ensure_dirs()
    db = paths.cache_dir / "nvd_cache.sqlite3"

    # (a) Oversized .sig.json (> 65_536 bytes) rejected fail-closed without unbounded read
    sig = _create_signed_sqlite(db)
    oversized_payload = {
        "mode": "sha256",
        "digest": "a" * 64,
        "signature": "b" * 64,
        "pad": "x" * (isv_mod._MAX_SQLITE_SIG_BYTES + 4096),
    }
    oversized_bytes = json.dumps(oversized_payload).encode("utf-8")
    assert len(oversized_bytes) > isv_mod._MAX_SQLITE_SIG_BYTES
    sig.write_bytes(oversized_bytes)
    os.chmod(sig, 0o600)
    assert _verify_sqlite_sig_ro(db, sig) == "tampered"
    assert _inspect_sqlite_health(db, "nvd_records")["health"] == "tampered"
    with pytest.raises(VppError, match="tampered"):
        _verify_sqlite_caches_fail_closed(paths, allow_stale_sig=False)

    # Bounded fh.read(_MAX_SQLITE_SIG_BYTES + 1) path even when lstat st_size is small
    sig_small = Path(f"{db}.sig_small.json")
    sig_small.write_text("{}", encoding="utf-8")
    os.chmod(sig_small, 0o600)

    class _SpyPfh:
        def __init__(self, payload_bytes: bytes) -> None:
            self._payload_bytes = payload_bytes
            self.read_sizes: list[int] = []

        def open_for_read(self, path: Path, mode: str = "rb", **kwargs: Any) -> Any:
            outer = self

            class _SpyStream(io.BytesIO):
                def read(self, size: int | None = -1) -> bytes:
                    outer.read_sizes.append(-1 if size is None else size)
                    return super().read(size)

            return _SpyStream(self._payload_bytes)

    spy_pfh = _SpyPfh(oversized_bytes)
    assert _verify_sqlite_sig_ro(db, sig_small, pfh=spy_pfh) == "tampered"
    assert spy_pfh.read_sizes == [isv_mod._MAX_SQLITE_SIG_BYTES + 1]
    sig_small.unlink(missing_ok=True)

    # (b) Validly signed WAL-header SQLite cache (header[18:20] == b"\x02\x02") rejected fail-closed
    # and creates ZERO -wal / -shm / -journal sidecars on disk
    wal_paths = _isolated_paths(tmp_path / "wal_paths")
    wal_paths.ensure_dirs()
    wal_db = wal_paths.cache_dir / "nvd_cache.sqlite3"
    conn_wal = sqlite3.connect(str(wal_db))
    try:
        conn_wal.execute("PRAGMA journal_mode=WAL")
        conn_wal.execute("CREATE TABLE nvd_records (id TEXT PRIMARY KEY)")
        conn_wal.execute("INSERT INTO nvd_records VALUES ('CVE-2025-0002')")
        conn_wal.commit()
    finally:
        conn_wal.close()
    for sfx in ("-wal", "-shm", "-journal"):
        Path(f"{wal_db}{sfx}").unlink(missing_ok=True)
    os.chmod(wal_db, 0o600)
    wal_hdr = wal_db.read_bytes()[:20]
    assert wal_hdr[:16] == b"SQLite format 3\x00"
    assert wal_hdr[18:20] == b"\x02\x02"

    wal_sig = Path(f"{wal_db}.sig.json")
    digest_wal = hashlib.sha256(wal_db.read_bytes()).hexdigest()
    wal_sig.write_text(
        json.dumps({"mode": "sha256", "digest": digest_wal, "signature": digest_wal}),
        encoding="utf-8",
    )
    os.chmod(wal_sig, 0o600)

    assert _verify_sqlite_sig_ro(wal_db, wal_sig) == "unexpected-sidecar"
    wal_health = _inspect_sqlite_health(wal_db, "nvd_records")
    assert wal_health["health"] == "unexpected-sidecar" and wal_health["rows"] == 0
    wal_cb_health = _inspect_sqlite_health(wal_db, "nvd_records", sig_fn=lambda: True)
    assert wal_cb_health["health"] == "unexpected-sidecar" and wal_cb_health["rows"] == 0
    with pytest.raises(VppError, match="unexpected-sidecar"):
        _verify_sqlite_caches_fail_closed(wal_paths, allow_stale_sig=True)
    for sfx in ("-wal", "-shm", "-journal"):
        assert not Path(f"{wal_db}{sfx}").exists()

    # Unsigned WAL-header SQLite cache ALSO hard-fails even under allow_stale_sig=True
    wal_sig.unlink()
    assert _verify_sqlite_sig_ro(wal_db, wal_sig) == "unexpected-sidecar"
    with pytest.raises(VppError, match="unexpected-sidecar"):
        _verify_sqlite_caches_fail_closed(wal_paths, allow_stale_sig=True)
    for sfx in ("-wal", "-shm", "-journal"):
        assert not Path(f"{wal_db}{sfx}").exists()

    # (c) POSIX hardlink (st_nlink > 1) on DB, .sig.json, and orphan sidecar hard-fails even under allow_stale_sig=True
    hl_paths = _isolated_paths(tmp_path / "hl_ws")
    hl_paths.ensure_dirs()
    hl_db = hl_paths.cache_dir / "nvd_cache.sqlite3"
    hl_sig = _create_signed_sqlite(hl_db)

    alias_db = tmp_path / "alias_db.sqlite3"
    os.link(hl_db, alias_db)
    try:
        assert _verify_sqlite_sig_ro(hl_db, hl_sig) == "non-regular"
        assert _inspect_sqlite_health(hl_db, "nvd_records")["health"] == "non-regular"
        with pytest.raises(VppError, match="non-regular"):
            _verify_sqlite_caches_fail_closed(hl_paths, allow_stale_sig=True)
    finally:
        alias_db.unlink(missing_ok=True)
    assert _verify_sqlite_sig_ro(hl_db, hl_sig) == "valid"

    alias_sig = tmp_path / "alias_sig.json"
    os.link(hl_sig, alias_sig)
    try:
        assert _verify_sqlite_sig_ro(hl_db, hl_sig) == "non-regular"
        with pytest.raises(VppError, match="non-regular"):
            _verify_sqlite_caches_fail_closed(hl_paths, allow_stale_sig=True)

        # Hardlinked orphan .sig.json when primary DB is absent
        hl_db.unlink()
        assert _inspect_sqlite_health(hl_db, "nvd_records")["health"] == "non-regular"
        with pytest.raises(VppError, match="non-regular"):
            _verify_sqlite_caches_fail_closed(hl_paths, allow_stale_sig=True)
    finally:
        alias_sig.unlink(missing_ok=True)
        hl_sig.unlink(missing_ok=True)

    # (d) Post-hash (st_dev, st_ino) swap before/during sqlite3.connect detected fail-closed
    toctou_paths = _isolated_paths(tmp_path / "toctou_ws")
    toctou_paths.ensure_dirs()
    t_db = toctou_paths.cache_dir / "nvd_cache.sqlite3"
    t_sig = _create_signed_sqlite(t_db)
    raw_db_bytes = t_db.read_bytes()

    alt_db1 = tmp_path / "alt_db1.sqlite3"
    alt_db2 = tmp_path / "alt_db2.sqlite3"
    alt_db3 = tmp_path / "alt_db3.sqlite3"
    for alt_p in (alt_db1, alt_db2, alt_db3):
        alt_p.write_bytes(raw_db_bytes)
        os.chmod(alt_p, 0o600)

    # Case d1: Swap right after hashing / before pre-connect identity check
    assert _verify_sqlite_sig_ro(t_db, t_sig) == "valid"
    real_vpi = isv_mod._verify_sqlite_path_identity
    swapped_pre = {"done": False}

    def _swap_before_preconnect(dp: Path, ident: Any, sym_fn: Any) -> Any:
        if not swapped_pre["done"]:
            swapped_pre["done"] = True
            os.replace(alt_db1, dp)
        return real_vpi(dp, ident, sym_fn)

    with patch.object(isv_mod, "_verify_sqlite_path_identity", side_effect=_swap_before_preconnect):
        assert _verify_sqlite_sig_ro(t_db, t_sig) == "tampered"

    # Case d2: Swap during _verify_sqlite_sig_ro sqlite3.connect (caught by post-close identity check)
    assert _verify_sqlite_sig_ro(t_db, t_sig) == "valid"
    real_connect = sqlite3.connect
    d2_calls: list[str] = []

    def _swap_during_verify_connect(db_uri: str, *args: Any, **kwargs: Any) -> Any:
        d2_calls.append(db_uri)
        assert kwargs.get("uri") is True
        assert "immutable=1" in db_uri
        os.replace(alt_db2, t_db)
        return real_connect(db_uri, *args, **kwargs)

    with patch(
        "vulnparse_pin.cli.subcommands.intel_sqlite_verify.sqlite3.connect",
        side_effect=_swap_during_verify_connect,
    ):
        assert _verify_sqlite_sig_ro(t_db, t_sig) == "tampered"
    assert len(d2_calls) == 1

    # Case d3: Swap during _inspect_sqlite_health row-count sqlite3.connect (2nd connect call, after sig verify)
    assert _verify_sqlite_sig_ro(t_db, t_sig) == "valid"
    d3_calls: list[str] = []

    def _swap_during_health_connect(db_uri: str, *args: Any, **kwargs: Any) -> Any:
        d3_calls.append(db_uri)
        assert kwargs.get("uri") is True
        assert "immutable=1" in db_uri
        if len(d3_calls) == 2:
            os.replace(alt_db3, t_db)
        return real_connect(db_uri, *args, **kwargs)

    with patch(
        "vulnparse_pin.cli.subcommands.intel_health.sqlite3.connect",
        side_effect=_swap_during_health_connect,
    ):
        res_toctou = _inspect_sqlite_health(t_db, "nvd_records")
        assert res_toctou["health"] == "tampered"
        assert res_toctou["rows"] == 0
    assert len(d3_calls) == 2


# Phase 4 Finding #2: Offline orphan sidecar identification and removal guidance
def test_intel_status_offline_orphan_sidecar_identifies_offender_path_and_removal_guidance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if os.name == "nt":
        return

    monkeypatch.delenv("VP_SQLITE_HMAC_KEY", raising=False)
    monkeypatch.delenv("VP_FEED_CACHE_HMAC_KEY", raising=False)

    ws = tmp_path / "offline_orphan_ws"
    ws.mkdir(mode=0o700)
    monkeypatch.chdir(ws)
    p_paths = AppPaths.resolve(portable=True)
    p_paths.ensure_dirs()
    nvd_sq = p_paths.cache_dir / "nvd_cache.sqlite3"
    assert not nvd_sq.exists()

    # Scenario A: absent nvd_cache.sqlite3 + orphan nvd_cache.sqlite3.sig.json
    nvd_sig = Path(f"{nvd_sq}.sig.json")
    nvd_sig.write_text(
        json.dumps({"mode": "sha256", "digest": "a" * 64, "signature": "a" * 64}),
        encoding="utf-8",
    )
    os.chmod(nvd_sig, 0o600)
    try:
        assert cli_main(["intel", "status", "--portable", "--offline", "--feed", "nvd", "--json"]) == 0
        nvd_entry = json.loads(capsys.readouterr().out)["nvd"]
        assert nvd_entry["health"] == "orphan-signature"
        assert nvd_entry["path"] == str(nvd_sq)
        assert nvd_entry["offending_path"] == str(nvd_sig)
        rec = nvd_entry["recommended_action"]
        assert "nvd_cache.sqlite3.sig.json" in rec
        assert "remove" in rec.lower()
        assert "orphan" in rec.lower()
        assert "--nvd" in rec
        assert "--allow-regen" not in rec
        assert "Replace symlink" not in rec

        assert cli_main(["intel", "status", "--portable", "--offline", "--feed", "nvd"]) == 0
        txt_out = capsys.readouterr().out
        assert "nvd_cache.sqlite3.sig.json" in txt_out
        assert "Replace symlink" not in txt_out
    finally:
        nvd_sig.unlink(missing_ok=True)

    # Scenario B: absent nvd_cache.sqlite3 + orphan nvd_cache.sqlite3-wal symlink
    outside_target = tmp_path / "outside_wal.bin"
    outside_target.write_bytes(b"outside")
    nvd_wal = Path(f"{nvd_sq}-wal")
    nvd_wal.symlink_to(outside_target)
    try:
        assert cli_main(["intel", "status", "--portable", "--offline", "--feed", "nvd", "--json"]) == 0
        nvd_off = json.loads(capsys.readouterr().out)["nvd"]
        assert nvd_off["health"] == "symlink"
        assert nvd_off["path"] == str(nvd_sq)
        assert nvd_off["offending_path"] == str(nvd_wal)
        rec_off = nvd_off["recommended_action"]
        assert "nvd_cache.sqlite3-wal" in rec_off
        assert "remove" in rec_off.lower()
        assert "orphan" in rec_off.lower()
        assert "Replace symlink" not in rec_off
        assert "regular file copy" not in rec_off
        assert "--allow-regen" not in rec_off
        assert "--nvd" in rec_off

        assert cli_main(["intel", "status", "--portable", "--feed", "nvd", "--json"]) == 0
        nvd_on = json.loads(capsys.readouterr().out)["nvd"]
        assert nvd_on["health"] == "symlink"
        assert nvd_on["path"] == str(nvd_sq)
        assert nvd_on["offending_path"] == str(nvd_wal)
        rec_on = nvd_on["recommended_action"]
        assert "nvd_cache.sqlite3-wal" in rec_on
        assert "remove" in rec_on.lower()
        assert "orphan" in rec_on.lower()
        assert "Replace symlink" not in rec_on
        assert "regular file copy" not in rec_on
        assert "--allow-regen" not in rec_on

        assert cli_main(["intel", "status", "--portable", "--offline", "--feed", "nvd"]) == 0
        txt_out_off = capsys.readouterr().out
        assert "nvd_cache.sqlite3-wal" in txt_out_off
        assert "Replace symlink" not in txt_out_off
    finally:
        nvd_wal.unlink(missing_ok=True)

    # Scenario C: absent nvd_cache.sqlite3 + orphan nvd_cache.sqlite3-shm regular file
    nvd_shm = Path(f"{nvd_sq}-shm")
    nvd_shm.write_bytes(b"shm_data")
    os.chmod(nvd_shm, 0o600)
    try:
        assert cli_main(["intel", "status", "--portable", "--offline", "--feed", "nvd", "--json"]) == 0
        nvd_shm_entry = json.loads(capsys.readouterr().out)["nvd"]
        assert nvd_shm_entry["health"] == "unexpected-sidecar"
        assert nvd_shm_entry["path"] == str(nvd_sq)
        assert nvd_shm_entry["offending_path"] == str(nvd_shm)
        assert "nvd_cache.sqlite3-shm" in nvd_shm_entry["recommended_action"]
        assert "remove" in nvd_shm_entry["recommended_action"].lower()
        assert "--allow-regen" not in nvd_shm_entry["recommended_action"]
    finally:
        nvd_shm.unlink(missing_ok=True)


def test_vulncheck_wal_hardlink_zero_sidecar_and_present_db_sidecar_offender_guidance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if os.name == "nt":
        return

    monkeypatch.delenv("VP_SQLITE_HMAC_KEY", raising=False)
    monkeypatch.delenv("VP_FEED_CACHE_HMAC_KEY", raising=False)

    # --- P4P2-C1: Validly-signed WAL-header vulncheck_euvd_cache.sqlite3 ---
    wal_vc_paths = _isolated_paths(tmp_path / "wal_vc")
    wal_vc_paths.ensure_dirs()

    vc_cache = VulnCheckEuvdCache(cache_dir=wal_vc_paths.cache_dir, create_if_missing=True)
    vc_cache.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-1234")], source="wal_test.json")

    vc_db = wal_vc_paths.cache_dir / DEFAULT_CACHE_FILENAME
    # Remove any sidecars created by setup
    for suffix in ("-wal", "-shm", "-journal", ".lock"):
        p = Path(f"{vc_db}{suffix}")
        if p.exists():
            p.unlink()
    os.chmod(vc_db, 0o600)

    # Convert to WAL mode
    conn = sqlite3.connect(str(vc_db))
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.commit()
    finally:
        conn.close()

    # Remove sidecars created by WAL conversion
    for suffix in ("-wal", "-shm", "-journal", ".lock"):
        p = Path(f"{vc_db}{suffix}")
        if p.exists():
            p.unlink()

    assert vc_db.read_bytes()[:16] == b"SQLite format 3\x00"
    assert vc_db.read_bytes()[18:20] == b"\x02\x02"

    # Re-sign with valid schema v1
    vc_sig = Path(f"{vc_db}.sig.json")
    sha = hashlib.sha256(vc_db.read_bytes()).hexdigest()
    vc_sig.write_text(
        json.dumps({"schema_version": 1, "mode": "sha256", "sha256": sha, "updated_at": "2026-04-01T00:00:00Z"}),
        encoding="utf-8",
    )
    os.chmod(vc_sig, 0o600)

    # Both allow_stale_sig=False and True must raise VppError with "unexpected-sidecar"
    with pytest.raises(VppError, match="unexpected-sidecar"):
        _verify_sqlite_caches_fail_closed(wal_vc_paths, allow_stale_sig=False)
    with pytest.raises(VppError, match="unexpected-sidecar"):
        _verify_sqlite_caches_fail_closed(wal_vc_paths, allow_stale_sig=True)

    status = _inspect_vulncheck_euvd_cache_status(wal_vc_paths.cache_dir, offline=True)
    assert status["health"] == "unexpected-sidecar"
    assert status["rows"] == 0

    with pytest.raises(ValueError, match="(?i)wal"):
        VulnCheckEuvdCache(cache_dir=wal_vc_paths.cache_dir, create_if_missing=False)

    # Assert ZERO sidecar files exist
    for suffix in ("-wal", "-shm", "-journal", ".lock"):
        assert not Path(f"{vc_db}{suffix}").exists()

    # --- P4P2-C2: Hardlinked vc_db and vc_sig ---
    hl_vc_paths = _isolated_paths(tmp_path / "hl_vc")
    hl_vc_paths.ensure_dirs()

    hl_cache = VulnCheckEuvdCache(cache_dir=hl_vc_paths.cache_dir, create_if_missing=True)
    hl_cache.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-5678")], source="hl_test.json")
    hl_db = hl_cache.db_path
    hl_sig = hl_cache.sig_path
    hl_cache.lock_path.unlink(missing_ok=True)

    # Hardlink hl_db
    alias_db = tmp_path / "vc_db_alias.sqlite3"
    os.link(hl_db, alias_db)
    try:
        with pytest.raises(VppError, match="non-regular"):
            _verify_sqlite_caches_fail_closed(hl_vc_paths, allow_stale_sig=False)
        with pytest.raises(VppError, match="non-regular"):
            _verify_sqlite_caches_fail_closed(hl_vc_paths, allow_stale_sig=True)

        hl_status = _inspect_vulncheck_euvd_cache_status(hl_vc_paths.cache_dir, offline=True)
        assert hl_status["health"] == "non-regular"

        with pytest.raises(ValueError, match="(?i)hardlink"):
            VulnCheckEuvdCache(cache_dir=hl_vc_paths.cache_dir, create_if_missing=False)
    finally:
        alias_db.unlink(missing_ok=True)

    # After unlinking alias, verify passes and leaves NO .lock
    _verify_sqlite_caches_fail_closed(hl_vc_paths, allow_stale_sig=False)
    assert not hl_cache.lock_path.exists()

    # Hardlink hl_sig
    alias_sig = tmp_path / "vc_sig_alias.json"
    os.link(hl_sig, alias_sig)
    try:
        with pytest.raises(VppError, match="non-regular"):
            _verify_sqlite_caches_fail_closed(hl_vc_paths, allow_stale_sig=True)

        hl_status_sig = _inspect_vulncheck_euvd_cache_status(hl_vc_paths.cache_dir, offline=True)
        assert hl_status_sig["health"] == "non-regular"
        assert hl_status_sig["offending_path"] == str(hl_sig)

        with pytest.raises(ValueError, match="(?i)hardlink"):
            VulnCheckEuvdCache(cache_dir=hl_vc_paths.cache_dir, create_if_missing=False)
    finally:
        alias_sig.unlink(missing_ok=True)

    # --- P4P2-C3: Absent vc_db orphan sidecar guidance AND present nvd_db symlinked sidecar guidance ---
    ws = tmp_path / "vc_orphan_ws"
    ws.mkdir(mode=0o700)
    monkeypatch.chdir(ws)
    p_paths = AppPaths.resolve(portable=True)
    p_paths.ensure_dirs()

    vc_sq = p_paths.cache_dir / DEFAULT_CACHE_FILENAME
    assert not vc_sq.exists()

    # Scenario C1: Orphan -wal symlink
    outside_target = tmp_path / "outside_wal.bin"
    outside_target.write_bytes(b"outside")
    vc_wal = Path(f"{vc_sq}-wal")
    vc_wal.symlink_to(outside_target)

    try:
        assert cli_main(["intel", "status", "--portable", "--offline", "--feed", "vulncheck", "--json"]) == 0
        entry = json.loads(capsys.readouterr().out)["vulncheck_euvd"]
        assert entry["health"] == "symlink"
        assert entry["path"] == str(vc_sq)
        assert entry["offending_path"] == str(vc_wal)
        rec = entry["recommended_action"]
        assert "vulncheck_euvd_cache.sqlite3-wal" in rec
        assert "remove" in rec.lower()
        assert "orphan" in rec.lower()
        assert "Replace symlink" not in rec
        assert "--allow-regen" not in rec

        assert cli_main(["intel", "status", "--portable", "--feed", "vulncheck", "--json"]) == 0
        entry_on = json.loads(capsys.readouterr().out)["vulncheck_euvd"]
        assert entry_on["health"] == "symlink"
        assert entry_on["path"] == str(vc_sq)
        assert entry_on["offending_path"] == str(vc_wal)
        rec_on = entry_on["recommended_action"]
        assert "vulncheck_euvd_cache.sqlite3-wal" in rec_on
        assert "remove" in rec_on.lower()
        assert "orphan" in rec_on.lower()
        assert "Replace symlink" not in rec_on
        assert "--allow-regen" not in rec_on
    finally:
        vc_wal.unlink(missing_ok=True)

    # Scenario C2: Orphan .sig.json regular file
    vc_sig_orph = Path(f"{vc_sq}.sig.json")
    vc_sig_orph.write_text(
        json.dumps({"mode": "sha256", "digest": "b" * 64, "signature": "b" * 64}),
        encoding="utf-8",
    )
    os.chmod(vc_sig_orph, 0o600)

    try:
        assert cli_main(["intel", "status", "--portable", "--offline", "--feed", "vulncheck", "--json"]) == 0
        entry_orph = json.loads(capsys.readouterr().out)["vulncheck_euvd"]
        assert entry_orph["health"] == "tampered"
        assert entry_orph["orphan_sidecar"] is True
        assert entry_orph["path"] == str(vc_sq)
        assert entry_orph["offending_path"] == str(vc_sig_orph)
        rec_orph = entry_orph["recommended_action"]
        assert "vulncheck_euvd_cache.sqlite3.sig.json" in rec_orph
        assert "remove" in rec_orph.lower()
        assert "orphan" in rec_orph.lower()

        assert cli_main(["intel", "status", "--portable", "--feed", "vulncheck", "--json"]) == 0
        entry_orph_on = json.loads(capsys.readouterr().out)["vulncheck_euvd"]
        assert entry_orph_on["health"] == "tampered"
        assert entry_orph_on["orphan_sidecar"] is True
        assert entry_orph_on["path"] == str(vc_sq)
        assert entry_orph_on["offending_path"] == str(vc_sig_orph)
        rec_orph_on = entry_orph_on["recommended_action"]
        assert "vulncheck_euvd_cache.sqlite3.sig.json" in rec_orph_on
        assert "remove" in rec_orph_on.lower()
        assert "orphan" in rec_orph_on.lower()
    finally:
        vc_sig_orph.unlink(missing_ok=True)

    # Scenario C3: Present nvd_cache.sqlite3 + symlinked nvd_cache.sqlite3-wal
    nvd_sq = p_paths.cache_dir / "nvd_cache.sqlite3"
    _create_signed_sqlite(nvd_sq, "nvd_records")

    nvd_wal = Path(f"{nvd_sq}-wal")
    nvd_wal.symlink_to(outside_target)

    try:
        health_res = _inspect_sqlite_health(nvd_sq, "nvd_records", offline=True)
        assert health_res["health"] == "symlink"
        assert health_res["path"] == str(nvd_sq)
        assert health_res["offending_path"] == str(nvd_wal)
        assert "nvd_cache.sqlite3-wal" in health_res["recommended_action"]
        assert "remove" in health_res["recommended_action"].lower()
        assert "Replace symlink" not in health_res["recommended_action"]

        health_res_sig = _inspect_sqlite_health(nvd_sq, "nvd_records", sig_fn=lambda: True, offline=True)
        assert health_res_sig["health"] == "symlink"
        assert health_res_sig["path"] == str(nvd_sq)
        assert health_res_sig["offending_path"] == str(nvd_wal)
        assert "nvd_cache.sqlite3-wal" in health_res_sig["recommended_action"]
        assert "remove" in health_res_sig["recommended_action"].lower()
        assert "Replace symlink" not in health_res_sig["recommended_action"]
        assert "regular file copy" not in health_res_sig["recommended_action"]

        assert cli_main(["intel", "status", "--portable", "--offline", "--feed", "nvd", "--json"]) == 0
        nvd_off = json.loads(capsys.readouterr().out)["nvd"]
        assert nvd_off["path"] == str(nvd_sq)
        assert nvd_off["offending_path"] == str(nvd_wal)
        assert "nvd_cache.sqlite3-wal" in nvd_off["recommended_action"]
        assert "Replace symlink" not in nvd_off["recommended_action"]
        assert "--allow-regen" not in nvd_off["recommended_action"]

        assert cli_main(["intel", "status", "--portable", "--feed", "nvd", "--json"]) == 0
        nvd_on = json.loads(capsys.readouterr().out)["nvd"]
        assert nvd_on["path"] == str(nvd_sq)
        assert nvd_on["offending_path"] == str(nvd_wal)
        assert "nvd_cache.sqlite3-wal" in nvd_on["recommended_action"]
        assert "Replace symlink" not in nvd_on["recommended_action"]
        assert "--allow-regen" not in nvd_on["recommended_action"]
    finally:
        nvd_wal.unlink(missing_ok=True)
