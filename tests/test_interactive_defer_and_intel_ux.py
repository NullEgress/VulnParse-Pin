# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Four-pillar tests for interactive `vpp defer` TTY wizard and `vpp intel status` freshness UX."""

from __future__ import annotations

import builtins
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shlex
import sqlite3
from types import SimpleNamespace
from typing import Any, Callable, Iterator, List
from unittest.mock import patch

import pytest

from vulnparse_pin.app.bootstrap import _StderrOnlyLogger
from vulnparse_pin.cli import commands as cli_commands_mod
from vulnparse_pin.cli.args import get_args
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands.defer_cmd import (
    _build_reproducible_defer_command,
    run_defer_command,
)
from vulnparse_pin.cli.subcommands.intel_cmd import run_intel_command
from vulnparse_pin.cli.subcommands.intel_health import (
    _check_feed_health,
    _compute_age_metadata,
    _inspect_sqlite_health,
    _inspect_vulncheck_euvd_cache_status,
    _recommended_intel_action,
)
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import DecisionsRegistry, upsert_decision
from vulnparse_pin.core.classes.dataclass import FeedCachePolicy, FeedSpec
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.core.handoff import build_remediation_handoff
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.mcp.tools import VALID_MCP_SCOPES, McpServerConfig, McpToolDispatcher
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    ensure_run,
    ingest_normalized_batches,
    save_remediation_handoff,
    upsert_enrichment_snapshots,
    upsert_remediation_actions,
    upsert_scores,
    upsert_triage_decisions,
)
from vulnparse_pin.utils.feed_cache import FeedCacheManager
from vulnparse_pin.utils.vulncheck_euvd import (
    EuvdRecord,
    VulnCheckEuvdCache,
    VulnCheckKevRecord,
)

_BIDI_AND_CONTROL_CHARS = frozenset(
    {
        "\x1b",
        "\x9b",
        "\x07",
        "\x08",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)


def _assert_clean_terminal_output(text: str) -> None:
    for bad_ch in _BIDI_AND_CONTROL_CHARS:
        assert bad_ch not in text, f"Forbidden terminal/BiDi control char {bad_ch!r} leaked in output"


class _FakeTtyStdin:
    def __init__(self, *, is_tty: bool) -> None:
        self._is_tty = is_tty

    def isatty(self) -> bool:
        return self._is_tty


def _make_defer_namespace(**overrides: Any) -> SimpleNamespace:
    defaults: dict[str, Any] = {
        "command": "defer",
        "portable": True,
        "no_nvd": True,
        "debug_path_policy": False,
        "non_interactive": False,
        "asset_pattern": None,
        "asset_id": None,
        "cve_or_rule_id": None,
        "status": None,
        "rationale": None,
        "owner": None,
        "expires_at": None,
        "in_kev": None,
        "max_epss": None,
        "max_epss_percentile": None,
        "internet_facing": None,
        "max_cvss": None,
        "decision_id": None,
        "decisions": "decisions.yaml",
        "output_fragment": None,
        "fragment_dir": None,
        "expected_sha256": None,
        "triage_manifest": None,
        "triage_hmac_env": None,
        "require_hmac": False,
        "db": None,
        "run_id": None,
        "_workspace_db_hint": None,
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _seed_workspace_db(
    db_path: Path,
    *,
    run_id: str = "run_ux_01",
    hostname: str = "edge-api.acme.test",
    ip_address: str = "10.0.0.10",
    cve_id: str = "CVE-2024-3094",
    title: str = "XZ Utils backdoor",
) -> None:
    with VppDatabase(db_path) as db:
        db.execute(
            "INSERT INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES (?, ?, ?, ?)",
            [run_id, "2026-04-01T00:00:00Z", "2.2.1", "default"],
        )
        db.execute(
            """
            INSERT INTO assets (run_id, asset_id, canonical_key, hostname, ip_address, internet_facing)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [run_id, "aid_edge_01", hostname, hostname, ip_address, True],
        )
        db.execute(
            """
            INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, title, scanner_severity)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [run_id, "fid_xz_01", "aid_edge_01", "cve", cve_id, title, "Critical"],
        )
        db.execute(
            """
            INSERT INTO scores (run_id, finding_id, asset_id, scoring_track, raw_risk_score, operational_score, risk_band)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [run_id, "fid_xz_01", "aid_edge_01", "cve", 9.8, 9.8, "Critical"],
        )


def _extract_reproducible_cmd(stdout_text: str) -> List[str]:
    marker = "Reproducible CLI command:"
    assert marker in stdout_text, f"Missing '{marker}' in output:\n{stdout_text}"
    after = stdout_text.split(marker, 1)[1].strip().splitlines()
    assert after, "Expected command line after Reproducible CLI command header"
    cmd_line = after[0].strip()
    tokens = shlex.split(cmd_line)
    assert tokens[:3] == ["vpp", "defer", "--non-interactive"]
    return tokens


def _write_signed_sqlite_table(db_path: Path, table_name: str, row_count: int, *, mtime: float) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(f"CREATE TABLE {table_name} (id TEXT PRIMARY KEY)")
        for idx in range(row_count):
            conn.execute(f"INSERT INTO {table_name} (id) VALUES (?)", (f"item-{idx}",))
        conn.commit()
    finally:
        conn.close()
    os.chmod(db_path, 0o600)
    os.utime(db_path, (mtime, mtime))
    digest = hashlib.sha256(db_path.read_bytes()).hexdigest()
    sig_path = Path(f"{db_path}.sig.json")
    sig_path.write_text(
        json.dumps({"mode": "sha256", "digest": digest, "signature": digest}),
        encoding="utf-8",
    )
    os.chmod(sig_path, 0o600)


# ---------------------------------------------------------------------------
# Pillar 1: Functional TTY Wizard (GitOps fragment, monolithic YAML, .d/ dir, decline/abort)
# ---------------------------------------------------------------------------


def test_interactive_defer_wizard_gitops_fragment_and_db_hints(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VP_SQLITE_HMAC_KEY", raising=False)
    db_path = tmp_path / "hint.vpp.db"
    _seed_workspace_db(db_path)

    # Exercise re-prompting on invalid status, invalid date, and out-of-range max_epss before valid answers
    answers: Iterator[str] = iter(
        [
            "1",  # Pick asset #1 -> edge-api.acme.test
            "1",  # Pick finding #1 -> CVE-2024-3094
            "bogus-status",  # Invalid -> re-prompt
            "3",  # mitigated
            "secops@acme.test",  # owner
            "not-a-date",  # Invalid date -> re-prompt
            "2027-06-15",  # valid ISO date
            "",  # in_kev default false
            "1.5",  # Invalid max_epss (>1.0) -> re-prompt
            "0.25",  # valid max_epss
            "false",  # internet_facing=false
            "8.5",  # max_cvss=8.5
            "WAF virtual patch active behind mTLS ingress.",  # rationale
            "1",  # Option 1: GitOps fragment (decisions.d/<id>.yaml)
            "y",  # Confirm write
        ]
    )

    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=True))
    monkeypatch.setattr(builtins, "input", lambda _prompt="": next(answers))

    args = _make_defer_namespace(_workspace_db_hint=db_path)
    rc = run_defer_command(args)
    assert rc == 0

    out = capsys.readouterr().out
    assert "edge-api.acme.test (10.0.0.10)" in out
    assert "CVE-2024-3094" in out
    assert "Decision Preview" in out

    frag_dir = tmp_path / "decisions.d"
    assert frag_dir.is_dir()
    reg = DecisionsRegistry.from_file(frag_dir)
    assert len(reg.entries) == 1
    entry = reg.entries[0]
    assert entry.asset_pattern == "edge-api.acme.test"
    assert entry.cve_or_rule_id == "CVE-2024-3094"
    assert entry.status == "mitigated"
    assert entry.owner == "secops@acme.test"
    assert entry.expires_at == "2027-06-15"
    assert entry.assumptions["in_kev"] is False
    assert entry.assumptions["max_epss"] == pytest.approx(0.25)
    assert entry.assumptions["internet_facing"] is False
    assert entry.assumptions["max_cvss"] == pytest.approx(8.5)

    tokens = _extract_reproducible_cmd(out)
    assert "--fragment-dir" in tokens
    assert tokens[tokens.index("--asset") + 1] == "edge-api.acme.test"
    assert tokens[tokens.index("--id") + 1] == "CVE-2024-3094"
    assert tokens[tokens.index("--status") + 1] == "mitigated"


def test_interactive_defer_wizard_monolithic_and_overlay_dir_upsert_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=True))

    # 1. Monolithic decisions.yaml upsert (uncreated -> automatic OCC "absent", then second upsert -> sha256:<hex>)
    mono_yaml = tmp_path / "decisions.yaml"
    answers_first = iter(
        [
            "web-prod-01",
            "CVE-2025-1001",
            "",  # default deferred
            "platform-sec@acme.test",
            "+30d",  # +30d shortcut
            "false",  # in_kev
            "",  # skip max_epss
            "",  # skip internet_facing
            "",  # skip max_cvss
            "Patch scheduled for maintenance window.",
            "2",  # Option 2: Upsert into --decisions
            "yes",
        ]
    )
    monkeypatch.setattr(builtins, "input", lambda _prompt="": next(answers_first))
    args1 = _make_defer_namespace(decisions=str(mono_yaml))
    assert run_defer_command(args1) == 0
    assert args1.expected_sha256 == "absent"
    out1 = capsys.readouterr().out
    assert "OCC Digest  : absent" in out1
    assert len(DecisionsRegistry.from_file(mono_yaml).entries) == 1

    # Second upsert into existing decisions.yaml automatically pins sha256:<current>
    answers_second = iter(
        [
            "web-prod-02",
            "CVE-2025-1002",
            "accepted",
            "ciso@acme.test",
            "+90d",
            "false",
            "",
            "",
            "",
            "Isolated air-gapped VLAN with compensating ACLs.",
            "2",
            "y",
        ]
    )
    monkeypatch.setattr(builtins, "input", lambda _prompt="": next(answers_second))
    args2 = _make_defer_namespace(decisions=str(mono_yaml))
    assert run_defer_command(args2) == 0
    assert str(args2.expected_sha256).startswith("sha256:")
    out2 = capsys.readouterr().out
    assert "OCC Digest  : sha256:" in out2
    assert len(DecisionsRegistry.from_file(mono_yaml).entries) == 2

    # 2. Overlay directory decisions.d/ upsert mode
    overlay_dir = tmp_path / "team_decisions.d"
    answers_dir = iter(
        [
            "db-cluster-*",
            "CVE-2025-2222",
            "deferred",
            "dba-sec@acme.test",
            "none",  # omit expiration
            "skip",  # omit in_kev
            "",
            "false",
            "",
            "Internal-only replica pending minor version upgrade.",
            "2",  # Upsert into --decisions (team_decisions.d)
            "y",
        ]
    )
    monkeypatch.setattr(builtins, "input", lambda _prompt="": next(answers_dir))
    args_dir = _make_defer_namespace(decisions=str(overlay_dir))
    assert run_defer_command(args_dir) == 0
    out_dir = capsys.readouterr().out
    assert overlay_dir.is_dir()
    assert len(DecisionsRegistry.from_file(overlay_dir).entries) == 1
    repro_dir = _extract_reproducible_cmd(out_dir)
    assert repro_dir[repro_dir.index("--decisions") + 1] == str(overlay_dir)


def test_interactive_defer_wizard_decline_and_eof_keyboard_interrupt_write_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=True))
    target_yaml = tmp_path / "never_created.yaml"

    # 1. Explicit 'n' decline returns exit code 0 and creates no files
    decline_answers = iter(
        [
            "host-01",
            "CVE-2024-1111",
            "deferred",
            "secops@acme.test",
            "+30d",
            "false",
            "",
            "",
            "",
            "Declined preview test.",
            "2",
            "n",
        ]
    )
    monkeypatch.setattr(builtins, "input", lambda _prompt="": next(decline_answers))
    rc_decline = run_defer_command(_make_defer_namespace(decisions=str(target_yaml)))
    assert rc_decline == 0
    assert not target_yaml.exists()
    assert not (tmp_path / "decisions.d").exists()
    assert "Aborted without writing decision" in capsys.readouterr().out

    # 2. EOFError mid-wizard exits 2 cleanly without writing anything
    def _eof_input(_prompt: str = "") -> str:
        raise EOFError

    monkeypatch.setattr(builtins, "input", _eof_input)
    with pytest.raises(VppError) as exc_eof:
        run_defer_command(_make_defer_namespace(decisions=str(target_yaml)))
    assert exc_eof.value.exit_code == 2
    assert not target_yaml.exists()

    # 3. KeyboardInterrupt at confirmation prompt exits 2 cleanly (including via cli_main, zero traceback)
    def _kb_interrupt_input(_prompt: str = "") -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr(builtins, "input", _kb_interrupt_input)
    with pytest.raises(VppError) as exc_kb:
        run_defer_command(_make_defer_namespace(decisions=str(target_yaml)))
    assert exc_kb.value.exit_code == 2
    assert not target_yaml.exists()


# ---------------------------------------------------------------------------
# Pillar 2: Automatic OCC Concurrent-Edit Rejection & Non-TTY Fail-Closed Gates
# ---------------------------------------------------------------------------


def test_interactive_defer_wizard_rejects_concurrent_edit_during_confirmation_gap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=True))
    pfh = PermFileHandler(
        logger=_StderrOnlyLogger("ERROR"),
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )

    dec_yaml = tmp_path / "decisions.yaml"
    upsert_decision(
        dec_yaml,
        {
            "id": "dec-initial",
            "asset_pattern": "api-01",
            "cve_or_rule_id": "CVE-2024-0001",
            "status": "deferred",
            "owner": "alice@acme.test",
            "rationale": "Initial baseline decision.",
        },
        pfh=pfh,
    )

    scripted = iter(
        [
            "api-02",
            "CVE-2024-0002",
            "deferred",
            "bob@acme.test",
            "2027-01-01",
            "false",
            "",
            "",
            "",
            "Wizard edit racing with concurrent writer.",
            "2",  # Option 2: Upsert into decisions.yaml (computes OCC SHA-256 BEFORE confirmation!)
        ]
    )

    def _racing_input(prompt: str = "") -> str:
        if "Write decision?" in prompt:
            # Simulate concurrent terminal / Git pull modifying decisions.yaml during preview pause
            upsert_decision(
                dec_yaml,
                {
                    "id": "dec-concurrent-intruder",
                    "asset_pattern": "api-99",
                    "cve_or_rule_id": "CVE-2024-9999",
                    "status": "mitigated",
                    "owner": "concurrent@acme.test",
                    "rationale": "Committed while operator reviewed wizard preview.",
                },
                pfh=pfh,
            )
            return "y"
        return next(scripted)

    monkeypatch.setattr(builtins, "input", _racing_input)
    with pytest.raises(VppError) as exc_occ:
        run_defer_command(_make_defer_namespace(decisions=str(dec_yaml)))

    assert exc_occ.value.exit_code == 1
    assert exc_occ.value.diagnostic is not None
    assert exc_occ.value.diagnostic.error_code == "VPP_OCC_CONFLICT"
    assert "VPP_OCC_CONFLICT" in exc_occ.value.message

    # Concurrent writer's decision MUST remain intact; wizard's stale write was aborted
    reg_after = DecisionsRegistry.from_file(dec_yaml, pfh=pfh)
    ids_after = {e.id for e in reg_after.entries}
    assert ids_after == {"dec-initial", "dec-concurrent-intruder"}


def test_defer_non_tty_and_non_interactive_fail_closed_without_calling_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)

    def _forbidden_input(_prompt: str = "") -> str:
        raise AssertionError("builtins.input() MUST NEVER be called in non-TTY or --non-interactive mode!")

    monkeypatch.setattr(builtins, "input", _forbidden_input)

    # 1. Non-TTY stdin with all 5 required flags omitted -> exit 2 + VPP_NON_TTY_INTERACTIVE_BLOCKED
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=False))
    with pytest.raises(VppError) as exc_non_tty:
        run_defer_command(_make_defer_namespace())
    assert exc_non_tty.value.exit_code == 2
    assert exc_non_tty.value.diagnostic is not None
    assert exc_non_tty.value.diagnostic.error_code == "VPP_NON_TTY_INTERACTIVE_BLOCKED"
    for flag in ("--asset", "--id", "--status", "--owner", "--rationale"):
        assert flag in exc_non_tty.value.message
    assert exc_non_tty.value.diagnostic.details["missing_flags"] == [
        "--asset",
        "--id",
        "--status",
        "--owner",
        "--rationale",
    ]

    # 2. Interactive TTY stdin BUT --non-interactive=True with partial flags -> exit 2 listing exact missing subset
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=True))
    with pytest.raises(VppError) as exc_flag:
        run_defer_command(
            _make_defer_namespace(
                non_interactive=True,
                asset_pattern="web-01",
                cve_or_rule_id="CVE-2024-0001",
                status="deferred",
            )
        )
    assert exc_flag.value.exit_code == 2
    assert exc_flag.value.diagnostic is not None
    assert exc_flag.value.diagnostic.error_code == "VPP_NON_TTY_INTERACTIVE_BLOCKED"
    assert exc_flag.value.diagnostic.details["missing_flags"] == ["--owner", "--rationale"]


# ---------------------------------------------------------------------------
# Pillar 3: Offline Intel Staleness, Freshness Table, Action Guidance & JSON Schema Parity
# ---------------------------------------------------------------------------


def test_intel_age_metadata_and_recommended_action_invariants(tmp_path: Path) -> None:
    ref_now = datetime(2026, 4, 10, 12, 0, 0, tzinfo=timezone.utc)

    meta_sub_hour = _compute_age_metadata("2026-04-10T11:40:00Z", now_utc=ref_now)
    assert meta_sub_hour == {"age_hours": 0.3, "age_display": "<1h", "stale": False}

    meta_6h = _compute_age_metadata("2026-04-10T06:00:00Z", now_utc=ref_now)
    assert meta_6h == {"age_hours": 6.0, "age_display": "6h", "stale": False}

    meta_3d = _compute_age_metadata("2026-04-07T12:00:00Z", now_utc=ref_now)
    assert meta_3d == {"age_hours": 72.0, "age_display": "3d", "stale": False}

    meta_45d = _compute_age_metadata("2026-02-24T12:00:00Z", now_utc=ref_now)
    assert meta_45d == {"age_hours": 1080.0, "age_display": "45d", "stale": True}

    assert _compute_age_metadata(None, now_utc=ref_now) == {
        "age_hours": None,
        "age_display": "n/a",
        "stale": None,
    }
    assert _compute_age_metadata("not-a-timestamp", now_utc=ref_now) == {
        "age_hours": None,
        "age_display": "n/a",
        "stale": None,
    }

    # Action guidance invariants
    assert (
        _recommended_intel_action(
            "kev",
            {"present": True, "health": "valid", "fresh": True, "stale": False},
            offline=False,
        )
        == "Up to date"
    )
    assert (
        _recommended_intel_action(
            "epss",
            {"present": True, "health": "valid", "fresh": False, "stale": True},
            offline=False,
        )
        == "vpp intel sync --feed epss --refresh"
    )
    offline_kev_hint = _recommended_intel_action(
        "kev",
        {"present": False, "health": "missing", "fresh": False},
        offline=True,
    )
    assert "vpp intel sync --feed kev" in offline_kev_hint
    assert "--kev-feed" in offline_kev_hint

    # Security invariant: NEVER recommend --allow-regen for symlink or world-writable hazards!
    hazard_path = str(tmp_path / "nvd_cache.sqlite3")
    sym_hint = _recommended_intel_action(
        "nvd",
        {"present": True, "health": "symlink", "path": hazard_path},
        offline=False,
    )
    assert "--allow-regen" not in sym_hint
    assert "symlink" in sym_hint.lower()

    ww_hint = _recommended_intel_action(
        "nvd",
        {"present": True, "health": "world-writable", "path": hazard_path},
        offline=False,
    )
    assert "--allow-regen" not in ww_hint
    assert "chmod 0600" in ww_hint


def test_intel_status_table_and_json_backward_compatibility(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "intel_ux_ws"
    ws.mkdir(mode=0o700)
    monkeypatch.chdir(ws)
    monkeypatch.delenv("VP_SQLITE_HMAC_KEY", raising=False)

    custom_cache = ws / "custom_intel_cache"
    paths = AppPaths(
        portable=True,
        base_dir=ws,
        config_dir=ws / "cfg",
        data_dir=ws / "data",
        cache_dir=custom_cache,
        log_dir=ws / "logs",
        output_dir=ws / "out",
        nvd_dir=custom_cache / "nvd",
        nvd_feeds_dir=custom_cache / "nvd" / "feeds",
        kev_dir=custom_cache / "kev",
        epss_dir=custom_cache / "epss",
        exploitdb_dir=custom_cache / "exploit_db",
    )
    paths.ensure_dirs()

    now_ts = datetime.now(timezone.utc)
    fresh_mtime = (now_ts - timedelta(hours=2)).timestamp()
    stale_mtime = (now_ts - timedelta(days=30)).timestamp()

    # 1. Fresh NVD SQLite
    _write_signed_sqlite_table(custom_cache / "nvd_cache.sqlite3", "nvd_records", 42, mtime=fresh_mtime)

    # 2. Stale GHSA SQLite (30 days old > 168h)
    _write_signed_sqlite_table(custom_cache / "ghsa_cache.sqlite3", "ghsa_cve_index", 15, mtime=stale_mtime)

    # 3. Tampered OSV SQLite
    osv_sq = custom_cache / "osv_cache.sqlite3"
    _write_signed_sqlite_table(osv_sq, "osv_advisories", 7, mtime=fresh_mtime)
    osv_sq.write_bytes(osv_sq.read_bytes() + b"tamper")
    os.chmod(osv_sq, 0o600)

    # 4. Fresh EPSS raw feed + SQLite
    pfh = PermFileHandler(
        logger=_StderrOnlyLogger("ERROR"),
        root_dir=ws,
        allowed_roots=[paths.config_dir, paths.cache_dir, paths.log_dir, paths.output_dir],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )
    fc = FeedCacheManager(
        cache_dir=custom_cache,
        policy=FeedCachePolicy(default_ttl_hours=24, ttl_hours={"epss": 24, "kev": 24, "exploit_db": 24}),
        specs={
            "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
            "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
            "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
        },
        logger=_StderrOnlyLogger("ERROR"),
        pfh=pfh,
        nvd_feeds_dir=paths.nvd_feeds_dir,
    )
    epss_file, epss_sha, epss_meta = fc.resolve("epss")
    epss_bytes = b"cve,epss,percentile\nCVE-2024-0001,0.5,0.9\n"
    epss_file.write_bytes(epss_bytes)
    os.chmod(epss_file, 0o600)
    assert epss_sha is not None and epss_meta is not None
    epss_sha_hex = hashlib.sha256(epss_bytes).hexdigest()
    epss_sha.write_text(epss_sha_hex, encoding="utf-8")
    os.chmod(epss_sha, 0o600)
    fc._write_feed_integrity("epss", epss_file, epss_sha_hex)
    epss_meta.write_text(
        json.dumps({"last_updated": (now_ts - timedelta(hours=3)).isoformat().replace("+00:00", "Z")}),
        encoding="utf-8",
    )
    os.chmod(epss_meta, 0o600)
    _write_signed_sqlite_table(custom_cache / "epss_cache.sqlite3", "epss_records", 1, mtime=fresh_mtime)

    # 5. Fresh VulnCheck/EUVD SQLite
    vc_cache = VulnCheckEuvdCache(cache_dir=custom_cache, pfh=pfh, create_if_missing=True)
    vc_cache.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2024-0001", vulncheck_ransomware=True)])
    vc_cache.save_euvd_records([EuvdRecord(cve_id="CVE-2024-0001", euvd_id="EUVD-2024-0001", euvd_exploited=True)])

    # Direct helper checks
    assert _inspect_sqlite_health(custom_cache / "nvd_cache.sqlite3", "nvd_records")["recommended_action"] == "Up to date"
    assert _check_feed_health(fc, "epss")["recommended_action"] == "Up to date"
    assert _inspect_vulncheck_euvd_cache_status(custom_cache)["recommended_action"] == "Up to date"

    def _fake_resolve(*, portable: bool | None = None, cache_dir_override: Path | None = None) -> AppPaths:
        assert cache_dir_override == custom_cache
        return paths

    with patch("vulnparse_pin.cli.commands.AppPaths.resolve", side_effect=_fake_resolve), patch(
        "vulnparse_pin.cli.subcommands.intel_cmd.AppPaths.resolve", side_effect=_fake_resolve
    ):
        # Plain-text online table
        assert (
            run_intel_command(
                SimpleNamespace(
                    action="status",
                    feed="all",
                    json_output=False,
                    offline=False,
                    portable=True,
                    intel_cache_dir=custom_cache,
                )
            )
            == 0
        )
        online_txt = capsys.readouterr().out
        for col in ("Feed", "Status", "Integrity", "Age", "Freshness", "Rows", "Details"):
            assert col in online_txt
        assert "feed_files=0" in online_txt
        assert "updated_at=" in online_txt
        assert "last_updated=" in online_txt
        assert "Next Steps:" in online_txt
        assert "vpp intel sync --feed kev" in online_txt
        assert "vpp intel sync --feed ghsa --ghsa /path/to/ghsa_dir/ --refresh" in online_txt

        # Plain-text --offline air-gap table
        assert (
            run_intel_command(
                SimpleNamespace(
                    action="status",
                    feed="all",
                    json_output=False,
                    offline=True,
                    portable=True,
                    intel_cache_dir=custom_cache,
                )
            )
            == 0
        )
        offline_txt = capsys.readouterr().out
        assert "[offline]" in offline_txt
        assert "on a connected host and transfer cache" in offline_txt
        assert "--kev-feed" in offline_txt

        # JSON schema backward compatibility + additive keys
        assert (
            run_intel_command(
                SimpleNamespace(
                    action="status",
                    feed="all",
                    json_output=True,
                    offline=False,
                    portable=True,
                    intel_cache_dir=custom_cache,
                )
            )
            == 0
        )
        payload = json.loads(capsys.readouterr().out)

    assert set(payload.keys()) == {"nvd", "epss", "kev", "exploit_db", "ghsa", "osv", "vulncheck_euvd"}
    for fk, entry in payload.items():
        for req_k in ("present", "health", "path", "age_hours", "age_display", "recommended_action"):
            assert req_k in entry, f"Missing key {req_k!r} in {fk}"
    assert payload["nvd"]["recommended_action"] == "Up to date"
    assert payload["nvd"]["age_display"] in ("<1h", "2h", "1h")
    assert payload["ghsa"]["stale"] is True
    assert payload["ghsa"]["age_display"] == "30d"
    assert payload["osv"]["health"] == "tampered"
    assert "sqlite" in payload["epss"] and "fresh" in payload["epss"] and "last_updated" in payload["epss"]
    assert payload["vulncheck_euvd"]["vulncheck_kev_count"] == 1
    assert payload["vulncheck_euvd"]["euvd_count"] == 1
    assert payload["vulncheck_euvd"]["euvd_exploited_count"] == 1


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Terminal/BiDi Injection & Shell-Metacharacter Quoting
# ---------------------------------------------------------------------------


def test_adversarial_wizard_db_hint_sanitization_and_shell_quoting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / ".vpp.db"

    hostile_host = "prod-\x1b[31mweb\x1b]0;PWNED\x07-\x9b32m01\u202e.acme.test"
    hostile_ip = "10.0.\x1b[2J0.99\u2066"
    hostile_cve = "CVE-2025-9090\x1b[0m\u202e"
    hostile_title = "RCE\x1b]8;;https://evil.example\x07link\x1b]8;;\x07\u202e\r\nFakePrompt: "
    _seed_workspace_db(
        db_path,
        hostname=hostile_host,
        ip_address=hostile_ip,
        cve_id=hostile_cve,
        title=hostile_title,
    )

    hostile_rationale = (
        "Compensating WAF rule #42; $(rm -rf /tmp/pwn) `id` 'single' \"double\" $HOME | cat & echo done"
    )
    frag_out = tmp_path / "adversarial_frag.yaml"
    answers = iter(
        [
            "1",  # Pick sanitized asset #1
            "1",  # Pick sanitized finding #1
            "deferred",
            "secops@acme.test\x1b[31m\u202e",
            "2027-03-01",
            "false",
            "",
            "",
            "",
            hostile_rationale + "\x1b[31m\u202e",
            "y",  # Confirm (--output-fragment already supplied so target prompt is skipped)
        ]
    )

    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=True))
    monkeypatch.setattr(builtins, "input", lambda _prompt="": next(answers))

    rc = run_defer_command(_make_defer_namespace(output_fragment=str(frag_out)))
    assert rc == 0

    captured = capsys.readouterr()
    _assert_clean_terminal_output(captured.out)
    _assert_clean_terminal_output(captured.err)
    _assert_clean_terminal_output(frag_out.read_text(encoding="utf-8"))

    # Verify emitted reproducible command preserves hostile shell metacharacters as literal data
    tokens = _extract_reproducible_cmd(captured.out)
    parsed_rat = tokens[tokens.index("--rationale") + 1]
    assert parsed_rat == hostile_rationale
    assert tokens[tokens.index("--asset") + 1] == "prod-web-01.acme.test"
    assert tokens[tokens.index("--id") + 1] == "CVE-2025-9090"

    # Round-trip the emitted reproducible CLI tokens directly through cli_main into a second fragment
    roundtrip_frag = tmp_path / "roundtrip_frag.yaml"
    rt_argv: List[str] = list(tokens[1:])
    rt_argv[rt_argv.index("--output-fragment") + 1] = str(roundtrip_frag)
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=False))
    monkeypatch.setattr(
        builtins,
        "input",
        lambda _p="": (_ for _ in ()).throw(AssertionError("Reproducible CLI command must not prompt!")),
    )
    assert cli_main(rt_argv) == 0
    rt_reg = DecisionsRegistry.from_file(roundtrip_frag)
    assert len(rt_reg.entries) == 1
    assert rt_reg.entries[0].rationale == hostile_rationale


# ---------------------------------------------------------------------------
# Loop 2 Regression Gates: B-01, B-05, B-04, B-06
# ---------------------------------------------------------------------------


def _isolate_xdg_and_hmac_env(base_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for env_name, sub in (
        ("XDG_DATA_HOME", "xdg_data"),
        ("XDG_CONFIG_HOME", "xdg_config"),
        ("XDG_CACHE_HOME", "xdg_cache"),
    ):
        d = base_dir / sub
        d.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv(env_name, str(d))
    for var in (
        "VP_SQLITE_HMAC_KEY",
        "VP_HANDOFF_HMAC_KEY",
        "VP_TRIAGE_HMAC_KEY",
        "VULNPARSE_PIN_PORTABLE",
    ):
        monkeypatch.delenv(var, raising=False)


def _seed_full_defer_or_handoff_db(
    db: VppDatabase,
    *,
    base_run_id: str = "run-base",
    include_missing_target_run: bool = False,
) -> tuple[str, str]:
    rec: dict[str, Any] = {
        "ip_address": "10.20.30.40",
        "hostname": "db-prod-01.acme.test",
        "target_uri": None,
        "image_or_repo": None,
        "os": "Ubuntu 24.04",
        "asset_metadata": {"credentialed": True, "open_ports": [443]},
        "source_format": "nessus-xml",
        "scanner_sig": "nessus:1111",
        "title": "OpenSSL Critical RCE",
        "description": "Remote code execution in OpenSSL",
        "solution": "Upgrade openssl to 3.0.15",
        "plugin_output": "Vulnerable component observed.",
        "severity": "Critical",
        "cves": ["CVE-2024-1111"],
        "cwes": ["CWE-94"],
        "ghsa_ids": [],
        "affected_port": 443,
        "protocol": "tcp",
        "service_name": "https",
        "location_uri": None,
        "line_number": None,
        "package_purl": "pkg:deb/debian/openssl@3.0.11",
        "scanner_cvss_score": 9.8,
        "scanner_cvss_vector": None,
        "detection_mode": "credentialed_host",
        "fidelity_tier": "high",
        "ingestion_confidence": 0.95,
        "missing_fields": [],
        "degraded_input": False,
        "references": [],
        "tags": [],
        "exploit_evidence": False,
        "raw_evidence_excerpt": "version check",
    }
    ensure_run(db, base_run_id, created_at_utc="2026-09-01T00:00:00Z", profile="default")
    ingest_normalized_batches(db, base_run_id, [[rec]])
    fid_row = db.execute(
        "SELECT finding_id, asset_id FROM findings WHERE run_id = ?",
        [base_run_id],
    ).fetchone()
    assert fid_row is not None
    fid, aid = str(fid_row[0]), str(fid_row[1])
    upsert_enrichment_snapshots(
        db,
        base_run_id,
        [{"cve_id": "CVE-2024-1111", "cvss_score": 9.8, "epss_score": 0.91, "in_kev": True}],
    )
    upsert_scores(
        db,
        base_run_id,
        [
            {
                "finding_id": fid,
                "asset_id": aid,
                "scoring_track": "cve_threat",
                "raw_risk_score": 9.8,
                "operational_score": 9.6,
                "risk_band": "Critical",
                "score_trace": {"primary_cve": "CVE-2024-1111", "in_kev": True},
            }
        ],
    )
    upsert_triage_decisions(
        db,
        base_run_id,
        [
            {
                "finding_id": fid,
                "asset_id": aid,
                "profile": "default",
                "priority_tier": "P1",
                "oal_compat": "OAL-1",
                "ssvc_action": "Act",
                "sla_bucket": "15-day",
                "sla_days": 15,
                "decision_status": "active",
                "rationale_summary": "Triaged OpenSSL Critical RCE.",
            }
        ],
    )
    upsert_remediation_actions(
        db,
        base_run_id,
        [
            {
                "action_id": "rem-b06-001",
                "rank": 1,
                "action_type": "upgrade_package",
                "target_key": "pkg:deb/debian/openssl@3.0.11",
                "title": "Upgrade OpenSSL to 3.0.15",
                "summary": "Closes critical KEV finding on db-prod-01.",
                "finding_count": 1,
                "asset_count": 1,
                "kev_count": 1,
                "p1_count": 1,
                "p2_count": 0,
                "pre_kev_count": 0,
                "operational_risk_reduced": 9.6,
                "cumulative_risk_share": 100.0,
            }
        ],
        [{"action_id": "rem-b06-001", "finding_id": fid, "is_primary_action": True}],
    )
    if include_missing_target_run:
        ensure_run(db, "run-target-missing", created_at_utc="2026-09-02T00:00:00Z", profile="default")
    return fid, aid


def _snapshot_db_triage_and_ledger(db_path: Path) -> tuple[list[Any], list[Any]]:
    with VppDatabase(db_path, read_only=True) as ro_db:
        td_rows = ro_db.execute(
            "SELECT run_id, finding_id, decision_status, decision_id FROM triage_decisions ORDER BY run_id, finding_id"
        ).fetchall()
        le_rows = ro_db.execute(
            "SELECT run_id, seq, event_type, component, subject_ref, entry_hash FROM ledger_events ORDER BY run_id, seq"
        ).fetchall()
    return td_rows, le_rows


def test_b01_interactive_defer_vpp_toml_implicit_db_vs_explicit_cli_db(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _isolate_xdg_and_hmac_env(tmp_path, monkeypatch)
    ws = tmp_path / "b01_ws"
    ws.mkdir(mode=0o700)
    (ws / ".git").mkdir(mode=0o700)
    db_path = ws / ".vpp.db"
    with VppDatabase(db_path) as db:
        _seed_full_defer_or_handoff_db(db)

    (ws / "vpp.toml").write_text(
        'version = 1\ndb = ".vpp.db"\ndecisions = "decisions.yaml"\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(ws)
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=True))

    baseline_td, baseline_le = _snapshot_db_triage_and_ledger(db_path)

    # 1. `vpp defer` with implicit vpp.toml db -> defaults to Option 1 (""), reads DB hints read-only, zero DB write
    prompts_seen_default: List[str] = []
    answers_default = iter(
        [
            "1",  # Pick DB-hinted asset #1 (db-prod-01.acme.test)
            "1",  # Pick DB-hinted finding #1 (CVE-2024-1111)
            "deferred",
            "secops@acme.test",
            "+30d",
            "skip",
            "",
            "",
            "",
            "Compensating mTLS gateway isolation during freeze.",
            "",  # Accept default output target -> MUST be Option 1 (GitOps fragment)
            "y",
        ]
    )

    def _input_default(prompt: str = "") -> str:
        prompts_seen_default.append(prompt)
        return next(answers_default)

    monkeypatch.setattr(builtins, "input", _input_default)
    assert cli_main(["defer"]) == 0
    out_default = capsys.readouterr().out
    assert "db-prod-01.acme.test" in out_default
    assert "CVE-2024-1111" in out_default
    assert any("Select output target [1]:" in p for p in prompts_seen_default)
    frag_dir = ws / "decisions.d"
    assert frag_dir.is_dir()
    frags_after_default = sorted(frag_dir.glob("*.yaml"))
    assert len(frags_after_default) == 1
    assert not (ws / "decisions.yaml").exists()
    assert _snapshot_db_triage_and_ledger(db_path) == (baseline_td, baseline_le)

    # 2. `vpp defer` with implicit vpp.toml db -> explicit "1" also writes fragment without touching .vpp.db
    answers_explicit_one = iter(
        [
            "1",
            "CVE-2024-2222",
            "deferred",
            "secops@acme.test",
            "+30d",
            "false",
            "",
            "",
            "",
            "Second fragment via explicit Option 1.",
            "1",  # Explicit Option 1
            "y",
        ]
    )
    monkeypatch.setattr(builtins, "input", lambda _p="": next(answers_explicit_one))
    assert cli_main(["defer"]) == 0
    capsys.readouterr()
    assert len(list(frag_dir.glob("*.yaml"))) == 2
    assert not (ws / "decisions.yaml").exists()
    assert _snapshot_db_triage_and_ledger(db_path) == (baseline_td, baseline_le)

    # 3. `vpp defer --db .vpp.db` (explicit CLI --db) -> defaults to Option 2 and blocks Option 1
    prompts_seen_cli_db: List[str] = []
    answers_cli_db = iter(
        [
            "1",
            "1",
            "mitigated",
            "secops@acme.test",
            "none",
            "skip",
            "",
            "",
            "",
            "Explicit CLI --db requires Option 2 upsert and refreshes DuckDB.",
            "1",  # Attempt Option 1 -> MUST be blocked!
            "",  # Accept default [2] -> Option 2 upsert
            "y",
        ]
    )

    def _input_cli_db(prompt: str = "") -> str:
        prompts_seen_cli_db.append(prompt)
        return next(answers_cli_db)

    monkeypatch.setattr(builtins, "input", _input_cli_db)
    assert cli_main(["defer", "--db", ".vpp.db"]) == 0
    out_cli_db = capsys.readouterr().out
    assert any("Select output target [2]:" in p for p in prompts_seen_cli_db)
    assert "--db / --expected-sha256 was passed on CLI and requires Option 2 (upsert)." in out_cli_db
    assert (ws / "decisions.yaml").is_file()
    updated_td, updated_le = _snapshot_db_triage_and_ledger(db_path)
    assert updated_td != baseline_td
    assert any(row[2] == "mitigated" for row in updated_td)
    assert len(updated_le) > len(baseline_le)


def test_b05_reproducible_defer_command_forwards_no_config_and_runtime_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _isolate_xdg_and_hmac_env(tmp_path, monkeypatch)
    ws = tmp_path / "b05_ws"
    ws.mkdir(mode=0o700)
    (ws / ".git").mkdir(mode=0o700)
    db_path = ws / ".vpp.db"
    with VppDatabase(db_path) as db:
        _seed_full_defer_or_handoff_db(db)

    (ws / "vpp.toml").write_text(
        'version = 1\ndb = ".vpp.db"\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(ws)
    baseline_td, baseline_le = _snapshot_db_triage_and_ledger(db_path)

    # Interactive `vpp defer --no-config` with runtime flags into decisions.yaml
    answers = iter(
        [
            "db-prod-01.acme.test",
            "CVE-2024-1111",
            "deferred",
            "secops@acme.test",
            "2027-06-01",
            "false",
            "",
            "",
            "",
            "Zero-DB-mutation upsert under --no-config.",
            "2",  # Upsert into decisions.yaml
            "y",
        ]
    )
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=True))
    monkeypatch.setattr(builtins, "input", lambda _p="": next(answers))

    assert (
        cli_main(
            [
                "defer",
                "--no-config",
                "--allow-symlinks-read",
                "--file-mode",
                "0o640",
                "--dir-mode",
                "0o750",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert _snapshot_db_triage_and_ledger(db_path) == (baseline_td, baseline_le)

    tokens = _extract_reproducible_cmd(out)
    assert "--no-config" in tokens
    assert "--allow-symlinks-read" in tokens
    assert tokens[tokens.index("--file-mode") + 1] == "0o640"
    assert tokens[tokens.index("--dir-mode") + 1] == "0o750"
    assert "--db" not in tokens

    # Execute the emitted reproducible command verbatim via cli_main -> MUST NOT load vpp.toml or mutate .vpp.db!
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=False))
    monkeypatch.setattr(
        builtins,
        "input",
        lambda _p="": (_ for _ in ()).throw(AssertionError("Reproducible CLI command must not prompt!")),
    )
    assert cli_main(list(tokens[1:])) == 0
    capsys.readouterr()
    assert _snapshot_db_triage_and_ledger(db_path) == (baseline_td, baseline_le)
    assert len(DecisionsRegistry.from_file(ws / "decisions.yaml").entries) == 1

    # Also verify --config <path> and explicit --no-nvd forwarding in reproducible CLI emission
    alt_cfg = ws / "alt_vpp.toml"
    alt_cfg.write_text("version = 1\n", encoding="utf-8")
    ns_cfg = _make_defer_namespace(
        config=str(alt_cfg),
        no_config=False,
        no_nvd=True,
        _explicit_cli_dests=frozenset({"config", "no_nvd"}),
        output_fragment=str(ws / "cfg_frag.yaml"),
    )
    answers_cfg = iter(
        [
            "api-01",
            "CVE-2025-4040",
            "deferred",
            "secops@acme.test",
            "none",
            "skip",
            "",
            "",
            "",
            "Testing --config and explicit --no-nvd forwarding.",
            "y",
        ]
    )
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=True))
    monkeypatch.setattr(builtins, "input", lambda _p="": next(answers_cfg))
    assert run_defer_command(ns_cfg) == 0
    tokens_cfg = _extract_reproducible_cmd(capsys.readouterr().out)
    assert tokens_cfg[tokens_cfg.index("--config") + 1] == str(alt_cfg)
    assert "--no-nvd" in tokens_cfg


def test_b04_intel_status_composite_hazards_freshness_and_nvd_feed_offender_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _isolate_xdg_and_hmac_env(tmp_path, monkeypatch)
    ws = tmp_path / "b04_ws"
    ws.mkdir(mode=0o700)
    monkeypatch.chdir(ws)

    custom_cache = ws / "intel_cache"
    paths = AppPaths(
        portable=True,
        base_dir=ws,
        config_dir=ws / "cfg",
        data_dir=ws / "data",
        cache_dir=custom_cache,
        log_dir=ws / "logs",
        output_dir=ws / "out",
        nvd_dir=custom_cache / "nvd",
        nvd_feeds_dir=custom_cache / "nvd" / "feeds",
        kev_dir=custom_cache / "kev",
        epss_dir=custom_cache / "epss",
        exploitdb_dir=custom_cache / "exploit_db",
    )
    paths.ensure_dirs()
    now_ts = datetime.now(timezone.utc)
    fresh_mtime = (now_ts - timedelta(hours=1)).timestamp()

    pfh = PermFileHandler(
        logger=_StderrOnlyLogger("ERROR"),
        root_dir=ws,
        allowed_roots=[paths.config_dir, paths.cache_dir, paths.log_dir, paths.output_dir],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )
    fc = FeedCacheManager(
        cache_dir=custom_cache,
        policy=FeedCachePolicy(default_ttl_hours=24, ttl_hours={"epss": 24, "kev": 24, "exploit_db": 24}),
        specs={
            "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
            "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
            "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
        },
        logger=_StderrOnlyLogger("ERROR"),
        pfh=pfh,
        nvd_feeds_dir=paths.nvd_feeds_dir,
    )

    def _fake_resolve(*, portable: bool | None = None, cache_dir_override: Path | None = None) -> AppPaths:
        return paths

    # Hazard 1: kev missing-checksum + kev_cache.sqlite3 tampered AND unexpected-sidecar -> --refresh, NEVER --allow-regen
    kev_json, _, _ = fc.resolve("kev")
    kev_json.write_text('{"vulnerabilities": []}', encoding="utf-8")
    os.chmod(kev_json, 0o600)
    kev_sq = custom_cache / "kev_cache.sqlite3"
    _write_signed_sqlite_table(kev_sq, "kev_records", 2, mtime=fresh_mtime)
    # Tamper kev_cache.sqlite3.sig.json
    Path(f"{kev_sq}.sig.json").write_text(
        json.dumps({"mode": "sha256", "digest": "0" * 64, "signature": "0" * 64}),
        encoding="utf-8",
    )
    os.chmod(Path(f"{kev_sq}.sig.json"), 0o600)

    with patch("vulnparse_pin.cli.commands.AppPaths.resolve", side_effect=_fake_resolve), patch(
        "vulnparse_pin.cli.subcommands.intel_cmd.AppPaths.resolve", side_effect=_fake_resolve
    ):
        assert (
            run_intel_command(
                SimpleNamespace(
                    action="status",
                    feed="kev",
                    json_output=True,
                    offline=False,
                    portable=True,
                    intel_cache_dir=custom_cache,
                )
            )
            == 0
        )
        kev_tampered_payload = json.loads(capsys.readouterr().out)["kev"]
        assert kev_tampered_payload["health"] == "missing-checksum"
        assert kev_tampered_payload["sqlite"]["health"] == "tampered"
        assert kev_tampered_payload["recommended_action"] == "vpp intel sync --feed kev --refresh"
        assert "--allow-regen" not in kev_tampered_payload["recommended_action"]

        # Add unexpected WAL sidecar -> unexpected-sidecar must ALSO recommend --refresh, NEVER --allow-regen
        wal_sidecar = Path(f"{kev_sq}-wal")
        wal_sidecar.write_bytes(b"unexpected-wal")
        os.chmod(wal_sidecar, 0o600)
        assert (
            run_intel_command(
                SimpleNamespace(
                    action="status",
                    feed="kev",
                    json_output=True,
                    offline=False,
                    portable=True,
                    intel_cache_dir=custom_cache,
                )
            )
            == 0
        )
        kev_sidecar_payload = json.loads(capsys.readouterr().out)["kev"]
        assert kev_sidecar_payload["health"] == "missing-checksum"
        assert kev_sidecar_payload["sqlite"]["health"] == "unexpected-sidecar"
        assert kev_sidecar_payload["recommended_action"] == "vpp intel sync --feed kev --refresh"
        assert "--allow-regen" not in kev_sidecar_payload["recommended_action"]
        wal_sidecar.unlink()

        # Hazard 2: absent kev_cache.json + symlink kev_cache.sqlite3 -> table Freshness MUST be 'unhealthy'
        kev_json.unlink()
        Path(f"{kev_sq}.sig.json").unlink()
        kev_sq.unlink()
        real_target = ws / "outside_kev.sqlite3"
        real_target.write_bytes(b"dummy")
        kev_sq.symlink_to(real_target)

        assert (
            run_intel_command(
                SimpleNamespace(
                    action="status",
                    feed="kev",
                    json_output=False,
                    offline=False,
                    portable=True,
                    intel_cache_dir=custom_cache,
                )
            )
            == 0
        )
        table_out = capsys.readouterr().out
        kev_rows = [ln for ln in table_out.splitlines() if ln.strip().startswith("kev ")]
        assert len(kev_rows) == 1
        kev_cols = kev_rows[0].split()
        # Columns: Feed(0) Status(1) Integrity(2) Age(3) Freshness(4) Rows(5) Details(6+)
        assert kev_cols[0] == "kev"
        assert kev_cols[1] == "missing"
        assert kev_cols[4] == "unhealthy"
        assert "symlink" in table_out.lower()
        assert "--allow-regen" not in table_out
        kev_sq.unlink()

        # Hazard 3: world-writable nvd/feeds/bad.json.gz + tampered nvd_cache.sqlite3
        nvd_sq_path = custom_cache / "nvd_cache.sqlite3"
        _write_signed_sqlite_table(nvd_sq_path, "nvd_records", 3, mtime=fresh_mtime)
        Path(f"{nvd_sq_path}.sig.json").write_text(
            json.dumps({"mode": "sha256", "digest": "f" * 64, "signature": "f" * 64}),
            encoding="utf-8",
        )
        os.chmod(Path(f"{nvd_sq_path}.sig.json"), 0o600)
        bad_feed = paths.nvd_feeds_dir / "bad.json.gz"
        bad_feed.write_bytes(b"world-writable-feed")
        os.chmod(bad_feed, 0o666)
        try:
            assert (
                run_intel_command(
                    SimpleNamespace(
                        action="status",
                        feed="nvd",
                        json_output=True,
                        offline=False,
                        portable=True,
                        intel_cache_dir=custom_cache,
                    )
                )
                == 0
            )
            nvd_payload = json.loads(capsys.readouterr().out)["nvd"]
            assert nvd_payload["health"] == "world-writable"
            assert nvd_payload["path"] == str(nvd_sq_path)
            assert "chmod 0600" in nvd_payload["recommended_action"]
            assert str(bad_feed) in nvd_payload["recommended_action"]
            assert "nvd_cache.sqlite3" not in nvd_payload["recommended_action"]
        finally:
            os.chmod(bad_feed, 0o600)


def test_b06_diff_unverified_asset_missing_db_hint_and_intel_vulncheck_feed_action(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _isolate_xdg_and_hmac_env(tmp_path, monkeypatch)
    ws = tmp_path / "b06_ws"
    ws.mkdir(mode=0o700)
    monkeypatch.chdir(ws)

    # 1. DiffEngine(":memory:") and `vpp diff --re-enrich --db real.db` UNVERIFIED_ASSET_MISSING db_hint hygiene
    real_db_path = ws / "real.db"
    hof_path = ws / "handoff.json"
    with VppDatabase(real_db_path) as real_db:
        _seed_full_defer_or_handoff_db(real_db, include_missing_target_run=True)
        hof = build_remediation_handoff(real_db, run_id="run-base", top_n=1)
        hof_path.write_text(json.dumps(hof, indent=2, sort_keys=True), encoding="utf-8")

    with VppDatabase(":memory:") as mem_db:
        _seed_full_defer_or_handoff_db(mem_db, include_missing_target_run=True)

        rep_mem_default = DiffEngine(mem_db).compare(
            "run-base",
            "run-target-missing",
            verify_handoffs=[hof_path],
            persist=False,
        )
        assert rep_mem_default.handoff_verifications[0].status == "UNVERIFIED_ASSET_MISSING"
        mem_default_json = json.dumps(rep_mem_default.to_dict())
        assert ":memory:" not in mem_default_json
        assert ".vpp.db" in str(rep_mem_default.handoff_verifications[0].diagnostic["recovery_cmd"])

        rep_mem_hinted = DiffEngine(mem_db).compare(
            "run-base",
            "run-target-missing",
            verify_handoffs=[hof_path],
            persist=False,
            db_path_hint="real.db",
        )
        mem_hinted_json = json.dumps(rep_mem_hinted.to_dict())
        assert ":memory:" not in mem_hinted_json
        assert "real.db" in str(rep_mem_hinted.handoff_verifications[0].diagnostic["recovery_cmd"])

    out_json = ws / "re_enrich_diff.json"
    capsys.readouterr()
    rc_re = cli_main(
        [
            "diff",
            "run-base",
            "run-target-missing",
            "--db",
            "real.db",
            "--re-enrich",
            "--verify-handoff",
            str(hof_path),
            "--output-json",
            str(out_json),
            "--fail-on",
            "handoff-unverified",
        ]
    )
    re_stdout = capsys.readouterr().out
    re_json_text = out_json.read_text(encoding="utf-8")
    assert rc_re == 2
    for blob in (re_stdout, re_json_text):
        assert ":memory:" not in blob
        assert "/tmp/vpp-re-enrich-" not in blob
        assert "vpp-re-enrich-" not in blob
    re_payload = json.loads(re_json_text)
    re_diag = re_payload["handoff_verifications"][0]["diagnostic"]
    assert "real.db" in re_diag["recovery_cmd"]
    assert "vpp assets audit --db real.db" in re_stdout

    # 2. `vpp intel status --feed vulncheck` online and `--offline` recommended_action specificity
    assert cli_main(["intel", "status", "--feed", "vulncheck", "--json"]) == 0
    vc_online_json = json.loads(capsys.readouterr().out)
    assert set(vc_online_json.keys()) == {"vulncheck_euvd"}
    assert (
        vc_online_json["vulncheck_euvd"]["recommended_action"]
        == "vpp intel sync --feed vulncheck --vulncheck-online"
    )

    assert cli_main(["intel", "status", "--feed", "vulncheck", "--offline", "--json"]) == 0
    vc_offline_json = json.loads(capsys.readouterr().out)
    assert set(vc_offline_json.keys()) == {"vulncheck_euvd"}
    vc_offline_act = vc_offline_json["vulncheck_euvd"]["recommended_action"]
    assert "vpp intel sync --feed vulncheck --vulncheck-online" in vc_offline_act
    assert "--vulncheck-kev" in vc_offline_act
    assert "--euvd " not in vc_offline_act


# ---------------------------------------------------------------------------
# Loop 4 Regression Gates: B3-01, B3-02
# ---------------------------------------------------------------------------


def test_b3_02_reproducible_defer_command_forwards_enforce_root_read_and_log_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _isolate_xdg_and_hmac_env(tmp_path, monkeypatch)
    ws = tmp_path / "b3_02_ws"
    ws.mkdir(mode=0o700)
    (ws / ".git").mkdir(mode=0o700)
    monkeypatch.chdir(ws)

    answers = iter(
        [
            "db-prod-01.acme.test",
            "CVE-2024-1111",
            "deferred",
            "secops@acme.test",
            "2027-06-01",
            "false",
            "",
            "",
            "",
            "Verify enforce-root-read and log flag forwarding.",
            "1",  # GitOps fragment under decisions.d/
            "y",
        ]
    )
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=True))
    monkeypatch.setattr(builtins, "input", lambda _p="": next(answers))

    rc_interactive = cli_main(
        [
            "defer",
            "--no-config",
            "--enforce-root-read",
            "--log-level",
            "WARNING",
            "--log-file",
            "custom_defer.log",
        ]
    )
    assert rc_interactive == 0
    out = capsys.readouterr().out
    _assert_clean_terminal_output(out)

    tokens = _extract_reproducible_cmd(out)
    assert "--no-config" in tokens
    assert "--enforce-root-read" in tokens
    assert "--log-level" in tokens
    assert tokens[tokens.index("--log-level") + 1] == "WARNING"
    assert "--log-file" in tokens
    assert tokens[tokens.index("--log-file") + 1] == "custom_defer.log"

    # Verify get_args parses the emitted tokens with enforce_root_read + log flags active
    parsed_replay = get_args(list(tokens[1:]))
    assert parsed_replay.non_interactive is True
    assert parsed_replay.no_config is True
    assert parsed_replay.enforce_root_read is True
    assert parsed_replay.log_level == "WARNING"
    assert parsed_replay.log_file == "custom_defer.log"

    # Replay verbatim non-interactively via cli_main and verify runtime PFH enforce_roots_on_read=True
    orig_init_rt = cli_commands_mod.initialize_runtime
    captured_runtime: dict[str, Any] = {}

    def _spy_init_rt(args: Any, *a: Any, **kw: Any) -> Any:
        rt = orig_init_rt(args, *a, **kw)
        captured_runtime["args"] = args
        captured_runtime["enforce_roots_on_read"] = bool(rt.pfh.enforce_roots_on_read)
        captured_runtime["log_dir"] = rt.paths.log_dir
        return rt

    monkeypatch.setattr(cli_commands_mod, "initialize_runtime", _spy_init_rt)
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=False))
    monkeypatch.setattr(
        builtins,
        "input",
        lambda _p="": (_ for _ in ()).throw(AssertionError("Reproducible CLI command must not prompt!")),
    )

    assert cli_main(list(tokens[1:])) == 0
    capsys.readouterr()
    assert captured_runtime.get("enforce_roots_on_read") is True
    assert getattr(captured_runtime.get("args"), "enforce_root_read", False) is True
    assert getattr(captured_runtime.get("args"), "log_level", None) == "WARNING"
    assert getattr(captured_runtime.get("args"), "log_file", None) == "custom_defer.log"
    assert list(captured_runtime["log_dir"].glob("vulnparse-custom_defer-*.log"))

    # Verify shell quoting for space-containing --log-file values via wizard, and ANSI sanitization
    ns_san = _make_defer_namespace(
        enforce_root_read=True,
        log_level="ERROR",
        log_file="my defer.log",
        _explicit_cli_dests=frozenset({"log_level", "log_file"}),
        output_fragment=str(ws / "san_frag.yaml"),
    )
    answers_san = iter(
        [
            "api-01",
            "CVE-2025-5050",
            "deferred",
            "secops@acme.test",
            "none",
            "skip",
            "",
            "",
            "",
            "Sanitized log-file quoting check.",
            "y",
        ]
    )
    monkeypatch.setattr("sys.stdin", _FakeTtyStdin(is_tty=True))
    monkeypatch.setattr(builtins, "input", lambda _p="": next(answers_san))
    assert run_defer_command(ns_san) == 0
    out_san = capsys.readouterr().out
    _assert_clean_terminal_output(out_san)
    assert "'my defer.log'" in out_san
    tokens_san = _extract_reproducible_cmd(out_san)
    assert "--enforce-root-read" in tokens_san
    assert tokens_san[tokens_san.index("--log-level") + 1] == "ERROR"
    assert tokens_san[tokens_san.index("--log-file") + 1] == "my defer.log"

    # Direct sanitization + quoting check for hostile ANSI/BiDi sequences in log flags
    repro_ansi = _build_reproducible_defer_command(
        _make_defer_namespace(
            enforce_root_read=True,
            log_level="WARNING\x1b[31m",
            log_file="my\x1b[31m defer.log",
            _explicit_cli_dests=frozenset({"log_level", "log_file"}),
        ),
        {
            "id": "dec-ansi",
            "asset_pattern": "api-01",
            "cve_or_rule_id": "CVE-2025-5050",
            "status": "deferred",
            "owner": "secops@acme.test",
            "rationale": "ANSI test",
        },
        output_fragment="frag.yaml",
        fragment_dir=None,
        dec_str=None,
        db_arg=None,
        requested_run_id=None,
        triage_manifest_arg=None,
        triage_hmac_env=None,
        require_hmac=False,
    )
    _assert_clean_terminal_output(repro_ansi)
    tokens_ansi = shlex.split(repro_ansi)
    assert "--enforce-root-read" in tokens_ansi
    assert tokens_ansi[tokens_ansi.index("--log-level") + 1] == "WARNING"
    assert tokens_ansi[tokens_ansi.index("--log-file") + 1] == "my defer.log"

    # Empty-after-sanitization log flags must be omitted rather than emitting dangling flags
    repro_empty = _build_reproducible_defer_command(
        _make_defer_namespace(
            enforce_root_read=False,
            log_level="\x1b[31m   ",
            log_file="\x1b[31m   ",
            _explicit_cli_dests=frozenset({"log_level", "log_file"}),
        ),
        {
            "id": "dec-empty",
            "asset_pattern": "api-01",
            "cve_or_rule_id": "CVE-2025-5050",
            "status": "deferred",
            "owner": "secops@acme.test",
            "rationale": "Empty sanitized log flags test",
        },
        output_fragment="frag.yaml",
        fragment_dir=None,
        dec_str=None,
        db_arg=None,
        requested_run_id=None,
        triage_manifest_arg=None,
        triage_hmac_env=None,
        require_hmac=False,
    )
    tokens_empty = shlex.split(repro_empty)
    assert "--enforce-root-read" not in tokens_empty
    assert "--log-level" not in tokens_empty
    assert "--log-file" not in tokens_empty

    ns_default = _make_defer_namespace(
        enforce_root_read=False,
        log_level="INFO",
        log_file="vulnparse_pin.log",
        _explicit_cli_dests=frozenset(),
        output_fragment=str(ws / "def_frag.yaml"),
    )
    answers_def = iter(
        [
            "api-02",
            "CVE-2025-5051",
            "deferred",
            "secops@acme.test",
            "none",
            "skip",
            "",
            "",
            "",
            "Default runtime flags omitted check.",
            "y",
        ]
    )
    monkeypatch.setattr(builtins, "input", lambda _p="": next(answers_def))
    assert run_defer_command(ns_default) == 0
    tokens_def = _extract_reproducible_cmd(capsys.readouterr().out)
    assert "--enforce-root-read" not in tokens_def
    assert "--log-level" not in tokens_def
    assert "--log-file" not in tokens_def


def test_b3_01_cli_diff_and_scan_preserve_relative_db_hint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _isolate_xdg_and_hmac_env(tmp_path, monkeypatch)
    ws = tmp_path / "b3_01_ws"
    ws.mkdir(mode=0o700)
    nested_dir = ws / "nested"
    nested_dir.mkdir(mode=0o700)
    nested_db = nested_dir / "prod.db"
    hof_path = ws / "handoff.json"

    with VppDatabase(nested_db) as db:
        _seed_full_defer_or_handoff_db(db, include_missing_target_run=True)
        hof = build_remediation_handoff(db, run_id="run-base", top_n=1)
        save_remediation_handoff(db, hof)
        hof_path.write_text(json.dumps(hof, indent=2, sort_keys=True), encoding="utf-8")

    sarif_scan = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Trivy", "rules": []}},
                "results": [
                    {
                        "ruleId": "CVE-2024-9999",
                        "level": "error",
                        "message": {"text": "Follow-up scan missing db-prod-01 asset"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/requirements.txt"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    scan_sarif = ws / "followup.sarif"
    scan_sarif.write_text(json.dumps(sarif_scan), encoding="utf-8")

    monkeypatch.chdir(ws)
    ws_str = str(ws)
    ws_resolved_str = str(ws.resolve())
    nested_db_str = str(nested_db)
    nested_db_resolved_str = str(nested_db.resolve())

    # 1. `vpp diff --db nested/prod.db --verify-handoff <id>` preserves relative hint on stdout and JSON
    out_json = ws / "nested_diff.json"
    capsys.readouterr()
    rc_diff = cli_main(
        [
            "diff",
            "run-base",
            "run-target-missing",
            "--db",
            "nested/prod.db",
            "--verify-handoff",
            hof["handoff_id"],
            "--output-json",
            str(out_json),
            "--fail-on",
            "handoff-unverified",
        ]
    )
    diff_stdout = capsys.readouterr().out
    diff_json_text = out_json.read_text(encoding="utf-8")
    assert rc_diff == 2
    assert "vpp assets audit --db nested/prod.db" in diff_stdout
    assert ws_str not in diff_stdout
    assert ws_resolved_str not in diff_stdout
    assert ws_str not in diff_json_text
    assert ws_resolved_str not in diff_json_text
    diff_payload = json.loads(diff_json_text)
    assert diff_payload["handoff_verifications"][0]["status"] == "UNVERIFIED_ASSET_MISSING"
    assert (
        "vpp assets audit --db nested/prod.db"
        in str(diff_payload["handoff_verifications"][0]["diagnostic"]["recovery_cmd"])
    )

    # Also verify file-based `--verify-handoff <file>` stdout guidance preserves relative DB path
    capsys.readouterr()
    rc_diff_file = cli_main(
        [
            "diff",
            "run-base",
            "run-target-missing",
            "--db",
            "nested/prod.db",
            "--verify-handoff",
            str(hof_path),
            "--fail-on",
            "handoff-unverified",
        ]
    )
    diff_file_stdout = capsys.readouterr().out
    assert rc_diff_file == 2
    assert "vpp assets audit --db nested/prod.db" in diff_file_stdout
    assert nested_db_str not in diff_file_stdout
    assert nested_db_resolved_str not in diff_file_stdout

    # 2. `vpp scan --db nested/prod.db --baseline-run-id run-base` passes db_path_hint="nested/prod.db"
    #    and persists clean relative-hint diagnostics into diff_events
    orig_compare = DiffEngine.compare
    captured_db_hints: List[Any] = []

    def _spy_compare(self: DiffEngine, *a: Any, **kw: Any) -> Any:
        captured_db_hints.append(kw.get("db_path_hint"))
        return orig_compare(self, *a, **kw)

    monkeypatch.setattr(DiffEngine, "compare", _spy_compare)
    capsys.readouterr()
    rc_scan = cli_main(
        [
            "scan",
            str(scan_sarif),
            "--db",
            "nested/prod.db",
            "--baseline-run-id",
            "run-base",
            "--run-id",
            "run-scan-missing",
            "--offline",
            "--no-nvd",
            "--no-kev",
            "--no-epss",
            "--no-exploit",
            "--no-config",
        ]
    )
    capsys.readouterr()
    assert rc_scan == 0
    assert captured_db_hints == ["nested/prod.db"]

    with VppDatabase(nested_db, read_only=True) as ro_db:
        cli_ev_rows = ro_db.execute(
            """
            SELECT details_json
            FROM diff_events
            WHERE base_run_id = ? AND target_run_id = ? AND category = 'handoff_verification'
            """,
            ["run-base", "run-scan-missing"],
        ).fetchall()
    assert len(cli_ev_rows) == 1
    cli_ev_text = str(cli_ev_rows[0][0])
    cli_ev = json.loads(cli_ev_text)
    assert cli_ev["status"] == "UNVERIFIED_ASSET_MISSING"
    assert "vpp assets audit --db nested/prod.db" in str(cli_ev["diagnostic"]["recovery_cmd"])
    assert ws_str not in cli_ev_text
    assert ws_resolved_str not in cli_ev_text

    # 3. MCP `vpp_scan_and_diff` passes workspace-relative `_mcp_diff_db_hint()` to DiffEngine.compare
    #    and persists clean relative-hint diagnostics in structured diff + diff_events
    captured_db_hints.clear()
    disp = McpToolDispatcher(
        McpServerConfig(
            db_path=nested_db,
            workspace_root=ws,
            allow_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )
    mcp_res = disp.call_tool(
        "vpp_scan_and_diff",
        {"inputs": ["followup.sarif"], "baseline_run_id": "run-base"},
    )
    assert not mcp_res.get("isError", False), mcp_res
    assert captured_db_hints == ["nested/prod.db"]
    mcp_structured = mcp_res["structuredContent"]
    mcp_run_id = str(mcp_structured["run_id"])
    mcp_diff = mcp_structured["diff"]
    assert isinstance(mcp_diff, dict)
    mcp_hvs = mcp_diff["handoff_verifications"]
    assert len(mcp_hvs) == 1
    assert mcp_hvs[0]["status"] == "UNVERIFIED_ASSET_MISSING"
    assert "vpp assets audit --db nested/prod.db" in str(mcp_hvs[0]["diagnostic"]["recovery_cmd"])
    mcp_hvs_blob = json.dumps(mcp_hvs)
    assert ws_str not in mcp_hvs_blob
    assert ws_resolved_str not in mcp_hvs_blob

    with VppDatabase(nested_db, read_only=True) as ro_db:
        mcp_ev_rows = ro_db.execute(
            """
            SELECT details_json
            FROM diff_events
            WHERE base_run_id = ? AND target_run_id = ? AND category = 'handoff_verification'
            """,
            ["run-base", mcp_run_id],
        ).fetchall()
    assert len(mcp_ev_rows) == 1
    mcp_ev_text = str(mcp_ev_rows[0][0])
    mcp_ev = json.loads(mcp_ev_text)
    assert mcp_ev["status"] == "UNVERIFIED_ASSET_MISSING"
    assert "vpp assets audit --db nested/prod.db" in str(mcp_ev["diagnostic"]["recovery_cmd"])
    assert ws_str not in mcp_ev_text
    assert ws_resolved_str not in mcp_ev_text


def test_loop5_b4_01_and_lc_l4_02_cli_defer_triage_tx_and_gui_pack_protect_workspace_config_assets_and_vex(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vulnparse_pin.app.bootstrap import initialize_runtime
    from vulnparse_pin.core.assets_context import prevalidate_emit_decision_target
    from vulnparse_pin.core.deferral_tx import DeferralTxRequest, execute_transactional_deferral
    from vulnparse_pin.io.pfhandler import FilePathError
    from vulnparse_pin.storage.repositories import ensure_run
    from vulnparse_pin.ui.gui_server import GuiServerConfig, VppGuiApp

    base_defer_flags = [
        "--non-interactive",
        "--portable",
        "--asset",
        "web-01",
        "--id",
        "CVE-2024-0001",
        "--status",
        "deferred",
        "--owner",
        "secops@example.com",
        "--expires",
        "2099-01-01",
        "--rationale",
        "Compensating control",
    ]

    # 1. Workspace vpp.toml with assets = "inventory.yaml" (populated v2 rules) & vex = ["vex/vendor.yaml"]
    ws1 = tmp_path / "ws1"
    ws1.mkdir()
    (ws1 / ".git").mkdir()
    (ws1 / "vpp.toml").write_text(
        'version = 1\nassets = "inventory.yaml"\nvex = ["vex/vendor.yaml"]\n',
        encoding="utf-8",
    )
    vex_dir = ws1 / "vex"
    vex_dir.mkdir()
    orig_inv = (
        b"version: v2\n"
        b"rules:\n"
        b"  - id: web-01\n"
        b"    match:\n"
        b"      hostnames:\n"
        b"        - web-01.local\n"
        b"    criticality: high\n"
    )
    (ws1 / "inventory.yaml").write_bytes(orig_inv)
    orig_vex = b'{"status": "not_affected"}\n'
    (vex_dir / "vendor.yaml").write_bytes(orig_vex)

    monkeypatch.chdir(ws1)
    rc1 = cli_main(["defer", *base_defer_flags, "--output-fragment", "inventory.yaml"])
    err1 = capsys.readouterr().err
    assert rc1 == 1
    assert "protected" in err1.lower()
    assert (ws1 / "inventory.yaml").read_bytes() == orig_inv

    rc2 = cli_main(["defer", *base_defer_flags, "--output-fragment", "vex/vendor.yaml"])
    err2 = capsys.readouterr().err
    assert rc2 == 1
    assert "protected" in err2.lower()
    assert (ws1 / "vex" / "vendor.yaml").read_bytes() == orig_vex

    # 2. Workspace vpp.toml with assets = "custom_assets.d"
    ws2 = tmp_path / "ws_custom_assets_dir"
    ws2.mkdir()
    (ws2 / ".git").mkdir()
    (ws2 / "vpp.toml").write_text('version = 1\nassets = "custom_assets.d"\n', encoding="utf-8")
    (ws2 / "custom_assets.d").mkdir()

    monkeypatch.chdir(ws2)
    rc3 = cli_main(["defer", *base_defer_flags, "--fragment-dir", "custom_assets.d"])
    err3 = capsys.readouterr().err
    assert rc3 == 1
    assert "protected" in err3.lower()
    assert list((ws2 / "custom_assets.d").iterdir()) == []

    rc4 = cli_main(["defer", *base_defer_flags, "--decisions", "custom_assets.d"])
    err4 = capsys.readouterr().err
    assert rc4 == 1
    assert "protected" in err4.lower()
    assert list((ws2 / "custom_assets.d").iterdir()) == []

    # 3. Explicit --config ws_config.yaml (both empty/comment-only and version = 1)
    for slug, cfg_bytes in (("empty", b"# workspace\n"), ("ver", b"version = 1\n")):
        ws3 = tmp_path / f"ws3_{slug}"
        ws3.mkdir()
        (ws3 / ".git").mkdir()
        (ws3 / "ws_config.yaml").write_bytes(cfg_bytes)
        monkeypatch.chdir(ws3)

        rc_frag = cli_main(
            ["--config", "ws_config.yaml", "defer", *base_defer_flags, "--output-fragment", "ws_config.yaml"]
        )
        err_frag = capsys.readouterr().err
        assert rc_frag == 1
        assert "protected" in err_frag.lower()
        assert (ws3 / "ws_config.yaml").read_bytes() == cfg_bytes

        rc_dec = cli_main(
            ["--config", "ws_config.yaml", "defer", *base_defer_flags, "--decisions", "ws_config.yaml"]
        )
        err_dec = capsys.readouterr().err
        assert rc_dec == 1
        assert "protected" in err_dec.lower()
        assert (ws3 / "ws_config.yaml").read_bytes() == cfg_bytes

    # 4. Direct execute_transactional_deferral with DeferralTxRequest(..., workspace_config_path=custom_cfg)
    ws4 = tmp_path / "ws_tx_direct"
    ws4.mkdir()
    custom_cfg = ws4 / "ws_config.yaml"
    custom_cfg.write_bytes(b"# workspace\n")
    pfh4 = PermFileHandler(logger=_StderrOnlyLogger(), root_dir=ws4, allowed_roots=[ws4])
    valid_entry = {
        "id": "dec-tx",
        "asset_pattern": "web-01",
        "cve_or_rule_id": "CVE-2024-0001",
        "status": "deferred",
        "owner": "secops@example.com",
        "rationale": "Compensating control",
        "created_at": "2026-01-01",
        "expires_at": "2099-01-01",
    }
    with pytest.raises(ValueError, match="protected"):
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=custom_cfg,
                entry=valid_entry,
                decisions_pfh=pfh4,
                workspace_config_path=custom_cfg,
            )
        )
    assert custom_cfg.read_bytes() == b"# workspace\n"
    assert not (ws4 / ".ws_config.yaml.lock").exists()

    # 5. prevalidate_emit_decision_target with initialize_runtime RuntimeBootstrapState.workspace_config_path
    ws5 = tmp_path / "ws_triage_emit"
    ws5.mkdir()
    (ws5 / ".git").mkdir()
    custom_ws = ws5 / "custom_ws.yaml"
    custom_ws.write_bytes(b"version = 1\n")
    monkeypatch.chdir(ws5)
    args5 = get_args(
        [
            "--config",
            str(custom_ws),
            "triage",
            "pack",
            "--plan",
            "plan.json",
            "--artifacts-dir",
            "arts",
            "--emit-decision-fragment",
            str(custom_ws),
            "--portable",
        ]
    )
    rt = initialize_runtime(args5, quiet_banner=True)
    assert rt.workspace_config_path is not None
    assert rt.workspace_config_path.resolve(strict=False) == custom_ws.resolve(strict=False)
    with pytest.raises(ValueError, match="protected"):
        prevalidate_emit_decision_target(str(custom_ws), runtime=rt, pfh=rt.pfh, db_arg=None)
    assert custom_ws.read_bytes() == b"version = 1\n"

    # 6. gui_pack_triage_evidence fails closed when a custom non-.toml workspace_config_path shares a packed child filename
    ws6 = tmp_path / "ws_gui_pack"
    ws6.mkdir()
    db6 = ws6 / "gui.vpp.db"
    with VppDatabase(db6, read_only=False) as db:
        ensure_run(db, "run-1", created_at_utc="2026-01-01T00:00:00Z", profile="default")
    plan_payload = {
        "schema_version": "TriagePlan@1.0",
        "triage_id": "trg_v1_aaaabbbbccccdddd",
        "run_id": "run-1",
        "created_at_utc": "2026-06-01T00:00:00Z",
        "status": "PLANNED",
        "playbook_ids": ["linux_os_baseline"],
        "target_asset_ids": ["aid_shadow"],
        "target_finding_ids": ["fid_1"],
        "targets": [
            {
                "asset_id": "aid_shadow",
                "hostname": "rogue-01.local",
                "ip_address": "10.20.0.15",
                "playbook_id": "linux_os_baseline",
                "finding_ids": ["fid_1"],
                "cves": ["CVE-2024-1111"],
            }
        ],
        "summary": {"target_count": 1, "finding_count": 1},
    }
    plan_in = ws6 / "input_plan.json"
    plan_in.write_text(json.dumps(plan_payload), encoding="utf-8")
    art_dir = ws6 / "arts"
    art_dir.mkdir()
    (art_dir / "linux_processes.json").write_text('[{"pid": 1, "cmd": "systemd"}]\n', encoding="utf-8")

    for child in ("triage_plan.json", "SHA256SUMS"):
        out_dir = ws6 / f"pack_out_{child}"
        out_dir.mkdir()
        custom_cfg_child = out_dir / child
        custom_cfg_child.write_bytes(b"# custom workspace config\n")
        gui_app = VppGuiApp(
            GuiServerConfig(
                db_path=db6,
                run_id="run-1",
                workspace_root=ws6,
                allow_write=True,
                portable=True,
                workspace_config_path=custom_cfg_child,
            )
        )
        with pytest.raises(FilePathError, match="protected"):
            gui_app._handle_pack_triage_evidence(
                {
                    "plan": str(plan_in),
                    "run_id": "run-1",
                    "artifacts_dir": str(art_dir),
                    "output_dir": str(out_dir),
                    "decision_expires": "2099-01-01",
                }
            )
        assert custom_cfg_child.read_bytes() == b"# custom workspace config\n"
        assert sorted(p.name for p in out_dir.iterdir()) == [child]


def test_loop6_lb_r5_01_fceb_init_scan_export_triage_plan_and_pack_coexist_in_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """LB-R5-01: FCEB init -> scan -> export -> triage plan -> triage pack coexist cleanly under reports/."""
    from contextlib import ExitStack
    from importlib import resources
    import shutil

    _isolate_xdg_and_hmac_env(tmp_path, monkeypatch)
    ws = tmp_path / "fceb_coexist_ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    monkeypatch.chdir(ws)

    # 1. `vpp init --non-interactive --persona fceb --offline`
    assert cli_main(["init", "--non-interactive", "--persona", "fceb", "--offline"]) == 0
    capsys.readouterr()

    # Preserve existing args.py contract: get_args(["triage", "plan"]).output_dir == str(ws / "reports")
    parsed_plan_args = get_args(["triage", "plan"])
    assert parsed_plan_args.output_dir == str((ws / "reports").resolve())

    # 2. `vpp scan`
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        scan_copy = ws / "demo.nessus"
        shutil.copy2(demo_dir / "demo.nessus", scan_copy)
        rc_scan = cli_main(["scan", str(scan_copy), "--run-id", "run-fceb-1"])
        capsys.readouterr()
        assert rc_scan == 0
    assert (ws / ".vpp.db").is_file()

    # 3. `vpp export` (default FCEB format dossier-html into reports/)
    assert cli_main(["export"]) == 0
    capsys.readouterr()
    export_html = ws / "reports" / "dossier_run-fceb-1.html"
    assert export_html.is_file()

    # 4. `vpp triage plan` (no --output-dir -> nests into reports/vpp_triage_plan_<safe_run_id>/)
    assert cli_main(["triage", "plan"]) == 0
    capsys.readouterr()
    nested_plan_dir = ws / "reports" / "vpp_triage_plan_run-fceb-1"
    nested_plan_json = nested_plan_dir / "triage_plan.json"
    assert nested_plan_json.is_file()
    assert not (ws / "reports" / "triage_plan.json").exists()
    plan_obj = json.loads(nested_plan_json.read_text(encoding="utf-8"))
    triage_id = str(plan_obj["triage_id"])
    assert triage_id.startswith("trg_v1_")

    # 5. `vpp triage pack` (no --output-dir -> nests into reports/vpp_triage_evidence_<safe_triage_id>/)
    arts_dir = ws / "collected_arts"
    arts_dir.mkdir()
    (arts_dir / "note.log").write_text("clean host check\n", encoding="utf-8")
    assert cli_main(["triage", "pack", "--plan", str(nested_plan_json), "--artifacts-dir", str(arts_dir)]) == 0
    capsys.readouterr()
    nested_ev_dir = ws / "reports" / f"vpp_triage_evidence_{triage_id}"
    assert (nested_ev_dir / "triage_evidence_manifest.json").is_file()
    assert (nested_ev_dir / "SHA256SUMS").is_file()

    # All three workflows coexist cleanly under reports/
    assert export_html.is_file()
    assert nested_plan_json.is_file()
    assert (nested_ev_dir / "triage_evidence_manifest.json").is_file()

    # 6. Explicit `--output-dir <custom>` writes directly into `<custom>` without extra nesting
    custom_plan_dir = ws / "custom_plan_direct"
    assert cli_main(["triage", "plan", "--no-record", "--output-dir", str(custom_plan_dir)]) == 0
    capsys.readouterr()
    assert (custom_plan_dir / "triage_plan.json").is_file()
    assert not (custom_plan_dir / "vpp_triage_plan_run-fceb-1").exists()

    custom_ev_dir = ws / "custom_ev_direct"
    assert (
        cli_main(
            [
                "triage",
                "pack",
                "--plan",
                str(custom_plan_dir / "triage_plan.json"),
                "--artifacts-dir",
                str(arts_dir),
                "--output-dir",
                str(custom_ev_dir),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (custom_ev_dir / "triage_evidence_manifest.json").is_file()
    assert not (custom_ev_dir / f"vpp_triage_evidence_{triage_id}").exists()


def test_loop6_lb_r5_02_cli_triage_plan_and_pack_protect_workspace_targets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """LB-R5-02: CLI triage plan & pack reject protected workspace config, db, assets, decisions, vex, and intel_cache_dir."""
    _isolate_xdg_and_hmac_env(tmp_path, monkeypatch)
    ws = tmp_path / "ws_triage_prot"
    ws.mkdir()
    (ws / ".git").mkdir()
    monkeypatch.chdir(ws)

    ws_cfg_file = ws / "ws_config.yaml"
    ws_cfg_bytes = (
        b"version = 1\n"
        b'db = "custom.vpp.db"\n'
        b'assets = "inventory.yaml"\n'
        b'decisions = "custom_decisions.yaml"\n'
        b'vex = ["vex/vendor.yaml"]\n'
        b'intel_cache_dir = "intel_cache"\n'
    )
    ws_cfg_file.write_bytes(ws_cfg_bytes)

    db_file = ws / "custom.vpp.db"
    with VppDatabase(db_file, read_only=False) as db:
        _seed_full_defer_or_handoff_db(db, base_run_id="run-1")
        db.execute("UPDATE triage_decisions SET sla_bucket = '3-day', sla_days = 3 WHERE run_id = 'run-1'")

    inv_file = ws / "inventory.yaml"
    inv_bytes = b"version: v2\nrules: []\n"
    inv_file.write_bytes(inv_bytes)

    dec_file = ws / "custom_decisions.yaml"
    dec_bytes = b"version: v2\ndecisions: []\n"
    dec_file.write_bytes(dec_bytes)

    vex_dir = ws / "vex"
    vex_dir.mkdir()
    vex_file = vex_dir / "vendor.yaml"
    vex_bytes = b'{"status": "not_affected"}\n'
    vex_file.write_bytes(vex_bytes)

    intel_dir = ws / "intel_cache"
    intel_dir.mkdir()
    intel_marker = intel_dir / "marker.txt"
    intel_marker_bytes = b"sentinel-intel-cache\n"
    intel_marker.write_bytes(intel_marker_bytes)

    # Sanity: valid non-protected output dir succeeds
    ok_plan_dir = ws / "ok_plan"
    assert (
        cli_main(
            [
                "--config",
                "ws_config.yaml",
                "triage",
                "plan",
                "--no-record",
                "--output-dir",
                str(ok_plan_dir),
                "--portable",
            ]
        )
        == 0
    )
    capsys.readouterr()
    ok_plan_json = ok_plan_dir / "triage_plan.json"
    assert ok_plan_json.is_file()

    arts_dir = ws / "arts"
    arts_dir.mkdir()
    (arts_dir / "note.log").write_text("clean\n", encoding="utf-8")

    protected_dir_targets = [
        ws_cfg_file,
        ws / "vpp.toml",
        db_file,
        inv_file,
        dec_file,
        vex_file,
        intel_dir,
        ws,
    ]

    for bad_plan_out in protected_dir_targets:
        rc = cli_main(
            [
                "--config",
                "ws_config.yaml",
                "triage",
                "plan",
                "--no-record",
                "--output-dir",
                str(bad_plan_out),
                "--portable",
            ]
        )
        err = capsys.readouterr().err
        assert rc != 0, f"Expected triage plan refusal for {bad_plan_out}"
        assert "protected" in err.lower()

    for bad_pack_out in protected_dir_targets:
        rc = cli_main(
            [
                "--config",
                "ws_config.yaml",
                "triage",
                "pack",
                "--plan",
                str(ok_plan_json),
                "--artifacts-dir",
                str(arts_dir),
                "--output-dir",
                str(bad_pack_out),
                "--portable",
            ]
        )
        err = capsys.readouterr().err
        assert rc != 0, f"Expected triage pack --output-dir refusal for {bad_pack_out}"
        assert "protected" in err.lower()

    protected_archive_targets = [
        ws_cfg_file,
        ws / "vpp.toml",
        db_file,
        inv_file,
        dec_file,
        vex_file,
        intel_dir / "bundle.tar.gz",
    ]
    for idx, bad_arch in enumerate(protected_archive_targets):
        fresh_pack_dir = ws / f"pack_never_created_{idx}"
        rc = cli_main(
            [
                "--config",
                "ws_config.yaml",
                "triage",
                "pack",
                "--plan",
                str(ok_plan_json),
                "--artifacts-dir",
                str(arts_dir),
                "--output-dir",
                str(fresh_pack_dir),
                "--archive",
                str(bad_arch),
                "--portable",
            ]
        )
        err = capsys.readouterr().err
        assert rc != 0, f"Expected triage pack --archive refusal for {bad_arch}"
        assert "protected" in err.lower()
        assert not fresh_pack_dir.exists()

    # Zero disk mutations & original bytes preserved across all sentinel files
    assert ws_cfg_file.read_bytes() == ws_cfg_bytes
    assert inv_file.read_bytes() == inv_bytes
    assert dec_file.read_bytes() == dec_bytes
    assert vex_file.read_bytes() == vex_bytes
    assert intel_marker.read_bytes() == intel_marker_bytes
    for forbidden_triage_entry in (
        "triage_plan.json",
        "PLAYBOOK.md",
        "SHA256SUMS",
        "triage_evidence_manifest.json",
        "TRIAGE_REPORT.md",
        "bundle.tar.gz",
        "scripts",
        "guides",
    ):
        assert not (intel_dir / forbidden_triage_entry).exists(), (
            f"Unexpected triage artifact written into protected intel_dir: {forbidden_triage_entry}"
        )
    assert not (ws / "vpp.toml").exists()
    assert not (ws / "triage_plan.json").exists()


def test_loop6_lb_r5_03_cli_export_protects_workspace_config_assets_vex_and_db(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """LB-R5-03: CLI export refuses overwriting --config, vpp.toml, assets, vex, decisions, db/.wal/.tmp, and custom_assets.d."""
    _isolate_xdg_and_hmac_env(tmp_path, monkeypatch)

    # 1. Bare `vpp export --config vpp_run-1.json` (no output_dir) refuses overwriting its own --config file
    ws1 = tmp_path / "ws_exp_self_cfg"
    ws1.mkdir()
    (ws1 / ".git").mkdir()
    with VppDatabase(ws1 / "workspace.vpp.db", read_only=False) as db:
        _seed_full_defer_or_handoff_db(db, base_run_id="run-1")
    self_cfg = ws1 / "vpp_run-1.json"
    self_cfg_bytes = b'version = 1\ndb = "workspace.vpp.db"\ndefault_export_format = "json"\n'
    self_cfg.write_bytes(self_cfg_bytes)
    monkeypatch.chdir(ws1)

    rc_self = cli_main(["export", "--config", "vpp_run-1.json", "--portable"])
    err_self = capsys.readouterr().err
    assert rc_self == 1
    assert "protected" in err_self.lower()
    assert self_cfg.read_bytes() == self_cfg_bytes

    # 2. Protected -o targets fail closed while reports/... and unrelated -o custom_report.json and -o - succeed
    ws2 = tmp_path / "ws_exp_protected"
    ws2.mkdir()
    (ws2 / ".git").mkdir()
    db2 = ws2 / "workspace.vpp.db"
    with VppDatabase(db2, read_only=False) as db:
        _seed_full_defer_or_handoff_db(db, base_run_id="run-1")
    vpp_toml = ws2 / "vpp.toml"
    vpp_toml_bytes = (
        b"version = 1\n"
        b'db = "workspace.vpp.db"\n'
        b'assets = "inventory.yaml"\n'
        b'decisions = "custom_decisions.yaml"\n'
        b'vex = ["vex/vendor.yaml"]\n'
        b'output_dir = "reports"\n'
    )
    vpp_toml.write_bytes(vpp_toml_bytes)
    inv2 = ws2 / "inventory.yaml"
    inv2_bytes = b"version: v2\nrules: []\n"
    inv2.write_bytes(inv2_bytes)
    dec2 = ws2 / "custom_decisions.yaml"
    dec2_bytes = b"version: v2\ndecisions: []\n"
    dec2.write_bytes(dec2_bytes)
    (ws2 / "vex").mkdir()
    vex2 = ws2 / "vex" / "vendor.yaml"
    vex2_bytes = b'{"status": "not_affected"}\n'
    vex2.write_bytes(vex2_bytes)
    monkeypatch.chdir(ws2)

    for bad_out in (
        "vpp.toml",
        "inventory.yaml",
        "vex/vendor.yaml",
        "custom_decisions.yaml",
        "workspace.vpp.db",
        "workspace.vpp.db.wal",
        "workspace.vpp.db.tmp",
    ):
        rc_bad = cli_main(["export", "--format", "json", "-o", bad_out, "--portable"])
        err_bad = capsys.readouterr().err
        assert rc_bad == 1, f"Expected export refusal for -o {bad_out}"
        assert "protected" in err_bad.lower()

    assert vpp_toml.read_bytes() == vpp_toml_bytes
    assert inv2.read_bytes() == inv2_bytes
    assert dec2.read_bytes() == dec2_bytes
    assert vex2.read_bytes() == vex2_bytes
    assert not (ws2 / "workspace.vpp.db.wal").exists()
    assert not (ws2 / "workspace.vpp.db.tmp").exists()

    # Legitimate exports into reports/..., unrelated -o custom_report.json, and -o - stdout succeed
    assert cli_main(["export", "--format", "json", "--portable"]) == 0
    capsys.readouterr()
    assert (ws2 / "reports" / "vpp_run-1.json").is_file()

    assert cli_main(["export", "--format", "json", "-o", "custom_report.json", "--portable"]) == 0
    capsys.readouterr()
    assert (ws2 / "custom_report.json").is_file()

    assert cli_main(["export", "--format", "dossier-md", "-o", "-", "--portable"]) == 0
    stdout_md = capsys.readouterr().out
    assert "run-1" in stdout_md or "#" in stdout_md

    # 3. `--format agent-pr-bundle -o custom_assets.d` fails closed preserving empty custom_assets.d
    ws3 = tmp_path / "ws_exp_bundle_assets"
    ws3.mkdir()
    (ws3 / ".git").mkdir()
    with VppDatabase(ws3 / "workspace.vpp.db", read_only=False) as db:
        _seed_full_defer_or_handoff_db(db, base_run_id="run-1")
    (ws3 / "vpp.toml").write_text(
        'version = 1\ndb = "workspace.vpp.db"\nassets = "custom_assets.d"\n',
        encoding="utf-8",
    )
    (ws3 / "custom_assets.d").mkdir()
    monkeypatch.chdir(ws3)

    rc_bundle = cli_main(["export", "--format", "agent-pr-bundle", "-o", "custom_assets.d", "--portable"])
    err_bundle = capsys.readouterr().err
    assert rc_bundle == 1
    assert "protected" in err_bundle.lower()
    assert list((ws3 / "custom_assets.d").iterdir()) == []


def test_loop6_lb_r5_04_defer_closed_and_broken_stdin_exits_2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """LB-R5-04: Closed, None, non-callable, or EBADF-raising sys.stdin exits 2 with VPP_NON_TTY_INTERACTIVE_BLOCKED."""
    import io

    monkeypatch.chdir(tmp_path)

    def _forbidden_input(_prompt: str = "") -> str:
        raise AssertionError("builtins.input() MUST NEVER be called when sys.stdin is closed or broken!")

    monkeypatch.setattr(builtins, "input", _forbidden_input)

    closed_stream = io.StringIO()
    closed_stream.close()

    class _RaisingIsattyStdin:
        closed = False

        def isatty(self) -> bool:
            raise OSError("EBADF: bad file descriptor")

    class _NonCallableIsattyStdin:
        closed = False
        isatty = True

    for stream_obj in (None, closed_stream, _RaisingIsattyStdin(), _NonCallableIsattyStdin()):
        monkeypatch.setattr("sys.stdin", stream_obj)
        with pytest.raises(VppError) as exc_info:
            run_defer_command(_make_defer_namespace())
        assert exc_info.value.exit_code == 2
        assert exc_info.value.diagnostic is not None
        assert exc_info.value.diagnostic.error_code == "VPP_NON_TTY_INTERACTIVE_BLOCKED"

    # Also verify full CLI entrypoint returns exit code 2 on closed stdin
    monkeypatch.setattr("sys.stdin", closed_stream)
    rc_cli = cli_main(["defer", "--portable"])
    err_cli = capsys.readouterr().err
    assert rc_cli == 2
    assert "VPP_NON_TTY_INTERACTIVE_BLOCKED" in err_cli


def test_loop6_lc_r5_01_mcp_and_gui_triage_plan_protect_scripts_guides_and_kit_blobs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LC-R5-01: MCP & GUI triage plan protect uncreated/empty scripts/, guides/, and planned kit blob paths before disk/DB mutation."""
    from vulnparse_pin.core.workspace_config import discover_and_load_workspace_config
    from vulnparse_pin.io.pfhandler import FilePathError
    from vulnparse_pin.triage import build_triage_plan, compile_triage_plan_kit_blobs
    from vulnparse_pin.ui.gui_server import GuiServerConfig, VppGuiApp

    _isolate_xdg_and_hmac_env(tmp_path, monkeypatch)

    def _seed_3day_db(db_p: Path) -> str:
        with VppDatabase(db_p, read_only=False) as db:
            _seed_full_defer_or_handoff_db(db, base_run_id="run-1")
            db.execute("UPDATE triage_decisions SET sla_bucket = '3-day', sla_days = 3 WHERE run_id = 'run-1'")
            preview_plan = build_triage_plan(db, run_id="run-1")
        blobs = compile_triage_plan_kit_blobs(preview_plan)
        guide_rels = [k for k in sorted(blobs.keys()) if k.startswith("guides/PLAYBOOK_") and k.endswith(".md")]
        assert guide_rels, f"Expected generated guides/PLAYBOOK_<asset>.md blob, got {sorted(blobs.keys())}"
        return guide_rels[0]

    # Case 1: vpp.toml setting intel_cache_dir = "scripts" (uncreated & empty) + vex = ["guides/PLAYBOOK_<asset>.md"] with output_dir="."
    ws1 = tmp_path / "ws_lc5_01_dot"
    ws1.mkdir()
    (ws1 / ".git").mkdir()
    db1 = ws1 / "workspace.vpp.db"
    guide_rel = _seed_3day_db(db1)
    (ws1 / "vpp.toml").write_text(
        f'version = 1\ndb = "workspace.vpp.db"\nintel_cache_dir = "scripts"\nvex = ["{guide_rel}"]\n',
        encoding="utf-8",
    )
    ws_cfg1 = discover_and_load_workspace_config(explicit_path=ws1 / "vpp.toml")
    assert ws_cfg1 is not None

    disp1 = McpToolDispatcher(
        McpServerConfig(
            db_path=db1,
            workspace_root=ws1,
            allow_write=True,
            mcp_scopes="read,triage",
            portable=True,
            workspace_config=ws_cfg1,
            workspace_config_path=ws_cfg1.config_path,
        )
    )
    gui1 = VppGuiApp(
        GuiServerConfig(
            db_path=db1,
            run_id="run-1",
            workspace_root=ws1,
            allow_write=True,
            portable=True,
            workspace_config=ws_cfg1,
            workspace_config_path=ws_cfg1.config_path,
        )
    )
    db1_before = _snapshot_db_triage_and_ledger(db1)

    with pytest.raises(FilePathError):
        disp1._handle_create_triage_plan(
            {"run_id": "run-1", "output_dir": ".", "record_in_db": True, "strict_4factor": False}
        )
    with pytest.raises(FilePathError):
        gui1._handle_create_triage_plan(
            {"run_id": "run-1", "output_dir": ".", "record_in_db": True, "strict_4factor": False}
        )

    assert not (ws1 / "scripts").exists()
    assert not (ws1 / "guides").exists()
    assert not (ws1 / "triage_plan.json").exists()
    assert _snapshot_db_triage_and_ledger(db1) == db1_before

    # Case 2: Non-root output_dir="sub_kit" (vpp.toml is outside sub_kit) where vpp.toml protects sub_kit/scripts, sub_kit/guides, or sub_kit/<guide_rel>
    for slug, toml_extra in (
        ("intel_scripts", 'intel_cache_dir = "sub_kit/scripts"\n'),
        ("decisions_guides", 'decisions = "sub_kit/guides"\n'),
        ("vex_kit_blob", f'vex = ["sub_kit/{guide_rel}"]\n'),
    ):
        ws_sub = tmp_path / f"ws_lc5_01_{slug}"
        ws_sub.mkdir()
        (ws_sub / ".git").mkdir()
        db_sub = ws_sub / "workspace.vpp.db"
        _seed_3day_db(db_sub)
        (ws_sub / "vpp.toml").write_text(
            f'version = 1\ndb = "workspace.vpp.db"\n{toml_extra}',
            encoding="utf-8",
        )
        ws_cfg_sub = discover_and_load_workspace_config(explicit_path=ws_sub / "vpp.toml")
        assert ws_cfg_sub is not None
        disp_sub = McpToolDispatcher(
            McpServerConfig(
                db_path=db_sub,
                workspace_root=ws_sub,
                allow_write=True,
                mcp_scopes="read,triage",
                portable=True,
                workspace_config=ws_cfg_sub,
                workspace_config_path=ws_cfg_sub.config_path,
            )
        )
        gui_sub = VppGuiApp(
            GuiServerConfig(
                db_path=db_sub,
                run_id="run-1",
                workspace_root=ws_sub,
                allow_write=True,
                portable=True,
                workspace_config=ws_cfg_sub,
                workspace_config_path=ws_cfg_sub.config_path,
            )
        )
        sub_before = _snapshot_db_triage_and_ledger(db_sub)

        with pytest.raises(FilePathError):
            disp_sub._handle_create_triage_plan(
                {"run_id": "run-1", "output_dir": "sub_kit", "record_in_db": True, "strict_4factor": False}
            )
        with pytest.raises(FilePathError):
            gui_sub._handle_create_triage_plan(
                {"run_id": "run-1", "output_dir": "sub_kit", "record_in_db": True, "strict_4factor": False}
            )
        assert not (ws_sub / "sub_kit").exists()
        assert _snapshot_db_triage_and_ledger(db_sub) == sub_before

    # Legitimate distinct output_dir="valid_kit" still succeeds
    ok_res = gui1._handle_create_triage_plan(
        {"run_id": "run-1", "output_dir": "valid_kit", "record_in_db": True, "strict_4factor": False}
    )
    assert ok_res["persisted"] is True
    assert (ws1 / "valid_kit" / "triage_plan.json").is_file()
    assert (ws1 / "valid_kit" / Path(*guide_rel.split("/"))).is_file()


def test_loop6_lc_r5_02_gui_promote_shadow_asset_protects_db_decisions_and_anchored_relative_decisions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LC-R5-02: gui_promote_shadow_asset blocks db/.wal/.tmp/decisions/config files even without workspace_config, on CLI overrides, and anchors relative decisions to workspace_root."""
    from vulnparse_pin.core.workspace_config import WorkspaceConfig
    from vulnparse_pin.io.pfhandler import FilePathError
    from vulnparse_pin.ui.gui_server import GuiServerConfig, VppGuiApp

    _isolate_xdg_and_hmac_env(tmp_path, monkeypatch)

    promote_params = {
        "run_id": "run-1",
        "rule_id": "shadow-rule-1",
        "ip_address": "10.20.30.40",
        "criticality": "high",
    }

    # 1. workspace_config=None targeting db_path, .wal, .tmp, decisions_path, decisions.d, config.yaml
    ws1 = tmp_path / "ws_lc5_02_none"
    ws1.mkdir()
    db1 = ws1 / "workspace.vpp.db"
    with VppDatabase(db1, read_only=False) as db:
        _seed_full_defer_or_handoff_db(db, base_run_id="run-1")
    dec1 = ws1 / "my_decisions.yaml"
    dec1_bytes = b"version: v2\ndecisions: []\n"
    dec1.write_bytes(dec1_bytes)
    dec_d1 = ws1 / "decisions.d"
    dec_d1.mkdir()
    cfg1 = ws1 / "config.yaml"
    cfg1_bytes = b"logging:\n  level: INFO\n"
    cfg1.write_bytes(cfg1_bytes)

    for bad_assets in (
        db1,
        Path(f"{db1}.wal"),
        Path(f"{db1}.tmp"),
        dec1,
        dec_d1,
        cfg1,
    ):
        app1 = VppGuiApp(
            GuiServerConfig(
                db_path=db1,
                run_id="run-1",
                assets_path=bad_assets,
                decisions_path=dec1,
                workspace_root=ws1,
                allow_write=True,
                portable=True,
                workspace_config=None,
            )
        )
        with pytest.raises(FilePathError, match="protected"):
            app1.dispatch("gui_promote_shadow_asset", promote_params)

    assert dec1.read_bytes() == dec1_bytes
    assert list(dec_d1.iterdir()) == []
    assert cfg1.read_bytes() == cfg1_bytes
    assert not Path(f"{db1}.wal").exists()
    assert not Path(f"{db1}.tmp").exists()

    # 2. CLI-overridden --db / --decisions differing from vpp.toml both stay blocked
    ws2 = tmp_path / "ws_lc5_02_override"
    ws2.mkdir()
    cli_db = ws2 / "cli_override.vpp.db"
    with VppDatabase(cli_db, read_only=False) as db:
        _seed_full_defer_or_handoff_db(db, base_run_id="run-1")
    toml_db = ws2 / "toml.vpp.db"
    toml_db_bytes = b"sentinel-toml-db\n"
    toml_db.write_bytes(toml_db_bytes)
    toml_dec = ws2 / "toml_decisions.yaml"
    toml_dec_bytes = b"version: v2\ndecisions: []\n"
    toml_dec.write_bytes(toml_dec_bytes)
    cli_dec = ws2 / "cli_decisions.yaml"
    cli_dec_bytes = b"version: v2\ndecisions: []\n"
    cli_dec.write_bytes(cli_dec_bytes)

    ws_cfg2 = WorkspaceConfig(
        config_path=ws2 / "vpp.toml",
        workspace_root=ws2,
        db=toml_db,
        assets=ws2 / "inventory.yaml",
        decisions=toml_dec,
    )
    for bad_override_assets in (
        cli_db,
        Path(f"{cli_db}.wal"),
        Path(f"{cli_db}.tmp"),
        cli_dec,
        toml_db,
        toml_dec,
    ):
        app2 = VppGuiApp(
            GuiServerConfig(
                db_path=cli_db,
                run_id="run-1",
                assets_path=bad_override_assets,
                decisions_path=cli_dec,
                workspace_root=ws2,
                allow_write=True,
                portable=True,
                workspace_config=ws_cfg2,
                workspace_config_path=ws2 / "vpp.toml",
            )
        )
        with pytest.raises(FilePathError, match="protected"):
            app2.dispatch("gui_promote_shadow_asset", promote_params)

    assert toml_db.read_bytes() == toml_db_bytes
    assert toml_dec.read_bytes() == toml_dec_bytes
    assert cli_dec.read_bytes() == cli_dec_bytes

    # 3. Relative workspace_config.decisions anchored against workspace_root (never CWD) when cwd != workspace_root
    ws3 = tmp_path / "ws_lc5_02_rel"
    ws3.mkdir()
    other_cwd = tmp_path / "elsewhere_cwd"
    other_cwd.mkdir()
    db3 = ws3 / "workspace.vpp.db"
    with VppDatabase(db3, read_only=False) as db:
        _seed_full_defer_or_handoff_db(db, base_run_id="run-1")
    rel_dec = ws3 / "rel_decisions.yaml"
    rel_dec_bytes = b"version: v2\ndecisions: []\n"
    rel_dec.write_bytes(rel_dec_bytes)

    ws_cfg3 = SimpleNamespace(
        config_path=ws3 / "vpp.toml",
        workspace_root=ws3,
        db=db3,
        assets=ws3 / "inventory.yaml",
        decisions="rel_decisions.yaml",
        vex=(),
        intel_cache_dir=None,
        output_dir=None,
    )
    monkeypatch.chdir(other_cwd)

    app3_blocked = VppGuiApp(
        GuiServerConfig(
            db_path=db3,
            run_id="run-1",
            assets_path=rel_dec,
            workspace_root=ws3,
            allow_write=True,
            portable=True,
            workspace_config=ws_cfg3,
            workspace_config_path=ws3 / "vpp.toml",
        )
    )
    with pytest.raises(FilePathError, match="protected"):
        app3_blocked.dispatch("gui_promote_shadow_asset", promote_params)
    assert rel_dec.read_bytes() == rel_dec_bytes

    # 4. Valid write to workspace_cfg.assets (distinct from all blocked targets) succeeds cleanly
    valid_assets = ws3 / "inventory.yaml"
    app3_ok = VppGuiApp(
        GuiServerConfig(
            db_path=db3,
            run_id="run-1",
            assets_path=valid_assets,
            workspace_root=ws3,
            allow_write=True,
            portable=True,
            workspace_config=ws_cfg3,
            workspace_config_path=ws3 / "vpp.toml",
        )
    )
    ok_res = app3_ok.dispatch("gui_promote_shadow_asset", promote_params)
    assert valid_assets.is_file()
    assert "shadow-rule-1" in valid_assets.read_text(encoding="utf-8")
    assert ok_res.get("rule_id") == "shadow-rule-1" or "assets_sha256" in ok_res

