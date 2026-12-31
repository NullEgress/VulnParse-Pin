# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit, integration, and CLI gate tests for JiraSyncEngine and `vpp jira`."""

from __future__ import annotations

import base64
import io
import json
import os
from pathlib import Path
import stat
from typing import Any, Dict, Iterator, List, Tuple

import pytest
from ruamel.yaml import YAML

from tests.helpers.mock_jira_server import MockJiraServer, MockJiraState
from tests.operational.test_prod_sim_jira_ops import _seed_opsim_run
from vulnparse_pin.cli.subcommands.jira_init_wizard import run_jira_init_flow
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.core.handoff import build_remediation_handoff
from vulnparse_pin.integrations.jira.validators import (
    JiraError,
    JiraOfflineError,
    JiraSsrfError,
    validate_jira_base_url,
)
from vulnparse_pin.integrations.jira.sync import compute_vpp_id, require_jira_config
from vulnparse_pin.main import main as vpp_main
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.jira_repository import (
    get_jira_config,
    list_jira_sync_receipts,
    list_owner_routing_rules,
    upsert_jira_config,
)
from vulnparse_pin.storage.repositories import save_remediation_handoff


@pytest.fixture()
def mock_jira_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[Tuple[MockJiraServer, str]]:
    """Start an in-process HTTPS MockJiraServer with ephemeral CA and local hostname mapping."""
    state = MockJiraState()
    with MockJiraServer(host="127.0.0.1", port=0, state=state) as srv:
        url = f"https://jira-mock.lab.vpp:{srv.bound_port}"
        monkeypatch.setenv("JIRA_API_TOKEN", state.valid_token)
        monkeypatch.setenv("VPP_JIRA_CA_BUNDLE", str(srv.ca_cert_path))

        import vulnparse_pin.integrations.jira.client as client_mod
        import vulnparse_pin.utils.http_egress as egress_mod

        orig_resolve = egress_mod.resolve_and_validate_egress_ips
        orig_disallowed = egress_mod.is_disallowed_egress_ip

        def _offline_resolve(host: str, port: int, **kwargs: Any) -> List[str]:
            if host == "jira-mock.lab.vpp" and kwargs.get("allow_private_rfc1918"):
                return ["127.0.0.1"]
            return orig_resolve(host, port, **kwargs)

        def _offline_disallowed(ip_obj: Any, *, allow_private_rfc1918: bool = False) -> bool:
            if allow_private_rfc1918 and str(ip_obj) == "127.0.0.1":
                return False
            return orig_disallowed(ip_obj, allow_private_rfc1918=allow_private_rfc1918)

        monkeypatch.setattr(egress_mod, "resolve_and_validate_egress_ips", _offline_resolve)
        monkeypatch.setattr(egress_mod, "is_disallowed_egress_ip", _offline_disallowed)
        monkeypatch.setattr(client_mod, "resolve_and_validate_egress_ips", _offline_resolve)
        yield srv, url


def _make_seeded_workspace(tmp_path: Path, jira_url: str, *, email: str = "secops@acme.test") -> Tuple[Path, Dict[str, Any]]:
    db_path = tmp_path / "ws.vpp.db"
    act1 = {
        "action_id": "act_openssl_upgrade",
        "rank": 1,
        "action_type": "upgrade_package",
        "target_key": "pkg:deb/openssl@3.0.15",
        "title": "Upgrade openssl to 3.0.15",
        "summary": "Patches TLS vulnerability",
        "finding_count": 1,
        "asset_count": 1,
        "kev_count": 0,
        "p1_count": 0,
        "p2_count": 1,
        "pre_kev_count": 0,
        "operational_risk_reduced": 65.0,
        "cumulative_risk_share": 0.5,
        "finding_ids": ["f_ssl_1"],
    }
    act2 = {
        "action_id": "act_curl_upgrade",
        "rank": 2,
        "action_type": "upgrade_package",
        "target_key": "pkg:deb/curl@8.10.0",
        "title": "Upgrade curl to 8.10.0",
        "summary": "Patches HTTP/2 heap overflow",
        "finding_count": 1,
        "asset_count": 1,
        "kev_count": 1,
        "p1_count": 1,
        "p2_count": 0,
        "pre_kev_count": 0,
        "operational_risk_reduced": 95.0,
        "cumulative_risk_share": 1.0,
        "finding_ids": ["f_curl_1"],
    }
    _seed_opsim_run(
        db_path,
        run_id="run_001",
        manifest_digest="sha256:" + "a" * 64,
        assets=[
            ("asset_web_1", "web-01.corp", "10.42.0.10", ""),
            ("asset_db_1", "db-01.corp", "10.50.0.20", ""),
        ],
        findings=[
            ("f_ssl_1", "asset_web_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False),
            ("f_curl_1", "asset_db_1", "CVE-2024-8096", "Curl KEV flaw", "P1", 0.9, True),
        ],
        actions=[act1, act2],
    )
    with VppDatabase(db_path, read_only=False) as db:
        upsert_jira_config(
            db,
            base_url=jira_url,
            user_email=email,
            auth_mode="env",
            default_project="SEC",
            default_issue_type="Task",
            reopen_status="To Do",
            close_status="Done",
            max_create=25,
        )
        hf = build_remediation_handoff(
            db,
            run_id="run_001",
            action_ids=["act_openssl_upgrade", "act_curl_upgrade"],
        )
        save_remediation_handoff(db, hf)
    return db_path, hf


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics & Interactive / Non-TTY Fail-Closed Behavior
# ---------------------------------------------------------------------------

def test_compute_vpp_id_rejects_empty_action_and_bad_project() -> None:
    with pytest.raises(ValueError):
        compute_vpp_id("SEC", "")
    with pytest.raises(ValueError):
        compute_vpp_id("bad project!", "act_1")


def test_validate_jira_base_url_rejects_insecure_and_ssrf() -> None:
    with pytest.raises(JiraSsrfError):
        validate_jira_base_url("http://acme.atlassian.net")
    with pytest.raises(JiraSsrfError):
        validate_jira_base_url("https://169.254.169.254/latest", allow_private_jira=True)


def test_require_jira_config_unconfigured_fails_closed(tmp_path: Path) -> None:
    db_path = tmp_path / "empty.vpp.db"
    with VppDatabase(db_path, read_only=False) as db:
        with pytest.raises(JiraError) as exc_info:
            require_jira_config(db)
        assert exc_info.value.exit_code == 2


def test_jira_init_non_tty_missing_flags_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db_path = tmp_path / "init_fail.vpp.db"
    rc = vpp_main(["jira", "init", "--db", str(db_path), "--non-interactive"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "VPP_NON_TTY_INTERACTIVE_BLOCKED" in err
    assert "--base-url" in err


def test_jira_init_mocked_tty_selects_numbered_project(
    tmp_path: Path,
    mock_jira_env: Tuple[MockJiraServer, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    srv, url = mock_jira_env
    db_path = tmp_path / "tty.vpp.db"
    # Force TTY true on stdin and clear JIRA_API_TOKEN so getpass is invoked
    monkeypatch.delenv("JIRA_API_TOKEN", raising=False)
    monkeypatch.setattr("sys.stdin", type("_FakeTTY", (), {"isatty": lambda self: True})())
    answers = iter([url, srv.state.valid_email, "2", "Task", "To Do", "Done", "20"])
    buf = io.StringIO()
    with VppDatabase(db_path, read_only=False) as db:
        res = run_jira_init_flow(
            db,
            non_interactive=False,
            allow_private_jira=True,
            input_fn=lambda _prompt: next(answers),
            getpass_fn=lambda _prompt: srv.state.valid_token,
            stdout=buf,
        )
        cfg = get_jira_config(db)
    assert res["configured"] is True
    assert res["default_project"] == "PAY"  # project #2 in MockJiraState
    assert res["max_create"] == 20
    assert cfg is not None and cfg["default_project"] == "PAY"
    assert srv.state.valid_token not in json.dumps(res)
    assert srv.state.valid_token not in buf.getvalue()


def test_jira_push_non_tty_without_yes_exits_2_and_zero_writes(
    tmp_path: Path,
    mock_jira_env: Tuple[MockJiraServer, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    srv, url = mock_jira_env
    db_path, _hf = _make_seeded_workspace(tmp_path, url)
    rc = vpp_main(["jira", "push", "--db", str(db_path), "--allow-private-jira"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "VPP_NON_TTY_INTERACTIVE_BLOCKED" in err
    assert srv.state.write_request_count() == 0


def test_jira_init_and_push_offline_fail_closed_zero_http(
    tmp_path: Path,
    mock_jira_env: Tuple[MockJiraServer, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    srv, url = mock_jira_env
    db_path, _hf = _make_seeded_workspace(tmp_path, url)
    before_calls = len(srv.state.request_log)
    rc_init = vpp_main([
        "jira", "init", "--db", str(db_path), "--non-interactive",
        "--base-url", url, "--email", srv.state.valid_email, "--project", "SEC", "--offline",
    ])
    err1 = capsys.readouterr().err
    rc_push = vpp_main(["jira", "push", "--db", str(db_path), "--yes", "--offline"])
    err2 = capsys.readouterr().err
    assert rc_init == 2 and "VPP_JIRA_OFFLINE_BLOCKED" in err1
    assert rc_push == 2 and "VPP_JIRA_OFFLINE_BLOCKED" in err2
    assert len(srv.state.request_log) == before_calls


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (CREATE -> NOOP -> UPDATE -> Dry-Run -> Receipts)
# ---------------------------------------------------------------------------

def test_jira_push_dry_run_performs_zero_writes(
    tmp_path: Path,
    mock_jira_env: Tuple[MockJiraServer, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    srv, url = mock_jira_env
    db_path, _hf = _make_seeded_workspace(tmp_path, url)
    rc = vpp_main(["jira", "push", "--db", str(db_path), "--dry-run", "--allow-private-jira", "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    payload = json.loads(out)
    assert payload["dry_run"] is True
    assert payload["counts"]["CREATE"] == 2
    assert srv.state.write_request_count() == 0
    assert len(srv.state.issues) == 0


def test_first_push_creates_and_second_push_is_zero_write_noop(
    tmp_path: Path,
    mock_jira_env: Tuple[MockJiraServer, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    srv, url = mock_jira_env
    db_path, _hf = _make_seeded_workspace(tmp_path, url)
    receipt_file = tmp_path / "receipt.json"

    rc1 = vpp_main([
        "jira", "push", "--db", str(db_path), "--yes", "--allow-private-jira",
        "--receipt-out", str(receipt_file), "--json",
    ])
    out1 = json.loads(capsys.readouterr().out)
    assert rc1 == 0
    assert out1["counts"]["CREATE"] == 2
    assert len(srv.state.issues) == 2
    for key, issue in srv.state.issues.items():
        labels = issue["fields"]["labels"]
        assert "vpp-managed" in labels
        assert any(lbl.startswith("vpp-id:") for lbl in labels)
        assert (key, "vpp.handoff") in srv.state.properties

    assert receipt_file.exists()
    if os.name == "posix":
        assert stat.S_IMODE(os.lstat(receipt_file).st_mode) == 0o600

    with VppDatabase(db_path, read_only=True) as db:
        recs = list_jira_sync_receipts(db, run_id="run_001")
        assert len(recs) == 2
        ledger_cnt = db.conn.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = 'run_001' AND component = 'JiraSync'"
        ).fetchone()
        assert ledger_cnt is not None and int(ledger_cnt[0]) >= 1

    writes_after_first = srv.state.write_request_count()
    rc2 = vpp_main(["jira", "push", "--db", str(db_path), "--yes", "--allow-private-jira", "--json"])
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 0
    assert out2["counts"]["NOOP"] == 2
    assert out2["counts"]["CREATE"] == 0
    assert out2["counts"]["UPDATE"] == 0
    assert srv.state.write_request_count() == writes_after_first


def test_escalation_and_new_host_updates_existing_issue_with_delta_comment(
    tmp_path: Path,
    mock_jira_env: Tuple[MockJiraServer, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    srv, url = mock_jira_env
    db_path, _hf = _make_seeded_workspace(tmp_path, url)
    assert vpp_main(["jira", "push", "--db", str(db_path), "--yes", "--allow-private-jira", "--json"]) == 0
    first_out = json.loads(capsys.readouterr().out)
    ssl_key = next(r["jira_key"] for r in first_out["receipts"] if r["remediation_action_key"] == "act_openssl_upgrade")

    # Run 2: add web-02.corp and escalate OpenSSL P2 (Attend) -> P1 (Act)
    _seed_opsim_run(
        db_path,
        run_id="run_002",
        manifest_digest="sha256:" + "b" * 64,
        assets=[
            ("asset_web_1", "web-01.corp", "10.42.0.10", ""),
            ("asset_web_2", "web-02.corp", "10.42.0.11", ""),
            ("asset_db_1", "db-01.corp", "10.50.0.20", ""),
        ],
        findings=[
            ("f_ssl_1", "asset_web_1", "CVE-2024-5535", "OpenSSL flaw", "P1", 0.92, True),
            ("f_ssl_2", "asset_web_2", "CVE-2024-5535", "OpenSSL flaw", "P1", 0.92, True),
            ("f_curl_1", "asset_db_1", "CVE-2024-8096", "Curl KEV flaw", "P1", 0.9, True),
        ],
        actions=[
            {
                "action_id": "act_openssl_upgrade",
                "rank": 1,
                "action_type": "upgrade_package",
                "target_key": "pkg:deb/openssl@3.0.15",
                "title": "Upgrade openssl to 3.0.15",
                "summary": "Patches TLS vulnerability",
                "finding_count": 2,
                "asset_count": 2,
                "kev_count": 2,
                "p1_count": 2,
                "p2_count": 0,
                "pre_kev_count": 0,
                "operational_risk_reduced": 120.0,
                "cumulative_risk_share": 0.6,
                "finding_ids": ["f_ssl_1", "f_ssl_2"],
            },
            {
                "action_id": "act_curl_upgrade",
                "rank": 2,
                "action_type": "upgrade_package",
                "target_key": "pkg:deb/curl@8.10.0",
                "title": "Upgrade curl to 8.10.0",
                "summary": "Patches HTTP/2 heap overflow",
                "finding_count": 1,
                "asset_count": 1,
                "kev_count": 1,
                "p1_count": 1,
                "p2_count": 0,
                "pre_kev_count": 0,
                "operational_risk_reduced": 95.0,
                "cumulative_risk_share": 1.0,
                "finding_ids": ["f_curl_1"],
            },
        ],
    )
    rc2 = vpp_main([
        "jira", "push", "--db", str(db_path), "--run-id", "run_002", "--yes", "--allow-private-jira", "--json",
    ])
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 0
    assert out2["counts"]["UPDATE"] == 1
    assert out2["counts"]["NOOP"] == 1
    assert len(srv.state.issues) == 2  # Never creates duplicate ticket!
    assert len(srv.state.comments.get(ssl_key, [])) == 1
    assert "web-02.corp" in json.dumps(srv.state.comments[ssl_key][0])
    assert srv.state.properties[(ssl_key, "vpp.handoff")]["ssvc_decision"] == "Act"


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (Closed-Loop REOPEN / HOLD / CLOSE & Owners)
# ---------------------------------------------------------------------------

def test_closed_loop_reopen_unverified_hold_and_verified_close(
    tmp_path: Path,
    mock_jira_env: Tuple[MockJiraServer, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    srv, url = mock_jira_env
    db_path, hf1 = _make_seeded_workspace(tmp_path, url)
    hf1_path = tmp_path / "hf1.json"
    hf1_path.write_text(json.dumps(hf1), encoding="utf-8")

    assert vpp_main(["jira", "push", "--db", str(db_path), "--yes", "--allow-private-jira", "--json"]) == 0
    out1 = json.loads(capsys.readouterr().out)
    ssl_key = next(r["jira_key"] for r in out1["receipts"] if r["remediation_action_key"] == "act_openssl_upgrade")
    curl_key = next(r["jira_key"] for r in out1["receipts"] if r["remediation_action_key"] == "act_curl_upgrade")

    # 1. Prematurely close ssl_key while finding remains open -> REOPEN
    srv.state.force_issue_status(ssl_key, "Done", "done")
    _seed_opsim_run(
        db_path,
        run_id="run_still_open",
        manifest_digest="sha256:" + "c" * 64,
        assets=[
            ("asset_web_1", "web-01.corp", "10.42.0.10", ""),
            ("asset_db_1", "db-01.corp", "10.50.0.20", ""),
        ],
        findings=[
            ("f_ssl_1", "asset_web_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False),
            ("f_curl_1", "asset_db_1", "CVE-2024-8096", "Curl KEV flaw", "P1", 0.9, True),
        ],
        actions=[],
    )
    with VppDatabase(db_path, read_only=False) as db:
        diff_reopen = DiffEngine(db).compare("run_001", "run_still_open", verify_handoffs=[hf1])
    diff_reopen_path = tmp_path / "diff_reopen.json"
    diff_reopen_path.write_text(json.dumps(diff_reopen.to_dict()), encoding="utf-8")

    rc = vpp_main([
        "jira", "push", "--db", str(db_path), "--handoff", str(hf1_path),
        "--verify-diff", str(diff_reopen_path), "--yes", "--allow-private-jira", "--json",
    ])
    res_reopen = json.loads(capsys.readouterr().out)
    assert rc == 0 and res_reopen["counts"]["REOPEN"] == 1
    assert srv.state.issues[ssl_key]["fields"]["status"]["statusCategory"]["key"] != "done"

    # 2. Asset vanishes from follow-up scan (UNVERIFIED_ASSET_MISSING) -> MUST NOT auto-close!
    _seed_opsim_run(
        db_path,
        run_id="run_missing_host",
        manifest_digest="sha256:" + "d" * 64,
        assets=[("asset_web_1", "web-01.corp", "10.42.0.10", "")],
        findings=[("f_ssl_1", "asset_web_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False)],
        actions=[],
    )
    with VppDatabase(db_path, read_only=False) as db:
        diff_missing = DiffEngine(db).compare("run_001", "run_missing_host", verify_handoffs=[hf1])
    diff_missing_path = tmp_path / "diff_missing.json"
    diff_missing_path.write_text(json.dumps(diff_missing.to_dict()), encoding="utf-8")

    rc = vpp_main([
        "jira", "push", "--db", str(db_path), "--handoff", str(hf1_path),
        "--verify-diff", str(diff_missing_path), "--yes", "--allow-private-jira", "--json",
    ])
    res_miss = json.loads(capsys.readouterr().out)
    assert rc == 0 and res_miss["counts"]["CLOSE"] == 0
    assert srv.state.issues[curl_key]["fields"]["status"]["statusCategory"]["key"] != "done"

    # 3. Both hosts scanned cleanly with 0 active findings + CLEAN_NO_IOC_DETECTED 3-day attestation -> CLOSE!
    _seed_opsim_run(
        db_path,
        run_id="run_verified_clean",
        manifest_digest="sha256:" + "e" * 64,
        assets=[
            ("asset_web_1", "web-01.corp", "10.42.0.10", ""),
            ("asset_db_1", "db-01.corp", "10.50.0.20", ""),
        ],
        findings=[],
        actions=[],
    )
    with VppDatabase(db_path, read_only=False) as db:
        # First confirm 3-day finding without CLEAN_NO_IOC_DETECTED is held fail-closed while 14-day closes
        diff_no_triage = DiffEngine(db).compare("run_001", "run_verified_clean", verify_handoffs=[hf1])
        assert "f_curl_1" in diff_no_triage.unverified_3day_finding_ids
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO triage_runs (
                    triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                    schema_version, status, verdict, selector_json,
                    target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                    plan_sha256, manifest_sha256, plan_json, manifest_json, ioc_hit_count
                ) VALUES (
                    'trg_v1_0000000000000002', 'run_verified_clean', ?, '2026-12-29T20:00:00Z',
                    '2026-12-29T20:05:00Z', 'ForensicTriage@1.0', 'VERIFIED',
                    'CLEAN_NO_IOC_DETECTED', '{}', ?, ?, '[]', ?, ?, '{}', '{}', 0
                )
                """,
                [
                    hf1["handoff_id"],
                    json.dumps(["asset_db_1"]),
                    json.dumps(["f_curl_1"]),
                    "c" * 64,
                    "d" * 64,
                ],
            )
        diff_clean = DiffEngine(db).compare("run_001", "run_verified_clean", verify_handoffs=[hf1])
    diff_clean_path = tmp_path / "diff_clean.json"
    diff_clean_path.write_text(json.dumps(diff_clean.to_dict()), encoding="utf-8")

    rc = vpp_main([
        "jira", "push", "--db", str(db_path), "--handoff", str(hf1_path),
        "--verify-diff", str(diff_clean_path), "--yes", "--allow-private-jira", "--json",
    ])
    res_close = json.loads(capsys.readouterr().out)
    assert rc == 0 and res_close["counts"]["CLOSE"] == 2
    assert srv.state.issues[ssl_key]["fields"]["status"]["statusCategory"]["key"] == "done"
    assert srv.state.issues[curl_key]["fields"]["status"]["statusCategory"]["key"] == "done"
    assert any("e" * 64 in json.dumps(c) for c in srv.state.comments.get(curl_key, []))


def test_jira_owners_cli_import_and_export_csv_and_yaml(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "owners_cli.vpp.db"
    csv_in = tmp_path / "owners.csv"
    csv_in.write_text(
        "target,jira_project,owner_email,components,labels\n"
        "db-prod-01.corp,DBA,mike@acme.test,\"pg;core\",\"tier-1\"\n"
        "10.42.0.0/16,PAY,jane@acme.test,,\n"
        "*,SEC,sec@acme.test,,\n",
        encoding="utf-8",
    )
    rc = vpp_main(["jira", "owners", "import", str(csv_in), "--db", str(db_path), "--json"])
    imp = json.loads(capsys.readouterr().out)
    assert rc == 0 and imp["imported"] == 3

    csv_out = tmp_path / "exported.csv"
    yaml_out = tmp_path / "exported.yaml"
    assert vpp_main(["jira", "owners", "export", "--db", str(db_path), "--format", "csv", "-o", str(csv_out)]) == 0
    assert vpp_main(["jira", "owners", "export", "--db", str(db_path), "--format", "yaml", "-o", str(yaml_out)]) == 0
    capsys.readouterr()

    assert "db-prod-01.corp,DBA,mike@acme.test" in csv_out.read_text(encoding="utf-8")
    parsed_yaml = YAML(typ="safe", pure=True).load(yaml_out.read_text(encoding="utf-8"))
    assert parsed_yaml["version"] == "v2"
    assert len(parsed_yaml["rules"]) == 3
    from vulnparse_pin.core.assets_context import AssetContextMatcher
    matcher = AssetContextMatcher(parsed_yaml)
    assert len(matcher.rules) == 3


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests (Circuit Breaker, Zero-Secret-Leak)
# ---------------------------------------------------------------------------

def test_circuit_breaker_aborts_exit_2_with_zero_jira_writes(
    tmp_path: Path,
    mock_jira_env: Tuple[MockJiraServer, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    srv, url = mock_jira_env
    db_path, _hf = _make_seeded_workspace(tmp_path, url)
    rc = vpp_main([
        "jira", "push", "--db", str(db_path), "--yes", "--max-create", "1", "--allow-private-jira",
    ])
    err = capsys.readouterr().err
    assert rc == 2
    assert "VPP_JIRA_CIRCUIT_BREAKER" in err
    assert srv.state.write_request_count() == 0
    assert len(srv.state.issues) == 0


def test_secret_zero_leak_across_db_receipt_and_cli(
    tmp_path: Path,
    mock_jira_env: Tuple[MockJiraServer, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    srv, url = mock_jira_env
    db_path, _hf = _make_seeded_workspace(tmp_path, url)
    rec_path = tmp_path / "rec.json"
    rc = vpp_main([
        "jira", "push", "--db", str(db_path), "--yes", "--allow-private-jira",
        "--receipt-out", str(rec_path), "--json",
    ])
    captured = capsys.readouterr()
    assert rc == 0

    raw_tok = srv.state.valid_token
    b64_tok = base64.b64encode(f"{srv.state.valid_email}:{raw_tok}".encode("utf-8")).decode("ascii")
    with VppDatabase(db_path, read_only=True) as db:
        dump = json.dumps({
            "cfg": get_jira_config(db),
            "rules": list_owner_routing_rules(db),
            "receipts": list_jira_sync_receipts(db),
        })
    combined = "\n".join([dump, rec_path.read_text(encoding="utf-8"), captured.out, captured.err])
    assert raw_tok not in combined
    assert b64_tok not in combined
