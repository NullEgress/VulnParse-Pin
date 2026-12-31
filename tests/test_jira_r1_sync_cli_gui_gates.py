# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Round 1 adversarial regression gate tests for Jira sync, CLI, and GUI boundaries."""

from __future__ import annotations

from http.client import HTTPConnection
import json
from pathlib import Path
import threading
from typing import Any, Dict, Iterator, List, Tuple

import pytest

from tests.helpers.mock_jira_server import MockJiraServer, MockJiraState
from tests.operational.test_prod_sim_jira_ops import (
    _gui_http_call,
    _seed_opsim_run,
)
from vulnparse_pin.cli.args import get_args
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.core.handoff import build_remediation_handoff
from vulnparse_pin.integrations.jira.client import JiraClient
from vulnparse_pin.integrations.jira.owners_csv import import_owners_csv_text
from vulnparse_pin.integrations.jira.sync import (
    JiraSyncEngine,
    PlannedJiraSyncItem,
    compute_vpp_id,
    evaluate_action_verifications,
    load_or_build_handoff,
    prepare_sync_snapshot,
)
from vulnparse_pin.main import main as vpp_main
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.jira_repository import upsert_jira_config
from vulnparse_pin.storage.repositories import save_remediation_handoff
from vulnparse_pin.ui.gui_server import GuiServerConfig, create_gui_http_server


@pytest.fixture()
def mock_jira_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[Tuple[MockJiraServer, str]]:
    """In-process HTTPS MockJiraServer with ephemeral CA and local hostname mapping."""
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


def _make_seeded_workspace(
    tmp_path: Path,
    jira_url: str,
    *,
    email: str = "secops@acme.test",
) -> Tuple[Path, Dict[str, Any]]:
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


def _start_gui_server(
    db_path: Path,
    *,
    run_id: str = "run_001",
    allow_write: bool = True,
    offline: bool = False,
    allow_private_jira: bool = True,
    assets_path: Path | None = None,
) -> Tuple[Any, int, str]:
    cfg = GuiServerConfig(
        db_path=db_path,
        run_id=run_id,
        allow_write=allow_write,
        offline=offline,
        allow_private_jira=allow_private_jira,
        assets_path=assets_path,
    )
    srv = create_gui_http_server(cfg, host="127.0.0.1", port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, int(srv.server_address[1]), str(getattr(srv, "csrf_token"))


class TestLB01EvaluateActionVerifications:
    """LB-01 (P0): Fail-closed verify_diff binding, diagnostic.details.missing_assets, and regressions."""

    def test_lb01_base_run_id_mismatch_raises(self, tmp_path: Path) -> None:
        db_path, handoff = _make_seeded_workspace(tmp_path, "https://acme.atlassian.net")
        verify_diff = {
            "base_run_id": "run_999",
            "target_run_id": "run_002",
            "handoff_verifications": [{"handoff_id": handoff["handoff_id"], "status": "VERIFIED_CLOSED"}],
        }
        with VppDatabase(db_path, read_only=True) as db:
            with pytest.raises(ValueError, match="base_run_id.*does not match handoff run_id"):
                evaluate_action_verifications(db, handoff, verify_diff=verify_diff)

    def test_lb01_unmatched_handoff_id_no_hvs0_fallback(self, tmp_path: Path) -> None:
        db_path, handoff = _make_seeded_workspace(tmp_path, "https://acme.atlassian.net")
        verify_diff = {
            "base_run_id": "run_001",
            "target_run_id": "run_002",
            "handoff_verifications": [{"handoff_id": "hof_v1_deadbeefdeadbeef", "status": "VERIFIED_CLOSED"}],
        }
        with VppDatabase(db_path, read_only=True) as db:
            with pytest.raises(ValueError, match="no matching handoff_verification"):
                evaluate_action_verifications(db, handoff, verify_diff=verify_diff)

    def test_lb01_zero_confirmed_closed_never_auto_closes_even_with_verified_closed_status(
        self, tmp_path: Path
    ) -> None:
        db_path, handoff = _make_seeded_workspace(tmp_path, "https://acme.atlassian.net")
        verify_diff = {
            "base_run_id": "run_001",
            "target_run_id": "run_002",
            "handoff_verifications": [
                {
                    "handoff_id": handoff["handoff_id"],
                    "status": "VERIFIED_CLOSED",
                    "closed_finding_ids": [],
                }
            ],
            "verified_remediated": [],
        }
        with VppDatabase(db_path, read_only=True) as db:
            results = evaluate_action_verifications(db, handoff, verify_diff=verify_diff)
        assert results
        for state in results.values():
            assert state.verified_closed is False

    def test_lb01_diagnostic_details_missing_assets_blocks_close(self, tmp_path: Path) -> None:
        db_path, handoff = _make_seeded_workspace(tmp_path, "https://acme.atlassian.net")
        verify_diff = {
            "base_run_id": "run_001",
            "target_run_id": "run_002",
            "handoff_verifications": [
                {
                    "handoff_id": handoff["handoff_id"],
                    "status": "UNVERIFIED_ASSET_MISSING",
                    "closed_finding_ids": ["f_ssl_1"],
                    "diagnostic": {"details": {"missing_assets": ["asset_web_1"]}},
                }
            ],
            "verified_remediated": [
                {
                    "finding_id": "f_ssl_1",
                    "asset_id": "asset_web_1",
                    "remediation_status": "verified_patched",
                    "asset_still_present": True,
                }
            ],
        }
        with VppDatabase(db_path, read_only=True) as db:
            results = evaluate_action_verifications(db, handoff, verify_diff=verify_diff)
        assert results["act_openssl_upgrade"].asset_missing is True
        assert results["act_openssl_upgrade"].verified_closed is False

    def test_lb01_newly_introduced_high_risk_blocks_close(self, tmp_path: Path) -> None:
        db_path, handoff = _make_seeded_workspace(tmp_path, "https://acme.atlassian.net")
        verify_diff = {
            "base_run_id": "run_001",
            "target_run_id": "run_002",
            "handoff_verifications": [
                {
                    "handoff_id": handoff["handoff_id"],
                    "status": "VERIFIED_CLOSED",
                    "closed_finding_ids": ["f_ssl_1"],
                }
            ],
            "verified_remediated": [
                {
                    "finding_id": "f_ssl_1",
                    "asset_id": "asset_web_1",
                    "remediation_status": "verified_patched",
                    "asset_still_present": True,
                }
            ],
            "newly_introduced_high_risk": [
                {"finding_id": "f_new_p1", "asset_id": "asset_web_1"}
            ],
        }
        with VppDatabase(db_path, read_only=True) as db:
            results = evaluate_action_verifications(db, handoff, verify_diff=verify_diff)
        assert results["act_openssl_upgrade"].verified_closed is False
        assert "REGRESSED_OR_NEW_EXPOSURE" in (results["act_openssl_upgrade"].detail or "")


class TestLB02PrepareSyncSnapshotZeroFlag:
    """LB-02 (P1): Zero-flag Day-2 reconciliation when latest run has 0 open actions or new actions."""

    def test_lb02_zero_open_actions_in_day2_plans_close_without_crashing(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path = tmp_path / "day2_clean.vpp.db"
        act1 = {
            "action_id": "act_ssl_only",
            "rank": 1,
            "action_type": "upgrade_package",
            "target_key": "pkg:deb/openssl@3.0.15",
            "title": "Upgrade openssl to 3.0.15",
            "summary": "Patches TLS flaw",
            "finding_count": 1,
            "asset_count": 1,
            "kev_count": 0,
            "p1_count": 0,
            "p2_count": 1,
            "pre_kev_count": 0,
            "operational_risk_reduced": 65.0,
            "cumulative_risk_share": 1.0,
            "finding_ids": ["f_ssl_1"],
        }
        _seed_opsim_run(
            db_path,
            run_id="run_day1",
            manifest_digest="sha256:" + "1" * 64,
            assets=[("asset_web_1", "web-01.corp", "10.42.0.10", "")],
            findings=[("f_ssl_1", "asset_web_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False)],
            actions=[act1],
        )
        with VppDatabase(db_path, read_only=False) as db:
            cfg = upsert_jira_config(
                db,
                base_url=jira_url,
                user_email=srv.state.valid_email,
                auth_mode="env",
                default_project="SEC",
            )
            hf1 = build_remediation_handoff(db, run_id="run_day1", action_ids=["act_ssl_only"])
            save_remediation_handoff(db, hf1)

        # Day 1 push creates SEC-1
        client = JiraClient(
            base_url=jira_url,
            user_email=srv.state.valid_email,
            api_token=srv.state.valid_token,
            allow_private_jira=True,
            auth_mode="env",
        )
        engine = JiraSyncEngine(client=client, jira_config=cfg, allow_private_jira=True)
        with VppDatabase(db_path, read_only=True) as db:
            snap1 = prepare_sync_snapshot(db)
        plan1 = engine.plan_from_snapshot(snap1)
        receipts1, accts1 = engine.execute_http_sync(plan1)
        with VppDatabase(db_path, read_only=False) as db:
            engine.persist_sync_results(db, plan1, receipts1, accts1)
        assert len(srv.state.issues) == 1

        # Day 2 scan has ZERO remaining open actions; DiffEngine persists diff_events
        _seed_opsim_run(
            db_path,
            run_id="run_day2",
            manifest_digest="sha256:" + "2" * 64,
            assets=[("asset_web_1", "web-01.corp", "10.42.0.10", "")],
            findings=[],
            actions=[],
        )
        with VppDatabase(db_path, read_only=False) as db:
            DiffEngine(db).compare("run_day1", "run_day2", verify_handoffs=[hf1], persist=True)
            snap2 = prepare_sync_snapshot(db)

        plan2 = engine.plan_from_snapshot(snap2)
        assert plan2.counts["CLOSE"] == 1
        assert plan2.counts["CREATE"] == 0

    def test_lb02_day2_closes_baseline_and_creates_new_action(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path = tmp_path / "day2_mixed.vpp.db"
        act_old = {
            "action_id": "act_old_ssl",
            "rank": 1,
            "action_type": "upgrade_package",
            "target_key": "pkg:deb/openssl@3.0.15",
            "title": "Upgrade openssl to 3.0.15",
            "summary": "Patches TLS flaw",
            "finding_count": 1,
            "asset_count": 1,
            "kev_count": 0,
            "p1_count": 0,
            "p2_count": 1,
            "pre_kev_count": 0,
            "operational_risk_reduced": 65.0,
            "cumulative_risk_share": 1.0,
            "finding_ids": ["f_old_1"],
        }
        _seed_opsim_run(
            db_path,
            run_id="run_day1",
            manifest_digest="sha256:" + "1" * 64,
            assets=[
                ("asset_web_1", "web-01.corp", "10.42.0.10", ""),
                ("asset_api_2", "api-02.corp", "10.42.0.20", ""),
            ],
            findings=[("f_old_1", "asset_web_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False)],
            actions=[act_old],
        )
        with VppDatabase(db_path, read_only=False) as db:
            cfg = upsert_jira_config(
                db,
                base_url=jira_url,
                user_email=srv.state.valid_email,
                auth_mode="env",
                default_project="SEC",
            )
            hf1 = build_remediation_handoff(db, run_id="run_day1", action_ids=["act_old_ssl"])
            save_remediation_handoff(db, hf1)

        client = JiraClient(
            base_url=jira_url,
            user_email=srv.state.valid_email,
            api_token=srv.state.valid_token,
            allow_private_jira=True,
            auth_mode="env",
        )
        engine = JiraSyncEngine(client=client, jira_config=cfg, allow_private_jira=True)
        with VppDatabase(db_path, read_only=True) as db:
            snap1 = prepare_sync_snapshot(db)
        plan1 = engine.plan_from_snapshot(snap1)
        receipts1, accts1 = engine.execute_http_sync(plan1)
        with VppDatabase(db_path, read_only=False) as db:
            engine.persist_sync_results(db, plan1, receipts1, accts1)

        # Day 2: f_old_1 patched on web-01, brand-new P2 finding appears on unrelated api-02
        act_new = {
            "action_id": "act_new_nginx",
            "rank": 1,
            "action_type": "upgrade_package",
            "target_key": "pkg:deb/nginx@1.26.2",
            "title": "Upgrade nginx to 1.26.2",
            "summary": "Patches HTTP/3 DoS",
            "finding_count": 1,
            "asset_count": 1,
            "kev_count": 0,
            "p1_count": 0,
            "p2_count": 1,
            "pre_kev_count": 0,
            "operational_risk_reduced": 50.0,
            "cumulative_risk_share": 1.0,
            "finding_ids": ["f_new_2"],
        }
        _seed_opsim_run(
            db_path,
            run_id="run_day2",
            manifest_digest="sha256:" + "2" * 64,
            assets=[
                ("asset_web_1", "web-01.corp", "10.42.0.10", ""),
                ("asset_api_2", "api-02.corp", "10.42.0.20", ""),
            ],
            findings=[("f_new_2", "asset_api_2", "CVE-2024-7347", "Nginx flaw", "P2", 0.15, False)],
            actions=[act_new],
        )
        with VppDatabase(db_path, read_only=False) as db:
            DiffEngine(db).compare("run_day1", "run_day2", verify_handoffs=[hf1], persist=True)
            snap2 = prepare_sync_snapshot(db)

        assert snap2.extra_active_handoff is not None
        plan2 = engine.plan_from_snapshot(snap2)
        assert plan2.counts["CLOSE"] == 1
        assert plan2.counts["CREATE"] == 1


class TestLB03MultiProjectPartitionVerification:
    """LB-03 (P1): Multi-project partition isolation, REOPEN field update, and 32 KiB property cap."""

    def test_lb03_partition_isolation_and_reopen_calls_update_issue(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path = tmp_path / "split.vpp.db"
        shared_act = {
            "action_id": "act_shared_openssl",
            "rank": 1,
            "action_type": "upgrade_package",
            "target_key": "pkg:deb/openssl@3.0.15",
            "title": "Upgrade openssl to 3.0.15",
            "summary": "Patches TLS vulnerability",
            "finding_count": 2,
            "asset_count": 2,
            "kev_count": 0,
            "p1_count": 0,
            "p2_count": 2,
            "pre_kev_count": 0,
            "operational_risk_reduced": 120.0,
            "cumulative_risk_share": 1.0,
            "finding_ids": ["f_pay_1", "f_dba_1"],
        }
        _seed_opsim_run(
            db_path,
            run_id="run_day1",
            manifest_digest="sha256:" + "a" * 64,
            assets=[
                ("asset_pay_1", "pay-web-01.corp", "10.42.0.10", ""),
                ("asset_dba_1", "db-prod-01.corp", "10.50.0.20", ""),
            ],
            findings=[
                ("f_pay_1", "asset_pay_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False),
                ("f_dba_1", "asset_dba_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False),
            ],
            actions=[shared_act],
        )
        with VppDatabase(db_path, read_only=False) as db:
            cfg = upsert_jira_config(
                db,
                base_url=jira_url,
                user_email=srv.state.valid_email,
                auth_mode="env",
                default_project="SEC",
            )
            import_owners_csv_text(
                db,
                "target,jira_project,owner_email\n"
                "pay-web-01.corp,PAY,jane@acme.test\n"
                "db-prod-01.corp,DBA,mike@acme.test\n",
            )
            hf1 = build_remediation_handoff(db, run_id="run_day1", action_ids=["act_shared_openssl"])
            save_remediation_handoff(db, hf1)

        client = JiraClient(
            base_url=jira_url,
            user_email=srv.state.valid_email,
            api_token=srv.state.valid_token,
            allow_private_jira=True,
            auth_mode="env",
        )
        engine = JiraSyncEngine(client=client, jira_config=cfg, allow_private_jira=True)
        with VppDatabase(db_path, read_only=True) as db:
            snap1 = prepare_sync_snapshot(db)
        plan1 = engine.plan_from_snapshot(snap1)
        assert plan1.counts["CREATE"] == 2
        receipts1, accts1 = engine.execute_http_sync(plan1)
        with VppDatabase(db_path, read_only=False) as db:
            engine.persist_sync_results(db, plan1, receipts1, accts1)

        pay_key = next(r["jira_key"] for r in receipts1 if r["jira_project"] == "PAY")
        dba_key = next(r["jira_key"] for r in receipts1 if r["jira_project"] == "DBA")
        # Both teams mark tickets Done, but ONLY PAY actually patched!
        srv.state.force_issue_status(pay_key, "Done", "done")
        srv.state.force_issue_status(dba_key, "Done", "done")

        # Day 2: pay-web-01 is clean, db-prod-01 still vulnerable
        dba_still_act = dict(shared_act, finding_count=1, asset_count=1, finding_ids=["f_dba_1"])
        _seed_opsim_run(
            db_path,
            run_id="run_day2",
            manifest_digest="sha256:" + "b" * 64,
            assets=[
                ("asset_pay_1", "pay-web-01.corp", "10.42.0.10", ""),
                ("asset_dba_1", "db-prod-01.corp", "10.50.0.20", ""),
            ],
            findings=[
                ("f_dba_1", "asset_dba_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False),
            ],
            actions=[dba_still_act],
        )
        with VppDatabase(db_path, read_only=False) as db:
            DiffEngine(db).compare("run_day1", "run_day2", verify_handoffs=[hf1], persist=True)
            snap2 = prepare_sync_snapshot(db)

        plan2 = engine.plan_from_snapshot(snap2)
        by_proj = {it.jira_project: it for it in plan2.items}
        # PAY is already Done and verified closed -> NOOP (NEVER falsely reopened!)
        assert by_proj["PAY"].action == "NOOP"
        assert by_proj["PAY"].verification.verified_closed is True
        # DBA is Done while f_dba_1 remains active -> REOPEN!
        assert by_proj["DBA"].action == "REOPEN"

        # Execute REOPEN and confirm PUT /rest/api/3/issue/<DBA_KEY> was called to refresh fields
        before_puts = sum(
            1 for req in srv.state.request_log
            if req["method"] == "PUT" and req["path"] == f"/rest/api/3/issue/{dba_key}"
        )
        receipts2, _ = engine.execute_http_sync(plan2)
        after_puts = sum(
            1 for req in srv.state.request_log
            if req["method"] == "PUT" and req["path"] == f"/rest/api/3/issue/{dba_key}"
        )
        assert any(r["jira_key"] == dba_key and r["action"] == "REOPEN" for r in receipts2)
        assert after_puts == before_puts + 1

    def test_lb03_build_handoff_property_capped_under_32kib(self) -> None:
        client = JiraClient(
            base_url="https://acme.atlassian.net",
            user_email="secops@acme.test",
            api_token="tok-1234567890",
        )
        engine = JiraSyncEngine(
            client=client,
            jira_config={"default_project": "SEC", "base_url": "https://acme.atlassian.net"},
        )
        item = PlannedJiraSyncItem(
            action="CREATE",
            vpp_id=compute_vpp_id("SEC", "act_huge"),
            remediation_action_key="act_huge",
            jira_project="SEC",
            jira_key=None,
            owner_email="secops@acme.test",
            owner_account_id=None,
            issue_type="Task",
            components=(),
            extra_labels=(),
            summary="[VPP][Act] Massive patch",
            fix_action="Upgrade openssl",
            action_title="Upgrade openssl",
            action_summary="Massive patch",
            ssvc_decision="Act",
            sla_bucket="14-day",
            kev_count=1,
            p1_count=1,
            p2_count=0,
            pre_kev_count=0,
            max_epss=0.9,
            assets=tuple(f"very-long-production-host-{i:04d}.cluster.example.corp" for i in range(500)),
            cves=tuple(f"CVE-2024-{10000 + i}" for i in range(500)),
            payload_hash="a" * 16,
            handoff_id="hof_v1_0123456789abcdef",
            handoff_sha256="b" * 64,
            run_id="run_001",
        )
        prop = engine._build_handoff_property(item)
        encoded = json.dumps(prop, sort_keys=True, separators=(",", ":")).encode("utf-8")
        assert len(encoded) <= 30000
        assert prop["assets_total"] == 500
        assert prop["cves_total"] == 500
        assert len(prop["assets"]) <= 100
        assert len(prop["cves"]) <= 200


class TestLB04AndLensC03AssetsLoadFailClosed:
    """LB-04 & LENS-C-03: CLI and GUI load real assets.yaml via from_file and fail closed on symlinks/malformed YAML."""

    def test_lb04_cli_assets_routing_applies_and_symlink_or_malformed_fails(
        self,
        tmp_path: Path,
        mock_jira_env: Tuple[MockJiraServer, str],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        _srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)

        valid_assets = tmp_path / "assets.yaml"
        valid_assets.write_text(
            'version: "v2"\n'
            "rules:\n"
            "  - id: web-rule\n"
            "    hostnames: [web-01.corp]\n"
            "    criticality: high\n"
            "    owner: jane@acme.test\n"
            "    tags:\n"
            "      jira_project: PAY\n",
            encoding="utf-8",
        )
        rc_ok = vpp_main([
            "jira", "push", "--db", str(db_path), "--assets", str(valid_assets),
            "--dry-run", "--allow-private-jira", "--json",
        ])
        out_ok = json.loads(capsys.readouterr().out)
        assert rc_ok == 0
        by_act = {it["remediation_action_key"]: it for it in out_ok["items"]}
        assert by_act["act_openssl_upgrade"]["jira_project"] == "PAY"

        link_yaml = tmp_path / "link.yaml"
        link_yaml.symlink_to(valid_assets)
        rc_sym = vpp_main([
            "jira", "push", "--db", str(db_path), "--assets", str(link_yaml),
            "--dry-run", "--allow-private-jira",
        ])
        capsys.readouterr()
        assert rc_sym != 0

        bad_yaml = tmp_path / "bad.yaml"
        bad_yaml.write_text("{invalid: [yaml", encoding="utf-8")
        rc_bad = vpp_main([
            "jira", "push", "--db", str(db_path), "--assets", str(bad_yaml),
            "--dry-run", "--allow-private-jira",
        ])
        capsys.readouterr()
        assert rc_bad != 0

    def test_lens_c03_gui_preview_applies_assets_and_rejects_symlink(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        _srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)

        valid_assets = tmp_path / "gui_assets.yaml"
        valid_assets.write_text(
            'version: "v2"\n'
            "rules:\n"
            "  - id: gui-pay\n"
            "    hostnames: [web-01.corp]\n"
            "    criticality: high\n"
            "    owner: jane@acme.test\n"
            "    tags:\n"
            "      jira_project: PAY\n",
            encoding="utf-8",
        )
        srv_gui, port, csrf = _start_gui_server(db_path, assets_path=valid_assets)
        try:
            status, body = _gui_http_call(
                port,
                "POST",
                "/api/jira/preview",
                csrf=csrf,
                body={"patch_group_ids": ["act_openssl_upgrade"]},
            )
            assert status == 200
            assert body["result"]["items"][0]["jira_project"] == "PAY"

            # Runtime TOCTOU symlink replacement MUST fail closed on preview!
            real_copy = tmp_path / "real_copy.yaml"
            real_copy.write_text(valid_assets.read_text(encoding="utf-8"), encoding="utf-8")
            valid_assets.unlink()
            valid_assets.symlink_to(real_copy)
            status_sym, _body_sym = _gui_http_call(
                port,
                "POST",
                "/api/jira/preview",
                csrf=csrf,
                body={"patch_group_ids": ["act_openssl_upgrade"]},
            )
            assert status_sym in (400, 403)
        finally:
            srv_gui.shutdown()
            srv_gui.server_close()

        # Startup with symlinked assets_path also fails closed immediately
        with pytest.raises(ValueError, match="(?i)symlink"):
            _start_gui_server(db_path, assets_path=valid_assets)


class TestLB05DebugPathPolicyProtectedTargetsAndNoOffline:
    """LB-05 & ADV-LB-01: subparser flag precedence, --debug-path-policy, protected targets, --no-offline."""

    def test_lb05_debug_path_policy_before_and_after_push_does_zero_db_or_http(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Must NOT touch DB or network even when DB does not exist
        missing_db = tmp_path / "does_not_exist.vpp.db"
        rc_before = vpp_main(["jira", "--debug-path-policy", "push", "--db", str(missing_db)])
        rc_after = vpp_main(["jira", "push", "--debug-path-policy", "--db", str(missing_db)])
        assert rc_before == 0
        assert rc_after == 0
        assert not missing_db.exists()

    def test_lb05_protected_targets_blocked_on_receipt_out_and_owners_export(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        (tmp_path / "vpp.toml").write_text('version = 1\ndb = "ws.vpp.db"\n', encoding="utf-8")
        db_path, _ = _make_seeded_workspace(tmp_path, "https://acme.atlassian.net")
        monkeypatch.setenv("JIRA_API_TOKEN", "fake-token")

        rc_receipt = vpp_main([
            "jira", "push", "--db", str(db_path), "--receipt-out", str(tmp_path / "vpp.toml"), "--yes",
        ])
        assert rc_receipt != 0

        rc_export_db = vpp_main([
            "jira", "owners", "export", "--db", str(db_path), "-o", str(db_path),
        ])
        assert rc_export_db != 0

        rc_export_toml = vpp_main([
            "jira", "owners", "export", "--db", str(db_path), "-o", str(tmp_path / "vpp.toml"),
        ])
        assert rc_export_toml != 0

    def test_adv_lb01_no_offline_flag_supported_on_jira_and_gui(self) -> None:
        ns_push = get_args(["--no-config", "jira", "push", "--no-offline"])
        ns_init = get_args(["--no-config", "jira", "init", "--no-offline"])
        ns_gui = get_args(["--no-config", "gui", "--no-offline"])
        assert ns_push.offline is False
        assert ns_init.offline is False
        assert ns_gui.offline is False


class TestLENSC01NoOpenDuckDBDuringHttp:
    """LENS-C-01 (P1): Zero DuckDB handles held open across outbound Jira HTTP calls (CLI & GUI)."""

    def test_lens_c01_cli_and_gui_close_db_before_jira_http(
        self,
        tmp_path: Path,
        mock_jira_env: Tuple[MockJiraServer, str],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        _srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)

        open_handles = 0
        observed_during_http: List[int] = []

        orig_enter = VppDatabase.__enter__
        orig_exit = VppDatabase.__exit__
        orig_search = JiraClient.search_managed_issues

        def tracked_enter(self: VppDatabase) -> VppDatabase:
            nonlocal open_handles
            res = orig_enter(self)
            open_handles += 1
            return res

        def tracked_exit(self: VppDatabase, *args: Any) -> Any:
            nonlocal open_handles
            try:
                return orig_exit(self, *args)
            finally:
                open_handles -= 1

        def tracked_search(self: JiraClient, *args: Any, **kwargs: Any) -> Any:
            observed_during_http.append(open_handles)
            return orig_search(self, *args, **kwargs)

        monkeypatch.setattr(VppDatabase, "__enter__", tracked_enter)
        monkeypatch.setattr(VppDatabase, "__exit__", tracked_exit)
        monkeypatch.setattr(JiraClient, "search_managed_issues", tracked_search)

        # CLI dry-run push
        rc = vpp_main(["jira", "push", "--db", str(db_path), "--dry-run", "--allow-private-jira", "--json"])
        capsys.readouterr()
        assert rc == 0
        assert observed_during_http == [0]

        # GUI preview
        srv_gui, port, csrf = _start_gui_server(db_path)
        try:
            status, _body = _gui_http_call(
                port,
                "POST",
                "/api/jira/preview",
                csrf=csrf,
                body={"patch_group_ids": ["act_openssl_upgrade"]},
            )
            assert status == 200
        finally:
            srv_gui.shutdown()
            srv_gui.server_close()

        assert observed_during_http == [0, 0]


class TestLENSC02EmptyPatchGroupIdsFailClosed:
    """LENS-C-02 (P1): Empty action_ids / patch_group_ids fails closed (HTTP 400 / ValueError)."""

    def test_lens_c02_load_or_build_handoff_empty_raises(self, tmp_path: Path) -> None:
        db_path, _ = _make_seeded_workspace(tmp_path, "https://acme.atlassian.net")
        with VppDatabase(db_path, read_only=True) as db:
            with pytest.raises(ValueError, match="at least one"):
                load_or_build_handoff(db, run_id="run_001", action_ids=[])

    def test_lens_c02_gui_preview_and_push_empty_patch_group_ids_400(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)
        srv_gui, port, csrf = _start_gui_server(db_path)
        try:
            st_prev, _ = _gui_http_call(
                port, "POST", "/api/jira/preview", csrf=csrf, body={"patch_group_ids": []}
            )
            st_push, _ = _gui_http_call(
                port, "POST", "/api/jira/push", csrf=csrf, body={"patch_group_ids": []}
            )
            assert st_prev == 400
            assert st_push == 400
            assert srv.state.write_request_count() == 0
        finally:
            srv_gui.shutdown()
            srv_gui.server_close()


class TestADVC01C03C04CSRFStrictBoolsAndKeyringGate:
    """ADV-C-01/C-03/C-04: CSRF on refresh=1, strict JSON booleans, keyring pre-check before HTTP."""

    def test_adv_c01_status_refresh_without_csrf_returns_403(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        _srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)
        srv_gui, port, _csrf = _start_gui_server(db_path)
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("GET", "/api/jira/status?refresh=1", headers={"Host": f"127.0.0.1:{port}"})
            resp = conn.getresponse()
            resp.read()
            conn.close()
            assert resp.status == 403
        finally:
            srv_gui.shutdown()
            srv_gui.server_close()

    def test_adv_c03_config_rejects_string_false_boolean(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)
        srv_gui, port, csrf = _start_gui_server(db_path)
        try:
            status, body = _gui_http_call(
                port,
                "POST",
                "/api/jira/config",
                csrf=csrf,
                body={
                    "base_url": jira_url,
                    "user_email": srv.state.valid_email,
                    "default_project": "SEC",
                    "auth_mode": "env",
                    "auto_close": "false",
                },
            )
            assert status == 400
            assert "boolean" in str(body.get("error", "")).lower()
        finally:
            srv_gui.shutdown()
            srv_gui.server_close()

    def test_adv_c04_keyring_unavailable_fails_before_get_myself(
        self,
        tmp_path: Path,
        mock_jira_env: Tuple[MockJiraServer, str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)
        srv_gui, port, csrf = _start_gui_server(db_path)
        try:
            import vulnparse_pin.ui.gui_jira_handlers as gui_mod

            monkeypatch.setattr(gui_mod, "is_keyring_available", lambda: False)
            before_reqs = len(srv.state.request_log)
            status, _body = _gui_http_call(
                port,
                "POST",
                "/api/jira/config",
                csrf=csrf,
                body={
                    "base_url": jira_url,
                    "user_email": srv.state.valid_email,
                    "default_project": "SEC",
                    "auth_mode": "keyring",
                    "api_token": srv.state.valid_token,
                },
            )
            assert status == 400
            # Zero HTTP requests made to Jira when keyring is unavailable!
            assert len(srv.state.request_log) == before_reqs
        finally:
            srv_gui.shutdown()
            srv_gui.server_close()
