# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""
Closed-loop Production Operational Simulation (OpSim) for Zero-Friction Jira Handoff.

Runs in TWO modes with zero production bypasses:
  1. Offline / CI mode (default): launches in-process HTTPS MockJiraServer on localhost
     with an ephemeral self-signed CA (`VPP_JIRA_CA_BUNDLE`), exercising the entire
     multi-day scan -> handoff -> owners.csv -> Jira push -> NOOP -> escalation UPDATE
     -> zombie REOPEN -> UNVERIFIED_ASSET_MISSING fail-closed hold -> VERIFIED_CLOSED
     -> GUI modal round-trip + secret-leak forensic audit.
  2. Live air-gapped NAS container mode (`./scripts/nas-vpp-lab.sh jira-ops`): when
     `VPP_OPSIM_JIRA_URL` (e.g., `https://jira-mock.lab.vpp:8443`) is set, targets the
     dedicated RFC 1918 `jira-mock` HTTPS container across `vpp-isolated` using real
     DNS resolution, real TLS CA verification, and `--allow-private-jira` with ZERO
     monkeypatches in production code!
"""

from __future__ import annotations

import base64
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import ssl
import threading
from typing import Any, Dict, Iterator, List, Tuple
from urllib.parse import urlsplit
import urllib.request

import pytest

from tests.helpers.mock_jira_server import MockJiraServer, MockJiraState
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.core.handoff import build_remediation_handoff
from vulnparse_pin.integrations.jira.validators import JiraCircuitBreakerError
from vulnparse_pin.main import main as vpp_main
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.jira_repository import (
    get_jira_config,
    list_jira_sync_receipts,
    list_owner_routing_rules,
)
from vulnparse_pin.storage.repositories import (
    ensure_run,
    save_remediation_handoff,
    upsert_remediation_actions,
)
from vulnparse_pin.ui.gui_server import GuiServerConfig, create_gui_http_server


def _seed_opsim_run(
    db_path: Path,
    *,
    run_id: str,
    manifest_digest: str,
    assets: List[Tuple[str, str, str, str]],
    findings: List[Tuple[str, str, str, str, str, float, bool]],
    actions: List[Dict[str, Any]],
) -> None:
    """Populate realistic DuckDB run, assets, findings, scores, enrichment, and remediation actions."""
    with VppDatabase(db_path, read_only=False) as db:
        ensure_run(db, run_id, profile="bod-26-04", manifest_digest=manifest_digest)
        with db.transaction() as conn:
            for asset_id, hostname, ip_addr, repo in assets:
                conn.execute(
                    """
                    INSERT INTO assets (
                        run_id, asset_id, canonical_key, hostname, ip_address,
                        image_or_repo, declared_criticality, derived_criticality,
                        internet_facing, env_tags_json, inventory_status
                    ) VALUES (?, ?, ?, ?, ?, ?, 'high', 'high', TRUE, '["prod"]', 'matched')
                    """,
                    [run_id, asset_id, hostname, hostname, ip_addr, repo or None],
                )
            for fid, asset_id, cve, title, priority, epss, in_kev in findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        run_id, finding_id, asset_id, scoring_track,
                        primary_cve, cves_json, title, source_format,
                        scanner_severity, scanner_cvss_score
                    ) VALUES (?, ?, ?, 'track_a_cve', ?, ?, ?, 'trivy', 'CRITICAL', 9.8)
                    """,
                    [run_id, fid, asset_id, cve, json.dumps([cve]), title],
                )
                conn.execute(
                    """
                    INSERT INTO scores (
                        run_id, finding_id, asset_id, scoring_track,
                        raw_risk_score, operational_score, risk_band, score_trace_json
                    ) VALUES (?, ?, ?, 'track_a_cve', ?, ?, ?, '{}')
                    """,
                    [
                        run_id,
                        fid,
                        asset_id,
                        95.0 if priority == "P1" else 65.0,
                        95.0 if priority == "P1" else 65.0,
                        "CRITICAL" if priority == "P1" else "HIGH",
                    ],
                )
                conn.execute(
                    """
                    INSERT INTO triage_decisions (
                        run_id, finding_id, asset_id, profile, priority_tier,
                        oal_compat, ssvc_action, sla_bucket, sla_days, decision_status
                    ) VALUES (?, ?, ?, 'bod-26-04', ?, ?, ?, ?, ?, 'active')
                    """,
                    [
                        run_id,
                        fid,
                        asset_id,
                        priority,
                        priority,
                        "Act" if priority == "P1" else "Attend",
                        "3-day" if priority == "P1" else "14-day",
                        3 if priority == "P1" else 14,
                    ],
                )
                conn.execute(
                    """
                    INSERT OR REPLACE INTO enrichment_snapshots (
                        run_id, cve_id, in_kev, epss_score, epss_percentile, verified_exploit
                    ) VALUES (?, ?, ?, ?, 0.99, ?)
                    """,
                    [run_id, cve, in_kev, epss, in_kev],
                )

        action_findings = [
            {"action_id": act["action_id"], "finding_id": fid, "is_primary_action": True}
            for act in actions
            for fid in (act.get("finding_ids") or [])
        ]
        upsert_remediation_actions(db, run_id, actions, action_findings)


class _JiraOpSimBackend:
    """Unified control plane for both live NAS container and offline in-process MockJiraServer."""

    def __init__(
        self,
        *,
        base_url: str,
        ca_bundle: str,
        email: str,
        token: str,
        live_container: bool,
        inproc_server: MockJiraServer | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.ca_bundle = ca_bundle
        self.email = email
        self.token = token
        self.live_container = live_container
        self._inproc = inproc_server

    def _control_request(self, method: str, path: str, body: Dict[str, Any] | None = None) -> Dict[str, Any]:
        ctx = ssl.create_default_context(cafile=self.ca_bundle)
        url = f"{self.base_url}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={"Content-Type": "application/json"} if data is not None else {},
        )
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def reset(self) -> None:
        if self._inproc is not None:
            self._inproc.state.reset()
        else:
            self._control_request("POST", "/__mock__/reset", {})

    def get_state(self) -> Dict[str, Any]:
        if self._inproc is not None:
            st = self._inproc.state
            return {
                "issues": dict(st.issues),
                "properties": {f"{k[0]}::{k[1]}": v for k, v in st.properties.items()},
                "comments": dict(st.comments),
                "write_requests": st.write_request_count(),
            }
        return self._control_request("GET", "/__mock__/state")

    def force_issue_status(self, issue_key: str, status_name: str, category_key: str = "done") -> None:
        if self._inproc is not None:
            self._inproc.state.force_issue_status(issue_key, status_name, category_key)
        else:
            self._control_request(
                "POST",
                "/__mock__/force-status",
                {"issue_key": issue_key, "status_name": status_name, "category_key": category_key},
            )

    def inject_429(self, count: int = 1, retry_after: str = "0") -> None:
        if self._inproc is not None:
            with self._inproc.state.lock:
                self._inproc.state.rate_limit_failures_remaining = count
                self._inproc.state.retry_after_seconds = retry_after
        else:
            self._control_request(
                "POST",
                "/__mock__/inject-429",
                {"count": count, "retry_after": retry_after},
            )


@pytest.fixture()
def jira_opsim_backend(monkeypatch: pytest.MonkeyPatch) -> Iterator[_JiraOpSimBackend]:
    live_url = os.environ.get("VPP_OPSIM_JIRA_URL", "").strip()
    if live_url:
        ca_bundle = os.environ.get("VPP_JIRA_CA_BUNDLE", "/jira-tls/ca.crt")
        backend = _JiraOpSimBackend(
            base_url=live_url,
            ca_bundle=ca_bundle,
            email="secops@acme.test",
            token="vpp-mock-jira-secret-token-9941",
            live_container=True,
        )
        backend.reset()
        monkeypatch.setenv("JIRA_API_TOKEN", backend.token)
        monkeypatch.setenv("VPP_JIRA_CA_BUNDLE", backend.ca_bundle)
        yield backend
        return

    # Offline CI mode: in-process HTTPS MockJiraServer on loopback with real TLS CA verification.
    state = MockJiraState()
    with MockJiraServer(host="127.0.0.1", port=0, state=state) as srv:
        url = f"https://jira-mock.lab.vpp:{srv.bound_port}"
        monkeypatch.setenv("JIRA_API_TOKEN", state.valid_token)
        monkeypatch.setenv("VPP_JIRA_CA_BUNDLE", str(srv.ca_cert_path))

        # Map test hostname `jira-mock.lab.vpp` -> local MockJiraServer ONLY in offline in-proc mode.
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
        import vulnparse_pin.integrations.jira.client as client_mod
        monkeypatch.setattr(client_mod, "resolve_and_validate_egress_ips", _offline_resolve)

        backend = _JiraOpSimBackend(
            base_url=url,
            ca_bundle=str(srv.ca_cert_path),
            email=state.valid_email,
            token=state.valid_token,
            live_container=False,
            inproc_server=srv,
        )
        yield backend


def _gui_http_call(
    port: int,
    method: str,
    path: str,
    *,
    csrf: str,
    body: Dict[str, Any] | None = None,
) -> Tuple[int, Dict[str, Any]]:
    conn = HTTPConnection("127.0.0.1", port, timeout=15)
    headers = {
        "Host": f"127.0.0.1:{port}",
        "Origin": f"http://127.0.0.1:{port}",
        "X-VPP-CSRF": csrf,
    }
    raw = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        raw = json.dumps(body).encode("utf-8")
    conn.request(method, path, body=raw, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


def test_opsim_full_closed_loop_jira_lifecycle(
    tmp_path: Path,
    jira_opsim_backend: _JiraOpSimBackend,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    End-to-end 9-stage closed-loop Jira Operational Simulation:
      Day 1: Scan -> vpp jira init -> owners.csv import -> push (CREATE + 429 retry) -> NOOP re-run
      Day 2: New exposed host + SSVC Attend -> Act escalation -> UPDATE + delta comment
      Day 3: Zombie ticket manually marked Done while finding still active -> REOPEN with host proof
      Day 4: Host disappears from follow-up scan (UNVERIFIED_ASSET_MISSING) -> fail-closed HOLD (no CLOSE)
      Day 5: Host scanned & patched (VERIFIED_CLOSED) -> CLOSE citing verifying manifest SHA-256
      Stage 6: Loopback GUI modal round-trip (/api/jira/status, preview, push + gui_memory)
      Stage 7: Forensic secret zero-leak audit across DuckDB, receipt JSON, and CLI outputs
    """
    db_path = tmp_path / "opsim.vpp.db"
    owners_csv = tmp_path / "owners.csv"
    receipt_path = tmp_path / "jira_receipt.json"
    captured_outputs: List[str] = []

    # 1. Seed Day-1 Run (2 actions: OpenSSL on payments host -> PAY, Postgres on DB host -> DBA)
    act_openssl = {
        "action_id": "act_openssl_3_0_15",
        "rank": 1,
        "action_type": "upgrade_package",
        "target_key": "pkg:deb/openssl@3.0.15",
        "title": "Upgrade openssl to 3.0.15",
        "summary": "Patches remote memory corruption in TLS handshake.",
        "finding_count": 1,
        "asset_count": 1,
        "kev_count": 0,
        "p1_count": 0,
        "p2_count": 1,
        "pre_kev_count": 0,
        "operational_risk_reduced": 65.0,
        "cumulative_risk_share": 0.45,
        "finding_ids": ["f_openssl_pay01"],
    }
    act_postgres = {
        "action_id": "act_postgres_16_4",
        "rank": 2,
        "action_type": "upgrade_package",
        "target_key": "pkg:deb/postgresql@16.4",
        "title": "Upgrade postgresql to 16.4",
        "summary": "Patches privilege escalation in SQL planner.",
        "finding_count": 1,
        "asset_count": 1,
        "kev_count": 1,
        "p1_count": 1,
        "p2_count": 0,
        "pre_kev_count": 0,
        "operational_risk_reduced": 95.0,
        "cumulative_risk_share": 1.0,
        "finding_ids": ["f_pg_db01"],
    }
    _seed_opsim_run(
        db_path,
        run_id="run_day1",
        manifest_digest="sha256:" + "1" * 64,
        assets=[
            ("asset_pay_01", "pay-web-01.corp", "10.42.1.10", ""),
            ("asset_db_01", "db-prod-01.corp", "10.50.1.20", ""),
        ],
        findings=[
            ("f_openssl_pay01", "asset_pay_01", "CVE-2024-5535", "OpenSSL TLS flaw", "P2", 0.25, False),
            ("f_pg_db01", "asset_db_01", "CVE-2024-7348", "Postgres privesc", "P1", 0.88, True),
        ],
        actions=[act_openssl, act_postgres],
    )
    with VppDatabase(db_path, read_only=False) as db:
        hf_day1 = build_remediation_handoff(
            db,
            run_id="run_day1",
            action_ids=["act_openssl_3_0_15", "act_postgres_16_4"],
        )
        save_remediation_handoff(db, hf_day1)

    # 2. vpp jira init (non-interactive) + owners.csv import
    rc = vpp_main([
        "jira", "init",
        "--db", str(db_path),
        "--non-interactive",
        "--base-url", jira_opsim_backend.base_url,
        "--email", jira_opsim_backend.email,
        "--project", "SEC",
        "--auth-mode", "env",
        "--allow-private-jira",
        "--json",
    ])
    out = capsys.readouterr()
    captured_outputs.extend([out.out, out.err])
    assert rc == 0, out.err

    owners_csv.write_text(
        "target,jira_project,owner_email,components,labels\n"
        "db-prod-01.corp,DBA,mike.chen@acme.test,\"postgres;prod\",\"tier-1\"\n"
        "10.42.0.0/16,PAY,jane.doe@acme.test,\"payments-core\",\"pci-scope\"\n"
        "*,SEC,secops-triage@acme.test,,\n",
        encoding="utf-8",
    )
    rc = vpp_main(["jira", "owners", "import", str(owners_csv), "--db", str(db_path), "--json"])
    out = capsys.readouterr()
    captured_outputs.extend([out.out, out.err])
    assert rc == 0, out.err
    imp_data = json.loads(out.out)
    assert imp_data["imported"] == 3
    assert imp_data["by_match_type"] == {"host": 1, "cidr": 1, "wildcard": 1}

    # 3. Circuit breaker proof (max-create=1 with 2 planned creates -> exit 2, 0 writes!)
    rc = vpp_main([
        "jira", "push",
        "--db", str(db_path),
        "--yes",
        "--max-create", "1",
        "--allow-private-jira",
        "--json",
    ])
    out = capsys.readouterr()
    captured_outputs.extend([out.out, out.err])
    assert rc == 2
    assert jira_opsim_backend.get_state()["write_requests"] == 0

    # 4. Day-1 Push with injected HTTP 429 (proving Retry-After backoff recovers cleanly!)
    jira_opsim_backend.inject_429(count=1, retry_after="0")
    rc = vpp_main([
        "jira", "push",
        "--db", str(db_path),
        "--yes",
        "--allow-private-jira",
        "--receipt-out", str(receipt_path),
        "--json",
    ])
    out = capsys.readouterr()
    captured_outputs.extend([out.out, out.err])
    assert rc == 0, out.err
    day1_res = json.loads(out.out)
    assert day1_res["counts"]["CREATE"] == 2
    assert day1_res["counts"]["ERROR"] == 0
    keys_by_proj = {r["jira_project"]: r["jira_key"] for r in day1_res["receipts"]}
    assert set(keys_by_proj.keys()) == {"PAY", "DBA"}
    pay_key = keys_by_proj["PAY"]
    dba_key = keys_by_proj["DBA"]

    st_after_day1 = jira_opsim_backend.get_state()
    assert f"{pay_key}::vpp.handoff" in st_after_day1["properties"]
    assert f"{dba_key}::vpp.handoff" in st_after_day1["properties"]
    assert st_after_day1["issues"][pay_key]["fields"]["assignee"]["accountId"] == "acct-pay-001"
    assert st_after_day1["issues"][dba_key]["fields"]["assignee"]["accountId"] == "acct-dba-001"
    writes_after_day1 = st_after_day1["write_requests"]

    # 5. Immediate Second Push -> MUST perform ZERO Jira writes (NOOP)
    rc = vpp_main([
        "jira", "push",
        "--db", str(db_path),
        "--yes",
        "--allow-private-jira",
        "--json",
    ])
    out = capsys.readouterr()
    captured_outputs.extend([out.out, out.err])
    assert rc == 0
    noop_res = json.loads(out.out)
    assert noop_res["counts"]["NOOP"] == 2
    assert noop_res["counts"]["CREATE"] == 0
    assert noop_res["counts"]["UPDATE"] == 0
    assert jira_opsim_backend.get_state()["write_requests"] == writes_after_day1

    # 6. Day-2 Scan: Add new exposed host pay-web-02.corp AND escalate OpenSSL Attend -> Act (KEV)
    act_openssl_day2 = dict(act_openssl)
    act_openssl_day2.update({
        "finding_count": 2,
        "asset_count": 2,
        "kev_count": 2,
        "p1_count": 2,
        "p2_count": 0,
        "finding_ids": ["f_openssl_pay01", "f_openssl_pay02"],
    })
    _seed_opsim_run(
        db_path,
        run_id="run_day2",
        manifest_digest="sha256:" + "2" * 64,
        assets=[
            ("asset_pay_01", "pay-web-01.corp", "10.42.1.10", ""),
            ("asset_pay_02", "pay-web-02.corp", "10.42.1.11", ""),
            ("asset_db_01", "db-prod-01.corp", "10.50.1.20", ""),
        ],
        findings=[
            ("f_openssl_pay01", "asset_pay_01", "CVE-2024-5535", "OpenSSL TLS flaw", "P1", 0.91, True),
            ("f_openssl_pay02", "asset_pay_02", "CVE-2024-5535", "OpenSSL TLS flaw", "P1", 0.91, True),
            ("f_pg_db01", "asset_db_01", "CVE-2024-7348", "Postgres privesc", "P1", 0.88, True),
        ],
        actions=[act_openssl_day2, act_postgres],
    )
    rc = vpp_main([
        "jira", "push",
        "--db", str(db_path),
        "--run-id", "run_day2",
        "--yes",
        "--allow-private-jira",
        "--json",
    ])
    out = capsys.readouterr()
    captured_outputs.extend([out.out, out.err])
    assert rc == 0, out.err
    day2_res = json.loads(out.out)
    assert day2_res["counts"]["UPDATE"] == 1
    assert day2_res["counts"]["NOOP"] == 1
    assert day2_res["counts"]["CREATE"] == 0
    st_day2 = jira_opsim_backend.get_state()
    assert len(st_day2["comments"].get(pay_key, [])) >= 1
    assert st_day2["properties"][f"{pay_key}::vpp.handoff"]["ssvc_decision"] == "Act"

    # 7. Day-3 Zombie-Ticket Reconciliation: Operator closes PAY ticket early while finding still open
    jira_opsim_backend.force_issue_status(pay_key, "Done", "done")
    with VppDatabase(db_path, read_only=False) as db:
        hf_day2 = build_remediation_handoff(
            db,
            run_id="run_day2",
            action_ids=["act_openssl_3_0_15", "act_postgres_16_4"],
        )
        save_remediation_handoff(db, hf_day2)
        diff_day3 = DiffEngine(db).compare("run_day1", "run_day2", verify_handoffs=[hf_day1])
    verify_day3_path = tmp_path / "verify_day3.json"
    verify_day3_path.write_text(json.dumps(diff_day3.to_dict()), encoding="utf-8")

    rc = vpp_main([
        "jira", "push",
        "--db", str(db_path),
        "--run-id", "run_day2",
        "--verify-diff", str(verify_day3_path),
        "--yes",
        "--allow-private-jira",
        "--json",
    ])
    out = capsys.readouterr()
    captured_outputs.extend([out.out, out.err])
    assert rc == 0, out.err
    day3_res = json.loads(out.out)
    assert day3_res["counts"]["REOPEN"] == 1
    st_day3 = jira_opsim_backend.get_state()
    assert st_day3["issues"][pay_key]["fields"]["status"]["statusCategory"]["key"] != "done"
    assert any("Reopened" in json.dumps(c) for c in st_day3["comments"].get(pay_key, []))

    # 8. Day-4 UNVERIFIED_ASSET_MISSING: db-prod-01 vanishes from follow-up scan -> MUST NOT auto-close!
    _seed_opsim_run(
        db_path,
        run_id="run_day4_missing",
        manifest_digest="sha256:" + "4" * 64,
        assets=[
            ("asset_pay_01", "pay-web-01.corp", "10.42.1.10", ""),
            ("asset_pay_02", "pay-web-02.corp", "10.42.1.11", ""),
        ],
        findings=[
            ("f_openssl_pay01", "asset_pay_01", "CVE-2024-5535", "OpenSSL TLS flaw", "P1", 0.91, True),
            ("f_openssl_pay02", "asset_pay_02", "CVE-2024-5535", "OpenSSL TLS flaw", "P1", 0.91, True),
        ],
        actions=[act_openssl_day2],
    )
    with VppDatabase(db_path, read_only=False) as db:
        diff_day4 = DiffEngine(db).compare("run_day2", "run_day4_missing", verify_handoffs=[hf_day2])
    verify_day4_path = tmp_path / "verify_day4.json"
    verify_day4_path.write_text(json.dumps(diff_day4.to_dict()), encoding="utf-8")
    hf_day2_path = tmp_path / "handoff_day2.json"
    hf_day2_path.write_text(json.dumps(hf_day2), encoding="utf-8")

    rc = vpp_main([
        "jira", "push",
        "--db", str(db_path),
        "--handoff", str(hf_day2_path),
        "--verify-diff", str(verify_day4_path),
        "--yes",
        "--allow-private-jira",
        "--json",
    ])
    out = capsys.readouterr()
    captured_outputs.extend([out.out, out.err])
    assert rc == 0, out.err
    day4_res = json.loads(out.out)
    assert day4_res["counts"]["CLOSE"] == 0
    assert jira_opsim_backend.get_state()["issues"][dba_key]["fields"]["status"]["statusCategory"]["key"] != "done"

    # 9a. Day-5a: Patched 3-day BOD 26-04 findings WITHOUT forensic triage -> MUST NOT auto-close!
    _seed_opsim_run(
        db_path,
        run_id="run_day5_patched",
        manifest_digest="sha256:" + "5" * 64,
        assets=[
            ("asset_pay_01", "pay-web-01.corp", "10.42.1.10", ""),
            ("asset_pay_02", "pay-web-02.corp", "10.42.1.11", ""),
            ("asset_db_01", "db-prod-01.corp", "10.50.1.20", ""),
        ],
        findings=[],
        actions=[],
    )
    with VppDatabase(db_path, read_only=False) as db:
        diff_day5_unverified_3d = DiffEngine(db).compare("run_day2", "run_day5_patched", verify_handoffs=[hf_day2])
    verify_day5a_path = tmp_path / "verify_day5a.json"
    verify_day5a_path.write_text(json.dumps(diff_day5_unverified_3d.to_dict()), encoding="utf-8")
    rc = vpp_main([
        "jira", "push",
        "--db", str(db_path),
        "--handoff", str(hf_day2_path),
        "--verify-diff", str(verify_day5a_path),
        "--yes",
        "--allow-private-jira",
        "--json",
    ])
    out = capsys.readouterr()
    captured_outputs.extend([out.out, out.err])
    assert rc == 0, out.err
    assert json.loads(out.out)["counts"]["CLOSE"] == 0

    # 9b. Day-5b: Record verified CLEAN_NO_IOC_DETECTED forensic triage -> VERIFIED_CLOSED -> CLOSE!
    with VppDatabase(db_path, read_only=False) as db:
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO triage_runs (
                    triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                    schema_version, status, verdict, selector_json,
                    target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                    plan_sha256, manifest_sha256, plan_json, manifest_json, ioc_hit_count
                ) VALUES (
                    'trg_v1_0000000000000001', 'run_day5_patched', ?, '2026-12-29T20:00:00Z',
                    '2026-12-29T20:05:00Z', 'ForensicTriage@1.0', 'VERIFIED',
                    'CLEAN_NO_IOC_DETECTED', '{}', ?, ?, '[]', ?, ?, '{}', '{}', 0
                )
                """,
                [
                    hf_day2["handoff_id"],
                    json.dumps(["asset_pay_01", "asset_pay_02", "asset_db_01"]),
                    json.dumps(["f_openssl_pay01", "f_openssl_pay02", "f_pg_db01"]),
                    "a" * 64,
                    "b" * 64,
                ],
            )
        diff_day5 = DiffEngine(db).compare("run_day2", "run_day5_patched", verify_handoffs=[hf_day2])
    verify_day5_path = tmp_path / "verify_day5.json"
    verify_day5_path.write_text(json.dumps(diff_day5.to_dict()), encoding="utf-8")

    rc = vpp_main([
        "jira", "push",
        "--db", str(db_path),
        "--handoff", str(hf_day2_path),
        "--verify-diff", str(verify_day5_path),
        "--yes",
        "--allow-private-jira",
        "--json",
    ])
    out = capsys.readouterr()
    captured_outputs.extend([out.out, out.err])
    assert rc == 0, out.err
    day5_res = json.loads(out.out)
    assert day5_res["counts"]["CLOSE"] == 2
    st_day5 = jira_opsim_backend.get_state()
    assert st_day5["issues"][pay_key]["fields"]["status"]["statusCategory"]["key"] == "done"
    assert st_day5["issues"][dba_key]["fields"]["status"]["statusCategory"]["key"] == "done"
    assert any("5" * 64 in json.dumps(c) for c in st_day5["comments"].get(dba_key, []))

    # 10. GUI Loopback Round-Trip (remember_owners=True -> gui_memory persisted)
    gui_cfg = GuiServerConfig(
        db_path=db_path,
        run_id="run_day2",
        allow_write=True,
        offline=False,
        allow_private_jira=True,
    )
    srv = create_gui_http_server(gui_cfg, host="127.0.0.1", port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        csrf = getattr(srv, "csrf_token")
        st_code, st_body = _gui_http_call(port, "GET", "/api/jira/status?include_metadata=1&run_id=run_day2", csrf=csrf)
        assert st_code == 200 and st_body["configured"] is True
        assert "accountId" not in json.dumps(st_body["assignable_users_by_project"])

        p_code, p_body = _gui_http_call(
            port,
            "POST",
            "/api/jira/push",
            csrf=csrf,
            body={
                "run_id": "run_day2",
                "patch_group_ids": ["act_postgres_16_4"],
                "overrides": {"act_postgres_16_4": {"project": "OPS", "owner_email": "sam.patel@acme.test"}},
                "remember_owners": True,
            },
        )
        assert p_code == 200 and p_body["ok"] is True
        assert p_body["result"]["remembered_rules"] >= 1
        assert p_body["result"]["counts"]["CREATE"] == 1
        ops_receipt = p_body["result"]["receipts"][0]
        assert ops_receipt["jira_key"].startswith("OPS-")
        assert ops_receipt["browse_url"].startswith("https://")
    finally:
        srv.shutdown()
        srv.server_close()

    # 11. Forensic Zero-Secret-Leak Audit across DuckDB, receipts, and CLI output
    raw_tok = jira_opsim_backend.token
    b64_tok = base64.b64encode(f"{jira_opsim_backend.email}:{raw_tok}".encode("utf-8")).decode("ascii")
    with VppDatabase(db_path, read_only=True) as db:
        cfg_row = get_jira_config(db)
        rules_rows = list_owner_routing_rules(db)
        rec_rows = list_jira_sync_receipts(db)
        assert any(r["source"] == "gui_memory" and r["jira_project"] == "OPS" for r in rules_rows)
        db_dump = json.dumps({"cfg": cfg_row, "rules": rules_rows, "receipts": rec_rows})
    receipt_file_text = receipt_path.read_text(encoding="utf-8")
    all_text = "\n".join([db_dump, receipt_file_text, *captured_outputs])
    assert raw_tok not in all_text, "CRITICAL: Raw Jira API token leaked!"
    assert b64_tok not in all_text, "CRITICAL: Base64 Jira Basic Auth leaked!"
