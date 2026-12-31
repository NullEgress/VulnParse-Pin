# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit, integration, and security gate tests for Overlay #6 (`audit-packet` export)."""

from __future__ import annotations

import json
import re
import socket
import threading
from pathlib import Path
from typing import Any, Dict, Tuple
from unittest.mock import patch

import duckdb
import pytest

from tests.operational.test_prod_sim_jira_ops import _gui_http_call, _seed_opsim_run
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.core.workspace_config import ALLOWED_EXPORT_FORMATS, load_workspace_config
from vulnparse_pin.reporting.audit_packet import render_audit_packet_html
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.jira_repository import insert_jira_sync_receipts, upsert_jira_config
from vulnparse_pin.storage.workflow_repository import upsert_gui_decision
from vulnparse_pin.ui.gui_server import GuiServerConfig, create_gui_http_server


# ---------------------------------------------------------------------------
# Helpers (Real VppDatabase schema)
# ---------------------------------------------------------------------------

def _seed_packet_db(db_path: Path, run_id: str = "pkt-run-001") -> None:
    actions = [
        {
            "action_id": "act_openssl_pkt",
            "rank": 1,
            "action_type": "upgrade_package",
            "target_key": "pkg:deb/openssl@3.0.15",
            "title": "Upgrade openssl to 3.0.15",
            "summary": "Patches TLS vulnerability",
            "finding_count": 1,
            "asset_count": 1,
            "kev_count": 1,
            "p1_count": 1,
            "p2_count": 0,
            "pre_kev_count": 0,
            "operational_risk_reduced": 95.0,
            "cumulative_risk_share": 0.65,
            "finding_ids": ["f-pkt-1"],
        },
        {
            "action_id": "act_curl_pkt",
            "rank": 2,
            "action_type": "upgrade_package",
            "target_key": "pkg:deb/curl@8.10.0",
            "title": "Upgrade curl to 8.10.0",
            "summary": "Patches HTTP/2 overflow",
            "finding_count": 1,
            "asset_count": 1,
            "kev_count": 0,
            "p1_count": 0,
            "p2_count": 1,
            "pre_kev_count": 0,
            "operational_risk_reduced": 55.0,
            "cumulative_risk_share": 1.0,
            "finding_ids": ["f-pkt-2"],
        },
    ]
    _seed_opsim_run(
        db_path,
        run_id=run_id,
        manifest_digest="sha256:" + "a" * 64,
        assets=[
            ("asset-1", "pay-01.corp", "10.42.0.10", ""),
            ("asset-2", "db-01.corp", "10.50.0.20", ""),
        ],
        findings=[
            ("f-pkt-1", "asset-1", "CVE-2024-5535", "OpenSSL KEV Flaw", "P1", 0.95, True),
            ("f-pkt-2", "asset-2", "CVE-2024-8096", "Curl Overflow", "P2", 0.30, False),
        ],
        actions=actions,
    )
    with VppDatabase(db_path, read_only=False) as db:
        upsert_gui_decision(
            db,
            {
                "decision_id": "gui-snooze-pkt-1",
                "mode": "snooze",
                "run_id": run_id,
                "finding_id": "f-pkt-2",
                "cve_or_rule_id": "CVE-2024-8096",
                "status": "deferred",
                "rationale": "Scheduled for Sunday patch window",
                "owner": "secops-lead",
                "asset_id": "asset-2",
                "asset_pattern": "db-01.corp",
                "created_at_utc": "2026-01-01T00:00:00Z",
                "expires_at_utc": "2099-01-01T00:00:00Z",
                "assumptions": {"in_kev": False},
            },
        )
        upsert_jira_config(
            db,
            base_url="https://jira.example.com",
            user_email="secops@example.com",
            auth_mode="env",
            default_project="SEC",
        )
        insert_jira_sync_receipts(
            db,
            [
                {
                    "receipt_id": "rcpt-pkt-1",
                    "run_id": run_id,
                    "handoff_sha256": "sha256:" + "b" * 64,
                    "vpp_id": "vpp:act_openssl_pkt",
                    "remediation_action_key": "act_openssl_pkt",
                    "jira_project": "SEC",
                    "jira_key": "SEC-101",
                    "action": "CREATE",
                    "payload_hash": "sha256:" + "c" * 64,
                    "detail": "Created Jira issue",
                }
            ],
        )


def _start_gui_server(db_path: Path, run_id: str) -> Tuple[Any, int, str]:
    cfg = GuiServerConfig(
        db_path=db_path,
        run_id=run_id,
        allow_write=False,
        offline=True,
        allow_private_jira=False,
    )
    srv = create_gui_http_server(cfg, host="127.0.0.1", port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, int(srv.server_address[1]), str(getattr(srv, "csrf_token"))


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics & Input Validation
# ---------------------------------------------------------------------------

def test_render_audit_packet_rejects_none_db_and_missing_run(tmp_path: Path) -> None:
    with pytest.raises((TypeError, AttributeError, ValueError)):
        render_audit_packet_html(None, "run-none")

    db_path = tmp_path / "empty.vpp.db"
    _seed_packet_db(db_path, run_id="pkt-run-001")
    with VppDatabase(db_path, read_only=True) as db:
        with pytest.raises(ValueError, match="does not exist"):
            render_audit_packet_html(db, "run-does-not-exist")


def test_render_audit_packet_with_diff_report_renders_deltas(tmp_path: Path) -> None:
    db_path = tmp_path / "diff.vpp.db"
    _seed_packet_db(db_path, run_id="pkt-run-diff")
    diff_report = {
        "base_run_id": "pkt-run-000",
        "target_run_id": "pkt-run-diff",
        "summary": {
            "newly_introduced_high_risk": 1,
            "threat_intel_escalated": 0,
            "remediated": 2,
            "invalidated_assumptions": 0,
        },
        "newly_introduced_high_risk": [{"finding_id": "f-pkt-1"}],
        "remediated": [{"finding_id": "f-old-1"}, {"finding_id": "f-old-2"}],
    }
    with VppDatabase(db_path, read_only=True) as db:
        html = render_audit_packet_html(db, "pkt-run-diff", diff_report=diff_report)
    assert "<!DOCTYPE html>" in html
    assert "pkt-run-000" in html
    assert "pkt-run-diff" in html


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (All 5 Sections, Offline CSP, Zero DNS)
# ---------------------------------------------------------------------------

def test_render_audit_packet_all_five_sections_and_strict_offline_csp(tmp_path: Path) -> None:
    db_path = tmp_path / "sections.vpp.db"
    _seed_packet_db(db_path, run_id="pkt-run-001")

    def _forbid_dns(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Unexpected DNS lookup during audit-packet render")

    with patch.object(socket, "getaddrinfo", side_effect=_forbid_dns):
        with VppDatabase(db_path, read_only=True) as db:
            html = render_audit_packet_html(db, "pkt-run-001")

    assert "1. Executive Risk Burn-Down &amp; Top Patch Groups" in html or "1. Executive Risk Burn-Down & Top Patch Groups" in html
    assert "2. BOD 26-04 SSVC Decision Traces" in html
    assert "3. VEX Justifications &amp; Active / Invalidated Deferrals" in html or "3. VEX Justifications & Active / Invalidated Deferrals" in html
    assert "4. Jira Sync Receipts &amp; Ticket Traceability" in html or "4. Jira Sync Receipts & Ticket Traceability" in html
    assert "5. Embedded SHA-256 RunManifest &amp; Cryptographic Provenance" in html or "5. Embedded SHA-256 RunManifest & Cryptographic Provenance" in html

    # Strict offline CSP meta tag and zero <script> tags
    assert re.search(r"http-equiv=['\"]Content-Security-Policy['\"]", html) is not None
    assert "default-src 'none'" in html
    assert "style-src 'unsafe-inline'" in html
    assert "base-uri 'none'" in html
    assert "form-action 'none'" in html
    assert "object-src 'none'" in html
    assert "<script" not in html.lower()
    # Valid safe Jira link preserved
    assert re.search(r"href=['\"]https://jira\.example\.com/browse/SEC-101['\"]", html) is not None


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Parity (vpp.toml, CLI vpp export, GUI RPC)
# ---------------------------------------------------------------------------

def test_vpp_toml_allows_audit_packet_default_export_format(tmp_path: Path) -> None:
    assert "audit-packet" in ALLOWED_EXPORT_FORMATS
    vpp_toml = tmp_path / "vpp.toml"
    vpp_toml.write_text('default_export_format = "audit-packet"\n', encoding="utf-8")
    loaded = load_workspace_config(vpp_toml)
    assert loaded is not None
    assert loaded.default_export_format == "audit-packet"


def test_cli_export_audit_packet_writes_valid_html(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_pkt.vpp.db"
    out_path = tmp_path / "out" / "audit_packet.html"
    _seed_packet_db(db_path, run_id="pkt-run-cli")

    rc = cli_main(
        [
            "--no-config",
            "export",
            "--db",
            str(db_path),
            "--run-id",
            "pkt-run-cli",
            "--format",
            "audit-packet",
            "--output",
            str(out_path),
        ]
    )
    assert rc == 0
    assert out_path.is_file()
    content = out_path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content
    assert "<script" not in content.lower()
    assert "CVE-2024-5535" in content
    assert "SEC-101" in content


def test_gui_rpc_render_export_audit_packet_returns_200(tmp_path: Path) -> None:
    db_path = tmp_path / "gui_pkt.vpp.db"
    _seed_packet_db(db_path, run_id="pkt-run-gui")
    srv, port, csrf = _start_gui_server(db_path, run_id="pkt-run-gui")
    try:
        status, data = _gui_http_call(
            port,
            "POST",
            "/api/rpc",
            csrf=csrf,
            body={
                "method": "gui_render_export",
                "params": {"format": "audit-packet", "run_id": "pkt-run-gui"},
            },
        )
        assert status == 200
        assert data["ok"] is True
        result = data["result"]
        assert result["format"] == "audit-packet"
        html = str(result["content"])
        assert "<!DOCTYPE html>" in html
        assert "<script" not in html.lower()
        assert "CVE-2024-5535" in html
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests (P1-08 XSS/SSRF/CSP + RO Pre-Phase-2 DB)
# ---------------------------------------------------------------------------

def test_p1_08_xss_ssrf_csp_and_zero_dns_invariants(tmp_path: Path) -> None:
    """
    P1-08 Adversarial Gate:
    Seed XSS payloads in findings, assets, and gui_decisions PLUS malicious Jira URLs
    (javascript:alert(1) and https://169.254.169.254/latest/meta-data) vs valid
    https://jira.example.com/browse/SEC-101. Assert 0 unescaped HTML tags, 0 <script>,
    0 javascript: or metadata hrefs, strict offline CSP, and 0 DNS calls.
    """
    db_path = tmp_path / "xss_ssrf.vpp.db"
    run_id = "pkt-xss-001"
    xss_img = "<img src=x onerror=alert(1)>"
    xss_script = "<script>alert(1)</script>"

    _seed_opsim_run(
        db_path,
        run_id=run_id,
        manifest_digest="sha256:" + "d" * 64,
        assets=[("asset-xss", xss_script, "10.42.0.99", "")],
        findings=[("f-xss-1", "asset-xss", "CVE-2024-9999", xss_img, "P1", 0.99, True)],
        actions=[
            {
                "action_id": "act_xss",
                "rank": 1,
                "action_type": "upgrade_package",
                "target_key": "pkg:deb/xss@1.0",
                "title": f"Fix {xss_img}",
                "summary": xss_script,
                "finding_count": 1,
                "asset_count": 1,
                "kev_count": 1,
                "p1_count": 1,
                "p2_count": 0,
                "pre_kev_count": 0,
                "operational_risk_reduced": 99.0,
                "cumulative_risk_share": 1.0,
                "finding_ids": ["f-xss-1"],
            }
        ],
    )

    with VppDatabase(db_path, read_only=False) as db:
        upsert_gui_decision(
            db,
            {
                "decision_id": "gui-xss-1",
                "mode": "snooze",
                "run_id": run_id,
                "finding_id": "f-xss-1",
                "cve_or_rule_id": "CVE-2024-9999",
                "status": "deferred",
                "rationale": f"Rationale {xss_script} {xss_img}",
                "owner": f"Owner {xss_img}",
                "asset_id": "asset-xss",
                "asset_pattern": "xss-host",
                "created_at_utc": "2026-01-01T00:00:00Z",
                "expires_at_utc": "2099-01-01T00:00:00Z",
                "assumptions": {"in_kev": False},
            },
        )
        # First test with SSRF metadata base_url + javascript: key
        upsert_jira_config(
            db,
            base_url="https://169.254.169.254/latest/meta-data",
            user_email="secops@example.com",
            auth_mode="env",
            default_project="SEC",
        )
        insert_jira_sync_receipts(
            db,
            [
                {
                    "receipt_id": "rcpt-bad-1",
                    "run_id": run_id,
                    "handoff_sha256": "sha256:" + "e" * 64,
                    "vpp_id": "vpp:act_xss",
                    "remediation_action_key": "act_xss",
                    "jira_project": "SEC",
                    "jira_key": "javascript:alert(1)",
                    "action": "CREATE",
                    "payload_hash": "sha256:" + "f" * 64,
                    "detail": xss_img,
                },
                {
                    "receipt_id": "rcpt-bad-2",
                    "run_id": run_id,
                    "handoff_sha256": "sha256:" + "e" * 64,
                    "vpp_id": "vpp:act_xss_2",
                    "remediation_action_key": "act_xss",
                    "jira_project": "SEC",
                    "jira_key": "SEC-404",
                    "action": "CREATE",
                    "payload_hash": "sha256:" + "f" * 64,
                    "detail": "Metadata host must not be linked",
                },
            ],
        )

    def _forbid_dns(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Unexpected DNS call during audit-packet XSS/SSRF render")

    with patch.object(socket, "getaddrinfo", side_effect=_forbid_dns):
        with VppDatabase(db_path, read_only=True) as db:
            html_ssrf = render_audit_packet_html(db, run_id, allow_private_jira=False)

    assert "<img " not in html_ssrf.lower()
    assert "<script" not in html_ssrf.lower()
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_ssrf
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_ssrf
    # Zero href attributes pointing to javascript: or 169.254.169.254
    hrefs = re.findall(r'href\s*=\s*["\']([^"\']+)["\']', html_ssrf, re.IGNORECASE)
    assert all(not h.lower().startswith("javascript:") for h in hrefs)
    assert all("169.254.169.254" not in h for h in hrefs)
    assert len(hrefs) == 0

    # Now switch jira_config to a valid public HTTPS Jira base_url and verify SEC-404 IS linked safely
    with VppDatabase(db_path, read_only=False) as db:
        upsert_jira_config(
            db,
            base_url="https://jira.example.com",
            user_email="secops@example.com",
            auth_mode="env",
            default_project="SEC",
        )
    with patch.object(socket, "getaddrinfo", side_effect=_forbid_dns):
        with VppDatabase(db_path, read_only=True) as db:
            html_safe = render_audit_packet_html(db, run_id, allow_private_jira=False)

    safe_hrefs = re.findall(r'href\s*=\s*["\']([^"\']+)["\']', html_safe, re.IGNORECASE)
    assert safe_hrefs == ["https://jira.example.com/browse/SEC-404"]
    assert "javascript:alert(1)" in html_safe  # Rendered safely as escaped plain text, NEVER as href


def test_p1_08_ro_pre_phase2_legacy_db_renders_cleanly_without_writes(tmp_path: Path) -> None:
    """
    P1-08 RO Legacy DB Gate:
    Drop gui_decisions, jira_sync_receipts, jira_config, owner_routing, and vex_statements
    tables, open read_only=True, and verify render_audit_packet_html succeeds cleanly.
    """
    db_path = tmp_path / "legacy_ro.vpp.db"
    run_id = "pkt-legacy-001"
    _seed_packet_db(db_path, run_id=run_id)

    conn = duckdb.connect(str(db_path))
    try:
        for tbl in (
            "gui_decisions",
            "jira_sync_receipts",
            "jira_config",
            "owner_routing",
            "vex_statements",
        ):
            conn.execute(f"DROP TABLE IF EXISTS {tbl}")
    finally:
        conn.close()

    with VppDatabase(db_path, read_only=True) as db:
        existing_tables = {
            row[0]
            for row in db.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'"
            ).fetchall()
        }
        for dropped in ("gui_decisions", "jira_sync_receipts", "jira_config", "owner_routing", "vex_statements"):
            assert dropped not in existing_tables

        html = render_audit_packet_html(db, run_id)

    assert "<!DOCTYPE html>" in html
    assert "pkt-legacy-001" in html
    assert "CVE-2024-5535" in html
    assert "<script" not in html.lower()


# ---------------------------------------------------------------------------
# Round 1 Adversarial Regression Gate Tests (LENS-A-07 / C-06)
# ---------------------------------------------------------------------------

def test_r1_07_audit_packet_verified_remediated_and_deferred_valid_kpis(tmp_path: Path) -> None:
    """
    LENS-A-07 Gate:
    Real two-run DiffEngine.compare() with 1 verified-remediated finding and 1 canonical
    v2 `deferred_valid` finding MUST display Remediated = 1 and Active Waivers = 1.
    """
    from vulnparse_pin.core.diff_engine import DiffEngine

    db_path = tmp_path / "r1_07_pkt.vpp.db"
    _seed_opsim_run(
        db_path,
        run_id="run-base-r1",
        manifest_digest="sha256:" + "1" * 64,
        assets=[("asset-1", "app-01.corp", "10.42.0.10", "")],
        findings=[
            ("f-fixed-1", "asset-1", "CVE-2024-1111", "Fixed Flaw", "P1", 0.9, True),
            ("f-waived-1", "asset-1", "CVE-2024-2222", "Waived Flaw", "P2", 0.2, False),
        ],
        actions=[],
    )
    _seed_opsim_run(
        db_path,
        run_id="run-target-r1",
        manifest_digest="sha256:" + "2" * 64,
        assets=[("asset-1", "app-01.corp", "10.42.0.10", "")],
        findings=[
            ("f-waived-1", "asset-1", "CVE-2024-2222", "Waived Flaw", "P2", 0.2, False),
        ],
        actions=[],
    )
    with VppDatabase(db_path, read_only=False) as db:
        db.execute(
            "UPDATE triage_decisions SET decision_status = 'deferred_valid' "
            "WHERE run_id = 'run-target-r1' AND finding_id = 'f-waived-1'"
        )
        diff_report = DiffEngine(db).compare("run-base-r1", "run-target-r1")
        html = render_audit_packet_html(db, "run-target-r1", diff_report=diff_report)

    assert "<th>Remediated</th><td>1</td>" in html
    assert "<div class='val'>1</div><div class='lbl'>Active Waivers</div>" in html
