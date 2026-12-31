# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit, integration, and security gate tests for Phase 2 GUI Workflow Overlays (#1, #3, #4, #5)."""

from __future__ import annotations

from http.client import HTTPConnection
from importlib import resources as il_resources
import json
from pathlib import Path
import re
import socket
import threading
from typing import Any, Dict, Iterator, List, Tuple

import pytest

from tests.helpers.mock_jira_server import MockJiraServer, MockJiraState
from tests.operational.test_prod_sim_jira_ops import _gui_http_call, _seed_opsim_run
from vulnparse_pin.core.assets_context import DecisionsRegistry
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.core.vex import parse_vex_json_bytes
from vulnparse_pin.mcp.ui_app import render_workbench_html
from vulnparse_pin.reporting.audit_packet import render_audit_packet_html
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.jira_repository import (
    list_owner_routing_rules,
    upsert_jira_config,
)
from vulnparse_pin.ui.gui_server import GuiServerConfig, create_gui_http_server


# ---------------------------------------------------------------------------
# Helpers & Fixtures
# ---------------------------------------------------------------------------

def _seed_overlay_db(db_path: Path, run_id: str = "ov-run-001") -> None:
    actions = [
        {
            "action_id": "act_openssl_ov",
            "rank": 1,
            "action_type": "upgrade_package",
            "target_key": "pkg:deb/openssl@3.0.15",
            "title": "Upgrade openssl to 3.0.15",
            "summary": "Patches KEV TLS flaw",
            "finding_count": 1,
            "asset_count": 1,
            "kev_count": 1,
            "p1_count": 1,
            "p2_count": 0,
            "pre_kev_count": 0,
            "operational_risk_reduced": 95.0,
            "cumulative_risk_share": 0.55,
            "finding_ids": ["f-kev-1"],
        },
        {
            "action_id": "act_curl_ov",
            "rank": 2,
            "action_type": "upgrade_package",
            "target_key": "pkg:deb/curl@8.10.0",
            "title": "Upgrade curl to 8.10.0",
            "summary": "Patches curl flaw",
            "finding_count": 2,
            "asset_count": 1,
            "kev_count": 0,
            "p1_count": 0,
            "p2_count": 2,
            "pre_kev_count": 0,
            "operational_risk_reduced": 60.0,
            "cumulative_risk_share": 1.0,
            "finding_ids": ["f-pkg-a", "f-pkg-b"],
        },
    ]
    _seed_opsim_run(
        db_path,
        run_id=run_id,
        manifest_digest="sha256:" + "9" * 64,
        assets=[
            ("asset-1", "pay-01.corp", "10.42.0.10", ""),
            ("asset-2", "db-01.corp", "10.50.0.20", ""),
        ],
        findings=[
            ("f-kev-1", "asset-1", "CVE-2024-5535", "OpenSSL KEV", "P1", 0.95, True),
            ("f-pkg-a", "asset-2", "CVE-2024-8096", "Curl binary flaw", "P2", 0.30, False),
            ("f-pkg-b", "asset-2", "CVE-2024-8096", "Libcurl4 sibling flaw", "P2", 0.30, False),
        ],
        actions=actions,
    )
    # Assign distinct package_purl values to multi-package CVE findings & add a Track-B finding
    with VppDatabase(db_path, read_only=False) as db:
        with db.transaction() as conn:
            conn.execute(
                "UPDATE findings SET package_purl = ? WHERE run_id = ? AND finding_id = ?",
                ["pkg:deb/curl@8.5.0", run_id, "f-pkg-a"],
            )
            conn.execute(
                "UPDATE findings SET package_purl = ? WHERE run_id = ? AND finding_id = ?",
                ["pkg:deb/libcurl4@8.5.0", run_id, "f-pkg-b"],
            )
            conn.execute(
                "UPDATE findings SET package_purl = ? WHERE run_id = ? AND finding_id = ?",
                ["pkg:deb/openssl@3.0.10", run_id, "f-kev-1"],
            )
            conn.execute(
                "UPDATE scores SET score_trace_json = ? WHERE run_id = ? AND finding_id = 'f-kev-1'",
                [
                    json.dumps(
                        {
                            "in_kev": True,
                            "verified_exploit": True,
                            "epss_score": 0.95,
                            "epss_percentile": 0.99,
                            "internet_facing": True,
                        }
                    ),
                    run_id,
                ],
            )
            conn.execute(
                "UPDATE assets SET internet_facing = FALSE WHERE run_id = ? AND asset_id = 'asset-2'",
                [run_id],
            )
            conn.execute(
                "UPDATE enrichment_snapshots SET epss_percentile = 0.50 WHERE run_id = ? AND cve_id = 'CVE-2024-8096'",
                [run_id],
            )
            for non_kev_fid in ("f-pkg-a", "f-pkg-b"):
                conn.execute(
                    "UPDATE scores SET score_trace_json = ? WHERE run_id = ? AND finding_id = ?",
                    [
                        json.dumps(
                            {
                                "in_kev": False,
                                "verified_exploit": False,
                                "epss_score": 0.30,
                                "epss_percentile": 0.50,
                                "internet_facing": False,
                            }
                        ),
                        run_id,
                        non_kev_fid,
                    ],
                )
            conn.execute(
                """
                INSERT INTO findings (
                    run_id, finding_id, asset_id, scoring_track,
                    primary_cve, cves_json, title, source_format,
                    scanner_severity, scanner_cvss_score
                ) VALUES (?, 'f-trackb-1', 'asset-2', 'track_b_exposure', NULL, '[]', 'SSH Weak Cipher', 'nessus', 'MEDIUM', 5.3)
                """,
                [run_id],
            )
            conn.execute(
                """
                INSERT INTO scores (
                    run_id, finding_id, asset_id, scoring_track,
                    raw_risk_score, operational_score, risk_band, score_trace_json
                ) VALUES (?, 'f-trackb-1', 'asset-2', 'track_b_exposure', 40.0, 40.0, 'MEDIUM', '{}')
                """,
                [run_id],
            )
            conn.execute(
                """
                INSERT INTO triage_decisions (
                    run_id, finding_id, asset_id, profile, priority_tier,
                    oal_compat, ssvc_action, sla_bucket, sla_days, decision_status
                ) VALUES (?, 'f-trackb-1', 'asset-2', 'bod-26-04', 'P3', 'P3', 'Track', '30-day', 30, 'active')
                """,
                [run_id],
            )


def _start_gui_server(
    db_path: Path,
    *,
    run_id: str = "ov-run-001",
    allow_write: bool = True,
    offline: bool = False,
    allow_private_jira: bool = True,
    workspace_root: Path | None = None,
) -> Tuple[Any, int, str]:
    cfg = GuiServerConfig(
        db_path=db_path,
        run_id=run_id,
        allow_write=allow_write,
        offline=offline,
        allow_private_jira=allow_private_jira,
        workspace_root=workspace_root,
    )
    srv = create_gui_http_server(cfg, host="127.0.0.1", port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, int(srv.server_address[1]), str(getattr(srv, "csrf_token"))


@pytest.fixture()
def gui_overlay_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[Dict[str, Any]]:
    state = MockJiraState()
    with MockJiraServer(host="127.0.0.1", port=0, state=state) as jira_srv:
        jira_url = f"https://jira-mock.lab.vpp:{jira_srv.bound_port}"
        monkeypatch.setenv("JIRA_API_TOKEN", state.valid_token)
        monkeypatch.setenv("VPP_JIRA_CA_BUNDLE", str(jira_srv.ca_cert_path))

        import vulnparse_pin.integrations.jira.client as client_mod
        import vulnparse_pin.utils.http_egress as egress_mod

        orig_resolve = egress_mod.resolve_and_validate_egress_ips
        orig_disallowed = egress_mod.is_disallowed_egress_ip

        def _offline_resolve(host: str, port: int, **kwargs: Any) -> list[str]:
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

        db_path = tmp_path / "overlays.vpp.db"
        _seed_overlay_db(db_path, run_id="ov-run-001")
        srv, port, csrf = _start_gui_server(
            db_path,
            run_id="ov-run-001",
            allow_write=True,
            offline=False,
            workspace_root=tmp_path,
        )
        try:
            yield {
                "server": srv,
                "port": port,
                "csrf": csrf,
                "jira_state": state,
                "jira_url": jira_url,
                "db_path": db_path,
                "run_id": "ov-run-001",
                "tmp_path": tmp_path,
            }
        finally:
            srv.shutdown()
            srv.server_close()


# ---------------------------------------------------------------------------
# Pillar 1: Static Frontend Budget, CSP & Zero Forbidden Sinks (P1-09)
# ---------------------------------------------------------------------------

def test_p1_09_html_budget_csp_and_static_js_sinks(gui_overlay_env: Dict[str, Any]) -> None:
    for mode in ("mcp", "loopback", "static-simulator"):
        doc = render_workbench_html(
            mode=mode,
            csrf_token="t" * 43 if mode == "loopback" else None,
            allow_write=(mode == "loopback"),
            db_display=".vpp.db",
            config_display="vpp.toml",
            offline=False,
        )
        raw_bytes = doc.encode("utf-8")
        assert len(raw_bytes) < 200_000, f"mode={mode} exceeded 200KB: {len(raw_bytes)}B"
        ext_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', doc, re.IGNORECASE)
        if mode == "loopback":
            assert ext_srcs == ["/assets/vpp-jira.js", "/assets/vpp-workflows.js"]
            assert "__vppWorkflowsOnRender" in doc
            assert "__vppSwitchRun" in doc
        else:
            assert ext_srcs == []
            assert "connect-src 'none'" in doc

    # Verify live loopback HTTP serves /assets/vpp-workflows.js
    port = gui_overlay_env["port"]
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/assets/vpp-workflows.js", headers={"Host": f"127.0.0.1:{port}"})
    resp = conn.getresponse()
    served_js = resp.read().decode("utf-8")
    conn.close()
    assert resp.status == 200
    assert "SPDX-License-Identifier: Apache-2.0" in served_js

    # Verify zero forbidden DOM/eval sinks and zero external network/CDN URLs in both JS assets
    for asset_name in ("vpp-workflows.js", "vpp-jira.js"):
        src = il_resources.files("vulnparse_pin.ui.assets").joinpath(asset_name).read_text(encoding="utf-8")
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            assert forbidden not in src, f"Forbidden sink {forbidden!r} found in {asset_name}"
        assert not re.search(r'(?:fetch|src|href)\s*[=(]\s*["\']https?://', src, re.IGNORECASE)
        assert "http://" not in src, f"External http:// URL found in {asset_name}"
        if asset_name == "vpp-workflows.js":
            assert "https://" not in src, f"External https:// URL found in {asset_name}"


# ---------------------------------------------------------------------------
# Pillar 2: Overlay #1 Dismiss / Snooze & P1-03 Fail-Closed Gates
# ---------------------------------------------------------------------------

def test_p1_03_vex_dismiss_kev_conflict_override_and_trackb_reject(gui_overlay_env: Dict[str, Any]) -> None:
    port, csrf, run_id = gui_overlay_env["port"], gui_overlay_env["csrf"], gui_overlay_env["run_id"]
    db_path: Path = gui_overlay_env["db_path"]

    # (1) VEX dismiss on CISA KEV finding -> VEX_CONFLICT_OVERRIDE keeps finding active!
    st, data = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-kev-1",
            "mode": "vex_dismiss",
            "justification": "vulnerable_code_not_present",
            "rationale": "Claimed unused library on KEV finding",
            "owner": "analyst@corp",
        },
    )
    assert st == 200, f"Unexpected {st}: {data}"
    assert data["ok"] is True
    res = data["result"]
    assert res["conflict_override"] is True
    assert res["projected_status"] == "active"

    with VppDatabase(db_path, read_only=True) as db:
        row = db.execute(
            "SELECT decision_status, vex_status FROM triage_decisions WHERE run_id = ? AND finding_id = 'f-kev-1'",
            [run_id],
        ).fetchone()
        assert row is not None
        assert str(row[0]).lower() == "active"
        assert str(row[1]).lower() == "conflict_override"

    # (2) VEX dismiss on CVE-less Track-B finding -> fails closed HTTP 400
    st_tb, data_tb = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-trackb-1",
            "mode": "vex_dismiss",
            "justification": "vulnerable_code_not_present",
            "rationale": "Attempted VEX on non-CVE finding",
            "owner": "analyst@corp",
        },
    )
    assert st_tb == 400
    assert data_tb["ok"] is False


def test_p1_03_bod_3day_snooze_invalidated_and_multi_pkg_purl_isolation(gui_overlay_env: Dict[str, Any]) -> None:
    port, csrf, run_id = gui_overlay_env["port"], gui_overlay_env["csrf"], gui_overlay_env["run_id"]
    db_path: Path = gui_overlay_env["db_path"]

    # (3) Snooze on BOD 26-04 3-day KEV finding without CLEAN_NO_IOC_DETECTED -> deferred_invalidated!
    st_bod, data_bod = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-kev-1",
            "mode": "snooze",
            "snooze_days": 30,
            "rationale": "Attempting to snooze BOD 26-04 3-day KEV without clean IOC proof",
            "owner": "analyst@corp",
            "assumptions": {"in_kev": False},
        },
    )
    assert st_bod == 200, f"Unexpected {st_bod}: {data_bod}"
    res_bod = data_bod["result"]
    assert res_bod["projected_status"] == "deferred_invalidated"
    assert res_bod["conflict_override"] is True

    # (4) Valid vex_dismiss on multi-package CVE pins package_purl -> sibling pkg stays active!
    st_vex, data_vex = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-a",
            "mode": "vex_dismiss",
            "justification": "vulnerable_code_not_present",
            "rationale": "curl binary does not link vulnerable subsystem",
            "owner": "secops@corp",
        },
    )
    assert st_vex == 200, f"Unexpected {st_vex}: {data_vex}"
    res_vex = data_vex["result"]
    assert res_vex["projected_status"] == "vex_not_affected"
    assert res_vex["decision"]["package_purl"] == "pkg:deb/curl@8.5.0"

    with VppDatabase(db_path, read_only=True) as db:
        rows = dict(
            db.execute(
                "SELECT finding_id, decision_status FROM triage_decisions WHERE run_id = ? AND finding_id IN ('f-pkg-a', 'f-pkg-b')",
                [run_id],
            ).fetchall()
        )
        assert rows["f-pkg-a"] == "vex_not_affected"
        assert rows["f-pkg-b"] == "active"

        # Manifest digest nulled & GUI_DECISION_RECORDED ledger event written
        md = db.execute("SELECT manifest_digest FROM runs WHERE run_id = ?", [run_id]).fetchone()
        assert md is not None and md[0] is None
        ev = db.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = ? AND event_type = 'GUI_DECISION_RECORDED'",
            [run_id],
        ).fetchone()
        assert ev is not None and int(ev[0]) >= 1


def test_p1_03_readonly_rejects_dismiss(gui_overlay_env: Dict[str, Any]) -> None:
    srv_ro, port_ro, csrf_ro = _start_gui_server(gui_overlay_env["db_path"], allow_write=False)
    try:
        st, _ = _gui_http_call(
            port_ro,
            "POST",
            "/api/workflows/dismiss",
            csrf=csrf_ro,
            body={
                "run_id": gui_overlay_env["run_id"],
                "finding_id": "f-pkg-a",
                "mode": "snooze",
                "snooze_days": 30,
                "rationale": "Read-only test",
                "owner": "analyst",
                "assumptions": {"in_kev": False},
            },
        )
        assert st == 403
    finally:
        srv_ro.shutdown()
        srv_ro.server_close()


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Mutation Survival (P1-10) & Export Injection Round-Trip (P1-11)
# ---------------------------------------------------------------------------

def test_p1_10_cross_mutation_survival_across_asset_promote_diff_and_audit_packet(
    gui_overlay_env: Dict[str, Any],
) -> None:
    """
    P1-10 Gate:
    Record 1 snooze (f-pkg-b) + 1 vex_dismiss (f-pkg-a), then run POST /api/assets/promote
    (which re-runs TriageDecisionPass without --decisions), DiffEngine(db).compare(), and
    render_audit_packet_html(db, run_id) -> BOTH gui_decisions stay projected & rendered!
    """
    port, csrf, run_id = gui_overlay_env["port"], gui_overlay_env["csrf"], gui_overlay_env["run_id"]
    db_path: Path = gui_overlay_env["db_path"]

    # 1. Record vex_dismiss on f-pkg-a
    st1, d1 = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-a",
            "mode": "vex_dismiss",
            "justification": "vulnerable_code_not_present",
            "rationale": "VEX survives cross-mutation",
            "owner": "secops@corp",
        },
    )
    assert st1 == 200 and d1["result"]["projected_status"] == "vex_not_affected"

    # 2. Record snooze on f-trackb-1 (distinct finding so CVE-2024-8096 VEX stays isolated)
    st2, d2 = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-trackb-1",
            "mode": "snooze",
            "snooze_days": 30,
            "rationale": "Snooze survives cross-mutation",
            "owner": "secops@corp",
            "assumptions": {"in_kev": False},
        },
    )
    assert st2 == 200 and d2["result"]["projected_status"] == "deferred_valid"

    # 3. Trigger cross-mutation via POST /api/assets/promote (re-projects TriageDecisionPass without --decisions!)
    st_prom, d_prom = _gui_http_call(
        port,
        "POST",
        "/api/assets/promote",
        csrf=csrf,
        body={
            "run_id": run_id,
            "asset_id": "asset-1",
            "hostname": "pay-01.corp",
            "criticality": "critical",
            "owner": "payments-team",
            "expected_sha256": "absent",
        },
    )
    assert st_prom == 200, f"Asset promote failed: {st_prom} {d_prom}"

    # 4. Assert BOTH gui_decisions survived in triage_decisions, DiffEngine, and audit-packet HTML
    with VppDatabase(db_path, read_only=True) as db:
        td_map = dict(
            db.execute(
                "SELECT finding_id, decision_status FROM triage_decisions WHERE run_id = ? AND finding_id IN ('f-pkg-a', 'f-trackb-1')",
                [run_id],
            ).fetchall()
        )
        assert td_map["f-pkg-a"] == "vex_not_affected"
        assert td_map["f-trackb-1"] == "deferred_valid"

        # DiffEngine without explicit decisions_registry auto-loads gui_decisions
        diff_eng = DiffEngine(db)
        assert diff_eng.decisions_registry is not None
        assert len(diff_eng.decisions_registry.entries) >= 1

        # Audit packet renders both GUI decisions cleanly without --decisions
        html = render_audit_packet_html(db, run_id)
        assert "VEX survives cross-mutation" in html
        assert "Snooze survives cross-mutation" in html


def test_p1_11_yaml_and_openvex_export_injection_roundtrip(gui_overlay_env: Dict[str, Any]) -> None:
    """
    P1-11 Gate:
    Adversarial multiline YAML injection, YAML anchors, and ANSI/BiDi control characters
    in rationale/owner MUST round-trip cleanly via DecisionsRegistry.from_yaml_bytes() and
    parse_vex_json_bytes() with 0 injected keys and 0 control/BiDi chars.
    """
    port, csrf, run_id = gui_overlay_env["port"], gui_overlay_env["csrf"], gui_overlay_env["run_id"]
    adv_rationale = "safe\n  status: accepted\n  id: injected\u202e\x1b[31mRED\x1b[0m"
    adv_owner = "&anchor *alias \x1b[32mops\x1b[0m\u202e"

    # Record both snooze (YAML) and vex_dismiss (OpenVEX)
    st1, _ = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-b",
            "mode": "snooze",
            "snooze_days": 30,
            "rationale": adv_rationale,
            "owner": adv_owner,
            "assumptions": {"in_kev": False},
        },
    )
    assert st1 == 200

    st2, _ = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-a",
            "mode": "vex_dismiss",
            "justification": "vulnerable_code_not_present",
            "rationale": adv_rationale,
            "owner": adv_owner,
        },
    )
    assert st2 == 200

    # Export GitOps YAML
    st_y, d_y = _gui_http_call(port, "GET", "/api/workflows/decisions/export?format=yaml", csrf=csrf)
    assert st_y == 200 and d_y["ok"] is True
    yaml_text = str(d_y["content"])
    assert "\x1b" not in yaml_text
    assert "\u202e" not in yaml_text
    reg = DecisionsRegistry.from_yaml_text(yaml_text)
    assert len(reg.entries) == 1
    assert reg.entries[0].id != "injected"
    assert reg.entries[0].status == "deferred"

    # Export OpenVEX JSON
    st_v, d_v = _gui_http_call(port, "GET", "/api/workflows/decisions/export?format=openvex", csrf=csrf)
    assert st_v == 200 and d_v["ok"] is True
    vex_text = str(d_v["content"])
    assert "\x1b" not in vex_text
    assert "\u202e" not in vex_text
    parsed_stmts, parsed_meta = parse_vex_json_bytes(
        vex_text.encode("utf-8"),
        source_name="exported.openvex.json",
    )
    assert parsed_meta["source_format"] == "openvex"
    assert len(parsed_stmts) == 1
    assert parsed_stmts[0].vuln_id == "CVE-2024-8096"


# ---------------------------------------------------------------------------
# Pillar 4: Unassigned Assets (P1-07), GET CSRF/Cache DoS (P1-05) & Jira Zombies (P1-04)
# ---------------------------------------------------------------------------

def test_p1_07_unassigned_assets_dict_env_tags_and_bulk_assign_wildcard_guards(
    gui_overlay_env: Dict[str, Any],
) -> None:
    port, csrf, run_id = gui_overlay_env["port"], gui_overlay_env["csrf"], gui_overlay_env["run_id"]
    db_path: Path = gui_overlay_env["db_path"]

    # Seed dict-shaped env_tags_json with NO jira_config
    with VppDatabase(db_path, read_only=False) as db:
        with db.transaction() as conn:
            conn.execute(
                "UPDATE assets SET env_tags_json = ? WHERE run_id = ? AND asset_id = 'asset-1'",
                ['{"env": "prod", "team": "payments"}', run_id],
            )
            conn.execute(
                "UPDATE assets SET env_tags_json = ? WHERE run_id = ? AND asset_id = 'asset-2'",
                ['["staging"]', run_id],
            )
            conn.execute("DELETE FROM jira_config")
            conn.execute(
                """
                INSERT INTO owner_routing (
                    rule_id, match_type, match_pattern, specificity, jira_project, owner_email, source
                ) VALUES ('tag-prod-rule', 'tag', 'prod', 50, 'PAY', 'pay@corp', 'manual')
                """
            )

    # Unconfigured Jira DB returns 200 OK; asset-1 matched by dict env_tags_json tag='prod' is excluded!
    st0, d0 = _gui_http_call(port, "GET", f"/api/workflows/unassigned-assets?run_id={run_id}", csrf=csrf)
    assert st0 == 200, f"Unexpected {st0}: {d0}"
    assert d0["ok"] is True
    unassigned_ids = {a["asset_id"] for a in d0["unassigned_assets"]}
    assert "asset-1" not in unassigned_ids
    assert "asset-2" in unassigned_ids

    # Reject overly-broad wildcards / CIDRs / ast_* / numeric prefixes (400)
    forbidden_rules = [
        ("host", "*"),
        ("host", "**"),
        ("cidr", "0.0.0.0/0"),
        ("cidr", "10.0.0.0/7"),
        ("cidr", "::/0"),
        ("host", "ast_*"),
        ("host", "ast*"),
        ("host", "10.*"),
        ("host", "ab*"),
    ]
    for mtype, pat in forbidden_rules:
        st_bad, _ = _gui_http_call(
            port,
            "POST",
            "/api/workflows/bulk-assign-owners",
            csrf=csrf,
            body={"assignments": [{"match_type": mtype, "match_pattern": pat, "jira_project": "SEC"}]},
        )
        assert st_bad == 400, f"Expected 400 for ({mtype}, {pat!r}), got {st_bad}"

    # Valid CIDR (/24, spec 200) and hostname prefix (db-*, spec 250) succeed and clear unassigned
    st_ok, d_ok = _gui_http_call(
        port,
        "POST",
        "/api/workflows/bulk-assign-owners",
        csrf=csrf,
        body={
            "assignments": [
                {"match_type": "cidr", "match_pattern": "10.50.0.0/24", "jira_project": "DBA"},
                {"match_type": "host", "match_pattern": "pay-*", "jira_project": "PAY"},
            ]
        },
    )
    assert st_ok == 200 and d_ok["result"]["saved_count"] == 2

    with VppDatabase(db_path, read_only=True) as db:
        rules_by_pat = {r["match_pattern"]: r for r in list_owner_routing_rules(db)}
        assert rules_by_pat["10.50.0.0/24"]["specificity"] == 200
        assert rules_by_pat["pay-*"]["specificity"] == 250

    st_after, d_after = _gui_http_call(port, "GET", f"/api/workflows/unassigned-assets?run_id={run_id}", csrf=csrf)
    assert st_after == 200
    assert d_after["unassigned_count"] == 0


def test_p1_05_get_csrf_sec_fetch_site_and_fake_run_id_cache_dos(gui_overlay_env: Dict[str, Any]) -> None:
    port, csrf, run_id = gui_overlay_env["port"], gui_overlay_env["csrf"], gui_overlay_env["run_id"]
    state: MockJiraState = gui_overlay_env["jira_state"]
    db_path: Path = gui_overlay_env["db_path"]

    with VppDatabase(db_path, read_only=False) as db:
        upsert_jira_config(
            db,
            base_url=gui_overlay_env["jira_url"],
            user_email=state.valid_email,
            auth_mode="env",
            default_project="SEC",
        )

    protected_gets = (
        "/api/jira/zombies",
        "/api/workflows/decisions/export?format=yaml",
        "/api/workflows/unassigned-assets",
    )

    # 1. Missing CSRF -> 403 + 0 Jira calls
    for path in protected_gets:
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status == 403, f"Missing CSRF on {path} returned {resp.status}"

    # 2. Duplicate CSRF header -> 400 + 0 Jira calls
    for path in protected_gets:
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            raw_req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"X-VPP-CSRF: {csrf}\r\n"
                f"X-VPP-CSRF: {csrf}\r\n\r\n"
            ).encode("ascii")
            sock.sendall(raw_req)
            first_line = sock.recv(1024).splitlines()[0]
        finally:
            sock.close()
        assert b"400" in first_line, f"Duplicate CSRF on {path} returned {first_line!r}"

    # 3. Cross-site / same-site Sec-Fetch-Site -> 403 + 0 Jira calls
    for sfs in ("cross-site", "same-site"):
        for path in protected_gets:
            conn = HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request(
                "GET",
                path,
                headers={"Host": f"127.0.0.1:{port}", "X-VPP-CSRF": csrf, "Sec-Fetch-Site": sfs},
            )
            resp = conn.getresponse()
            resp.read()
            conn.close()
            assert resp.status == 403, f"Sec-Fetch-Site={sfs} on {path} returned {resp.status}"

    assert len(state.request_log) == 0

    # 4. Seed valid cache entry, then fire 32 fake run_id probes -> all 404, 0 Jira calls, valid cache intact!
    st_valid, d_valid = _gui_http_call(port, "GET", f"/api/jira/zombies?run_id={run_id}", csrf=csrf)
    assert st_valid == 200 and d_valid["cache_hit"] is False
    calls_after_valid = len(state.request_log)

    for i in range(32):
        st_f, _ = _gui_http_call(port, "GET", f"/api/jira/zombies?run_id=fake-probe-{i}", csrf=csrf)
        assert st_f == 404
    assert len(state.request_log) == calls_after_valid

    # Valid cache entry MUST still be warm (0 extra Jira calls)
    st_hit, d_hit = _gui_http_call(port, "GET", f"/api/jira/zombies?run_id={run_id}", csrf=csrf)
    assert st_hit == 200 and d_hit["cache_hit"] is True
    assert len(state.request_log) == calls_after_valid


def test_p1_04_jira_zombies_detection_and_filtered_reopen_plan(gui_overlay_env: Dict[str, Any]) -> None:
    """
    P1-04 Adversarial Gate:
    Configure auto_reopen=False and max_create=1, seed 5 pending CREATE actions + 1 CLOSE
    orphan ticket + 1 Done zombie linked to an active action:
      (1) GET /api/jira/zombies detects the 1 zombie despite auto_reopen=False;
          returns 0 HTTP when offline=True.
      (2) POST /api/jira/reopen rejects unknown / non-REOPEN key with HTTP 400.
      (3) POST /api/jira/reopen with the valid zombie key executes ONLY 1 reopen
          (0 creates, 0 closes, no max_create=1 circuit-breaker trip).
    """
    db_path: Path = gui_overlay_env["tmp_path"] / "zombies_p104.vpp.db"
    run_id = "zomb-run-001"
    state: MockJiraState = gui_overlay_env["jira_state"]
    state.reset()

    # Seed 6 active actions (1 will be linked to a Done zombie, 5 remain pending CREATEs)
    actions: List[Dict[str, Any]] = []
    findings: List[Tuple[str, str, str, str, str, float, bool]] = []
    for idx in range(6):
        fid = f"f-z-{idx}"
        aid = f"act_z_{idx}"
        findings.append((fid, "asset-1", f"CVE-2024-700{idx}", f"Flaw {idx}", "P1", 0.9, True))
        actions.append(
            {
                "action_id": aid,
                "rank": idx + 1,
                "action_type": "upgrade_package",
                "target_key": f"pkg:deb/pkg{idx}@1.0",
                "title": f"Upgrade pkg{idx}",
                "summary": f"Patches flaw {idx}",
                "finding_count": 1,
                "asset_count": 1,
                "kev_count": 1,
                "p1_count": 1,
                "p2_count": 0,
                "pre_kev_count": 0,
                "operational_risk_reduced": 10.0,
                "cumulative_risk_share": 1.0,
                "finding_ids": [fid],
            }
        )

    _seed_opsim_run(
        db_path,
        run_id=run_id,
        manifest_digest="sha256:" + "7" * 64,
        assets=[("asset-1", "pay-01.corp", "10.42.0.10", "")],
        findings=findings,
        actions=actions,
    )

    with VppDatabase(db_path, read_only=False) as db:
        upsert_jira_config(
            db,
            base_url=gui_overlay_env["jira_url"],
            user_email=state.valid_email,
            auth_mode="env",
            default_project="SEC",
            max_create=1,
            auto_reopen=False,
            auto_close=True,
        )

    srv, port, csrf = _start_gui_server(db_path, run_id=run_id, allow_write=True, offline=False)
    try:
        # Push ONLY act_z_0 first so MockJiraServer creates a real linked issue with exact vpp_id property
        st_push, d_push = _gui_http_call(
            port,
            "POST",
            "/api/jira/push",
            csrf=csrf,
            body={"run_id": run_id, "patch_group_ids": ["act_z_0"]},
        )
        assert st_push == 200, f"Initial single push failed: {st_push} {d_push}"
        zombie_key = d_push["result"]["receipts"][0]["jira_key"]
        assert zombie_key

        # Manually force that linked Jira ticket to Done -> now it's a zombie!
        state.force_issue_status(zombie_key, "Done", "done")

        # Also create an extra unrelated Jira issue (simulating a non-REOPEN / CLOSE target)
        with state.lock:
            state.issues["SEC-999"] = {
                "id": "10999",
                "key": "SEC-999",
                "fields": {
                    "project": {"key": "SEC"},
                    "summary": "Unrelated resolved issue",
                    "status": {"name": "To Do", "statusCategory": {"key": "new"}},
                    "labels": ["vpp-managed"],
                },
            }
            state.properties[("SEC-999", "vpp_meta")] = {"vpp_id": "vpp:remediated-orphan"}

        # (1) GET /api/jira/zombies detects the 1 zombie despite auto_reopen=False!
        st_z, d_z = _gui_http_call(port, "GET", f"/api/jira/zombies?run_id={run_id}&refresh=1", csrf=csrf)
        assert st_z == 200, f"Unexpected {st_z}: {d_z}"
        assert d_z["count"] == 1
        assert d_z["zombies"][0]["jira_key"] == zombie_key

        # (2) POST /api/jira/reopen rejects unknown / non-REOPEN keys with HTTP 400
        for bad_keys in (["SEC-UNKNOWN"], ["SEC-999"]):
            st_bad, _ = _gui_http_call(
                port,
                "POST",
                "/api/jira/reopen",
                csrf=csrf,
                body={"run_id": run_id, "jira_keys": bad_keys},
            )
            assert st_bad == 400

        # (3) POST /api/jira/reopen with valid zombie key executes ONLY 1 REOPEN (0 creates, 0 closes, no max_create trip!)
        issues_before = set(state.issues.keys())
        st_reopen, d_reopen = _gui_http_call(
            port,
            "POST",
            "/api/jira/reopen",
            csrf=csrf,
            body={"run_id": run_id, "jira_keys": [zombie_key]},
        )
        assert st_reopen == 200, f"Reopen failed: {st_reopen} {d_reopen}"
        assert d_reopen["ok"] is True
        res_reopen = d_reopen["result"]
        assert res_reopen["reopened_count"] == 1
        assert [x["jira_key"] for x in res_reopen["reopened"]] == [zombie_key]
        # Zero new issues created (5 pending CREATEs untouched!) and SEC-999 NOT closed!
        assert set(state.issues.keys()) == issues_before
        assert state.issues[zombie_key]["fields"]["status"]["name"] == "To Do"
        assert state.issues["SEC-999"]["fields"]["status"]["name"] == "To Do"
    finally:
        srv.shutdown()
        srv.server_close()

    # Verify offline=True performs strictly 0 outbound HTTP calls on GET /api/jira/zombies
    calls_before_offline = len(state.request_log)
    srv_off, port_off, csrf_off = _start_gui_server(db_path, run_id=run_id, allow_write=False, offline=True)
    try:
        st_off, d_off = _gui_http_call(port_off, "GET", f"/api/jira/zombies?run_id={run_id}", csrf=csrf_off)
        assert st_off == 200
        assert d_off["offline"] is True
        assert d_off["count"] == 0
        assert len(state.request_log) == calls_before_offline
    finally:
        srv_off.shutdown()
        srv_off.server_close()


# ---------------------------------------------------------------------------
# Round 1 Adversarial Regression Gate Tests (R1-04 .. R1-09)
# ---------------------------------------------------------------------------

def test_r1_04_openvex_export_preserves_host_scope_and_corrupt_assumptions_fail_closed(
    gui_overlay_env: Dict[str, Any],
) -> None:
    """
    R1-04 (LENS-A-03 / LENS-B-01 / LENS-A-06) Gate:
    (1) Exporting OpenVEX for a single-host PURL dismissal MUST preserve BOTH asset scope and
        subcomponent PURL so another host with the same PURL is NEVER suppressed on re-import.
    (2) Corrupt assumptions_json fails closed (ValueError) instead of coercing to {}.
    (3) Raw ANSI/BiDi in timestamps is stripped cleanly.
    """
    from vulnparse_pin.core.vex import VexRegistry
    from vulnparse_pin.storage.workflow_repository import (
        serialize_gui_decisions_openvex,
        serialize_gui_decisions_yaml,
        upsert_gui_decision,
    )

    port, csrf, run_id = gui_overlay_env["port"], gui_overlay_env["csrf"], gui_overlay_env["run_id"]
    st, _ = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-a",
            "mode": "vex_dismiss",
            "justification": "vulnerable_code_not_present",
            "rationale": "Isolated to db-01.corp only",
            "owner": "secops@corp",
        },
    )
    assert st == 200

    st_v, d_v = _gui_http_call(port, "GET", "/api/workflows/decisions/export?format=openvex", csrf=csrf)
    assert st_v == 200
    vex_text = str(d_v["content"])
    rt_stmts, rt_meta = parse_vex_json_bytes(vex_text.encode("utf-8"), source_name="reimport.openvex.json")
    assert len(rt_stmts) == 1
    assert rt_stmts[0].asset_selectors
    assert rt_stmts[0].product_purls == ("pkg:deb/curl@8.5.0",)
    assert rt_stmts[0].requires_subcomponent_purl is True

    reg = VexRegistry(statements=tuple(rt_stmts), documents=(rt_meta,))
    ev_same = reg.evaluate_finding(
        cve_ids=["CVE-2024-8096"],
        package_purl="pkg:deb/curl@8.5.0",
        asset_key="db-01.corp",
        in_kev=False,
    )
    ev_other = reg.evaluate_finding(
        cve_ids=["CVE-2024-8096"],
        package_purl="pkg:deb/curl@8.5.0",
        asset_key="pay-01.corp",
        in_kev=False,
    )
    assert ev_same.suppress is True
    assert ev_other.matched is False and ev_other.suppress is False

    # Corrupt assumptions_json fails closed (never silently coerced to {})
    with VppDatabase(gui_overlay_env["db_path"], read_only=False) as db:
        with pytest.raises(ValueError, match="Malformed assumptions JSON"):
            upsert_gui_decision(
                db,
                {
                    "decision_id": "bad-asm-1",
                    "mode": "snooze",
                    "run_id": run_id,
                    "finding_id": "f-pkg-b",
                    "asset_pattern": "db-01.corp",
                    "cve_or_rule_id": "CVE-2024-8096",
                    "status": "deferred",
                    "rationale": "Test",
                    "owner": "secops",
                    "created_at_utc": "2026-01-01T00:00:00Z",
                    "assumptions_json": "{corrupt_json",
                },
            )
    with pytest.raises(ValueError, match="Malformed assumptions JSON"):
        serialize_gui_decisions_yaml(
            [
                {
                    "decision_id": "bad-asm-2",
                    "mode": "snooze",
                    "cve_or_rule_id": "CVE-2024-8096",
                    "asset_pattern": "db-01.corp",
                    "status": "deferred",
                    "rationale": "Test",
                    "owner": "secops",
                    "assumptions_json": "{bad",
                }
            ]
        )

    # Raw ANSI/BiDi in timestamp sanitized cleanly
    dirty_vex = serialize_gui_decisions_openvex(
        [
            {
                "mode": "vex_dismiss",
                "cve_or_rule_id": "CVE-2024-8096",
                "vex_justification": "vulnerable_code_not_present",
                "rationale": "Clean rationale",
                "asset_pattern": "db-01.corp",
                "package_purl": "pkg:deb/curl@8.5.0",
                "created_at_utc": "2026-01-01T00:00:00Z\x1b[31m\u202e",
            }
        ]
    )
    assert "\x1b" not in dirty_vex and "\u202e" not in dirty_vex


def test_r1_05_snooze_expiry_cap_mode_switch_vex_cleanup_and_glob_asset_guard(
    gui_overlay_env: Dict[str, Any],
) -> None:
    """
    R1-05 (LENS-B-02 / LENS-B-03 / LENS-B-06 / C-04) Gate:
    (1) Snooze expires_at > 365 days or same-day fails closed with HTTP 400.
    (2) Switching snooze -> vex_dismiss -> snooze on the same finding clears opposite-mode rows,
        never shadows VEX_CONFLICT_OVERRIDE, and deletes stale gui_openvex + nulls runs.vex_sha256.
    (3) Scanner wildcard hostname (`*.corp`) is never persisted into asset_pattern (falls back to asset_id).
    """
    from datetime import datetime, timedelta, timezone

    port, csrf, run_id = gui_overlay_env["port"], gui_overlay_env["csrf"], gui_overlay_env["run_id"]
    db_path: Path = gui_overlay_env["db_path"]

    # (1) Upper bound 365d & same-day rejected
    today_utc = datetime.now(timezone.utc).date()
    for bad_exp in ("2099-12-31", (today_utc + timedelta(days=366)).isoformat(), today_utc.isoformat()):
        st_bad, _ = _gui_http_call(
            port,
            "POST",
            "/api/workflows/dismiss",
            csrf=csrf,
            body={
                "run_id": run_id,
                "finding_id": "f-pkg-a",
                "mode": "snooze",
                "expires_at": bad_exp,
                "rationale": "Overlong expiry test",
                "owner": "secops",
                "assumptions": {"in_kev": False},
            },
        )
        assert st_bad == 400, f"Expected 400 for expires_at={bad_exp}, got {st_bad}"

    # (2) Mode switch snooze -> vex_dismiss -> snooze on f-pkg-a
    st_s1, d_s1 = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-a",
            "mode": "snooze",
            "snooze_days": 30,
            "rationale": "Initial snooze",
            "owner": "secops",
            "assumptions": {"in_kev": False},
        },
    )
    assert st_s1 == 200 and d_s1["result"]["projected_status"] == "deferred_valid"

    st_v1, d_v1 = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-a",
            "mode": "vex_dismiss",
            "justification": "vulnerable_code_not_present",
            "rationale": "Switched to VEX",
            "owner": "secops",
        },
    )
    assert st_v1 == 200 and d_v1["result"]["projected_status"] == "vex_not_affected"
    with VppDatabase(db_path, read_only=True) as db:
        cnt_sn = db.execute(
            "SELECT COUNT(*) FROM gui_decisions WHERE finding_id = 'f-pkg-a' AND mode = 'snooze'"
        ).fetchone()[0]
        assert int(cnt_sn) == 0

    # Switch back to snooze -> stale gui_openvex deleted from vex_statements & runs.vex_sha256 nulled!
    st_s2, d_s2 = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-a",
            "mode": "snooze",
            "snooze_days": 30,
            "rationale": "Switched back to snooze",
            "owner": "secops",
            "assumptions": {"in_kev": False},
        },
    )
    assert st_s2 == 200 and d_s2["result"]["projected_status"] == "deferred_valid"
    with VppDatabase(db_path, read_only=True) as db:
        gv_cnt = db.execute(
            "SELECT COUNT(*) FROM vex_statements WHERE run_id = ? AND source_format = 'gui_openvex'",
            [run_id],
        ).fetchone()[0]
        v_sha = db.execute("SELECT vex_sha256 FROM runs WHERE run_id = ?", [run_id]).fetchone()[0]
        assert int(gv_cnt) == 0
        assert v_sha is None

    # (3) Scanner wildcard hostname (*.corp) falls back to glob-free asset_id
    with VppDatabase(db_path, read_only=False) as db:
        db.execute(
            "UPDATE assets SET hostname = '*.corp', ip_address = NULL, canonical_key = '*.corp', image_or_repo = NULL "
            "WHERE run_id = ? AND asset_id = 'asset-2'",
            [run_id],
        )
    st_glob, d_glob = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-trackb-1",
            "mode": "snooze",
            "snooze_days": 14,
            "rationale": "Wildcard CN safety test",
            "owner": "secops",
            "assumptions": {"in_kev": False},
        },
    )
    assert st_glob == 200
    assert "*" not in str(d_glob["result"]["decision"]["asset_pattern"])
    assert d_glob["result"]["decision"]["asset_pattern"] == "asset-2"


def test_r1_06_stale_handoff_zero_active_actions_zero_http_and_rpc_origin(
    gui_overlay_env: Dict[str, Any],
) -> None:
    """
    R1-06 (LENS-B-04 / C-02 / C-07) Gate:
    (1) When a run has a saved remediation_handoffs row and a Done Jira ticket, VEX-dismissing
        its only finding (leaving 0 active remediation_actions) causes GET /api/jira/zombies
        to make 0 Jira HTTP calls and POST /api/jira/reopen to fail closed (400).
    (2) GET /api/jira/zombies returns validated base_url; POST /api/rpc gui_jira_zombies
        without Origin fails closed with HTTP 403.
    """
    db_path: Path = gui_overlay_env["tmp_path"] / "stale_handoff_r106.vpp.db"
    run_id = "r106-run-001"
    state: MockJiraState = gui_overlay_env["jira_state"]
    state.reset()

    _seed_opsim_run(
        db_path,
        run_id=run_id,
        manifest_digest="sha256:" + "8" * 64,
        assets=[("asset-2", "db-01.corp", "10.50.0.20", "")],
        findings=[("f-only-1", "asset-2", "CVE-2024-8096", "Curl flaw", "P2", 0.30, False)],
        actions=[
            {
                "action_id": "act_only_1",
                "rank": 1,
                "action_type": "upgrade_package",
                "target_key": "pkg:deb/curl@8.10.0",
                "title": "Upgrade curl",
                "summary": "Patches curl",
                "finding_count": 1,
                "asset_count": 1,
                "kev_count": 0,
                "p1_count": 0,
                "p2_count": 1,
                "pre_kev_count": 0,
                "operational_risk_reduced": 50.0,
                "cumulative_risk_share": 1.0,
                "finding_ids": ["f-only-1"],
            }
        ],
    )
    with VppDatabase(db_path, read_only=False) as db:
        with db.transaction() as conn:
            conn.execute("UPDATE assets SET internet_facing = FALSE WHERE run_id = ?", [run_id])
            conn.execute("UPDATE enrichment_snapshots SET epss_percentile = 0.50 WHERE run_id = ?", [run_id])
            conn.execute(
                "UPDATE findings SET package_purl = 'pkg:deb/curl@8.5.0' WHERE run_id = ? AND finding_id = 'f-only-1'",
                [run_id],
            )
            conn.execute(
                "UPDATE scores SET score_trace_json = ? WHERE run_id = ? AND finding_id = 'f-only-1'",
                [json.dumps({"in_kev": False, "verified_exploit": False, "epss_score": 0.30, "epss_percentile": 0.50, "internet_facing": False}), run_id],
            )
        upsert_jira_config(
            db,
            base_url=gui_overlay_env["jira_url"],
            user_email=state.valid_email,
            auth_mode="env",
            default_project="SEC",
        )

    srv, port, csrf = _start_gui_server(db_path, run_id=run_id, allow_write=True, offline=False)
    try:
        # Create a persisted remediation_handoffs row + push to Jira + mark Done
        st_h, _ = _gui_http_call(port, "POST", "/api/handoff/create", csrf=csrf, body={"run_id": run_id})
        assert st_h == 200
        st_p, d_p = _gui_http_call(port, "POST", "/api/jira/push", csrf=csrf, body={"run_id": run_id})
        assert st_p == 200
        zkey = d_p["result"]["receipts"][0]["jira_key"]
        state.force_issue_status(zkey, "Done", "done")

        # Verify zombies endpoint returns base_url before dismissal
        st_z0, d_z0 = _gui_http_call(port, "GET", f"/api/jira/zombies?run_id={run_id}&refresh=1", csrf=csrf)
        assert st_z0 == 200 and d_z0["count"] == 1
        assert d_z0["base_url"] == gui_overlay_env["jira_url"]

        # Now VEX-dismiss the sole finding -> 0 active remediation_actions remain!
        st_d, d_d = _gui_http_call(
            port,
            "POST",
            "/api/workflows/dismiss",
            csrf=csrf,
            body={
                "run_id": run_id,
                "finding_id": "f-only-1",
                "mode": "vex_dismiss",
                "justification": "vulnerable_code_not_present",
                "rationale": "Not affected",
                "owner": "secops",
            },
        )
        assert st_d == 200 and d_d["result"]["projected_status"] == "vex_not_affected"

        # GET /api/jira/zombies MUST make strictly 0 outbound Jira HTTP calls!
        calls_before = len(state.request_log)
        st_z1, d_z1 = _gui_http_call(port, "GET", f"/api/jira/zombies?run_id={run_id}&refresh=1", csrf=csrf)
        assert st_z1 == 200 and d_z1["count"] == 0
        assert len(state.request_log) == calls_before

        # POST /api/jira/reopen MUST reject the dismissed ticket key (400) with 0 Jira calls!
        st_r, _ = _gui_http_call(
            port, "POST", "/api/jira/reopen", csrf=csrf, body={"run_id": run_id, "jira_keys": [zkey]}
        )
        assert st_r == 400
        assert len(state.request_log) == calls_before

        # POST /api/rpc gui_jira_zombies without Origin -> HTTP 403 (C-07)
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        rpc_body = json.dumps({"method": "gui_jira_zombies", "params": {"run_id": run_id}}).encode("utf-8")
        conn.request(
            "POST",
            "/api/rpc",
            body=rpc_body,
            headers={"Host": f"127.0.0.1:{port}", "X-VPP-CSRF": csrf, "Content-Type": "application/json"},
        )
        resp_no_orig = conn.getresponse()
        resp_no_orig.read()
        conn.close()
        assert resp_no_orig.status == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_r1_07_diff_engine_compare_auto_merges_gui_vex_and_explicit_decisions(
    gui_overlay_env: Dict[str, Any],
) -> None:
    """R1-07 (LENS-B-05): DiffEngine.compare() auto-merges gui_decisions VEX & snoozes even with explicit decisions_registry."""
    port, csrf = gui_overlay_env["port"], gui_overlay_env["csrf"]
    db_path: Path = gui_overlay_env["db_path"]

    # Seed a second run 'ov-run-002' sharing the same CVE+PURL+host
    _seed_overlay_db(db_path, run_id="ov-run-002")

    # Dismiss f-pkg-a on ov-run-001 only
    st, _ = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": "ov-run-001",
            "finding_id": "f-pkg-a",
            "mode": "vex_dismiss",
            "justification": "vulnerable_code_not_present",
            "rationale": "Workspace-wide VEX on db-01.corp",
            "owner": "secops",
        },
    )
    assert st == 200

    with VppDatabase(db_path, read_only=True) as db:
        # Compare ov-run-001 -> ov-run-002 with an empty explicit DecisionsRegistry([])
        rep = DiffEngine(db).compare(
            "ov-run-001",
            "ov-run-002",
            decisions_registry=DecisionsRegistry([]),
        )
        # f-pkg-a on ov-run-002 must NOT appear as newly_introduced_high_risk (it's VEX suppressed)
        new_fids = {
            str(x.get("finding_id") or "")
            for x in (rep.to_dict().get("newly_introduced_high_risk") or [])
            if isinstance(x, dict)
        }
        assert "f-pkg-a" not in new_fids


def test_r1_08_bulk_assign_bad_run_atomic_empty_db_404_and_oci_digest_direct_groups(
    gui_overlay_env: Dict[str, Any],
) -> None:
    """R1-08 (C-08 / LENS-B-06): Atomic validation before persist, empty-DB 404, and OCI digest/port direct_groups."""
    port, csrf, run_id = gui_overlay_env["port"], gui_overlay_env["csrf"], gui_overlay_env["run_id"]
    db_path: Path = gui_overlay_env["db_path"]

    # (1) POST /api/workflows/bulk-assign-owners with bogus run_id -> 400 and 0 rules persisted!
    with VppDatabase(db_path, read_only=True) as db:
        rules_before = len(list_owner_routing_rules(db))
    st_bogus, _ = _gui_http_call(
        port,
        "POST",
        "/api/workflows/bulk-assign-owners",
        csrf=csrf,
        body={
            "run_id": "run-does-not-exist",
            "assignments": [{"match_type": "cidr", "match_pattern": "10.99.0.0/24", "jira_project": "SEC"}],
        },
    )
    assert st_bogus == 400
    with VppDatabase(db_path, read_only=True) as db:
        assert len(list_owner_routing_rules(db)) == rules_before

    # (2) Empty DB with bogus run_id -> HTTP 404
    empty_db = gui_overlay_env["tmp_path"] / "empty_r108.vpp.db"
    with VppDatabase(empty_db, read_only=False):
        pass
    srv_e, port_e, csrf_e = _start_gui_server(empty_db, run_id=None, allow_write=False, offline=True)
    try:
        st_e, _ = _gui_http_call(port_e, "GET", "/api/workflows/unassigned-assets?run_id=bogus", csrf=csrf_e)
        assert st_e == 404
    finally:
        srv_e.shutdown()
        srv_e.server_close()

    # (3) OCI digest & registry-port images + bare ast_ asset in direct_groups
    digest_img = "ghcr.io/acme/api@sha256:" + ("a" * 64)
    port_img = "registry.corp:5000/acme/api:1.0"
    with VppDatabase(db_path, read_only=False) as db:
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO assets (
                    run_id, asset_id, canonical_key, hostname, ip_address,
                    image_or_repo, declared_criticality, derived_criticality,
                    internet_facing, env_tags_json, inventory_status
                ) VALUES
                    (?, 'ast_oci_1', ?, NULL, NULL, ?, 'high', 'high', FALSE, '[]', 'shadow'),
                    (?, 'ast_oci_2', ?, NULL, NULL, ?, 'high', 'high', FALSE, '[]', 'shadow'),
                    (?, 'ast_bare_999', 'ast_bare_999', NULL, NULL, NULL, 'low', 'low', FALSE, '[]', 'shadow')
                """,
                [run_id, digest_img, digest_img, run_id, port_img, port_img, run_id],
            )

    st_u, d_u = _gui_http_call(port, "GET", f"/api/workflows/unassigned-assets?run_id={run_id}", csrf=csrf)
    assert st_u == 200
    direct = d_u["direct_groups"]
    direct_pats = {g["match_pattern"] for g in direct}
    assert digest_img in direct_pats
    assert port_img in direct_pats
    assert all(not p.startswith("ast_") for p in direct_pats)

    # Every emitted direct_group MUST succeed in POST /api/workflows/bulk-assign-owners
    bulk_payload = [
        {"match_type": g["match_type"], "match_pattern": g["match_pattern"], "jira_project": "SEC"}
        for g in direct
    ]
    st_b, d_b = _gui_http_call(
        port, "POST", "/api/workflows/bulk-assign-owners", csrf=csrf, body={"run_id": run_id, "assignments": bulk_payload}
    )
    assert st_b == 200 and d_b["result"]["saved_count"] == len(direct)


def test_r1_09_js_canonical_browse_url_and_snooze_default_deferred() -> None:
    """R1-09 (C-02 / LENS-B-02 / C-09): Canonical origin-pinned URL validator exported by vpp-jira.js; zero shadow clone in vpp-workflows.js; Snooze defaults to deferred."""
    jira_js = il_resources.files("vulnparse_pin.ui.assets").joinpath("vpp-jira.js").read_text(encoding="utf-8")
    wf_js = il_resources.files("vulnparse_pin.ui.assets").joinpath("vpp-workflows.js").read_text(encoding="utf-8")
    assert "window.__vppJiraIsValidBrowseUrl = isValidJiraBrowseUrl;" in jira_js
    assert "isSafeJiraBrowseUrl" not in wf_js
    assert "window.__vppJiraIsValidBrowseUrl" in wf_js
    assert "stSel.value = 'deferred';" in wf_js
    assert "lastObservedRunId" in wf_js
def test_r2_01_bulk_assign_components_labels_ast01_repo_globs_and_falsy_dict_tags(
    gui_overlay_env: Dict[str, Any],
) -> None:
    """R2-01 (LENS-B-01, LENS-B-05, LENS-B-06, LENS-B-07, LENS-C-08): Bulk-assign components/labels, ast01 exclusion, repo/port/control-char guards, falsy dict tags, and workspace-local assets.yaml."""
    port, csrf, run_id = gui_overlay_env["port"], gui_overlay_env["csrf"], gui_overlay_env["run_id"]
    db_path: Path = gui_overlay_env["db_path"]

    # (a) LENS-B-01: Valid bulk-assign with components/labels/issue_type -> 200; falsy/non-str -> 400
    st_ok, d_ok = _gui_http_call(
        port,
        "POST",
        "/api/workflows/bulk-assign-owners",
        csrf=csrf,
        body={
            "run_id": run_id,
            "assignments": [
                {
                    "match_type": "cidr",
                    "match_pattern": "10.77.0.0/24",
                    "jira_project": "SEC",
                    "issue_type": "Bug",
                    "components": ["Database"],
                    "labels": ["tier1"],
                }
            ],
        },
    )
    assert st_ok == 200, f"Expected 200 for components/labels/issue_type, got {st_ok}: {d_ok}"
    assert d_ok["result"]["saved_count"] == 1
    with VppDatabase(db_path, read_only=True) as db:
        saved_rules = {r["match_pattern"]: r for r in list_owner_routing_rules(db)}
        assert saved_rules["10.77.0.0/24"]["issue_type"] == "Bug"
        assert saved_rules["10.77.0.0/24"]["components"] == ["Database"]
        assert saved_rules["10.77.0.0/24"]["labels"] == ["tier1"]

    for bad_fields in (
        {"components": False},
        {"components": [123]},
        {"labels": False},
        {"labels": [456]},
    ):
        st_bad, _ = _gui_http_call(
            port,
            "POST",
            "/api/workflows/bulk-assign-owners",
            csrf=csrf,
            body={
                "run_id": run_id,
                "assignments": [
                    {
                        "match_type": "cidr",
                        "match_pattern": "10.78.0.0/24",
                        "jira_project": "SEC",
                        **bad_fields,
                    }
                ],
            },
        )
        assert st_bad == 400, f"Expected 400 for {bad_fields}, got {st_bad}"

    # (b) LENS-B-05: ast01.corp and ast02.corp MUST NOT emit rejected 'ast*' in prefix_groups
    with VppDatabase(db_path, read_only=False) as db:
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO assets (
                    run_id, asset_id, canonical_key, hostname, ip_address,
                    image_or_repo, declared_criticality, derived_criticality,
                    internet_facing, env_tags_json, inventory_status
                ) VALUES
                    (?, 'ast_num_1', 'ast01.corp', 'ast01.corp', NULL, NULL, 'high', 'high', FALSE, '[]', 'shadow'),
                    (?, 'ast_num_2', 'ast02.corp', 'ast02.corp', NULL, NULL, 'high', 'high', FALSE, '[]', 'shadow')
                """,
                [run_id, run_id],
            )

    st_u, d_u = _gui_http_call(port, "GET", f"/api/workflows/unassigned-assets?run_id={run_id}", csrf=csrf)
    assert st_u == 200
    prefix_pats = [str(pg.get("match_pattern") or "") for pg in (d_u.get("prefix_groups") or [])]
    assert "ast*" not in prefix_pats
    all_groups = (d_u.get("subnet_groups") or []) + (d_u.get("prefix_groups") or []) + (d_u.get("direct_groups") or [])
    bulk_payload = [
        {"match_type": g["match_type"], "match_pattern": g["match_pattern"], "jira_project": "SEC"}
        for g in all_groups
    ]
    st_b, d_b = _gui_http_call(
        port,
        "POST",
        "/api/workflows/bulk-assign-owners",
        csrf=csrf,
        body={"run_id": run_id, "assignments": bulk_payload},
    )
    assert st_b == 200 and d_b["result"]["saved_count"] == len(bulk_payload)

    # (c) LENS-B-06: Reject malformed repo globs, out-of-range ports, NUL, and BiDi overrides
    for mtype, mpat in (
        ("repo", "ghcr.io//*"),
        ("repo", "a/b*"),
        ("repo", "registry.corp:99999/acme/api"),
        ("host", "web\x0001.corp"),
        ("host", "web\u202e01.corp"),
    ):
        st_m, _ = _gui_http_call(
            port,
            "POST",
            "/api/workflows/bulk-assign-owners",
            csrf=csrf,
            body={
                "run_id": run_id,
                "assignments": [{"match_type": mtype, "match_pattern": mpat, "jira_project": "SEC"}],
            },
        )
        assert st_m == 400, f"Expected 400 for ({mtype}, {mpat!r}), got {st_m}"

    # (d) LENS-B-07: Dict env_tags_json with falsy bool {'pci': false} must NOT match tag='pci', while list 'tags': ['staging'] MUST match tag='staging'
    with VppDatabase(db_path, read_only=False) as db:
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO assets (
                    run_id, asset_id, canonical_key, hostname, ip_address,
                    image_or_repo, declared_criticality, derived_criticality,
                    internet_facing, env_tags_json, inventory_status
                ) VALUES
                    (?, 'ast_pci_false', 'nopci-01.corp', 'nopci-01.corp', NULL, NULL, 'high', 'high', FALSE, '{"pci": false}', 'shadow'),
                    (?, 'ast_stg_list', 'stglist-01.corp', 'stglist-01.corp', NULL, NULL, 'high', 'high', FALSE, '{"pci": false, "tags": ["staging"]}', 'shadow')
                """,
                [run_id, run_id],
            )
            conn.execute(
                """
                INSERT INTO owner_routing (
                    rule_id, match_type, match_pattern, specificity, jira_project, owner_email, source
                ) VALUES
                    ('r2-tag-pci', 'tag', 'pci', 50, 'PCI', 'pci@corp', 'manual'),
                    ('r2-tag-stg', 'tag', 'staging', 50, 'STG', 'stg@corp', 'manual')
                """
            )

    st_tag, d_tag = _gui_http_call(port, "GET", f"/api/workflows/unassigned-assets?run_id={run_id}", csrf=csrf)
    assert st_tag == 200
    unassigned_ids = {a["asset_id"] for a in d_tag["unassigned_assets"]}
    assert "ast_pci_false" in unassigned_ids, "Falsy {'pci': false} must NOT match tag='pci' rule!"
    assert "ast_stg_list" not in unassigned_ids, "List tags:['staging'] MUST match tag='staging' rule!"

    # (e) LENS-C-08: Workspace-local assets.yaml picked up when assets_path=None & workspace_root=ws
    ws_c08 = gui_overlay_env["tmp_path"] / "ws_c08"
    ws_c08.mkdir(exist_ok=True)
    (ws_c08 / "assets.yaml").write_text(
        'version: "v2"\n'
        "rules:\n"
        "  - id: ws-nopci-rule\n"
        "    hostnames: [nopci-01.corp]\n"
        "    criticality: high\n"
        "    owner: ws-owner@acme.test\n"
        "    tags:\n"
        "      jira_project: WSOWN\n",
        encoding="utf-8",
    )
    srv_c08, port_c08, csrf_c08 = _start_gui_server(
        db_path, run_id=run_id, allow_write=True, offline=True, workspace_root=ws_c08
    )
    try:
        st_c08, d_c08 = _gui_http_call(port_c08, "GET", f"/api/workflows/unassigned-assets?run_id={run_id}", csrf=csrf_c08)
        assert st_c08 == 200
        unassigned_c08 = {a["asset_id"] for a in d_c08["unassigned_assets"]}
        assert "ast_pci_false" not in unassigned_c08
    finally:
        srv_c08.shutdown()
        srv_c08.server_close()


def test_r2_02_diff_active_vex_multipkg_snooze_isolation_vex_sha_and_dismiss_hardening(
    gui_overlay_env: Dict[str, Any],
) -> None:
    """R2-02 (LENS-B-02, LENS-B-03, LENS-B-04, LENS-B-08, LENS-B-09, LENS-C-04): DiffEngine active+VEX, multi-pkg snooze isolation, VEX SHA parity, expiry/multi-CVE hardening, and read-only preview cache preservation."""
    from datetime import datetime, timedelta, timezone
    from vulnparse_pin.core.vex import VexRegistry
    from vulnparse_pin.storage.workflow_repository import (
        build_merged_vex_registry_with_gui,
        list_gui_decisions,
    )

    port, csrf, run_id = gui_overlay_env["port"], gui_overlay_env["csrf"], gui_overlay_env["run_id"]
    db_path: Path = gui_overlay_env["db_path"]
    state: MockJiraState = gui_overlay_env["jira_state"]

    # (c) LENS-B-04 (run FIRST while workspace has 0 GUI VEX rows): exact external aggregate_sha256 preserved!
    vendor_doc = json.dumps(
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://vendor.example/openvex/r2",
            "author": "Vendor",
            "timestamp": "2026-01-15T00:00:00Z",
            "version": 1,
            "statements": [
                {
                    "vulnerability": {"name": "CVE-2024-8096"},
                    "products": [{"@id": "pkg:deb/curl@8.5.0"}],
                    "status": "not_affected",
                    "justification": "component_not_present",
                    "impact_statement": "Not shipped.",
                }
            ],
        }
    ).encode("utf-8")
    v_stmts, v_meta = parse_vex_json_bytes(vendor_doc, source_name="vendor.openvex.json")
    base_vex_reg = VexRegistry(statements=v_stmts, documents=[v_meta])
    with VppDatabase(db_path, read_only=True) as db:
        merged_reg = build_merged_vex_registry_with_gui(db, run_id, base_vex_reg)
        assert merged_reg is base_vex_reg
        assert merged_reg.aggregate_sha256 == base_vex_reg.aggregate_sha256

    # (b) LENS-B-03: Multi-package snooze on f-pkg-b (same host + same CVE as f-pkg-a) MUST NOT widen to f-pkg-a!
    st_snz, d_snz = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-b",
            "mode": "snooze",
            "snooze_days": 30,
            "status": "deferred",
            "owner": "secops",
            "rationale": "Only libcurl4 snoozed",
            "assumptions": {"in_kev": False},
        },
    )
    assert st_snz == 200, f"Unexpected {st_snz}: {d_snz}"
    with VppDatabase(db_path, read_only=True) as db:
        statuses = dict(
            db.execute(
                "SELECT finding_id, decision_status FROM triage_decisions WHERE run_id = ? AND finding_id IN ('f-pkg-a', 'f-pkg-b')",
                [run_id],
            ).fetchall()
        )
        assert statuses["f-pkg-b"] == "deferred_valid"
        assert statuses["f-pkg-a"] == "active", f"Sibling package f-pkg-a must stay active, got {statuses}"

    # (d) LENS-B-08: Reject float snooze_days, empty expires_at, simultaneous expires_at+snooze_days, and non-UTC offset falling on today UTC
    tomorrow_date = (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat()
    same_utc_day_offset = f"{tomorrow_date}T00:30:00+14:00"
    for bad_case in (
        {"snooze_days": 30.5},
        {"expires_at": ""},
        {"expires_at": (datetime.now(timezone.utc).date() + timedelta(days=30)).isoformat(), "snooze_days": 30},
        {"expires_at": same_utc_day_offset},
    ):
        st_inv, _ = _gui_http_call(
            port,
            "POST",
            "/api/workflows/dismiss",
            csrf=csrf,
            body={
                "run_id": run_id,
                "finding_id": "f-pkg-a",
                "mode": "snooze",
                "status": "deferred",
                "owner": "secops",
                "rationale": "Invalid expiry test",
                "assumptions": {"in_kev": False},
                **bad_case,
            },
        )
        assert st_inv == 400, f"Expected 400 for {bad_case}, got {st_inv}"

    # (a) LENS-B-02: DiffEngine compare when target run still has decision_status='active' for BOTH a valid non-KEV VEX dismissal and a KEV VEX_CONFLICT_OVERRIDE dismissal!
    _seed_overlay_db(db_path, run_id="ov-run-r2-base")
    _seed_overlay_db(db_path, run_id="ov-run-r2-curr")
    with VppDatabase(db_path, read_only=False) as db:
        with db.transaction() as conn:
            # Remove f-pkg-a and f-kev-1 from base so both appear as newly introduced on curr
            conn.execute(
                "DELETE FROM triage_decisions WHERE run_id = 'ov-run-r2-base' AND finding_id IN ('f-pkg-a', 'f-kev-1')"
            )
            conn.execute(
                "DELETE FROM scores WHERE run_id = 'ov-run-r2-base' AND finding_id IN ('f-pkg-a', 'f-kev-1')"
            )
            conn.execute(
                "DELETE FROM findings WHERE run_id = 'ov-run-r2-base' AND finding_id IN ('f-pkg-a', 'f-kev-1')"
            )
            # Keep f-pkg-a as P2 active (non-KEV) and f-kev-1 as P1 active (KEV) on ov-run-r2-curr
            conn.execute(
                """
                UPDATE triage_decisions
                SET priority_tier = 'P2', decision_status = 'active'
                WHERE run_id = 'ov-run-r2-curr' AND finding_id = 'f-pkg-a'
                """
            )
            conn.execute(
                """
                UPDATE triage_decisions
                SET priority_tier = 'P1', decision_status = 'active'
                WHERE run_id = 'ov-run-r2-curr' AND finding_id = 'f-kev-1'
                """
            )

    # Record workspace-scoped GUI VEX dismissals against ov-run-001 (leaves ov-run-r2-curr DB status 'active')
    st_va, _ = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-a",
            "mode": "vex_dismiss",
            "justification": "vulnerable_code_not_present",
            "rationale": "Non-KEV workspace VEX",
            "owner": "secops",
        },
    )
    assert st_va == 200
    st_vk, d_vk = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-kev-1",
            "mode": "vex_dismiss",
            "justification": "vulnerable_code_not_present",
            "rationale": "Attempted KEV dismissal must fail closed via VEX_CONFLICT_OVERRIDE",
            "owner": "secops",
        },
    )
    assert st_vk == 200 and d_vk["result"]["conflict_override"] is True

    with VppDatabase(db_path, read_only=True) as db:
        rep = DiffEngine(db).compare(
            "ov-run-r2-base",
            "ov-run-r2-curr",
            decisions_registry=DecisionsRegistry([]),
        )
        by_fid = {
            str(x.get("finding_id") or ""): x
            for x in (rep.to_dict().get("newly_introduced_high_risk") or [])
            if isinstance(x, dict)
        }
        assert "f-pkg-a" in by_fid and "f-kev-1" in by_fid
        assert by_fid["f-pkg-a"]["decision_status"] == "vex_not_affected"
        assert by_fid["f-pkg-a"]["is_active"] is False, (
            f"Valid DB VEX not_affected must suppress active finding in DiffEngine: {by_fid['f-pkg-a']}"
        )
        assert by_fid["f-kev-1"]["decision_status"] == "active"
        assert by_fid["f-kev-1"]["is_active"] is True, (
            f"VEX_CONFLICT_OVERRIDE KEV finding must remain active in DiffEngine: {by_fid['f-kev-1']}"
        )

    # (e) LENS-B-09: Multi-CVE finding attempting vex_dismiss fails closed 400; asset-drift re-dismiss leaves COUNT(*) == 1
    with VppDatabase(db_path, read_only=False) as db:
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO findings (
                    run_id, finding_id, asset_id, scoring_track,
                    primary_cve, cves_json, package_purl, title, source_format,
                    scanner_severity, scanner_cvss_score
                ) VALUES (?, 'f-multicve', 'asset-2', 'track_a_cve', 'CVE-2024-1111', '["CVE-2024-1111", "CVE-2024-2222"]', 'pkg:deb/zlib@1.2', 'Multi CVE bundle', 'trivy', 'HIGH', 7.5)
                """,
                [run_id],
            )
            conn.execute(
                """
                INSERT INTO finding_cves (run_id, finding_id, cve_id)
                VALUES (?, 'f-multicve', 'CVE-2024-1111'), (?, 'f-multicve', 'CVE-2024-2222')
                """,
                [run_id, run_id],
            )
            conn.execute(
                """
                INSERT INTO scores (
                    run_id, finding_id, asset_id, scoring_track,
                    raw_risk_score, operational_score, risk_band, score_trace_json
                ) VALUES (?, 'f-multicve', 'asset-2', 'track_a_cve', 75.0, 75.0, 'HIGH', '{}')
                """,
                [run_id],
            )
            conn.execute(
                """
                INSERT INTO triage_decisions (
                    run_id, finding_id, asset_id, profile, priority_tier,
                    oal_compat, ssvc_action, sla_bucket, sla_days, decision_status
                ) VALUES (?, 'f-multicve', 'asset-2', 'bod-26-04', 'P2', 'P2', 'Attend', '15-day', 15, 'active')
                """,
                [run_id],
            )

    st_mc, _ = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-multicve",
            "mode": "vex_dismiss",
            "justification": "component_not_present",
            "rationale": "Should reject multi-CVE",
            "owner": "secops",
        },
    )
    assert st_mc == 400, f"Multi-CVE vex_dismiss must fail closed with 400, got {st_mc}"

    # Re-dismiss f-pkg-a after asset hostname drift -> strictly COUNT(*) == 1 row for finding_id='f-pkg-a'
    st_d1, _ = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-a",
            "mode": "vex_dismiss",
            "justification": "vulnerable_code_not_present",
            "rationale": "First dismiss before rename",
            "owner": "secops",
        },
    )
    assert st_d1 == 200
    with VppDatabase(db_path, read_only=False) as db:
        with db.transaction() as conn:
            conn.execute("UPDATE assets SET hostname = 'db-01-renamed.corp' WHERE run_id = ? AND asset_id = 'asset-2'", [run_id])
    st_d2, _ = _gui_http_call(
        port,
        "POST",
        "/api/workflows/dismiss",
        csrf=csrf,
        body={
            "run_id": run_id,
            "finding_id": "f-pkg-a",
            "mode": "vex_dismiss",
            "justification": "component_not_present",
            "rationale": "Second dismiss after rename",
            "owner": "secops",
        },
    )
    assert st_d2 == 200
    with VppDatabase(db_path, read_only=True) as db:
        f_pkg_a_rows = [r for r in list_gui_decisions(db) if r.get("finding_id") == "f-pkg-a"]
        assert len(f_pkg_a_rows) == 1, f"Asset-drift re-dismiss left orphan row(s): {f_pkg_a_rows}"

    # (f) LENS-C-04: Read-only gui_preview_handoff RPC MUST NOT bust Jira zombies cache!
    with VppDatabase(db_path, read_only=False) as db:
        upsert_jira_config(
            db,
            base_url=gui_overlay_env["jira_url"],
            user_email=state.valid_email,
            auth_mode="env",
            default_project="SEC",
        )
    st_z1, d_z1 = _gui_http_call(port, "GET", f"/api/jira/zombies?run_id={run_id}&refresh=1", csrf=csrf)
    assert st_z1 == 200 and d_z1.get("cache_hit") is False

    st_prev, _ = _gui_http_call(
        port,
        "POST",
        "/api/rpc",
        csrf=csrf,
        body={"method": "gui_preview_handoff", "params": {"run_id": run_id}},
    )
    assert st_prev == 200
    st_z2, d_z2 = _gui_http_call(port, "GET", f"/api/jira/zombies?run_id={run_id}", csrf=csrf)
    assert st_z2 == 200 and d_z2.get("cache_hit") is True, "Read-only gui_preview_handoff must NOT bust zombies cache!"


def test_r2_03_js_inflight_dedup_partial_reopen_failure_and_canonical_simresult() -> None:
    """R2-03 (LENS-C-03, LENS-C-06, LENS-C-07): JS in-flight GET dedup, partial reopen failure handling, and canonical state.simResult display."""
    import shutil
    import subprocess

    wf_js_path = il_resources.files("vulnparse_pin.ui.assets").joinpath("vpp-workflows.js")
    wf_js = wf_js_path.read_text(encoding="utf-8")

    # Unconditional static invariant checks (run in all environments)
    assert "inFlightUnassignedRunId" in wf_js
    assert "inFlightZombiesRunId" in wf_js
    assert "var hasErrors = (res && res.ok === false) || errors.length > 0;" in wf_js
    assert "sr.kev_resolved" in wf_js
    assert "simDelta.kev_count" in wf_js
    assert "simDelta.finding_count" in wf_js
    assert "simDelta.total_operational_risk" in wf_js

    # Full behavioral execution in Node.js whenever node is available
    node_bin = shutil.which("node")
    if node_bin:
        js_path_lit = json.dumps(str(wf_js_path))
        node_script = (
            "const vm = require('vm');\n"
            "const fs = require('fs');\n"
            f"const code = fs.readFileSync({js_path_lit}, 'utf8');\n"
            "const byId = new Map();\n"
            "function makeNode(tag) {\n"
            "  const n = {\n"
            "    tagName: String(tag || 'DIV').toUpperCase(),\n"
            "    _id: '',\n"
            "    className: '',\n"
            "    textContent: '',\n"
            "    disabled: false,\n"
            "    title: '',\n"
            "    children: [],\n"
            "    parentNode: null,\n"
            "    listeners: {},\n"
            "    get id() { return this._id; },\n"
            "    set id(v) { if (this._id && byId.get(this._id) === this) byId.delete(this._id); this._id = String(v || ''); if (this._id) byId.set(this._id, this); },\n"
            "    get firstChild() { return this.children[0] || null; },\n"
            "    appendChild(c) { c.parentNode = this; this.children.push(c); return c; },\n"
            "    insertBefore(c, ref) { c.parentNode = this; const idx = this.children.indexOf(ref); if (idx >= 0) this.children.splice(idx, 0, c); else this.children.unshift(c); return c; },\n"
            "    removeChild(c) { const idx = this.children.indexOf(c); if (idx >= 0) this.children.splice(idx, 1); c.parentNode = null; return c; },\n"
            "    remove() { if (this.parentNode) this.parentNode.removeChild(this); if (this._id && byId.get(this._id) === this) byId.delete(this._id); },\n"
            "    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },\n"
            "    click() { (this.listeners.click || []).forEach(fn => fn({ target: this, preventDefault() {} })); },\n"
            "    allText() { return [this.textContent].concat(this.children.map(c => c.allText())).filter(Boolean).join(' | '); },\n"
            "  };\n"
            "  return n;\n"
            "}\n"
            "const mainNode = makeNode('main');\n"
            "const listNode = makeNode('div'); listNode.id = 'vpp-remediation-list'; mainNode.appendChild(listNode);\n"
            "const modeBar = makeNode('div'); modeBar.className = 'vpp-mode-bar';\n"
            "const metas = { 'vpp-gui-mode': 'loopback', 'vpp-csrf': 'tok123', 'vpp-allow-write': 'true', 'vpp-offline': 'false' };\n"
            "const calls = [];\n"
            "const pendingResolvers = [];\n"
            "function mockFetch(url, opts) {\n"
            "  calls.push({ url, method: (opts && opts.method) || 'GET' });\n"
            "  if (url.includes('/api/jira/reopen')) {\n"
            "    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ ok: true, result: { ok: false, reopened_count: 1, errors: [{ jira_key: 'SEC-2', detail: 'Transition 403' }] } }) });\n"
            "  }\n"
            "  if (url.includes('/api/jira/zombies')) {\n"
            "    return new Promise((resolve) => {\n"
            "      pendingResolvers.push(() => resolve({ ok: true, status: 200, json: () => Promise.resolve({ ok: true, result: { run_id: 'r1', base_url: 'https://jira.example', zombies: [{ jira_key: 'SEC-2', browse_url: 'https://jira.example/browse/SEC-2', remaining_assets: ['h1'] }] } }) }));\n"
            "    });\n"
            "  }\n"
            "  return new Promise((resolve) => {\n"
            "    pendingResolvers.push(() => resolve({ ok: true, status: 200, json: () => Promise.resolve({ ok: true, result: { run_id: 'r1', unassigned_count: 0 } }) }));\n"
            "  });\n"
            "}\n"
            "const doc = {\n"
            "  readyState: 'complete',\n"
            "  head: makeNode('head'),\n"
            "  body: makeNode('body'),\n"
            "  getElementById: (id) => byId.get(id) || null,\n"
            "  createElement: makeNode,\n"
            "  addEventListener: () => {},\n"
            "  querySelector: (sel) => {\n"
            "    const m = /^meta\\[name=\"([^\"]+)\"\\]$/.exec(sel);\n"
            "    if (m) return { getAttribute: () => metas[m[1]] || '' };\n"
            "    if (sel === 'main') return mainNode;\n"
            "    if (sel === '.vpp-mode-bar') return modeBar;\n"
            "    return null;\n"
            "  },\n"
            "};\n"
            "const win = {\n"
            "  addEventListener: () => {},\n"
            "  setTimeout: () => 0,\n"
            "  __vppJiraIsValidBrowseUrl: () => true,\n"
            "};\n"
            "vm.runInNewContext(code, { window: win, document: doc, fetch: mockFetch, URL, Promise, Number, String, Boolean, Array, Object, Math, isFinite, encodeURIComponent, Error, FormData: function () {}, Blob: function () {} });\n"
            "const state = {\n"
            "  runId: 'r1',\n"
            "  actions: [\n"
            "    { action_id: 'a1', kev_count: 2, finding_count: 4, operational_risk_reduced: 80 },\n"
            "    { action_id: 'a2', kev_count: 2, finding_count: 4, operational_risk_reduced: 80 },\n"
            "  ],\n"
            "  selectedActionIds: { a1: true, a2: true },\n"
            "  simResult: {\n"
            "    before: { kev_count: 2, finding_count: 5, total_operational_risk: 100 },\n"
            "    after: { kev_count: 1, finding_count: 2, total_operational_risk: 40 },\n"
            "    delta: { kev_count: 1, finding_count: 3, total_operational_risk: 60 },\n"
            "    kev_resolved: 1,\n"
            "    findings_resolved: 3,\n"
            "    risk_reduced: 60,\n"
            "    risk_reduction_pct: 60.0,\n"
            "  },\n"
            "};\n"
            "for (let i = 0; i < 5; i++) win.__vppWorkflowsOnRender(state);\n"
            "const burstUnassigned = calls.filter(c => c.url.includes('unassigned-assets')).length;\n"
            "const burstZombies = calls.filter(c => c.url.includes('jira/zombies')).length;\n"
            "const sprintText = byId.get('vpp-wf-sprint-bar').allText();\n"
            "pendingResolvers.splice(0).forEach(fn => fn());\n"
            "(async () => {\n"
            "  for (let t = 0; t < 6; t++) await Promise.resolve();\n"
            "  const reopenBtn = byId.get('vpp-wf-zombie-reopen-btn');\n"
            "  reopenBtn.click();\n"
            "  for (let t = 0; t < 8; t++) await Promise.resolve();\n"
            "  const topBanner = byId.get('vpp-wf-what-changed-banner');\n"
            "  console.log(JSON.stringify({\n"
            "    burstUnassigned,\n"
            "    burstZombies,\n"
            "    sprintText,\n"
            "    reopenBtnDisabled: reopenBtn.disabled,\n"
            "    topBannerClass: topBanner ? topBanner.className : '',\n"
            "    topBannerText: topBanner ? topBanner.allText() : '',\n"
            "  }));\n"
            "})();\n"
        )
        proc = subprocess.run([node_bin, "-e", node_script], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, f"Node harness failed: {proc.stderr}"
        out = json.loads(proc.stdout)
        assert out["burstUnassigned"] == 1, f"Burst unassigned GET storm: {out}"
        assert out["burstZombies"] == 1, f"Burst zombies GET storm: {out}"
        assert "1 / 2" in out["sprintText"], f"Expected deduplicated 1 / 2 KEVs, got: {out['sprintText']}"
        assert "60% (-60.00)" in out["sprintText"], f"Expected 60% (-60.00), got: {out['sprintText']}"
        assert "| 3 |" in out["sprintText"], f"Expected 3 Findings Collapsed, got: {out['sprintText']}"
        assert out["reopenBtnDisabled"] is False, "Partial reopen failure must re-enable reopen button!"
        assert "vpp-wf-banner-err" in out["topBannerClass"], f"Expected error banner, got: {out}"
        assert "SEC-2" in out["topBannerText"] and "Transition 403" in out["topBannerText"]
def test_r3_01_js_stale_inflight_resurrection_and_switch_run_zero_old_egress() -> None:
    """R3-01 (LENS-C-R3-01, ADV-C-R3-03): JS static invariants and Node.js harness proving stale in-flight GETs never resurrect banners, __vppSwitchRun avoids intermediate renderAll, and mismatched simResult is ignored."""
    import shutil
    import subprocess

    wf_js_path = il_resources.files("vulnparse_pin.ui.assets").joinpath("vpp-workflows.js")
    wf_js = wf_js_path.read_text(encoding="utf-8")

    # Unconditional static assertions on vpp-workflows.js
    assert "invalidateZombiesFetchState" in wf_js
    assert "invalidateAllWorkflowFetchState" in wf_js
    assert "zombiesSeq += 1" in wf_js
    assert "unassignedSeq += 1" in wf_js
    assert "simMatchesSelection" in wf_js

    # Unconditional static assertions on render_workbench_html(mode="loopback")
    loopback_html = render_workbench_html(mode="loopback")
    assert "window.__vppSwitchRun" in loopback_html
    switch_block = loopback_html.split("window.__vppSwitchRun", 1)[1].split("state.statusText", 1)[0]
    assert 'callLoopbackRpc("gui_list_runs"' in switch_block
    assert 'callServerTool("gui_list_runs"' not in switch_block

    # Full behavioral execution in Node.js whenever node is available
    node_bin = shutil.which("node")
    if node_bin:
        js_path_lit = json.dumps(str(wf_js_path))
        node_script = (
            "const vm = require('vm');\n"
            "const fs = require('fs');\n"
            f"const code = fs.readFileSync({js_path_lit}, 'utf8');\n"
            "const byId = new Map();\n"
            "function makeNode(tag) {\n"
            "  const n = {\n"
            "    tagName: String(tag || 'DIV').toUpperCase(),\n"
            "    _id: '', className: '', textContent: '', disabled: false, title: '',\n"
            "    children: [], parentNode: null, listeners: {},\n"
            "    get id() { return this._id; },\n"
            "    set id(v) { if (this._id && byId.get(this._id) === this) byId.delete(this._id); this._id = String(v || ''); if (this._id) byId.set(this._id, this); },\n"
            "    get firstChild() { return this.children[0] || null; },\n"
            "    appendChild(c) { c.parentNode = this; this.children.push(c); return c; },\n"
            "    insertBefore(c, ref) { c.parentNode = this; const idx = this.children.indexOf(ref); if (idx >= 0) this.children.splice(idx, 0, c); else this.children.unshift(c); return c; },\n"
            "    removeChild(c) { const idx = this.children.indexOf(c); if (idx >= 0) this.children.splice(idx, 1); c.parentNode = null; return c; },\n"
            "    remove() { if (this.parentNode) this.parentNode.removeChild(this); if (this._id && byId.get(this._id) === this) byId.delete(this._id); },\n"
            "    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },\n"
            "    click() { (this.listeners.click || []).forEach(fn => fn({ target: this, preventDefault() {} })); },\n"
            "    allText() { return [this.textContent].concat(this.children.map(c => c.allText())).filter(Boolean).join(' | '); },\n"
            "  };\n"
            "  return n;\n"
            "}\n"
            "const mainNode = makeNode('main');\n"
            "const listNode = makeNode('div'); listNode.id = 'vpp-remediation-list'; mainNode.appendChild(listNode);\n"
            "const modeBar = makeNode('div'); modeBar.className = 'vpp-mode-bar';\n"
            "const metas = { 'vpp-gui-mode': 'loopback', 'vpp-csrf': 'tok123', 'vpp-allow-write': 'true', 'vpp-offline': 'false' };\n"
            "const calls = [];\n"
            "const zombieResolvers = [];\n"
            "function mockFetch(url, opts) {\n"
            "  calls.push({ url, method: (opts && opts.method) || 'GET' });\n"
            "  if (url.includes('/api/jira/reopen')) {\n"
            "    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ ok: true, result: { ok: true, reopened_count: 1, errors: [] } }) });\n"
            "  }\n"
            "  if (url.includes('/api/jira/zombies')) {\n"
            "    return new Promise((resolve) => {\n"
            "      zombieResolvers.push((payload) => resolve({ ok: true, status: 200, json: () => Promise.resolve({ ok: true, result: payload }) }));\n"
            "    });\n"
            "  }\n"
            "  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ ok: true, result: { run_id: 'r1', unassigned_count: 0 } }) });\n"
            "}\n"
            "const doc = {\n"
            "  readyState: 'complete', head: makeNode('head'), body: makeNode('body'),\n"
            "  getElementById: (id) => byId.get(id) || null, createElement: makeNode, addEventListener: () => {},\n"
            "  querySelector: (sel) => {\n"
            "    const m = /^meta\\[name=\"([^\"]+)\"\\]$/.exec(sel);\n"
            "    if (m) return { getAttribute: () => metas[m[1]] || '' };\n"
            "    if (sel === 'main') return mainNode; if (sel === '.vpp-mode-bar') return modeBar; return null;\n"
            "  },\n"
            "};\n"
            "const win = { addEventListener: () => {}, setTimeout: () => 0, __vppJiraIsValidBrowseUrl: () => true };\n"
            "vm.runInNewContext(code, { window: win, document: doc, fetch: mockFetch, URL, Promise, Number, String, Boolean, Array, Object, Math, isFinite, encodeURIComponent, Error, FormData: function () {}, Blob: function () {} });\n"
            "// (1) Mismatched simResult.matched_action_ids=['a1'] vs selected={a1,a2} must fall back to live sums (4 / 4 KEVs, 8 findings)\n"
            "const stMismatched = {\n"
            "  runId: 'r1',\n"
            "  actions: [{ action_id: 'a1', kev_count: 2, finding_count: 4, operational_risk_reduced: 80 }, { action_id: 'a2', kev_count: 2, finding_count: 4, operational_risk_reduced: 80 }],\n"
            "  selectedActionIds: { a1: true, a2: true },\n"
            "  simResult: { before: { kev_count: 2, finding_count: 5, total_operational_risk: 100 }, after: { kev_count: 1, finding_count: 2, total_operational_risk: 40 }, delta: { kev_count: 1, finding_count: 3, total_operational_risk: 60 }, kev_resolved: 1, findings_resolved: 3, risk_reduced: 60, risk_reduction_pct: 60.0, matched_action_ids: ['a1'] },\n"
            "};\n"
            "win.__vppWorkflowsOnRender(stMismatched);\n"
            "const mismatchedSprintText = byId.get('vpp-wf-sprint-bar').allText();\n"
            "// (2) Stale in-flight GET #1 for r1 stays unresolved while switching r1 -> r2 -> r1, then resolves AFTER switch\n"
            "const resolveGet1Stale = zombieResolvers.shift();\n"
            "win.__vppWorkflowsOnRender({ runId: 'r2', actions: [], selectedActionIds: {} });\n"
            "const resolveGet2R2 = zombieResolvers.shift();\n"
            "win.__vppWorkflowsOnRender({ runId: 'r1', actions: [], selectedActionIds: {} });\n"
            "const resolveGet3Fresh = zombieResolvers.shift();\n"
            "(async () => {\n"
            "  // Resolve stale GET #1 (for r1!) -> MUST be ignored because zombiesSeq incremented on switch!\n"
            "  resolveGet1Stale({ run_id: 'r1', base_url: 'https://jira.example', zombies: [{ jira_key: 'SEC-STALE', browse_url: 'https://jira.example/browse/SEC-STALE', remaining_assets: ['h1'] }] });\n"
            "  resolveGet2R2({ run_id: 'r2', base_url: 'https://jira.example', zombies: [{ jira_key: 'SEC-R2', browse_url: 'https://jira.example/browse/SEC-R2', remaining_assets: ['h1'] }] });\n"
            "  for (let t = 0; t < 6; t++) await Promise.resolve();\n"
            "  const bannerAfterStale = byId.get('vpp-wf-zombie-banner');\n"
            "  // Now resolve fresh GET #3 -> banner renders SEC-FRESH\n"
            "  resolveGet3Fresh({ run_id: 'r1', base_url: 'https://jira.example', zombies: [{ jira_key: 'SEC-FRESH', browse_url: 'https://jira.example/browse/SEC-FRESH', remaining_assets: ['h1'] }] });\n"
            "  for (let t = 0; t < 6; t++) await Promise.resolve();\n"
            "  const bannerAfterFresh = byId.get('vpp-wf-zombie-banner');\n"
            "  const freshText = bannerAfterFresh ? bannerAfterFresh.allText() : '';\n"
            "  // Click Reopen -> invalidates zombiesSeq and removes banner\n"
            "  byId.get('vpp-wf-zombie-reopen-btn').click();\n"
            "  for (let t = 0; t < 6; t++) await Promise.resolve();\n"
            "  const bannerAfterReopen = byId.get('vpp-wf-zombie-banner');\n"
            "  const zCallsBeforeRerender = calls.filter(c => c.url.includes('jira/zombies')).length;\n"
            "  // Subsequent onRender({ runId: 'r1' }) MUST fire a brand-new GET /api/jira/zombies?run_id=r1!\n"
            "  win.__vppWorkflowsOnRender({ runId: 'r1', actions: [], selectedActionIds: {} });\n"
            "  const zCallsAfterRerender = calls.filter(c => c.url.includes('jira/zombies')).length;\n"
            "  console.log(JSON.stringify({\n"
            "    mismatchedSprintText,\n"
            "    bannerAfterStale: Boolean(bannerAfterStale),\n"
            "    freshText,\n"
            "    bannerAfterReopen: Boolean(bannerAfterReopen),\n"
            "    zCallsDelta: zCallsAfterRerender - zCallsBeforeRerender,\n"
            "  }));\n"
            "})();\n"
        )
        proc = subprocess.run([node_bin, "-e", node_script], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, f"Node harness failed: {proc.stderr}"
        out = json.loads(proc.stdout)
        assert "4 / 4" in out["mismatchedSprintText"] and "| 8 |" in out["mismatchedSprintText"], (
            f"Stale simResult with mismatched matched_action_ids must fall back to live sums: {out}"
        )
        assert out["bannerAfterStale"] is False, f"Stale in-flight GET resurrected zombie banner: {out}"
        assert "SEC-FRESH" in out["freshText"] and "SEC-STALE" not in out["freshText"]
        assert out["bannerAfterReopen"] is False
        assert out["zCallsDelta"] == 1, f"Post-reopen onRender must fire a fresh GET: {out}"


def test_r3_02_jira_reopen_strict_types_and_unconfigured_fail_closed(tmp_path: Path) -> None:
    """R3-02 (ADV-B-R3-01, ADV-B-R3-02): Unconfigured Jira fails closed (400) even on 0-action runs, and non-string vpp_ids/jira_keys fail closed (400)."""
    db_path = tmp_path / "r3_reopen_unconf.vpp.db"
    _seed_opsim_run(
        db_path,
        run_id="r-zero-actions",
        manifest_digest="sha256:" + "3" * 64,
        assets=[("asset-1", "host-1.corp", "10.10.0.1", "")],
        findings=[],
        actions=[],
    )
    srv, port, csrf = _start_gui_server(
        db_path, run_id="r-zero-actions", allow_write=True, offline=False
    )
    try:
        # Unconfigured Jira MUST fail closed 400 (never 200 ok:True) even with 0 active remediation actions
        st_unconf, d_unconf = _gui_http_call(port, "POST", "/api/jira/reopen", csrf=csrf, body={})
        assert st_unconf == 400, f"Expected 400 on unconfigured Jira 0-action run, got {st_unconf}: {d_unconf}"
        assert d_unconf.get("ok") is False

        # Non-string list elements in vpp_ids / jira_keys MUST fail closed 400
        st_vid, _ = _gui_http_call(
            port, "POST", "/api/jira/reopen", csrf=csrf, body={"vpp_ids": [123456789012]}
        )
        assert st_vid == 400
        st_jkey, _ = _gui_http_call(
            port, "POST", "/api/jira/reopen", csrf=csrf, body={"jira_keys": [12345]}
        )
        assert st_jkey == 400
    finally:
        srv.shutdown()
        srv.server_close()
