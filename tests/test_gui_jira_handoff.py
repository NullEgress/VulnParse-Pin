# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit, integration, and security gate tests for vpp gui Jira Handoff Modal & /api/jira/*."""

from __future__ import annotations

from http.client import HTTPConnection
import json
from pathlib import Path
import threading
from typing import Any, Dict, Iterator, Tuple

import pytest

from tests.helpers.mock_jira_server import MockJiraServer, MockJiraState
from tests.operational.test_prod_sim_jira_ops import (
    _gui_http_call,
    _seed_opsim_run,
)
from vulnparse_pin import __version__
from vulnparse_pin.mcp.ui_app import render_workbench_html
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.jira_repository import list_owner_routing_rules, upsert_jira_config
from vulnparse_pin.ui.gui_server import GuiServerConfig, create_gui_http_server


def _seed_gui_db(db_path: Path, run_id: str = "gui-run-001") -> None:
    actions = [
        {
            "action_id": "act_openssl_gui",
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
            "cumulative_risk_share": 0.6,
            "finding_ids": ["f-gui-1"],
        },
        {
            "action_id": "act_curl_gui",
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
            "operational_risk_reduced": 60.0,
            "cumulative_risk_share": 1.0,
            "finding_ids": ["f-gui-2"],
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
            ("f-gui-1", "asset-1", "CVE-2024-5535", "OpenSSL KEV", "P1", 0.95, True),
            ("f-gui-2", "asset-2", "CVE-2024-8096", "Curl flaw", "P2", 0.30, False),
        ],
        actions=actions,
    )


def _start_gui_server(
    db_path: Path,
    *,
    run_id: str = "gui-run-001",
    allow_write: bool = True,
    offline: bool = False,
    allow_private_jira: bool = True,
) -> Tuple[Any, int, str]:
    cfg = GuiServerConfig(
        db_path=db_path,
        run_id=run_id,
        allow_write=allow_write,
        offline=offline,
        allow_private_jira=allow_private_jira,
    )
    srv = create_gui_http_server(cfg, host="127.0.0.1", port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, int(srv.server_address[1]), str(getattr(srv, "csrf_token"))


@pytest.fixture()
def gui_jira_env(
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

        db_path = tmp_path / "gui.vpp.db"
        _seed_gui_db(db_path)
        srv, port, csrf = _start_gui_server(db_path, allow_write=True, offline=False)
        try:
            yield {
                "server": srv,
                "port": port,
                "csrf": csrf,
                "jira_state": state,
                "jira_url": jira_url,
                "db_path": db_path,
                "run_id": "gui-run-001",
            }
        finally:
            srv.shutdown()
            srv.server_close()


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics, HTML Size Budget (< 200 KB) & Input Validation
# ---------------------------------------------------------------------------

def test_render_workbench_html_under_200kb_all_three_modes() -> None:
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
        if mode == "loopback":
            assert '<script src="/assets/vpp-jira.js" defer></script>' in doc
            assert '<meta name="vpp-offline" content="false">' in doc
            assert "script-src 'self' 'unsafe-inline'" in doc
        else:
            assert "/assets/vpp-jira.js" not in doc
            assert "connect-src 'none'" in doc
            assert "script-src 'unsafe-inline';" in doc


def test_jira_config_and_owners_import_reject_invalid_inputs(gui_jira_env: Dict[str, Any]) -> None:
    port, csrf = gui_jira_env["port"], gui_jira_env["csrf"]

    st1, _ = _gui_http_call(
        port, "POST", "/api/jira/config", csrf=csrf,
        body={"base_url": "http://insecure.local", "user_email": "a@b.com", "default_project": "SEC", "auth_mode": "env"},
    )
    assert st1 == 400

    st2, _ = _gui_http_call(
        port, "POST", "/api/jira/config", csrf=csrf,
        body={"base_url": gui_jira_env["jira_url"], "default_project": "SEC", "auth_mode": "env"},
    )
    assert st2 == 400

    st3, _ = _gui_http_call(
        port, "POST", "/api/jira/owners/import", csrf=csrf,
        body={"csv_text": ""},
    )
    assert st3 == 400

    st4, _ = _gui_http_call(
        port, "POST", "/api/jira/owners/import", csrf=csrf,
        body={"csv_text": "target,jira_project,owner_email\n" + ("a" * (2 * 1024 * 1024 + 100))},
    )
    assert st4 == 400


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (/healthz Parity, Zero-Egress Unconfigured, 5m Cache)
# ---------------------------------------------------------------------------

def test_healthz_exact_backward_compatible_keys(gui_jira_env: Dict[str, Any]) -> None:
    port = gui_jira_env["port"]
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/healthz", headers={"Host": f"127.0.0.1:{port}"})
    resp = conn.getresponse()
    body = json.loads(resp.read().decode("utf-8"))
    conn.close()
    assert resp.status == 200
    assert body == {
        "status": "ok",
        "mode": "gui",
        "version": __version__,
        "allow_write": True,
    }


def test_jira_status_unconfigured_zero_outbound_http_and_5m_cache_and_no_account_id(
    gui_jira_env: Dict[str, Any],
) -> None:
    port, csrf = gui_jira_env["port"], gui_jira_env["csrf"]
    state: MockJiraState = gui_jira_env["jira_state"]

    # Unconfigured: 0 outbound HTTP calls even if include_metadata=1
    st0, d0 = _gui_http_call(port, "GET", "/api/jira/status?include_metadata=1", csrf=csrf)
    assert st0 == 200
    assert d0["configured"] is False
    assert len(state.request_log) == 0

    # Configure Jira via POST /api/jira/config
    st_cfg, d_cfg = _gui_http_call(
        port, "POST", "/api/jira/config", csrf=csrf,
        body={
            "base_url": gui_jira_env["jira_url"],
            "user_email": state.valid_email,
            "default_project": "SEC",
            "auth_mode": "env",
        },
    )
    assert st_cfg == 200 and d_cfg["ok"] is True
    assert state.valid_token not in json.dumps(d_cfg)

    # First metadata fetch hits Jira once and caches for 5 minutes
    st1, d1 = _gui_http_call(port, "GET", "/api/jira/status?include_metadata=1", csrf=csrf)
    assert st1 == 200 and d1["configured"] is True and d1["cache_hit"] is False
    assert len(d1["projects"]) >= 3
    calls_after_first = len(state.request_log)

    # Never expose raw Jira accountId strings to frontend
    assert "accountId" not in json.dumps(d1["assignable_users_by_project"])
    assert "acct-pay-001" not in json.dumps(d1["assignable_users_by_project"])
    assert any(u["email"] == "jane.doe@acme.test" for u in d1["assignable_users_by_project"].get("PAY", []))

    # Second metadata fetch MUST hit 5-minute in-memory cache with 0 extra Jira HTTP calls!
    st2, d2 = _gui_http_call(port, "GET", "/api/jira/status?include_metadata=1", csrf=csrf)
    assert st2 == 200 and d2["cache_hit"] is True
    assert len(state.request_log) == calls_after_first


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (Asset Serving, CSP, Full Modal Flow)
# ---------------------------------------------------------------------------

def test_loopback_serves_vpp_jira_js_clean_csp_and_zero_forbidden_sinks(gui_jira_env: Dict[str, Any]) -> None:
    port = gui_jira_env["port"]
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}"})
    r_html = conn.getresponse()
    html_text = r_html.read().decode("utf-8")
    csp = r_html.getheader("Content-Security-Policy") or ""
    assert r_html.status == 200
    assert "script-src 'self' 'unsafe-inline'" in csp
    assert '<script src="/assets/vpp-jira.js" defer></script>' in html_text

    conn.request("GET", "/assets/vpp-jira.js", headers={"Host": f"127.0.0.1:{port}"})
    r_js = conn.getresponse()
    js_text = r_js.read().decode("utf-8")
    assert r_js.status == 200
    assert "application/javascript" in (r_js.getheader("Content-Type") or "")
    assert r_js.getheader("X-Content-Type-Options") == "nosniff"
    conn.close()

    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "http://"):
        assert bad not in js_text, f"Forbidden sink {bad!r} found in /assets/vpp-jira.js"


def test_full_gui_handoff_happy_path_with_remember_owners_and_badges(gui_jira_env: Dict[str, Any]) -> None:
    port, csrf = gui_jira_env["port"], gui_jira_env["csrf"]
    state: MockJiraState = gui_jira_env["jira_state"]
    db_path: Path = gui_jira_env["db_path"]

    # 1. Configure Jira
    st, _ = _gui_http_call(
        port, "POST", "/api/jira/config", csrf=csrf,
        body={
            "base_url": gui_jira_env["jira_url"],
            "user_email": state.valid_email,
            "default_project": "SEC",
            "auth_mode": "env",
        },
    )
    assert st == 200

    # 2. Import owners.csv
    st, imp = _gui_http_call(
        port, "POST", "/api/jira/owners/import", csrf=csrf,
        body={"csv_text": "target,jira_project,owner_email\n10.42.0.0/16,PAY,jane.doe@acme.test\n"},
    )
    assert st == 200 and imp["result"]["imported"] == 1

    # 3. Read-only Preview
    st, prev = _gui_http_call(
        port, "POST", "/api/jira/preview", csrf=csrf,
        body={
            "run_id": "gui-run-001",
            "patch_group_ids": ["act_openssl_gui", "act_curl_gui"],
            "overrides": {"act_curl_gui": {"project": "DBA", "owner_email": "mike.chen@acme.test"}},
        },
    )
    assert st == 200 and prev["result"]["counts"]["CREATE"] == 2
    assert state.write_request_count() == 0

    # 4. Push with remember_owners=True
    st, pushed = _gui_http_call(
        port, "POST", "/api/jira/push", csrf=csrf,
        body={
            "run_id": "gui-run-001",
            "patch_group_ids": ["act_openssl_gui", "act_curl_gui"],
            "overrides": {"act_curl_gui": {"project": "DBA", "owner_email": "mike.chen@acme.test"}},
            "remember_owners": True,
        },
    )
    assert st == 200 and pushed["ok"] is True
    res = pushed["result"]
    assert res["counts"]["CREATE"] == 2
    assert res["remembered_rules"] >= 1
    assert state.valid_token not in json.dumps(pushed)
    for rec in res["receipts"]:
        assert rec["browse_url"].startswith("https://")
        assert "/browse/" in rec["browse_url"]

    # Verify gui_memory persisted in DuckDB
    with VppDatabase(db_path, read_only=True) as db:
        rules = list_owner_routing_rules(db)
        assert any(r["source"] == "gui_memory" and r["jira_project"] == "DBA" for r in rules)

    # 5. Status badges updated locally with 0 outbound Jira HTTP
    calls_before = len(state.request_log)
    st_b, b_body = _gui_http_call(port, "GET", "/api/jira/status?run_id=gui-run-001", csrf=csrf)
    assert st_b == 200
    assert len(state.request_log) == calls_before
    assert "act_openssl_gui" in b_body["badges_by_action"]
    assert "act_curl_gui" in b_body["badges_by_action"]


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests (CSRF, Origin, Read-Only, Offline, Circuit Breaker 409)
# ---------------------------------------------------------------------------

def test_csrf_and_foreign_origin_rejected_on_all_jira_post_routes(gui_jira_env: Dict[str, Any]) -> None:
    port, csrf = gui_jira_env["port"], gui_jira_env["csrf"]
    for route in ("/api/jira/config", "/api/jira/owners/import", "/api/jira/preview", "/api/jira/push"):
        # Missing/bad CSRF -> 403
        st_bad_csrf, _ = _gui_http_call(port, "POST", route, csrf="invalid-csrf-token", body={})
        assert st_bad_csrf == 403, f"Expected 403 on bad CSRF for {route}"

        # Foreign Origin -> 403
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request(
            "POST",
            route,
            body=b"{}",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": "https://evil.attacker.invalid",
                "X-VPP-CSRF": csrf,
                "Content-Type": "application/json",
            },
        )
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status == 403, f"Expected 403 on foreign Origin for {route}"


def test_read_only_mode_blocks_mutating_jira_routes_but_allows_status_and_preview(
    gui_jira_env: Dict[str, Any],
) -> None:
    db_path: Path = gui_jira_env["db_path"]
    state: MockJiraState = gui_jira_env["jira_state"]
    with VppDatabase(db_path, read_only=False) as db:
        upsert_jira_config(
            db,
            base_url=gui_jira_env["jira_url"],
            user_email=state.valid_email,
            auth_mode="env",
            default_project="SEC",
        )

    ro_srv, ro_port, ro_csrf = _start_gui_server(db_path, allow_write=False, offline=False)
    try:
        for route, body in (
            ("/api/jira/config", {"base_url": gui_jira_env["jira_url"], "user_email": state.valid_email, "default_project": "SEC", "auth_mode": "env"}),
            ("/api/jira/owners/import", {"csv_text": "target,jira_project,owner_email\n*,SEC,a@b.com\n"}),
            ("/api/jira/push", {"run_id": "gui-run-001", "patch_group_ids": ["act_openssl_gui"]}),
        ):
            st, _ = _gui_http_call(ro_port, "POST", route, csrf=ro_csrf, body=body)
            assert st == 403, f"Read-only mode must block {route} with 403"

        st_s, d_s = _gui_http_call(ro_port, "GET", "/api/jira/status", csrf=ro_csrf)
        assert st_s == 200 and d_s["allow_write"] is False

        st_p, d_p = _gui_http_call(
            ro_port, "POST", "/api/jira/preview", csrf=ro_csrf,
            body={"run_id": "gui-run-001", "patch_group_ids": ["act_openssl_gui"]},
        )
        assert st_p == 200 and d_p["result"]["counts"]["CREATE"] == 1
        assert state.write_request_count() == 0
    finally:
        ro_srv.shutdown()
        ro_srv.server_close()


def test_offline_mode_blocks_outbound_jira_routes_with_zero_http(gui_jira_env: Dict[str, Any]) -> None:
    db_path: Path = gui_jira_env["db_path"]
    state: MockJiraState = gui_jira_env["jira_state"]
    with VppDatabase(db_path, read_only=False) as db:
        upsert_jira_config(
            db,
            base_url=gui_jira_env["jira_url"],
            user_email=state.valid_email,
            auth_mode="env",
            default_project="SEC",
        )

    off_srv, off_port, off_csrf = _start_gui_server(db_path, allow_write=True, offline=True)
    calls_before = len(state.request_log)
    try:
        for route, body in (
            ("/api/jira/config", {"base_url": gui_jira_env["jira_url"], "user_email": state.valid_email, "default_project": "SEC", "auth_mode": "env"}),
            ("/api/jira/preview", {"run_id": "gui-run-001", "patch_group_ids": ["act_openssl_gui"]}),
            ("/api/jira/push", {"run_id": "gui-run-001", "patch_group_ids": ["act_openssl_gui"]}),
        ):
            st, data = _gui_http_call(off_port, "POST", route, csrf=off_csrf, body=body)
            assert st == 403, f"Offline mode must block {route} with 403"
            assert "VPP_JIRA_OFFLINE_BLOCKED" in json.dumps(data)
        assert len(state.request_log) == calls_before
    finally:
        off_srv.shutdown()
        off_srv.server_close()


def test_circuit_breaker_returns_http_409_and_zero_jira_writes(gui_jira_env: Dict[str, Any]) -> None:
    port, csrf = gui_jira_env["port"], gui_jira_env["csrf"]
    state: MockJiraState = gui_jira_env["jira_state"]

    st_c, _ = _gui_http_call(
        port, "POST", "/api/jira/config", csrf=csrf,
        body={
            "base_url": gui_jira_env["jira_url"],
            "user_email": state.valid_email,
            "default_project": "SEC",
            "auth_mode": "env",
            "max_create": 1,
        },
    )
    assert st_c == 200

    st_push, data = _gui_http_call(
        port, "POST", "/api/jira/push", csrf=csrf,
        body={"run_id": "gui-run-001", "patch_group_ids": ["act_openssl_gui", "act_curl_gui"]},
    )
    assert st_push == 409
    assert "VPP_JIRA_CIRCUIT_BREAKER" in json.dumps(data)
    assert data["planned_creates"] == 2 and data["max_create"] == 1
    assert state.write_request_count() == 0
