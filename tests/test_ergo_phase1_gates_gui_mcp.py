# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 1 Step 1.4 adversarial gate tests for GUI, MCP, OCC, template confinement, and HTTP hardening."""

from __future__ import annotations

from contextlib import contextmanager
from html.parser import HTMLParser
from datetime import date, timedelta
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List, Optional, Tuple

import pytest

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import surfaces_cmd
from vulnparse_pin.core.assets_context import (
    assert_decision_target_not_protected,
    prevalidate_emit_decision_target,
    upsert_decision,
    upsert_decision_in_directory,
    write_decision_fragment,
)
from vulnparse_pin.core.deferral_tx import DeferralTxRequest
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.core.handoff import build_remediation_handoff
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.mcp.tools import VALID_MCP_SCOPES, McpServerConfig, McpToolDispatcher
from vulnparse_pin.mcp.ui_app import _WORKBENCH_JS, _sanitize_html_label, render_workbench_html
from vulnparse_pin.reporting.renderer import _strip_ansi_and_control
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import get_shadow_assets, save_remediation_handoff
from vulnparse_pin.ui.gui_server import (
    GuiServerConfig,
    OccConflictError,
    VppGuiApp,
    VppGuiHttpServer,
    _safe_display_basename,
    create_gui_http_server,
)
from vulnparse_pin.utils.http_hardening import (
    redact_http_error_message,
    redact_http_error_payload,
    validate_http_security,
)


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))


def _future_iso_date(days: int = 90) -> str:
    return (date.today() + timedelta(days=days)).isoformat()


def _extract_html_script_bodies(doc: str) -> list[str]:
    """Extract bodies of <script>...</script> tags from HTML using stdlib HTMLParser."""

    class _ScriptBodyCollector(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.bodies: list[str] = []
            self._current: list[str] = []
            self._in_script = False

        def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
            if tag.lower() == "script":
                self._in_script = True
                self._current = []

        def handle_endtag(self, tag: str) -> None:
            if tag.lower() == "script" and self._in_script:
                self._in_script = False
                self.bodies.append("".join(self._current))
                self._current = []

        def handle_data(self, data: str) -> None:
            if self._in_script:
                self._current.append(data)

    parser = _ScriptBodyCollector()
    parser.feed(doc)
    return parser.bodies


def _seed_minimal_demo_db(ws_dir: Path) -> Path:
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = ws_dir / "vpp_ergo.db"
    out_dir = ws_dir / "demo_out"
    rc = cli_main(
        [
            "demo",
            "--db",
            str(db_path),
            "--output-dir",
            str(out_dir),
            "--profile",
            "bod-26-04",
            "--no-ui",
        ]
    )
    assert rc == 0
    with VppDatabase(db_path, read_only=False) as db:
        if not get_shadow_assets(db, "demo-current"):
            db.execute(
                """
                INSERT INTO assets (
                    run_id, asset_id, canonical_key, hostname, ip_address,
                    declared_criticality, derived_criticality, internet_facing,
                    owner, env_tags_json, inventory_status, matched_rule_id, open_ports_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    "demo-current",
                    "ast_shadow_ergo_01",
                    "ip:10.99.55.7",
                    "shadow-ergo.internal.test",
                    "10.99.55.7",
                    "medium",
                    "high",
                    False,
                    None,
                    "{}",
                    "unmatched_shadow",
                    None,
                    "[8080]",
                ],
            )
    return db_path


@contextmanager
def _running_gui_server(config: GuiServerConfig) -> Iterator[VppGuiHttpServer]:
    srv = create_gui_http_server(config, host="127.0.0.1", port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=3)


def _http_call(
    port: int,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        hdrs = dict(headers or {})
        conn.putrequest(method, path, skip_host=("Host" in hdrs), skip_accept_encoding=True)
        for k, v in hdrs.items():
            conn.putheader(k, v)
        if body is not None and "Content-Length" not in hdrs:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders()
        if body is not None:
            conn.send(body)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
    finally:
        conn.close()


def _assert_js_lexer_balanced(code: str) -> None:
    """Verify balanced JS delimiters respecting strings, regex literals, and comments."""
    stack: List[str] = []
    pairs = {"}": "{", ")": "(", "]": "["}
    i = 0
    n = len(code)
    in_str: Optional[str] = None
    in_line_comment = False
    in_block_comment = False
    in_regex = False
    in_regex_class = False
    prev_sig = ""
    regex_prev_tokens = frozenset(
        {"", "(", "[", "{", ",", ";", ":", "=", "!", "?", "&", "|", "+", "-", "*", "%", "^", "~", "<", ">"}
    )
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
                prev_sig = "STR"
            i += 1
            continue
        if in_regex:
            if ch == "\\":
                i += 2
                continue
            if ch == "[":
                in_regex_class = True
            elif ch == "]":
                in_regex_class = False
            elif ch == "/" and not in_regex_class:
                in_regex = False
                prev_sig = "REG"
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            i += 1
            continue
        if ch == "/" and prev_sig in regex_prev_tokens:
            in_regex = True
            in_regex_class = False
            i += 1
            continue
        if ch in ("{", "(", "["):
            stack.append(ch)
            prev_sig = ch
        elif ch in ("}", ")", "]"):
            assert stack and stack[-1] == pairs[ch], f"Unbalanced JS delimiter {ch!r} at offset {i}"
            stack.pop()
            prev_sig = ch
        elif not ch.isspace():
            prev_sig = "ID" if (ch.isalnum() or ch in ("_", "$")) else ch
        i += 1
    assert in_str is None, "Unterminated JS string literal"
    assert not in_regex, "Unterminated JS regex literal"
    assert not in_block_comment, "Unterminated JS block comment"
    assert not stack, f"Unclosed JS delimiters: {stack}"


# ---------------------------------------------------------------------------
# Gate 1: ERGO-P1-008 — Workbench HTML < 195 KB across all 4 modes + XSS/CSP/JS
# ---------------------------------------------------------------------------


def test_workbench_html_under_200kb_all_modes_and_xss_safe_header() -> None:
    """All 4 workbench HTML modes stay comfortably under 195 KB with zero innerHTML/URLs and valid JS."""
    xss_run_id = 'run-1"><script>alert(1)</script>'
    xss_csrf = 'tok"><img src=x onerror=alert(1)>'
    xss_snap = json.dumps({"schema_version": "vpp.simulator.v1", "title": "</script><script>alert(1)</script>"})

    modes: List[Tuple[str, Dict[str, Any], str]] = [
        ("mcp", {"mode": "mcp"}, "connect-src 'none'"),
        (
            "loopback-ro",
            {"mode": "loopback", "csrf_token": xss_csrf, "allow_write": False, "initial_run_id": xss_run_id},
            "connect-src 'self'",
        ),
        (
            "loopback-rw",
            {"mode": "loopback", "csrf_token": xss_csrf, "allow_write": True, "initial_run_id": xss_run_id},
            "connect-src 'self'",
        ),
        (
            "static-simulator",
            {"mode": "static-simulator", "embedded_snapshot_json": xss_snap, "initial_run_id": xss_run_id},
            "connect-src 'none'",
        ),
    ]

    node_bin = shutil.which("node")
    for label, kwargs, expected_connect_src in modes:
        doc = render_workbench_html(**kwargs)
        size_bytes = len(doc.encode("utf-8"))
        assert size_bytes < 195_000, f"{label} exceeded 195,000 byte budget: {size_bytes}"
        assert "innerHTML" not in doc and "innerhtml" not in doc.lower()
        assert "http://" not in doc.lower() and "https://" not in doc.lower()
        assert "default-src 'none'" in doc
        assert expected_connect_src in doc
        assert "object-src 'none'" in doc
        assert "base-uri 'none'" in doc
        assert "form-action 'none'" in doc
        assert "<script>alert(1)</script>" not in doc
        assert "<img src=x onerror=alert(1)>" not in doc

        scripts = _extract_html_script_bodies(doc)
        js_scripts = [s for s in scripts if s.strip() and not s.strip().startswith("{")]
        assert len(js_scripts) == 1, f"Expected 1 executable script in {label}"
        _assert_js_lexer_balanced(js_scripts[0])

        if node_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as fh:
                fh.write(js_scripts[0])
                js_path = Path(fh.name)
            try:
                proc = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True)
                assert proc.returncode == 0, f"node --check failed for {label}: {proc.stderr}"
            finally:
                js_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Gate 2: ERGO-P1-009 — OCC First-Create Race 409, Weak W/ Rejection, No Silent Refresh
# ---------------------------------------------------------------------------


def test_occ_first_create_race_409_no_silent_refresh_and_if_match_rejection(tmp_path: Path) -> None:
    """Absent-file first-create races fail closed with 409, weak W/ tags & misplaced preconditions return 400, and JS uses explicit reload."""
    ws = tmp_path / "occ_ws"
    db_path = _seed_minimal_demo_db(ws)
    decisions_path = ws / "decisions.yaml"
    assets_path = ws / "assets.yaml"
    future_exp = _future_iso_date(90)
    assert not decisions_path.exists()
    assert not assets_path.exists()

    cfg = GuiServerConfig(
        db_path=db_path,
        workspace_root=ws,
        assets_path=assets_path,
        decisions_path=decisions_path,
        allow_write=True,
        portable=True,
    )

    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token
        origin = f"http://127.0.0.1:{port}"
        base_hdrs = {
            "Content-Type": "application/json",
            "X-VPP-CSRF": csrf,
            "Origin": origin,
        }

        # 1. Decisions first-create with expected_decisions_sha256="absent" + If-None-Match: * succeeds (200)
        def_body_1 = json.dumps(
            {
                "method": "gui_propose_deferral",
                "params": {
                    "run_id": "demo-current",
                    "asset_pattern": "edge-api.acme.test",
                    "cve_or_rule_id": "CVE-2024-88001",
                    "status": "deferred",
                    "owner": "secops@acme.test",
                    "expires_at": future_exp,
                    "rationale": "First writer wins absent create.",
                    "assumptions": {"in_kev": False},
                    "expected_decisions_sha256": "absent",
                },
            }
        ).encode("utf-8")
        st1, hdrs1, raw1 = _http_call(
            port, "POST", "/api/rpc", headers={**base_hdrs, "If-None-Match": "*"}, body=def_body_1
        )
        assert st1 == 200, f"Expected 200 on uncontested absent create, got {st1}: {raw1}"
        dec_sha1 = json.loads(raw1.decode("utf-8"))["result"]["decisions_sha256"]
        assert dec_sha1.startswith("sha256:")
        assert hdrs1.get("etag") == f'"{dec_sha1}"'
        dec_bytes_v1 = decisions_path.read_bytes()

        # 2. Second concurrent writer with expected_decisions_sha256="absent" + If-None-Match: * -> 409 Conflict!
        def_body_2 = json.dumps(
            {
                "method": "gui_propose_deferral",
                "params": {
                    "run_id": "demo-current",
                    "asset_pattern": "edge-api.acme.test",
                    "cve_or_rule_id": "CVE-2024-88002",
                    "status": "deferred",
                    "owner": "secops@acme.test",
                    "expires_at": future_exp,
                    "rationale": "Second writer must not clobber.",
                    "assumptions": {"in_kev": False},
                    "expected_decisions_sha256": "absent",
                },
            }
        ).encode("utf-8")
        st2, hdrs2, raw2 = _http_call(
            port, "POST", "/api/rpc", headers={**base_hdrs, "If-None-Match": "*"}, body=def_body_2
        )
        assert st2 == 409, f"Expected 409 on absent-create race, got {st2}: {raw2}"
        obj2 = json.loads(raw2.decode("utf-8"))
        assert obj2["ok"] is False
        assert obj2["expected_sha256"] == "absent"
        assert obj2["current_sha256"] == dec_sha1
        assert hdrs2.get("etag") == f'"{dec_sha1}"'
        assert decisions_path.read_bytes() == dec_bytes_v1

        # 3. Assets first-create with expected_assets_sha256="absent" + If-None-Match: * succeeds (200), replay -> 409
        asset_body_1 = json.dumps(
            {
                "method": "gui_promote_shadow_asset",
                "params": {
                    "run_id": "demo-current",
                    "rule_id": "first-shadow-1",
                    "ip_address": "10.99.55.7",
                    "criticality": "high",
                    "expected_assets_sha256": "absent",
                },
            }
        ).encode("utf-8")
        st_a1, hdrs_a1, raw_a1 = _http_call(
            port, "POST", "/api/rpc", headers={**base_hdrs, "If-None-Match": "*"}, body=asset_body_1
        )
        assert st_a1 == 200, f"Expected 200 on first asset create, got {st_a1}: {raw_a1}"
        asset_sha1 = json.loads(raw_a1.decode("utf-8"))["result"]["assets_sha256"]
        assert hdrs_a1.get("etag") == f'"{asset_sha1}"'
        assets_bytes_v1 = assets_path.read_bytes()

        asset_body_2 = json.dumps(
            {
                "method": "gui_promote_shadow_asset",
                "params": {
                    "run_id": "demo-current",
                    "rule_id": "raced-shadow-2",
                    "ip_address": "10.99.55.8",
                    "criticality": "low",
                    "expected_assets_sha256": "absent",
                },
            }
        ).encode("utf-8")
        st_a2, hdrs_a2, raw_a2 = _http_call(
            port, "POST", "/api/rpc", headers={**base_hdrs, "If-None-Match": "*"}, body=asset_body_2
        )
        assert st_a2 == 409, f"Expected 409 on asset absent-create race, got {st_a2}: {raw_a2}"
        obj_a2 = json.loads(raw_a2.decode("utf-8"))
        assert obj_a2["ok"] is False
        assert obj_a2["expected_sha256"] == "absent"
        assert obj_a2["current_sha256"] == asset_sha1
        assert hdrs_a2.get("etag") == f'"{asset_sha1}"'
        assert assets_path.read_bytes() == assets_bytes_v1

        # 4. Weak W/ If-Match tag MUST be rejected fail-closed with 400 Bad Request
        st_weak, _, raw_weak = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={**base_hdrs, "If-Match": f'W/"{dec_sha1}"'},
            body=json.dumps(
                {
                    "method": "gui_propose_deferral",
                    "params": {
                        "run_id": "demo-current",
                        "asset_pattern": "edge-api.acme.test",
                        "cve_or_rule_id": "CVE-2024-88003",
                        "status": "deferred",
                        "owner": "secops@acme.test",
                        "expires_at": future_exp,
                        "rationale": "Weak tag must fail closed.",
                        "assumptions": {"in_kev": False},
                    },
                }
            ).encode("utf-8"),
        )
        assert st_weak == 400
        assert "weak" in json.loads(raw_weak.decode("utf-8"))["error"].lower()

        # 5. If-Match / If-None-Match on non-OCC read-only method MUST return 400 Bad Request
        for bad_precond in ({"If-Match": f'"{dec_sha1}"'}, {"If-None-Match": "*"}):
            st_ro, _, _ = _http_call(
                port,
                "POST",
                "/api/rpc",
                headers={**base_hdrs, **bad_precond},
                body=json.dumps({"method": "gui_list_runs", "params": {}}).encode("utf-8"),
            )
            assert st_ro == 400, f"Expected 400 for {bad_precond} on gui_list_runs, got {st_ro}"

        # 6. Combining If-Match + If-None-Match OR conflicting If-None-Match with hex body digest -> 400
        st_both, _, _ = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={**base_hdrs, "If-Match": f'"{dec_sha1}"', "If-None-Match": "*"},
            body=def_body_2,
        )
        assert st_both == 400

        st_mismatch, _, _ = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={**base_hdrs, "If-None-Match": "*"},
            body=json.dumps(
                {
                    "method": "gui_propose_deferral",
                    "params": {
                        "run_id": "demo-current",
                        "asset_pattern": "edge-api.acme.test",
                        "cve_or_rule_id": "CVE-2024-88004",
                        "status": "deferred",
                        "owner": "secops@acme.test",
                        "expires_at": future_exp,
                        "rationale": "Conflicting header and body.",
                        "assumptions": {"in_kev": False},
                        "expected_decisions_sha256": dec_sha1,
                    },
                }
            ).encode("utf-8"),
        )
        assert st_mismatch == 400

    # 7. Assets overlay dir assets.d/ absent-create race check (pre-lock + in-lock)
    ws_dir_ov = tmp_path / "occ_overlay_ws"
    db_ov = _seed_minimal_demo_db(ws_dir_ov)
    assets_d = ws_dir_ov / "assets.d"
    cfg_ov = GuiServerConfig(
        db_path=db_ov,
        workspace_root=ws_dir_ov,
        assets_path=assets_d,
        allow_write=True,
        portable=True,
    )
    with _running_gui_server(cfg_ov) as srv_ov:
        p_ov, c_ov = srv_ov.server_port, srv_ov.csrf_token
        h_ov = {"Content-Type": "application/json", "X-VPP-CSRF": c_ov, "Origin": f"http://127.0.0.1:{p_ov}"}
        st_ov1, _, _ = _http_call(
            p_ov,
            "POST",
            "/api/rpc",
            headers={**h_ov, "If-None-Match": "*"},
            body=json.dumps(
                {
                    "method": "gui_promote_shadow_asset",
                    "params": {
                        "run_id": "demo-current",
                        "rule_id": "ov-first",
                        "ip_address": "10.99.55.9",
                        "criticality": "medium",
                        "expected_assets_sha256": "absent",
                    },
                }
            ).encode("utf-8"),
        )
        assert st_ov1 == 200
        assert assets_d.is_dir()
        st_ov2, _, raw_ov2 = _http_call(
            p_ov,
            "POST",
            "/api/rpc",
            headers={**h_ov, "If-None-Match": "*"},
            body=json.dumps(
                {
                    "method": "gui_promote_shadow_asset",
                    "params": {
                        "run_id": "demo-current",
                        "rule_id": "ov-second",
                        "ip_address": "10.99.55.10",
                        "criticality": "low",
                        "expected_assets_sha256": "absent",
                    },
                }
            ).encode("utf-8"),
        )
        assert st_ov2 == 409
        obj_ov2 = json.loads(raw_ov2.decode("utf-8"))
        assert obj_ov2["expected_sha256"] == "absent"
        assert isinstance(obj_ov2["current_sha256"], str) and obj_ov2["current_sha256"].startswith("sha256:")

    # 8. MCP vpp_propose_deferral accepts expected_decisions_sha256="absent"
    ws_mcp = tmp_path / "occ_mcp_ws"
    db_mcp = _seed_minimal_demo_db(ws_mcp)
    dec_mcp = ws_mcp / "decisions.yaml"
    disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_mcp,
            workspace_root=ws_mcp,
            decisions_path=dec_mcp,
            allow_write=True,
            portable=True,
            mcp_scopes=frozenset({"read", "defer"}),
        )
    )
    res_mcp_1 = disp.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": "demo-current",
            "asset_pattern": "mcp-host.acme.test",
            "cve_or_rule_id": "CVE-2024-88010",
            "status": "deferred",
            "owner": "secops@acme.test",
            "expires_at": future_exp,
            "rationale": "First absent create via MCP.",
            "assumptions": {"in_kev": False},
            "expected_decisions_sha256": "absent",
        },
    )
    assert res_mcp_1.get("isError") is not True
    res_mcp_2 = disp.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": "demo-current",
            "asset_pattern": "mcp-host.acme.test",
            "cve_or_rule_id": "CVE-2024-88011",
            "status": "deferred",
            "owner": "secops@acme.test",
            "expires_at": future_exp,
            "rationale": "Second absent create must 409.",
            "assumptions": {"in_kev": False},
            "expected_decisions_sha256": "absent",
        },
    )
    assert res_mcp_2.get("isError") is True
    assert res_mcp_2["structuredContent"]["http_status"] == 409
    assert res_mcp_2["structuredContent"]["expected_sha256"] == "absent"

    # 9. Frontend JS uses buildOccPrecondition ("absent" + If-None-Match: *) and explicit "Reload Latest State" button on 409 (no silent refresh)
    assert "buildOccPrecondition" in _WORKBENCH_JS
    assert "renderOccConflictBanner" in _WORKBENCH_JS
    assert "Reload Latest State" in _WORKBENCH_JS
    assert '"If-None-Match": String.fromCharCode(42)' in _WORKBENCH_JS
    assert "refreshing overview" not in _WORKBENCH_JS


# ---------------------------------------------------------------------------
# Gate 3: ERGO-P1-011 + ERGO-P1-014 — HTTP 403 on FilePermissionError, Path Redaction, Non-Echo Secret
# ---------------------------------------------------------------------------


def test_gui_http_errors_map_403_and_never_leak_host_paths_or_allowed_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FilePermissionError maps to 403 on GET & POST; FilePathError stays 400; host paths & Allowed roots are redacted; auth_token_env never echoes raw secrets."""
    ws = tmp_path / "redact_ws"
    outside_dir = tmp_path / "secret_host_outside"
    outside_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_minimal_demo_db(ws)

    cfg = GuiServerConfig(
        db_path=db_path,
        workspace_root=ws,
        allow_write=False,
        portable=True,
    )

    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token
        origin = f"http://127.0.0.1:{port}"

        # 1. FilePathError (outside allowed) -> 400 Bad Request, preserves semantic reason, leaks ZERO host paths or Allowed roots
        st_fp, _, raw_fp = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={"Content-Type": "application/json", "X-VPP-CSRF": csrf, "Origin": origin},
            body=json.dumps(
                {
                    "method": "gui_inspect_triage_artifact",
                    "params": {"bundle_dir": str(outside_dir / "bundle")},
                }
            ).encode("utf-8"),
        )
        assert st_fp == 400
        err_fp = json.loads(raw_fp.decode("utf-8"))["error"]
        assert "outside allowed" in err_fp.lower()
        assert str(ws) not in err_fp
        assert str(outside_dir) not in err_fp
        assert str(tmp_path) not in err_fp
        assert "Resolved Path" not in err_fp
        assert "Allowed roots" not in err_fp

        # 2. FilePermissionError on POST /api/rpc -> 403 Forbidden + host path redacted
        def _raise_perm_post(_method: str, _params: Any = None) -> Dict[str, Any]:
            raise FilePermissionError(
                f"Decisions Config is not writable: {ws}/decisions.yaml\n"
                f"  Resolved Path : {ws}/decisions.yaml\n"
                f"  Allowed roots : {ws}"
            )

        monkeypatch.setattr(srv.gui_app, "dispatch", _raise_perm_post)
        st_403_post, _, raw_403_post = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={"Content-Type": "application/json", "X-VPP-CSRF": csrf, "Origin": origin},
            body=json.dumps({"method": "gui_list_runs", "params": {}}).encode("utf-8"),
        )
        assert st_403_post == 403
        err_403_post = json.loads(raw_403_post.decode("utf-8"))["error"]
        assert "not writable" in err_403_post.lower()
        assert str(ws) not in err_403_post
        assert "Resolved Path" not in err_403_post
        assert "Allowed roots" not in err_403_post

        # 3. FilePermissionError on GET /api/triage-runs -> 403 Forbidden + host path redacted
        st_403_get, _, raw_403_get = _http_call(port, "GET", "/api/triage-runs")
        assert st_403_get == 403
        err_403_get = json.loads(raw_403_get.decode("utf-8"))["error"]
        assert str(ws) not in err_403_get
        assert "Allowed roots" not in err_403_get

    # 4. MCP dispatcher redacts host paths / Allowed roots / Component / Forbidden component
    disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws,
            allow_write=False,
            portable=True,
            enforce_root_read=True,
        )
    )
    res_mcp = disp.call_tool("vpp_verify_manifest", {"manifest_path": str(outside_dir / "runmanifest.json")})
    assert res_mcp.get("isError") is True
    mcp_err = str(res_mcp["structuredContent"]["error"])
    assert str(ws) not in mcp_err
    assert str(outside_dir) not in mcp_err
    assert "Resolved Path" not in mcp_err
    assert "Allowed roots" not in mcp_err

    # 5. Direct helper unit check preserves semantic triage phrases while stripping paths
    sample_red = redact_http_error_message(
        f"Bundle exceeds 2097152 byte inspector cap at {Path.home()}/secret.bin\n"
        f"  Component : {os.getcwd()}/sub\n"
        f"  Allowed roots : {ws}",
        config=cfg,
    )
    assert "exceeds 2097152 byte inspector cap" in sample_red
    assert str(Path.home()) not in sample_red
    assert str(os.getcwd()) not in sample_red
    assert "Allowed roots" not in sample_red
    assert "Component" not in sample_red

    # 6. ERGO-P1-014: validate_http_security never echoes raw secret pasted into --auth-token-env
    leaked_secret = "sk-live-do-not-echo-secret-987654321"
    with pytest.raises(ValueError) as sec_exc:
        validate_http_security(host="127.0.0.1", port=8787, auth_token_env=leaked_secret)
    assert leaked_secret not in str(sec_exc.value)
    assert "valid environment variable name" in str(sec_exc.value).lower()


# ---------------------------------------------------------------------------
# Gate 4: ERGO-P1-016 + ERGO-P1-001 — template_dir excluded from allowed_roots & write-protected; portable env flows
# ---------------------------------------------------------------------------


def test_gui_template_dir_never_writable_and_excluded_from_allowed_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--template-dir is validated, excluded from writable allowed_roots, and write-protected across all GUI mutators; VULNPARSE_PIN_PORTABLE=1 propagates."""
    ws = tmp_path / "tpl_ws"
    db_path = _seed_minimal_demo_db(ws)
    ext_tpl = tmp_path / "external_templates"
    ext_tpl.mkdir(parents=True, exist_ok=True)
    (ext_tpl / "dossier.md.j2").write_text("# Custom\n", encoding="utf-8")

    in_ws_tpl = ws / "templates"
    in_ws_tpl.mkdir(parents=True, exist_ok=True)
    (in_ws_tpl / "dossier.md.j2").write_text("# In-WS Custom\n", encoding="utf-8")

    # 1. Capture GuiServerConfig from run_gui_command with external --template-dir + VULNPARSE_PIN_PORTABLE=1
    captured_gui: Dict[str, Any] = {}
    captured_mcp: Dict[str, Any] = {}
    monkeypatch.setenv("VULNPARSE_PIN_PORTABLE", "1")
    run_cwd = tmp_path / "portable_cwd"
    run_cwd.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(run_cwd)

    def _fake_serve_gui(cfg: GuiServerConfig, **_kw: Any) -> int:
        captured_gui["cfg"] = cfg
        return 0

    monkeypatch.setattr("vulnparse_pin.ui.gui_server.serve_gui", _fake_serve_gui)

    gui_ns = SimpleNamespace(
        portable=None,
        debug_path_policy=False,
        allow_write=True,
        host="127.0.0.1",
        port=8787,
        auth_token_env=None,
        allowed_hosts=None,
        workspace_root=None,
        db=str(db_path),
        run_id=None,
        assets=None,
        decisions=None,
        template_dir=str(ext_tpl),
        no_open=True,
        enforce_root_read=False,
        enforce_root_write=True,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        file_mode=0o600,
        dir_mode=0o700,
    )
    assert surfaces_cmd.run_gui_command(gui_ns) == 0
    gui_cfg: GuiServerConfig = captured_gui["cfg"]
    assert gui_cfg.portable is True
    assert gui_cfg.pfh is not None
    assert run_cwd.resolve() in gui_cfg.pfh.allowed_roots
    assert ext_tpl.resolve() not in gui_cfg.pfh.allowed_roots

    # Also verify ERGO-P1-001 in run_mcp_command with VULNPARSE_PIN_PORTABLE=1
    class _FakeMcpServer:
        def __init__(self, cfg: McpServerConfig) -> None:
            captured_mcp["cfg"] = cfg

        def serve_stdio(self) -> int:
            return 0

    monkeypatch.setattr("vulnparse_pin.mcp.server.VppMcpServer", _FakeMcpServer)
    mcp_ns = SimpleNamespace(
        portable=None,
        debug_path_policy=False,
        allow_write=False,
        mcp_scopes="read",
        transport="stdio",
        host="127.0.0.1",
        port=8765,
        auth_token_env=None,
        allowed_hosts=None,
        workspace_root=None,
        db=str(db_path),
        assets=None,
        decisions=None,
        enforce_root_read=False,
        enforce_root_write=True,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        file_mode=0o600,
        dir_mode=0o700,
    )
    assert surfaces_cmd.run_mcp_command(mcp_ns) == 0
    mcp_cfg: McpServerConfig = captured_mcp["cfg"]
    assert mcp_cfg.portable is True
    assert mcp_cfg.pfh is not None
    assert run_cwd.resolve() in mcp_cfg.pfh.allowed_roots

    # 2. run_gui_command and run_ui_command reject filesystem root, symlink, file, and missing --template-dir
    sym_tpl = tmp_path / "sym_templates"
    sym_tpl.symlink_to(ext_tpl)
    file_tpl = tmp_path / "not_a_dir.txt"
    file_tpl.write_text("file", encoding="utf-8")

    for bad_tpl in (str(Path("/")), str(sym_tpl), str(file_tpl), str(tmp_path / "missing_tpl_dir")):
        bad_gui = SimpleNamespace(**{**vars(gui_ns), "template_dir": bad_tpl})
        with pytest.raises(VppError):
            surfaces_cmd.run_gui_command(bad_gui)

    fake_textual = SimpleNamespace()

    class _StubVppApp:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self._exception = None

        def run(self) -> None:
            return

    monkeypatch.setitem(sys.modules, "textual", fake_textual)
    monkeypatch.setitem(sys.modules, "vulnparse_pin.ui.app", SimpleNamespace(VppApp=_StubVppApp))
    for bad_tpl in (str(Path("/")), str(sym_tpl), str(file_tpl)):
        ui_ns = SimpleNamespace(
            portable=True,
            debug_path_policy=False,
            no_nvd=True,
            db=str(db_path),
            run_id=None,
            decisions=None,
            assets=None,
            output_dir=str(ws),
            template_dir=bad_tpl,
            forbid_symlinks_read=True,
            forbid_symlinks_write=True,
            enforce_root_read=False,
            enforce_root_write=True,
            file_mode=0o600,
            dir_mode=0o700,
        )
        with pytest.raises(VppError):
            surfaces_cmd.run_ui_command(ui_ns)

    # 3. Even when template_dir is INSIDE workspace_root, ALL 5 GUI mutators MUST refuse writing into it
    future_exp = _future_iso_date(90)
    app_in_ws = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            workspace_root=ws,
            template_dir=in_ws_tpl,
            allow_write=True,
            portable=True,
        )
    )
    with pytest.raises((ValueError, FilePathError)):
        app_in_ws.dispatch(
            "gui_create_handoff",
            {"run_id": "demo-current", "top_n": 1, "bundle_dir": str(in_ws_tpl / "evil_handoff")},
        )
    with pytest.raises((ValueError, FilePathError)):
        app_in_ws.dispatch(
            "gui_create_triage_plan",
            {"run_id": "demo-current", "output_dir": str(in_ws_tpl / "evil_plan")},
        )
    arts_dir = ws / "arts_ok"
    arts_dir.mkdir(parents=True, exist_ok=True)
    plan_res = app_in_ws.dispatch(
        "gui_create_triage_plan",
        {"run_id": "demo-current", "output_dir": str(ws / "plan_ok")},
    )
    with pytest.raises((ValueError, FilePathError)):
        app_in_ws.dispatch(
            "gui_pack_triage_evidence",
            {
                "plan": plan_res["triage_id"],
                "artifacts_dir": str(arts_dir),
                "output_dir": str(in_ws_tpl / "evil_pack"),
            },
        )

    app_dec_in_tpl = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            workspace_root=ws,
            template_dir=in_ws_tpl,
            decisions_path=in_ws_tpl / "decisions.yaml",
            assets_path=in_ws_tpl / "assets.yaml",
            allow_write=True,
            portable=True,
        )
    )
    with pytest.raises(FilePathError):
        app_dec_in_tpl.dispatch(
            "gui_propose_deferral",
            {
                "run_id": "demo-current",
                "asset_pattern": "edge-api.acme.test",
                "cve_or_rule_id": "CVE-2024-88099",
                "status": "deferred",
                "owner": "secops@acme.test",
                "expires_at": future_exp,
                "rationale": "Must not write into template_dir.",
                "assumptions": {"in_kev": False},
            },
        )
    with pytest.raises(FilePathError):
        app_dec_in_tpl.dispatch(
            "gui_promote_shadow_asset",
            {
                "run_id": "demo-current",
                "rule_id": "tpl-escape",
                "ip_address": "10.99.55.7",
                "criticality": "high",
            },
        )
    assert sorted(p.name for p in in_ws_tpl.iterdir()) == ["dossier.md.j2"]


# ---------------------------------------------------------------------------
# Gate 5: ERGO-P1-017 — Mutating POST /api/rpc methods require allowlisted Origin header
# ---------------------------------------------------------------------------


def test_gui_rpc_mutating_methods_require_origin_header_matching_rest_routes(tmp_path: Path) -> None:
    """All 6 mutating /api/rpc methods enforce single allowlisted Origin header (403 missing/spoofed, 400 duplicate), while read-only RPCs still allow omitted Origin."""
    ws = tmp_path / "origin_ws"
    db_path = _seed_minimal_demo_db(ws)
    future_exp = _future_iso_date(90)

    cfg = GuiServerConfig(
        db_path=db_path,
        workspace_root=ws,
        assets_path=ws / "assets.yaml",
        decisions_path=ws / "decisions.yaml",
        allow_write=True,
        portable=True,
    )

    mutating_cases: List[Tuple[str, Dict[str, Any]]] = [
        (
            "gui_propose_deferral",
            {
                "run_id": "demo-current",
                "asset_pattern": "edge-api.acme.test",
                "cve_or_rule_id": "CVE-2024-88201",
                "status": "deferred",
                "owner": "secops@acme.test",
                "expires_at": future_exp,
                "rationale": "Origin gate test.",
                "assumptions": {"in_kev": False},
            },
        ),
        (
            "gui_promote_shadow_asset",
            {
                "run_id": "demo-current",
                "rule_id": "origin-rule-1",
                "ip_address": "10.99.55.7",
                "criticality": "high",
            },
        ),
        ("gui_create_handoff", {"run_id": "demo-current", "top_n": 1}),
        ("gui_create_triage_plan", {"run_id": "demo-current", "output_dir": "kits/origin_test"}),
        (
            "gui_pack_triage_evidence",
            {"plan": "missing_plan", "artifacts_dir": "missing_arts", "output_dir": "ev/origin_test"},
        ),
        ("gui_verify_triage_bundle", {"target": "missing_bundle", "record_in_db": False}),
    ]

    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token
        good_origin = f"http://127.0.0.1:{port}"

        # 1. Read-only RPC without Origin continues to return 200 OK
        st_ro, _, raw_ro = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={"Content-Type": "application/json", "X-VPP-CSRF": csrf},
            body=json.dumps({"method": "gui_list_runs", "params": {}}).encode("utf-8"),
        )
        assert st_ro == 200 and json.loads(raw_ro.decode("utf-8"))["ok"] is True

        # 2. Every mutating /api/rpc method MUST reject missing Origin (403) and spoofed Origin (403)
        for method_name, params in mutating_cases:
            body_b = json.dumps({"method": method_name, "params": params}).encode("utf-8")

            st_miss, _, raw_miss = _http_call(
                port,
                "POST",
                "/api/rpc",
                headers={"Content-Type": "application/json", "X-VPP-CSRF": csrf},
                body=body_b,
            )
            assert st_miss == 403, f"Expected 403 for missing Origin on {method_name}, got {st_miss}: {raw_miss}"
            assert "missing origin" in json.loads(raw_miss.decode("utf-8"))["error"].lower()

            st_evil, _, raw_evil = _http_call(
                port,
                "POST",
                "/api/rpc",
                headers={
                    "Content-Type": "application/json",
                    "X-VPP-CSRF": csrf,
                    "Origin": "http://evil.example",
                },
                body=body_b,
            )
            assert st_evil == 403, f"Expected 403 for spoofed Origin on {method_name}, got {st_evil}: {raw_evil}"

        # 3. Duplicate Origin header on mutating /api/rpc -> 400 Bad Request
        dup_body = json.dumps({"method": "gui_create_handoff", "params": {"run_id": "demo-current", "top_n": 1}}).encode(
            "utf-8"
        )
        raw_req = (
            f"POST /api/rpc HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Origin: {good_origin}\r\n"
            f"Origin: {good_origin}\r\n"
            f"Content-Type: application/json\r\n"
            f"X-VPP-CSRF: {csrf}\r\n"
            f"Content-Length: {len(dup_body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + dup_body
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(raw_req)
            resp_raw = sock.recv(4096)
        assert resp_raw.startswith(b"HTTP/1.1 400 ")

        # 4. Trusted loopback Origin allows mutating /api/rpc to succeed (200)
        st_ok, _, raw_ok = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={
                "Content-Type": "application/json",
                "X-VPP-CSRF": csrf,
                "Origin": good_origin,
            },
            body=dup_body,
        )
        assert st_ok == 200 and json.loads(raw_ok.decode("utf-8"))["ok"] is True

        # Ensure rejected attempts never created assets.yaml or decisions.yaml
        assert not (ws / "assets.yaml").exists()
        assert not (ws / "decisions.yaml").exists()


# ---------------------------------------------------------------------------
# Gate 6: ERGO-P1-004 — 7-bit/8-bit ANSI, OSC, ESC+intermediate, BiDi sanitization
# ---------------------------------------------------------------------------


def test_deferral_and_renderer_strip_7bit_8bit_ansi_bidi_and_control_chars(tmp_path: Path) -> None:
    """Renderer, GUI deferral, and MCP deferral strip 7-bit/8-bit ANSI/OSC/ESC+intermediate/BiDi/Cf while preserving multiline rationale."""
    poisoned_single = "\x1b[31m\x9b1m\x1b]0;pwn\x07\x9d0;pwn2\x9c\x1b(Bedge-\u202eapi.acme.test"
    poisoned_multi = "Line 1 \x1b[31mclean\x1b[0m\n\x9d2;title\x9cLine 2 \u202esafe"

    assert _strip_ansi_and_control(poisoned_single, preserve_newlines=False) == "edge-api.acme.test"
    cleaned_multi = _strip_ansi_and_control(poisoned_multi, preserve_newlines=True)
    assert "\n" in cleaned_multi
    assert "\x1b" not in cleaned_multi and "\x9d" not in cleaned_multi and "\u202e" not in cleaned_multi

    ws = tmp_path / "san_ws"
    db_path = _seed_minimal_demo_db(ws)
    future_exp = _future_iso_date(90)

    gui_app = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            workspace_root=ws,
            decisions_path=ws / "gui_decisions.yaml",
            allow_write=True,
            portable=True,
        )
    )
    gui_res = gui_app.dispatch(
        "gui_propose_deferral",
        {
            "run_id": "demo-current",
            "asset_pattern": poisoned_single,
            "cve_or_rule_id": "\x9b31mCVE-2024-88301\u202e",
            "status": "deferred",
            "owner": "\x1b(Bsecops@acme.test\x1b]0;x\x07",
            "expires_at": future_exp,
            "rationale": poisoned_multi,
            "assumptions": {"in_kev": False},
        },
    )
    gdec = gui_res["decision"]
    assert gdec["asset_pattern"] == "edge-api.acme.test"
    assert gdec["cve_or_rule_id"] == "CVE-2024-88301"
    assert gdec["owner"] == "secops@acme.test"
    assert "\n" in gdec["rationale"]
    for val in (gdec["id"], gdec["asset_pattern"], gdec["cve_or_rule_id"], gdec["owner"], gdec["rationale"]):
        assert "\x1b" not in val and "\x9b" not in val and "\x9d" not in val and "\u202e" not in val

    disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws,
            decisions_path=ws / "mcp_decisions.yaml",
            allow_write=True,
            portable=True,
            mcp_scopes=frozenset({"read", "defer"}),
        )
    )
    mcp_res = disp.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": "demo-current",
            "asset_pattern": poisoned_single,
            "cve_or_rule_id": "\x9b31mCVE-2024-88302\u202e",
            "status": "deferred",
            "owner": "\x1b(Bsecops@acme.test\x1b]0;x\x07",
            "expires_at": future_exp,
            "rationale": poisoned_multi,
            "assumptions": {"in_kev": False},
        },
    )
    assert mcp_res.get("isError") is not True
    mdec = mcp_res["structuredContent"]["decision"]
    assert mdec["asset_pattern"] == "edge-api.acme.test"
    assert mdec["cve_or_rule_id"] == "CVE-2024-88302"
    assert mdec["owner"] == "secops@acme.test"
    assert "\n" in mdec["rationale"]
    for val in (mdec["id"], mdec["asset_pattern"], mdec["cve_or_rule_id"], mdec["owner"], mdec["rationale"]):
        assert "\x1b" not in val and "\x9b" not in val and "\x9d" not in val and "\u202e" not in val


# ---------------------------------------------------------------------------
# Loop 2 Regression Gates: LENS-C-04, LENS-C-05, LENS-C-06, LENS-C-08
# ---------------------------------------------------------------------------


def test_gui_promote_shadow_asset_if_none_match_empty_assets_d_succeeds_and_nonempty_409s(
    tmp_path: Path,
) -> None:
    """LENS-C-04: Pre-existing empty / .gitkeep-only assets.d/ succeeds under locked If-None-Match: *, while non-empty assets.d/ returns 409 with locked SHA-256."""
    wildcard_hdr = chr(42)

    # Case 1: Pre-existing truly empty assets.d/ succeeds (200), then replay 409s
    ws_empty = tmp_path / "empty_assets_d_ws"
    db_empty = _seed_minimal_demo_db(ws_empty)
    empty_assets_d = ws_empty / "assets.d"
    empty_assets_d.mkdir(parents=True, exist_ok=True)
    assert list(empty_assets_d.iterdir()) == []

    cfg_empty = GuiServerConfig(
        db_path=db_empty,
        workspace_root=ws_empty,
        assets_path=empty_assets_d,
        allow_write=True,
        portable=True,
    )
    with _running_gui_server(cfg_empty) as srv:
        port, csrf = srv.server_port, srv.csrf_token
        hdrs = {
            "Content-Type": "application/json",
            "X-VPP-CSRF": csrf,
            "Origin": f"http://127.0.0.1:{port}",
            "If-None-Match": wildcard_hdr,
        }
        st1, resp_h1, raw1 = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers=hdrs,
            body=json.dumps(
                {
                    "method": "gui_promote_shadow_asset",
                    "params": {
                        "run_id": "demo-current",
                        "rule_id": "empty-dir-first",
                        "ip_address": "10.99.55.11",
                        "criticality": "high",
                        "expected_assets_sha256": "absent",
                    },
                }
            ).encode("utf-8"),
        )
        assert st1 == 200, f"Expected 200 for pre-existing empty assets.d/, got {st1}: {raw1}"
        res1 = json.loads(raw1.decode("utf-8"))["result"]
        sha1 = res1["assets_sha256"]
        assert sha1.startswith("sha256:")
        assert resp_h1.get("etag") == f'"{sha1}"'
        yaml_files_after_1 = sorted(p.name for p in empty_assets_d.glob("*.yaml"))
        assert len(yaml_files_after_1) == 1

        # Replay on now non-empty assets.d/ MUST return 409 with locked current SHA-256
        st2, resp_h2, raw2 = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers=hdrs,
            body=json.dumps(
                {
                    "method": "gui_promote_shadow_asset",
                    "params": {
                        "run_id": "demo-current",
                        "rule_id": "empty-dir-second",
                        "ip_address": "10.99.55.12",
                        "criticality": "low",
                        "expected_assets_sha256": "absent",
                    },
                }
            ).encode("utf-8"),
        )
        assert st2 == 409, f"Expected 409 for non-empty assets.d/, got {st2}: {raw2}"
        obj2 = json.loads(raw2.decode("utf-8"))
        assert obj2["ok"] is False
        assert obj2["expected_sha256"] == "absent"
        assert obj2["current_sha256"] == sha1
        assert resp_h2.get("etag") == f'"{sha1}"'
        assert obj2["diagnostic"]["error_code"] == "VPP_OCC_CONFLICT"
        assert str(ws_empty) not in json.dumps(obj2)
        assert sorted(p.name for p in empty_assets_d.glob("*.yaml")) == yaml_files_after_1

    # Case 2: Pre-existing assets.d/ containing only .gitkeep succeeds (200), then replay 409s
    ws_keep = tmp_path / "gitkeep_assets_d_ws"
    db_keep = _seed_minimal_demo_db(ws_keep)
    keep_assets_d = ws_keep / "assets.d"
    keep_assets_d.mkdir(parents=True, exist_ok=True)
    (keep_assets_d / ".gitkeep").write_text("", encoding="utf-8")

    cfg_keep = GuiServerConfig(
        db_path=db_keep,
        workspace_root=ws_keep,
        assets_path=keep_assets_d,
        allow_write=True,
        portable=True,
    )
    with _running_gui_server(cfg_keep) as srv:
        port, csrf = srv.server_port, srv.csrf_token
        hdrs = {
            "Content-Type": "application/json",
            "X-VPP-CSRF": csrf,
            "Origin": f"http://127.0.0.1:{port}",
            "If-None-Match": wildcard_hdr,
        }
        st_k1, resp_hk1, raw_k1 = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers=hdrs,
            body=json.dumps(
                {
                    "method": "gui_promote_shadow_asset",
                    "params": {
                        "run_id": "demo-current",
                        "rule_id": "gitkeep-first",
                        "ip_address": "10.99.55.13",
                        "criticality": "medium",
                        "expected_assets_sha256": "absent",
                    },
                }
            ).encode("utf-8"),
        )
        assert st_k1 == 200, f"Expected 200 for .gitkeep-only assets.d/, got {st_k1}: {raw_k1}"
        sha_k1 = json.loads(raw_k1.decode("utf-8"))["result"]["assets_sha256"]
        assert sha_k1.startswith("sha256:")
        assert resp_hk1.get("etag") == f'"{sha_k1}"'

        st_k2, resp_hk2, raw_k2 = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers=hdrs,
            body=json.dumps(
                {
                    "method": "gui_promote_shadow_asset",
                    "params": {
                        "run_id": "demo-current",
                        "rule_id": "gitkeep-second",
                        "ip_address": "10.99.55.14",
                        "criticality": "low",
                        "expected_assets_sha256": "absent",
                    },
                }
            ).encode("utf-8"),
        )
        assert st_k2 == 409
        obj_k2 = json.loads(raw_k2.decode("utf-8"))
        assert obj_k2["current_sha256"] == sha_k1
        assert resp_hk2.get("etag") == f'"{sha_k1}"'


def test_mcp_propose_deferral_409_redacts_host_path_and_returns_mcp_diagnostic(
    tmp_path: Path,
) -> None:
    """LENS-C-05: MCP 409 conflicts never leak host paths or CLI 'vpp defer' recovery text and always attach redacted MCP diagnostic."""
    ws = tmp_path / "Secret Client (prod)" / "mcp_occ_ws"
    db_path = _seed_minimal_demo_db(ws)
    dec_path = ws / "decisions.yaml"
    future_exp = _future_iso_date(90)

    # Confirm DeferralTxRequest preserves CLI defaults for backward compatibility
    req_defaults = DeferralTxRequest(decisions_path=dec_path, entry={}, decisions_pfh=SimpleNamespace())
    assert req_defaults.diagnostic_surface == "cli"
    assert req_defaults.diagnostic_target is None

    disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws,
            decisions_path=dec_path,
            allow_write=True,
            portable=True,
            mcp_scopes=frozenset({"read", "defer"}),
        )
    )

    def _assert_clean_mcp_409(res: Dict[str, Any], *, expected_sha: str, current_sha: Optional[str]) -> None:
        assert res.get("isError") is True
        sc = res["structuredContent"]
        assert sc["http_status"] == 409
        assert sc["status"] == "conflict"
        assert sc["expected_sha256"] == expected_sha
        assert sc["current_sha256"] == current_sha
        diag = sc["diagnostic"]
        assert isinstance(diag, dict)
        assert diag["error_code"] == "VPP_OCC_CONFLICT"
        assert diag["details"]["target"] == "decisions.yaml"
        assert "expected_decisions_sha256" in diag["recovery_cmd"]
        txt = " ".join(str(c.get("text", "")) for c in res.get("content") or [])
        combined = txt + "\n" + json.dumps(sc)
        assert "vpp defer" not in combined.lower()
        for leaked in (str(tmp_path), str(ws), "Secret Client", "mcp_occ_ws"):
            assert leaked not in combined, f"Leaked {leaked!r} in MCP 409 payload: {combined}"

    # 1. Pre-lock 409 when file is absent but caller passed a non-absent digest
    stale_zero = "sha256:" + ("0" * 64)
    res_pre = disp.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": "demo-current",
            "asset_pattern": "mcp-host.acme.test",
            "cve_or_rule_id": "CVE-2024-88401",
            "status": "deferred",
            "owner": "secops@acme.test",
            "expires_at": future_exp,
            "rationale": "Pre-lock stale digest must 409 cleanly.",
            "assumptions": {"in_kev": False},
            "expected_decisions_sha256": stale_zero,
        },
    )
    _assert_clean_mcp_409(res_pre, expected_sha=stale_zero, current_sha=None)

    # 2. First create succeeds with expected_decisions_sha256="absent"
    res_ok = disp.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": "demo-current",
            "asset_pattern": "mcp-host.acme.test",
            "cve_or_rule_id": "CVE-2024-88402",
            "status": "deferred",
            "owner": "secops@acme.test",
            "expires_at": future_exp,
            "rationale": "Initial absent create.",
            "assumptions": {"in_kev": False},
            "expected_decisions_sha256": "absent",
        },
    )
    assert res_ok.get("isError") is not True
    dec_sha1 = res_ok["structuredContent"]["decisions_sha256"]
    dec_bytes_v1 = dec_path.read_bytes()

    # 3. Replay "absent" -> locked 409 from execute_transactional_deferral
    res_absent_409 = disp.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": "demo-current",
            "asset_pattern": "mcp-host.acme.test",
            "cve_or_rule_id": "CVE-2024-88403",
            "status": "deferred",
            "owner": "secops@acme.test",
            "expires_at": future_exp,
            "rationale": "Replay absent must 409 with MCP diagnostic.",
            "assumptions": {"in_kev": False},
            "expected_decisions_sha256": "absent",
        },
    )
    _assert_clean_mcp_409(res_absent_409, expected_sha="absent", current_sha=dec_sha1)

    # 4. Stale hex digest against existing decisions.yaml -> locked 409
    stale_f = "sha256:" + ("f" * 64)
    res_stale_409 = disp.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": "demo-current",
            "asset_pattern": "mcp-host.acme.test",
            "cve_or_rule_id": "CVE-2024-88404",
            "status": "deferred",
            "owner": "secops@acme.test",
            "expires_at": future_exp,
            "rationale": "Stale digest must 409 with MCP diagnostic.",
            "assumptions": {"in_kev": False},
            "expected_decisions_sha256": stale_f,
        },
    )
    _assert_clean_mcp_409(res_stale_409, expected_sha=stale_f, current_sha=dec_sha1)
    assert dec_path.read_bytes() == dec_bytes_v1


def test_http_error_redaction_handles_spaces_parens_unicode_workspace_config_and_409_diagnostic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LENS-C-06: Redaction strips spaced, parenthesized, Unicode, Windows, quoted, and workspace_config_path paths without corrupting semantic text, including recursively inside GUI 409 diagnostics."""
    cfg_mock = SimpleNamespace(
        workspace_root=tmp_path / "My Workspace (east)",
        workspace_config_path=Path("/custom_cfg_mount/team secret (prod)/vpp.yaml"),
        db_path=tmp_path / "My Workspace (east)" / "vpp.duckdb",
    )

    samples = [
        (
            "Cannot open /Users/alice/My Projects/client acme/subdir secret/file.yaml: permission denied",
            ["Users", "alice", "My Projects", "client acme", "subdir", "secret", "file.yaml"],
            ["Cannot open", "<redacted>", "permission denied"],
        ),
        (
            "Failed to read /mnt/prod (east)/db.duckdb (outside allowed directories)",
            ["/mnt", "prod", "east", "db.duckdb"],
            ["Failed to read", "<redacted>", "(outside allowed directories)"],
        ),
        (
            r"Path policy rejected C:\Program Files\Secret App\db.duckdb: outside allowed directories",
            ["C:\\", "Program", "Files", "Secret", "App", "db.duckdb"],
            ["Path policy rejected", "<redacted>", "outside allowed directories"],
        ),
        (
            "Refusing '/Users/alice/My Projects/café résumé (2026)/proj α/vpp.yaml' and "
            '"~/My Secrets (prod)/db.duckdb": "outside allowed directories"',
            ["Users", "alice", "My Projects", "café", "résumé", "2026", "proj", "My Secrets", "db.duckdb"],
            ["Refusing", "'<redacted>'", '"<redacted>"', '"outside allowed directories"'],
        ),
        (
            "Workspace config directory /custom_cfg_mount/team secret (prod) is not readable",
            ["custom_cfg_mount", "team secret", "prod"],
            ["Workspace config directory", "<redacted>", "is not readable"],
        ),
        (
            "Path policy rejected: \"outside allowed directories\" for 'triage_plan.json'",
            ["<redacted>"],
            ['Path policy rejected: "outside allowed directories"', "'triage_plan.json'"],
        ),
    ]
    for raw_msg, forbidden_tokens, required_tokens in samples:
        red = redact_http_error_message(raw_msg, config=cfg_mock)
        for tok in forbidden_tokens:
            assert tok not in red, f"Forbidden token {tok!r} survived in {red!r}"
        for tok in required_tokens:
            assert tok in red, f"Required semantic token {tok!r} corrupted in {red!r}"

    # Direct recursive payload check
    dirty_diag = {
        "error_code": "VPP_OCC_CONFLICT",
        "summary": "Conflict on /Users/alice/My Projects/client acme/decisions.yaml",
        "why_blocked": "File '/mnt/prod (east)/decisions.yaml' modified externally",
        "recovery_cmd": r"Inspect C:\Program Files\Secret App\decisions.yaml",
        "details": {
            "target": "/custom_cfg_mount/team secret (prod)/vpp.yaml",
            "notes": ["outside allowed directories", "/home/josé/café résumé/sub/file.yaml"],
        },
    }
    clean_diag = redact_http_error_payload(dirty_diag, config=cfg_mock)
    clean_diag_json = json.dumps(clean_diag)
    for tok in (
        "Users",
        "alice",
        "My Projects",
        "client acme",
        "/mnt",
        "prod",
        "east",
        "Program Files",
        "Secret App",
        "custom_cfg_mount",
        "team secret",
        "josé",
        "café",
    ):
        assert tok not in clean_diag_json, f"Leaked {tok!r} in redacted diagnostic: {clean_diag_json}"
    assert "outside allowed directories" in clean_diag_json
    assert clean_diag["error_code"] == "VPP_OCC_CONFLICT"

    # Live GUI 409 test: real deferral 409 + synthetic poisoned diagnostic recursive redaction
    ws = tmp_path / "My Workspace (east)" / "café_gui_ws"
    db_path = _seed_minimal_demo_db(ws)
    dec_path = ws / "decisions.yaml"
    ws_cfg_path = ws / "vpp.yaml"
    ws_cfg_path.write_text("workspace: {}\n", encoding="utf-8")
    future_exp = _future_iso_date(90)

    cfg = GuiServerConfig(
        db_path=db_path,
        workspace_root=ws,
        decisions_path=dec_path,
        workspace_config_path=ws_cfg_path,
        allow_write=True,
        portable=True,
    )
    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token
        hdrs = {
            "Content-Type": "application/json",
            "X-VPP-CSRF": csrf,
            "Origin": f"http://127.0.0.1:{port}",
            "If-None-Match": chr(42),
        }
        payload = {
            "method": "gui_propose_deferral",
            "params": {
                "run_id": "demo-current",
                "asset_pattern": "edge-api.acme.test",
                "cve_or_rule_id": "CVE-2024-88601",
                "status": "deferred",
                "owner": "secops@acme.test",
                "expires_at": future_exp,
                "rationale": "First write.",
                "assumptions": {"in_kev": False},
                "expected_decisions_sha256": "absent",
            },
        }
        st1, _, _ = _http_call(port, "POST", "/api/rpc", headers=hdrs, body=json.dumps(payload).encode("utf-8"))
        assert st1 == 200

        st2, _, raw2 = _http_call(port, "POST", "/api/rpc", headers=hdrs, body=json.dumps(payload).encode("utf-8"))
        assert st2 == 409
        body2 = json.loads(raw2.decode("utf-8"))
        body2_json = json.dumps(body2)
        assert body2["diagnostic"]["error_code"] == "VPP_OCC_CONFLICT"
        assert "Reload Latest State" in body2["diagnostic"]["recovery_cmd"]
        assert "vpp defer" not in body2_json.lower()
        for leaked in (str(tmp_path), str(ws), "My Workspace", "café_gui_ws"):
            assert leaked not in body2_json, f"Leaked {leaked!r} in GUI 409 response: {body2_json}"

        # Synthetic OccConflictError carrying host paths inside diagnostic must be recursively redacted by HTTP 409 builder
        def _raise_poisoned_409(_method: str, _params: Any = None) -> Dict[str, Any]:
            raise OccConflictError(
                f"Conflict on {ws_cfg_path}: expected sha256:{'a'*64}",
                expected_sha256="sha256:" + ("a" * 64),
                current_sha256="sha256:" + ("b" * 64),
                diagnostic={
                    "error_code": "VPP_OCC_CONFLICT",
                    "summary": f"Modified /mnt/prod (east)/decisions.yaml near {ws}",
                    "why_blocked": "Outside edit on '/Users/alice/My Projects/client acme/decisions.yaml'",
                    "recovery_cmd": f"Reload {ws_cfg_path} before retrying",
                    "details": {
                        "target": r"C:\Program Files\Secret App\decisions.yaml",
                    },
                },
            )

        monkeypatch.setattr(srv.gui_app, "dispatch", _raise_poisoned_409)
        st3, _, raw3 = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={
                "Content-Type": "application/json",
                "X-VPP-CSRF": csrf,
                "Origin": f"http://127.0.0.1:{port}",
            },
            body=json.dumps({"method": "gui_list_runs", "params": {}}).encode("utf-8"),
        )
        assert st3 == 409
        body3_obj = json.loads(raw3.decode("utf-8"))
        body3_json = raw3.decode("utf-8") + "\n" + json.dumps(body3_obj, ensure_ascii=False)
        for leaked in (
            str(ws),
            str(ws_cfg_path),
            "My Workspace",
            "café_gui_ws",
            "prod",
            "east",
            "Users",
            "alice",
            "My Projects",
            "client acme",
            "Program Files",
            "Secret App",
        ):
            assert leaked not in body3_json, f"Leaked {leaked!r} in recursive GUI 409 diagnostic: {body3_json}"


def test_ui_app_vex_conflict_override_lowercase_status_basename_labels_and_reload_banner_under_195kb() -> None:
    """LENS-C-08: UI matches lowercase 'conflict_override' + 'VEX_CONFLICT_OVERRIDE', strips / and \\ prefixes in labels, chains Promise.resolve(onReload()), and stays < 195 KB across all 4 modes."""
    # 1. Lowercase conflict_override + VEX_CONFLICT_OVERRIDE detection in workbench JS
    assert '=== "conflict_override"' in _WORKBENCH_JS
    assert "VEX_CONFLICT_OVERRIDE" in _WORKBENCH_JS
    assert "Promise.resolve(onReload()).then(" in _WORKBENCH_JS
    assert "return callServerTool(" in _WORKBENCH_JS

    # 2. Both _sanitize_html_label and _safe_display_basename strip / and \ directory prefixes cleanly
    label_cases = [
        ("/Users/alice/My Projects/vpp.duckdb", "vpp.duckdb"),
        (r"C:\Users\alice\My Projects\vpp.yaml", "vpp.yaml"),
        (r"C:\Users\alice\assets.d\\", "assets.d"),
        ("/tmp/secret/assets.d/", "assets.d"),
        ("/home/alice/\x1b[31msecret\x1b[0m/vpp\u202e.yaml", "vpp.yaml"),
        (None, None),
        ("", None),
        ("   ", None),
        ("/", None),
        ("C:\\", None),
        ("/tmp/secret/..", None),
    ]
    for raw_in, expected in label_cases:
        assert _sanitize_html_label(raw_in) == expected
        assert _safe_display_basename(raw_in) == expected

    # Rendered loopback HTML with raw Windows + POSIX paths only shows basenames
    lb_doc = render_workbench_html(
        mode="loopback",
        csrf_token="0" * 64,
        allow_write=False,
        db_display=r"C:\Users\alice\Secret Dir\vpp.duckdb",
        config_display="/mnt/prod (east)/vpp.yaml",
    )
    assert "vpp.duckdb" in lb_doc
    assert "vpp.yaml" in lb_doc
    for leaked in ("Users", "alice", "Secret Dir", "/mnt/prod", "(east)"):
        assert leaked not in lb_doc

    # 3. All 4 modes strictly < 195,000 bytes, zero forbidden DOM sinks or external URLs, valid JS
    mode_specs = [
        ("mcp", {"mode": "mcp"}),
        (
            "loopback-ro",
            {
                "mode": "loopback",
                "csrf_token": "0" * 64,
                "allow_write": False,
                "db_display": "vpp.duckdb",
                "config_display": "vpp.yaml",
            },
        ),
        (
            "loopback-rw",
            {
                "mode": "loopback",
                "csrf_token": "0" * 64,
                "allow_write": True,
                "db_display": "vpp.duckdb",
                "config_display": "vpp.yaml",
            },
        ),
        ("static-simulator", {"mode": "static-simulator", "embedded_snapshot_json": "{}"}),
    ]
    node_bin = shutil.which("node")
    for label, kwargs in mode_specs:
        doc = render_workbench_html(**kwargs)
        size_b = len(doc.encode("utf-8"))
        assert size_b < 195_000, f"{label} exceeded 195,000 byte cap: {size_b}"
        low = doc.lower()
        for sink in ("innerhtml", "outerhtml", "insertadjacenthtml", "document.write", "http://", "https://"):
            assert sink not in low, f"Forbidden token {sink!r} found in {label}"
        scripts = _extract_html_script_bodies(doc)
        js_scripts = [s for s in scripts if s.strip() and not s.strip().startswith("{")]
        assert len(js_scripts) == 1
        _assert_js_lexer_balanced(js_scripts[0])
        if node_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as fh:
                fh.write(js_scripts[0])
                js_path = Path(fh.name)
            try:
                proc = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True)
                assert proc.returncode == 0, f"node --check failed for {label}: {proc.stderr}"
            finally:
                js_path.unlink(missing_ok=True)

    # 4. If node is available, verify renderOccConflictBanner promise chaining behavior directly
    if node_bin:
        start_idx = _WORKBENCH_JS.find("function renderOccConflictBanner(")
        assert start_idx >= 0, "Could not locate renderOccConflictBanner in _WORKBENCH_JS"
        brace_start = _WORKBENCH_JS.find("{", start_idx)
        assert brace_start > start_idx
        depth = 0
        in_str: Optional[str] = None
        end_idx = -1
        idx = brace_start
        while idx < len(_WORKBENCH_JS):
            ch = _WORKBENCH_JS[idx]
            if in_str is not None:
                if ch == "\\":
                    idx += 2
                    continue
                if ch == in_str:
                    in_str = None
                idx += 1
                continue
            if ch in ('"', "'", "`"):
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end_idx = idx + 1
                    break
            idx += 1
        assert end_idx > brace_start, "Failed to extract balanced renderOccConflictBanner body"
        fn_src = _WORKBENCH_JS[start_idx:end_idx]
        harness_js = (
            "function clearNode(n){ n.children = []; n.textContent = ''; }\n"
            "function el(tag, cls, txt){ return { tag: tag, cls: cls, textContent: txt || '', children: [], attrs: {}, listeners: {}, "
            "setAttribute: function(k,v){ this.attrs[k]=v; }, appendChild: function(c){ this.children.push(c); }, "
            "addEventListener: function(ev, fn){ this.listeners[ev]=fn; } }; }\n"
            "function applyGlossary(n){ return n; }\n"
            + fn_src
            + "\n"
            "(async function(){\n"
            "  var c1 = el('div');\n"
            "  renderOccConflictBanner(c1, 'decisions', { expectedSha256: 'absent', currentSha256: 'sha256:abc' }, function(){ return Promise.resolve({ ok: true }); });\n"
            "  var btn1 = c1.children[0].children[c1.children[0].children.length - 1];\n"
            "  btn1.listeners.click();\n"
            "  await Promise.resolve(); await Promise.resolve();\n"
            "  if (c1.textContent.indexOf('Reloaded latest decisions state') < 0) { throw new Error('Expected settled success text, got: ' + c1.textContent); }\n"
            "  var c2 = el('div');\n"
            "  renderOccConflictBanner(c2, 'assets', {}, function(){ return Promise.reject(new Error('offline')); });\n"
            "  var btn2 = c2.children[0].children[c2.children[0].children.length - 1];\n"
            "  btn2.listeners.click();\n"
            "  await Promise.resolve(); await Promise.resolve(); await Promise.resolve();\n"
            "  if (c2.textContent.indexOf('Reload failed') < 0 || c2.textContent.indexOf('offline') < 0) { throw new Error('Expected rejection text, got: ' + c2.textContent); }\n"
            "  var c3 = el('div');\n"
            "  renderOccConflictBanner(c3, 'assets', {}, function(){ return Promise.resolve(null); });\n"
            "  var btn3 = c3.children[0].children[c3.children[0].children.length - 1];\n"
            "  btn3.listeners.click();\n"
            "  await Promise.resolve(); await Promise.resolve();\n"
            "  if (c3.textContent.indexOf('Reload failed') < 0) { throw new Error('Expected null-result failure text, got: ' + c3.textContent); }\n"
            "})().catch(function(e){ console.error(e); process.exit(1); });\n"
        )
        proc_h = subprocess.run([node_bin, "-e", harness_js], capture_output=True, text=True)
        assert proc_h.returncode == 0, f"renderOccConflictBanner Node harness failed: {proc_h.stderr}"


# ---------------------------------------------------------------------------
# Loop 3 Gates: LC-L2-01, LC-L2-02, LC-L2-03, LC-L2-08
# ---------------------------------------------------------------------------


def test_http_hardening_linear_time_win_and_unc_redaction() -> None:
    """LC-L2-01: Redaction scales strictly linearly O(N) on adversarial UNC, Windows, POSIX, file://, and stop-word floods."""
    # Warm up regex caches before timing
    redact_http_error_message("\\\\a\\b C:\\a /a/b file:///a/b")

    def _best_ms(payload: str) -> Tuple[float, str]:
        best = float("inf")
        last_out = ""
        for _ in range(2):
            t0 = time.perf_counter()
            last_out = redact_http_error_message(payload)
            dt = (time.perf_counter() - t0) * 1000.0
            if dt < best:
                best = dt
        return best, last_out

    linear_cases = [
        ("unc", "\\\\a\\b ", ("\\\\a\\b", "\\a\\b")),
        ("win-drive", "C:\\a ", ("C:\\a", ":\\a")),
        ("posix", "/a/b ", ("/a/b",)),
        ("file-uri", "file:///a/b ", ("file:///a/b", "/a/b")),
        ("multi-slash", "//a/b ", ("//a/b", "/a/b")),
        ("backtick", "`/a/b` ", ("/a/b",)),
        ("nested-parens", "/a/b(c(d)) ", ("/a/b",)),
    ]
    for label, unit, forbidden_tokens in linear_cases:
        dt5, _ = _best_ms(unit * 5_000)
        dt10, out10 = _best_ms(unit * 10_000)
        ratio = dt10 / max(dt5, 0.001)
        assert dt10 < 200.0, f"{label} 10k redaction took {dt10:.2f}ms (cap 200ms)"
        assert ratio < 2.5 or dt10 < 15.0, (
            f"{label} redaction exhibited non-linear scaling: 5k={dt5:.2f}ms -> 10k={dt10:.2f}ms ({ratio:.2f}x)"
        )
        for forbidden in forbidden_tokens:
            assert forbidden not in out10, f"{label} leaked token {forbidden!r}"
        assert "<redacted>" in out10

    # Stop-word lookahead caching and unmatched paren tails must also stay strictly linear
    for label, p5, p10 in (
        (
            "stopword-with-sep",
            "/Users/a " + ("is " * 5_000) + "Prod/b",
            "/Users/a " + ("is " * 10_000) + "Prod/b",
        ),
        (
            "stopword-no-sep",
            "/Users/a " + ("is " * 5_000) + ": denied",
            "/Users/a " + ("is " * 10_000) + ": denied",
        ),
        (
            "unmatched-paren-tail",
            "/Users/a (" + ("() " * 5_000),
            "/Users/a (" + ("() " * 10_000),
        ),
    ):
        dt5, _ = _best_ms(p5)
        dt10, _ = _best_ms(p10)
        ratio = dt10 / max(dt5, 0.001)
        assert dt10 < 200.0, f"{label} 10k redaction took {dt10:.2f}ms (cap 200ms)"
        assert ratio < 2.5 or dt10 < 15.0, f"{label} non-linear scaling: {dt5:.2f}ms -> {dt10:.2f}ms ({ratio:.2f}x)"


def test_http_hardening_redacts_file_uri_colon_apostrophe_stopword_nested_parens_and_backticks() -> None:
    """LC-L2-03: Redacts file:// URIs, backtick paths, colon-prefixed POSIX paths, intra-word apostrophes, nested parens, and in-path stop words while preserving semantics."""
    samples: List[Tuple[str, List[str], List[str]]] = [
        (
            "Failed to open file:///Users/alice/secret/vpp.db: permission denied",
            ["file://", "Users", "alice", "secret", "vpp.db"],
            ["Failed to open <redacted>: permission denied"],
        ),
        (
            "Failed to open file:///C:/Users/alice/secret/vpp.db: permission denied",
            ["file://", "C:", "Users", "alice", "secret", "vpp.db"],
            ["Failed to open <redacted>: permission denied"],
        ),
        (
            "Failed to open file://localhost/Users/alice/My Projects/vpp.db: permission denied",
            ["file://", "localhost", "Users", "alice", "My Projects", "vpp.db"],
            ["Failed to open <redacted>: permission denied"],
        ),
        (
            "`/Users/alice/My Projects/vpp.toml` due to symlink",
            ["Users", "alice", "My Projects", "vpp.toml"],
            ["`<redacted>` due to symlink"],
        ),
        (
            "Error:/Users/alice/secret/vpp.db",
            ["Users", "alice", "secret", "vpp.db"],
            ["Error:<redacted>"],
        ),
        (
            "See https://example.com/path and Error:/Users/alice/secret/vpp.db",
            ["Users", "alice", "secret", "vpp.db"],
            ["https://example.com/path", "Error:<redacted>"],
        ),
        (
            "Cannot open /Users/O'Brien/secret/vpp.db: permission denied",
            ["Users", "O'Brien", "Brien", "secret", "vpp.db"],
            ["Cannot open <redacted>: permission denied"],
        ),
        (
            r"Cannot open C:\Users\O'Brien\secret\vpp.db: permission denied",
            ["C:", "Users", "O'Brien", "Brien", "secret", "vpp.db"],
            ["Cannot open <redacted>: permission denied"],
        ),
        (
            "Refusing '/Users/O'Brien/secret/vpp.db' due to symlink",
            ["Users", "O'Brien", "Brien", "secret", "vpp.db"],
            ["Refusing '<redacted>' due to symlink"],
        ),
        (
            "Failed to read /Users/alice/My Projects (prod (v2))/vpp.db (outside allowed directories)",
            ["Users", "alice", "My Projects", "prod", "v2", "vpp.db"],
            ["Failed to read <redacted> (outside allowed directories)"],
        ),
        (
            r"Path policy rejected C:\Program Files (x86 (legacy))\Secret\vpp.db: outside allowed directories",
            ["C:", "Program Files", "x86", "legacy", "Secret", "vpp.db"],
            ["Path policy rejected <redacted>: outside allowed directories"],
        ),
        (
            "/Users/alice/Client is Prod/secret/vpp.db: permission denied",
            ["Users", "alice", "Client", "Prod", "secret", "vpp.db"],
            ["<redacted>: permission denied"],
        ),
        (
            r"C:\Users\alice\Client is Prod\secret\vpp.db: permission denied",
            ["C:", "Users", "alice", "Client", "Prod", "secret", "vpp.db"],
            ["<redacted>: permission denied"],
        ),
        # Semantic zero-regression checks
        (
            "Path policy rejected: \"outside allowed directories\" for 'triage_plan.json'",
            ["<redacted>"],
            ['Path policy rejected: "outside allowed directories"', "'triage_plan.json'"],
        ),
        (
            "Re-read the latest digest (sha256:abc) via overview/read tool, verify external edits",
            ["<redacted>"],
            ["overview/read"],
        ),
    ]
    for raw, forbidden, required in samples:
        out = redact_http_error_message(raw)
        for tok in forbidden:
            assert tok not in out, f"Forbidden token {tok!r} leaked in {out!r} (from {raw!r})"
        for tok in required:
            assert tok in out, f"Required semantic token {tok!r} missing in {out!r} (from {raw!r})"


def test_mcp_and_gui_protect_vpp_toml_and_redact_custom_workspace_config_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LC-L2-02: Writable MCP & GUI protect vpp.toml, custom --config custom.toml, and .toml suffix with FilePathError; out-of-workspace --config is wired and redacted."""
    ws = tmp_path / "toml_prot_ws"
    db_path = _seed_minimal_demo_db(ws)

    vpp_toml = ws / "vpp.toml"
    vpp_sentinel = b'version = 1\ndb = "vpp_ergo.db"\n'
    vpp_toml.write_bytes(vpp_sentinel)

    custom_in_ws = ws / "custom.toml"
    custom_in_ws_sentinel = b'version = 1\nprofile = "bod-26-04"\n'
    custom_in_ws.write_bytes(custom_in_ws_sentinel)

    custom_non_toml = ws / "custom_ws_cfg.conf"
    custom_non_toml_sentinel = b"version = 1\n"
    custom_non_toml.write_bytes(custom_non_toml_sentinel)

    any_toml = ws / "other.toml"
    any_toml_sentinel = b'note = "keep"\n'
    any_toml.write_bytes(any_toml_sentinel)

    uncreated_toml = ws / "uncreated_export.toml"

    ext_cfg_dir = tmp_path / "out_of_ws_secret_cfg"
    ext_cfg_dir.mkdir(parents=True, exist_ok=True)
    ext_custom_cfg = ext_cfg_dir / "custom.toml"
    ext_custom_cfg.write_bytes(b'version = 1\noffline = true\n')

    # 1. surfaces_cmd.run_mcp_command wires _workspace_config_path -> McpServerConfig.workspace_config_path
    captured_mcp: Dict[str, Any] = {}

    class _CaptureMcpServer:
        def __init__(self, cfg: McpServerConfig) -> None:
            captured_mcp["cfg"] = cfg

        def serve_stdio(self) -> int:
            return 0

    monkeypatch.setattr("vulnparse_pin.mcp.server.VppMcpServer", _CaptureMcpServer)
    mcp_ns = SimpleNamespace(
        portable=True,
        debug_path_policy=False,
        allow_write=True,
        mcp_scopes=None,
        transport="stdio",
        host="127.0.0.1",
        port=8765,
        auth_token_env=None,
        allowed_hosts=None,
        workspace_root=str(ws),
        db=str(db_path),
        assets=None,
        decisions=None,
        enforce_root_read=True,
        enforce_root_write=True,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        file_mode=0o600,
        dir_mode=0o700,
        _workspace_config_path=ext_custom_cfg,
    )
    assert surfaces_cmd.run_mcp_command(mcp_ns) == 0
    assert captured_mcp["cfg"].workspace_config_path == ext_custom_cfg

    # 2. Writable MCP rejects exports/writes to vpp.toml, custom.toml, custom non-.toml config, and arbitrary .toml with FilePathError
    mcp_disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
            workspace_config_path=custom_in_ws,
        )
    )
    for target in (vpp_toml, custom_in_ws, any_toml, uncreated_toml):
        with pytest.raises(FilePathError):
            mcp_disp._assert_export_target_not_protected(target)
        with pytest.raises(FilePathError):
            mcp_disp._handle_export_dossier({"output_path": str(target), "format": "json"})
        res_err = mcp_disp.call_tool("vpp_export_dossier", {"output_path": str(target), "format": "json"})
        assert res_err.get("isError") is True

    mcp_disp_non_toml = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
            workspace_config_path=custom_non_toml,
        )
    )
    with pytest.raises(FilePathError):
        mcp_disp_non_toml._handle_export_dossier({"output_path": str(custom_non_toml), "format": "json"})

    # 3. Writable GUI forwards workspace_config_path to McpServerConfig and rejects writes to vpp.toml / custom.toml / .toml with FilePathError
    gui_app = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            workspace_root=ws,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
            workspace_config_path=custom_in_ws,
        )
    )
    assert gui_app.dispatcher.config.workspace_config_path == custom_in_ws
    for target in (vpp_toml, custom_in_ws, any_toml, uncreated_toml):
        with pytest.raises(FilePathError):
            gui_app._assert_not_protected_triage_target(target, label="triage kit")
        with pytest.raises(FilePathError):
            gui_app._authorize_gui_write_file(target, label="triage evidence archive")
        with pytest.raises(FilePathError):
            gui_app.dispatch("gui_create_triage_plan", {"run_id": "demo-current", "output_dir": str(target)})
        with pytest.raises(ValueError):
            assert_decision_target_not_protected(
                target,
                db_path=db_path,
                workspace_root=ws,
                workspace_config_path=custom_in_ws,
            )

    with pytest.raises(ValueError):
        assert_decision_target_not_protected(
            custom_non_toml,
            db_path=db_path,
            workspace_root=ws,
            workspace_config_path=custom_non_toml,
        )

    # All protected sentinel files remain byte-for-byte unchanged and uncreated .toml stays absent
    assert vpp_toml.read_bytes() == vpp_sentinel
    assert custom_in_ws.read_bytes() == custom_in_ws_sentinel
    assert custom_non_toml.read_bytes() == custom_non_toml_sentinel
    assert any_toml.read_bytes() == any_toml_sentinel
    assert not uncreated_toml.exists()

    # 4. MCP error referencing out-of-workspace --config redacts host path completely
    mcp_ext_disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws,
            allow_write=False,
            portable=True,
            enforce_root_read=True,
            workspace_config_path=ext_custom_cfg,
        )
    )
    res_ext = mcp_ext_disp.call_tool("vpp_verify_manifest", {"manifest_path": str(ext_custom_cfg)})
    assert res_ext.get("isError") is True
    err_ext = str(res_ext["structuredContent"]["error"])
    for leaked in (str(ext_cfg_dir), str(ext_custom_cfg), "out_of_ws_secret_cfg", "custom.toml"):
        assert leaked not in err_ext, f"Leaked {leaked!r} in MCP error: {err_ext!r}"
    # Also verify non-standard root out-of-workspace config prefix is redacted via config.workspace_config_path
    non_std_cfg = McpServerConfig(
        db_path=db_path,
        workspace_root=ws,
        workspace_config_path=Path("/custom_cfg_mount/team_secret/custom.toml"),
    )
    red_non_std = redact_http_error_message(
        "Workspace config /custom_cfg_mount/team_secret/custom.toml failed validation",
        config=non_std_cfg,
    )
    for leaked in ("custom_cfg_mount", "team_secret", "custom.toml"):
        assert leaked not in red_non_std, f"Leaked {leaked!r} in {red_non_std!r}"
    assert "<redacted>" in red_non_std


def test_workbench_html_worst_case_emoji_html_special_labels_and_long_run_id_under_195kb() -> None:
    """LC-L2-08: Worst-case multi-byte emoji/HTML-special labels and 256-char run_id stay strictly < 195 KB (< 193 KB), zero split entities, zero innerHTML, node --check valid."""
    worst_db = ("🔥" * 120) + ".duckdb"
    worst_cfg = "<&>\"'" * 30
    worst_run_id = "r" * 256

    san_db = _sanitize_html_label(worst_db)
    san_cfg = _sanitize_html_label(worst_cfg)
    assert san_db is not None and len(san_db.encode("utf-8")) <= 64
    assert san_cfg is not None and len(san_cfg.encode("utf-8")) <= 64
    # No truncated/split HTML entities
    assert re.fullmatch(r"(?:&(?:lt|gt|amp|quot|#x27);)+", san_cfg), f"Broken HTML entity in {san_cfg!r}"

    mode_specs = [
        (
            "mcp",
            {
                "mode": "mcp",
                "db_display": worst_db,
                "config_display": worst_cfg,
                "initial_run_id": worst_run_id,
            },
        ),
        (
            "loopback-ro",
            {
                "mode": "loopback",
                "csrf_token": "0" * 64,
                "allow_write": False,
                "db_display": worst_db,
                "config_display": worst_cfg,
                "initial_run_id": worst_run_id,
            },
        ),
        (
            "loopback-rw",
            {
                "mode": "loopback",
                "csrf_token": "0" * 64,
                "allow_write": True,
                "db_display": worst_db,
                "config_display": worst_cfg,
                "initial_run_id": worst_run_id,
            },
        ),
        (
            "static-simulator",
            {
                "mode": "static-simulator",
                "embedded_snapshot_json": "{}",
                "db_display": worst_db,
                "config_display": worst_cfg,
                "initial_run_id": worst_run_id,
            },
        ),
    ]

    node_bin = shutil.which("node")
    for label, kwargs in mode_specs:
        doc = render_workbench_html(**kwargs)
        size_b = len(doc.encode("utf-8"))
        assert size_b < 195_000, f"{label} worst-case exceeded 195,000 B gate: {size_b}"
        assert size_b < 193_000, f"{label} worst-case exceeded 193,000 B headroom target: {size_b}"
        low = doc.lower()
        for bad in ("innerhtml", "outerhtml", "insertadjacenthtml", "document.write", "http://", "https://"):
            assert bad not in low, f"Forbidden token {bad!r} found in {label}"
        if label != "mcp":
            m_run = re.search(r'<meta name="vpp-initial-run" content="([^"]*)">', doc)
            assert m_run is not None
            assert len(m_run.group(1).encode("utf-8")) <= 64
            assert ("r" * 65) not in m_run.group(1)

        scripts = _extract_html_script_bodies(doc)
        js_scripts = [s for s in scripts if s.strip() and not s.strip().startswith("{")]
        assert len(js_scripts) == 1
        sb = js_scripts[0]
        assert sb.strip().startswith("(function () {")
        assert sb.strip().endswith("})();")
        assert "var isRunSwitch = Boolean(state.runId && targetRunId && state.runId !== targetRunId);" in sb
        _assert_js_lexer_balanced(sb)
        if node_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as fh:
                fh.write(sb)
                js_path = Path(fh.name)
            try:
                proc = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True)
                assert proc.returncode == 0, f"node --check failed for {label}: {proc.stderr}"
            finally:
                js_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Loop 4 Final Remediation Gates: LC-L3-01, LC-L3-02, B3-01
# ---------------------------------------------------------------------------


def test_loop4_lc_l3_01_adjacent_paths_multi_slash_and_https_preservation() -> None:
    """LC-L3-01: Redacts adjacent Windows/file:// paths and multi-slash POSIX paths with zero leaks while preserving http(s):// URLs."""
    cases: List[Tuple[str, List[str], str]] = [
        (
            r"Conflict C:\Users\alice\a C:\Users\bob\secret\vpp.db",
            ["C:", ":\\", "Users", "alice", "bob", "secret", "vpp.db"],
            "Conflict <redacted> <redacted>",
        ),
        (
            "Failed file:///Users/alice/a file:///Users/bob/secret/vpp.db",
            ["file://", "/Users", "Users", "alice", "bob", "secret", "vpp.db"],
            "Failed <redacted> <redacted>",
        ),
        (
            "Failed on //Users/alice/secret/vpp.db and ///mnt/prod/vpp.db",
            ["//", "Users", "alice", "secret", "vpp.db", "mnt", "prod"],
            "Failed on <redacted> and <redacted>",
        ),
        (
            "See /Users/alice/dir https://example.com/ok",
            ["Users", "alice", "/dir"],
            "See <redacted> https://example.com/ok",
        ),
        (
            "See /Users/alice/dir http://example.com:8443/ok and //etc",
            ["Users", "alice", "/etc"],
            "See <redacted> http://example.com:8443/ok and <redacted>",
        ),
        (
            "Read file:///Users/alice/a https://example.com/ok",
            ["file://", "Users", "alice"],
            "Read <redacted> https://example.com/ok",
        ),
        (
            "Error://Users/alice/secret/vpp.db",
            ["Users", "alice", "secret", "vpp.db"],
            "Error:<redacted>",
        ),
        (
            "Comment // not a path and overview/read",
            ["<redacted>"],
            "Comment // not a path and overview/read",
        ),
    ]
    for raw, forbidden, expected_exact in cases:
        out = redact_http_error_message(raw)
        assert out == expected_exact, f"Unexpected redaction for {raw!r}: got {out!r}, expected {expected_exact!r}"
        for tok in forbidden:
            assert tok not in out, f"Forbidden token {tok!r} leaked in {out!r} (from {raw!r})"


def test_loop4_lc_l3_02_protected_vpp_toml_ancestor_dir_and_containment_across_mcp_gui_and_assets_context(
    tmp_path: Path,
) -> None:
    """LC-L3-02: Protects vpp.toml/.toml ancestors, direct bundle/triage dirs, bidirectional assets.d containment, and custom workspace_config_path across MCP, GUI, and assets_context."""
    ws = tmp_path / "lc_l3_02_ws"
    db_path = _seed_minimal_demo_db(ws)

    # Keep ws/vpp.toml and ws/custom.toml uncreated so ancestor/dir guards must fail closed BEFORE mkdir
    assert not (ws / "vpp.toml").exists()
    assert not (ws / "custom.toml").exists()

    mcp_disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )

    # 1. MCP vpp_export_dossier rejects vpp.toml/report.json & custom.toml/report.json
    for bad_export in ("vpp.toml/report.json", "custom.toml/report.json"):
        with pytest.raises(FilePathError):
            mcp_disp._handle_export_dossier({"output_path": bad_export, "format": "remediation-json"})
        res_exp = mcp_disp.call_tool(
            "vpp_export_dossier", {"output_path": bad_export, "format": "remediation-json"}
        )
        assert res_exp.get("isError") is True
    assert not (ws / "vpp.toml").exists()
    assert not (ws / "custom.toml").exists()

    # 2. MCP vpp_create_handoff rejects bundle_dir="vpp.toml", "custom.toml", and "vpp.toml/sub"
    for bad_bdir in ("vpp.toml", "custom.toml", "vpp.toml/sub"):
        with pytest.raises(FilePathError):
            mcp_disp._prevalidate_handoff_write_targets(None, bad_bdir)
        res_hof = mcp_disp.call_tool(
            "vpp_create_handoff",
            {"run_id": "demo-current", "top_n": 1, "bundle_dir": bad_bdir},
        )
        assert res_hof.get("isError") is True
    assert not (ws / "vpp.toml").exists()
    assert not (ws / "custom.toml").exists()

    # 3. MCP vpp_create_triage_plan rejects output_dir="vpp.toml", "custom.toml", and "vpp.toml/sub"
    for bad_tdir in ("vpp.toml", "custom.toml", "vpp.toml/sub"):
        with pytest.raises(FilePathError):
            mcp_disp._prevalidate_triage_output_dir(bad_tdir)
        res_tp = mcp_disp.call_tool(
            "vpp_create_triage_plan",
            {"run_id": "demo-current", "output_dir": bad_tdir},
        )
        assert res_tp.get("isError") is True
    assert not (ws / "vpp.toml").exists()
    assert not (ws / "custom.toml").exists()

    # 4. GUI gui_create_handoff, gui_create_triage_plan, gui_pack_triage_evidence reject vpp.toml/sub, vpp.toml/ev, vpp.toml/ev.tar.gz
    gui_app = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            workspace_root=ws,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
        )
    )
    for bad_gui_bdir in ("vpp.toml/sub", "vpp.toml", "custom.toml/sub"):
        with pytest.raises((ValueError, FilePathError)):
            gui_app.dispatch(
                "gui_create_handoff",
                {"run_id": "demo-current", "top_n": 1, "bundle_dir": bad_gui_bdir},
            )
    for bad_gui_tdir in ("vpp.toml/sub", "vpp.toml", "custom.toml/sub"):
        with pytest.raises(FilePathError):
            gui_app.dispatch(
                "gui_create_triage_plan",
                {"run_id": "demo-current", "output_dir": bad_gui_tdir},
            )

    # Create a real triage plan & artifacts dir so gui_pack_triage_evidence hits output_dir / archive_path guards directly
    valid_plan_dir = ws / "valid_triage_plan"
    plan_res = gui_app.dispatch(
        "gui_create_triage_plan",
        {"run_id": "demo-current", "output_dir": str(valid_plan_dir)},
    )
    triage_id = str(plan_res["triage_id"])
    art_dir = ws / "collected_arts"
    art_dir.mkdir()
    (art_dir / "note.log").write_text("clean host check\n", encoding="utf-8")

    with pytest.raises(FilePathError):
        gui_app.dispatch(
            "gui_pack_triage_evidence",
            {
                "plan": triage_id,
                "run_id": "demo-current",
                "artifacts_dir": str(art_dir),
                "output_dir": "vpp.toml/ev",
            },
        )
    with pytest.raises(FilePathError):
        gui_app.dispatch(
            "gui_pack_triage_evidence",
            {
                "plan": triage_id,
                "run_id": "demo-current",
                "artifacts_dir": str(art_dir),
                "output_dir": "ok_ev_dir",
                "archive_path": "vpp.toml/ev.tar.gz",
            },
        )
    assert not (ws / "vpp.toml").exists()
    assert not (ws / "custom.toml").exists()
    assert not (ws / "ok_ev_dir").exists()

    # 5. GUI gui_promote_shadow_asset with assets.d containing an empty valid-TOML --config file (and vpp.toml/assets.yaml)
    assets_d = ws / "assets.d"
    assets_d.mkdir()
    empty_toml_cfg = assets_d / "workspace.toml"
    empty_toml_cfg.write_bytes(b"")  # Empty file is valid TOML

    gui_assets_cfg_app = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            workspace_root=ws,
            assets_path=assets_d,
            workspace_config_path=empty_toml_cfg,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
        )
    )
    with pytest.raises(FilePathError):
        gui_assets_cfg_app.dispatch(
            "gui_promote_shadow_asset",
            {
                "run_id": "demo-current",
                "asset_id": "ast_shadow_ergo_01",
                "criticality": "high",
                "owner": "secops@example.test",
            },
        )
    assert empty_toml_cfg.read_bytes() == b""
    assert list(assets_d.iterdir()) == [empty_toml_cfg]

    gui_toml_anc_assets_app = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            workspace_root=ws,
            assets_path=ws / "vpp.toml" / "assets.yaml",
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
        )
    )
    with pytest.raises(FilePathError):
        gui_toml_anc_assets_app.dispatch(
            "gui_promote_shadow_asset",
            {
                "run_id": "demo-current",
                "asset_id": "ast_shadow_ergo_01",
                "criticality": "high",
                "owner": "secops@example.test",
            },
        )
    assert not (ws / "vpp.toml").exists()

    # 6. Direct assets_context helpers (upsert_decision, write_decision_fragment, upsert_decision_in_directory, prevalidate_emit_decision_target)
    custom_non_toml_yaml = ws / "custom_ws_profile.yaml"
    custom_non_toml_sentinel = b"version = 1\n"
    custom_non_toml_yaml.write_bytes(custom_non_toml_sentinel)

    dec_dir_containing_cfg = ws / "custom_dec.d"
    dec_dir_containing_cfg.mkdir()
    nested_non_toml_cfg = dec_dir_containing_cfg / "workspace.conf"
    nested_non_toml_cfg.write_bytes(custom_non_toml_sentinel)

    decision_entry = {
        "id": "dec-lc-l3-02-test",
        "asset_pattern": "shadow-ergo.internal.test",
        "cve_or_rule_id": "CVE-2026-4002",
        "status": "deferred",
        "rationale": "Protected workspace config guard regression test.",
        "owner": "secops@example.test",
        "created_at": date.today().isoformat(),
        "expires_at": _future_iso_date(60),
        "assumptions": {"in_kev": False, "max_epss": 0.5},
    }

    with pytest.raises(ValueError, match="Refusing protected"):
        upsert_decision(
            custom_non_toml_yaml,
            decision_entry,
            db_path=db_path,
            workspace_root=ws,
            workspace_config_path=custom_non_toml_yaml,
        )
    with pytest.raises(ValueError, match="Refusing protected"):
        write_decision_fragment(
            custom_non_toml_yaml,
            decision_entry,
            db_path=db_path,
            workspace_root=ws,
            workspace_config_path=custom_non_toml_yaml,
        )
    with pytest.raises(ValueError, match="Refusing protected"):
        write_decision_fragment(
            None,
            decision_entry,
            fragment_dir=dec_dir_containing_cfg,
            db_path=db_path,
            workspace_root=ws,
            workspace_config_path=nested_non_toml_cfg,
        )
    with pytest.raises(ValueError, match="Refusing protected"):
        upsert_decision_in_directory(
            dec_dir_containing_cfg,
            decision_entry,
            db_path=db_path,
            workspace_root=ws,
            workspace_config_path=nested_non_toml_cfg,
        )
    with pytest.raises(ValueError, match="Refusing protected"):
        upsert_decision(
            ws / "vpp.toml" / "decisions.yaml",
            decision_entry,
            db_path=db_path,
            workspace_root=ws,
        )
    with pytest.raises(ValueError, match="Refusing protected"):
        write_decision_fragment(
            ws / "custom.toml" / "frag.yaml",
            decision_entry,
            db_path=db_path,
            workspace_root=ws,
        )

    pfh = mcp_disp.pfh
    rt_stub = SimpleNamespace(
        pfh=pfh,
        cfg_yaml=None,
        cfg_yaml_path=None,
        cfg_score_path=None,
        cfg_topn_path=None,
        paths=SimpleNamespace(config_dir=ws),
    )
    with pytest.raises(ValueError, match="Refusing protected"):
        prevalidate_emit_decision_target(
            str(custom_non_toml_yaml),
            runtime=rt_stub,
            pfh=pfh,
            db_arg=str(db_path),
            workspace_config_path=custom_non_toml_yaml,
        )
    with pytest.raises(ValueError, match="Refusing protected"):
        prevalidate_emit_decision_target(
            str(dec_dir_containing_cfg),
            runtime=rt_stub,
            pfh=pfh,
            db_arg=str(db_path),
            workspace_config_path=nested_non_toml_cfg,
        )

    assert custom_non_toml_yaml.read_bytes() == custom_non_toml_sentinel
    assert nested_non_toml_cfg.read_bytes() == custom_non_toml_sentinel
    assert list(dec_dir_containing_cfg.iterdir()) == [nested_non_toml_cfg]
    assert not (ws / "vpp.toml").exists()
    assert not (ws / "custom.toml").exists()


def test_loop4_b3_01_mcp_scan_export_and_gui_export_diff_db_hint_never_leaks_host_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B3-01: Out-of-workspace & in-workspace DuckDB paths never leak host directories via recovery_cmd in MCP vpp_scan_and_diff (structuredContent + diff_events), MCP vpp_export_dossier, or GUI gui_render_export."""
    import vulnparse_pin.mcp.tools as mcp_tools_mod

    def _minimal_sarif_other_asset() -> Dict[str, Any]:
        return {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Trivy", "rules": []}},
                    "results": [
                        {
                            "ruleId": "CVE-2026-9901",
                            "level": "error",
                            "message": {"text": "Follow-up scan on unrelated host"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "unrelated_service/app.py"},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }

    scenarios = [
        (
            "out_of_workspace",
            tmp_path / "b3_01_out_ws",
            tmp_path / "secret_host_vault_dir" / "prod_secret.db",
            "prod_secret.db",
            ["secret_host_vault_dir", str(tmp_path)],
        ),
        (
            "in_workspace",
            tmp_path / "b3_01_in_ws",
            tmp_path / "b3_01_in_ws" / "nested_state" / "workspace.db",
            "nested_state/workspace.db",
            [str(tmp_path), "b3_01_in_ws"],
        ),
    ]

    for label, ws_dir, db_path, expected_hint, forbidden_fragments in scenarios:
        ws_dir.mkdir(parents=True, exist_ok=True)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        demo_out = tmp_path / f"demo_seed_{label}"
        rc = cli_main(
            [
                "demo",
                "--db",
                str(db_path),
                "--output-dir",
                str(demo_out),
                "--profile",
                "bod-26-04",
                "--no-ui",
            ]
        )
        assert rc == 0

        # Record a baseline handoff for demo-current whose touched asset will be absent from the follow-up SARIF scan
        with VppDatabase(db_path, read_only=False) as db:
            handoff = build_remediation_handoff(db, run_id="demo-current", top_n=1)
            save_remediation_handoff(db, handoff, metadata={"source": "test_b3_01"})

        scan_sarif = ws_dir / "followup_other_host.sarif"
        scan_sarif.write_text(json.dumps(_minimal_sarif_other_asset()), encoding="utf-8")

        disp = McpToolDispatcher(
            McpServerConfig(
                db_path=db_path,
                workspace_root=ws_dir,
                allow_write=True,
                portable=False,
                enforce_root_read=True,
                enforce_root_write=True,
                mcp_scopes=VALID_MCP_SCOPES,
            )
        )

        # 1. MCP vpp_scan_and_diff -> check BOTH structuredContent AND persisted diff_events!
        scan_res = disp.call_tool(
            "vpp_scan_and_diff",
            {"inputs": [scan_sarif.name], "baseline_run_id": "demo-current"},
        )
        assert scan_res.get("isError") is False, f"{label}: {scan_res}"
        sc = scan_res["structuredContent"]
        new_run_id = str(sc["run_id"])
        hv_list = (sc.get("diff") or {}).get("handoff_verifications") or []
        unverified_hvs = [h for h in hv_list if h.get("status") == "UNVERIFIED_ASSET_MISSING"]
        assert unverified_hvs, f"{label}: expected UNVERIFIED_ASSET_MISSING in {hv_list}"
        sc_rec_cmd = str((unverified_hvs[0].get("diagnostic") or {}).get("recovery_cmd") or "")
        assert f"--db {expected_hint}" in sc_rec_cmd, f"{label}: structuredContent recovery_cmd={sc_rec_cmd!r}"
        for bad_tok in (*forbidden_fragments, str(db_path.parent)):
            assert bad_tok not in sc_rec_cmd, f"{label}: leaked {bad_tok!r} in structuredContent recovery_cmd={sc_rec_cmd!r}"

        with VppDatabase(db_path, read_only=True) as ro_db:
            ev_rows = ro_db.execute(
                """
                SELECT details_json
                FROM diff_events
                WHERE target_run_id = ? AND category = 'handoff_verification'
                """,
                [new_run_id],
            ).fetchall()
        assert ev_rows, f"{label}: expected persisted handoff_verification row in diff_events"
        persisted_hvs = [json.loads(r[0]) for r in ev_rows if r and r[0]]
        persisted_unverified = [h for h in persisted_hvs if h.get("status") == "UNVERIFIED_ASSET_MISSING"]
        assert persisted_unverified, f"{label}: expected persisted UNVERIFIED_ASSET_MISSING in {persisted_hvs}"
        db_rec_cmd = str((persisted_unverified[0].get("diagnostic") or {}).get("recovery_cmd") or "")
        assert f"--db {expected_hint}" in db_rec_cmd, f"{label}: diff_events recovery_cmd={db_rec_cmd!r}"
        for bad_tok in (*forbidden_fragments, str(db_path.parent)):
            assert bad_tok not in db_rec_cmd, f"{label}: leaked {bad_tok!r} in diff_events recovery_cmd={db_rec_cmd!r}"

        # 2. MCP vpp_export_dossier -> verify DiffEngine.compare receives safe db_path_hint & produces leak-free recovery_cmd
        captured_export_diffs: List[Tuple[Optional[str], Any]] = []

        class _SpyExportDiffEngine(DiffEngine):
            def compare(self, *a: Any, **kw: Any) -> Any:
                rep = super().compare(*a, **kw)
                captured_export_diffs.append((kw.get("db_path_hint"), rep))
                return rep

        with monkeypatch.context() as mp:
            mp.setattr(mcp_tools_mod, "DiffEngine", _SpyExportDiffEngine)
            exp_res = disp.call_tool(
                "vpp_export_dossier",
                {"run_id": new_run_id, "format": "dossier-md", "output_path": "exported_dossier.md"},
            )
        assert exp_res.get("isError") is False, f"{label}: {exp_res}"
        assert captured_export_diffs, f"{label}: vpp_export_dossier did not invoke DiffEngine.compare"
        exp_hint, exp_rep = captured_export_diffs[-1]
        assert exp_hint == expected_hint, f"{label}: expected db_path_hint={expected_hint!r}, got {exp_hint!r}"
        exp_unverified = [
            hv for hv in (exp_rep.handoff_verifications or ()) if hv.status == "UNVERIFIED_ASSET_MISSING"
        ]
        assert exp_unverified, f"{label}: expected UNVERIFIED_ASSET_MISSING in export diff_report"
        exp_rec_cmd = str((exp_unverified[0].diagnostic or {}).get("recovery_cmd") or "")
        assert f"--db {expected_hint}" in exp_rec_cmd, f"{label}: export recovery_cmd={exp_rec_cmd!r}"
        for bad_tok in (*forbidden_fragments, str(db_path.parent)):
            assert bad_tok not in exp_rec_cmd, f"{label}: leaked {bad_tok!r} in export recovery_cmd={exp_rec_cmd!r}"

        # 3. GUI gui_render_export with custom --template-dir rendering {{ diff.handoff_verifications[0].diagnostic.recovery_cmd }}
        tpl_dir = tmp_path / f"b3_01_tpl_{label}"
        tpl_dir.mkdir(parents=True, exist_ok=True)
        (tpl_dir / "dossier.md.j2").write_text(
            "RECOVERY={{ diff.handoff_verifications[0].diagnostic.recovery_cmd }}\n",
            encoding="utf-8",
        )
        gui_app = VppGuiApp(
            GuiServerConfig(
                db_path=db_path,
                workspace_root=ws_dir,
                template_dir=tpl_dir,
                allow_write=False,
                portable=False,
                enforce_root_read=True,
                enforce_root_write=True,
            )
        )
        gui_exp = gui_app.dispatch("gui_render_export", {"run_id": new_run_id, "format": "dossier-md"})
        rendered = str(gui_exp.get("content") or "")
        assert rendered.startswith("RECOVERY="), f"{label}: unexpected template output {rendered!r}"
        assert f"--db {expected_hint}" in rendered, f"{label}: GUI export recovery_cmd={rendered!r}"
        for bad_tok in (*forbidden_fragments, str(db_path.parent)):
            assert bad_tok not in rendered, f"{label}: leaked {bad_tok!r} in GUI export={rendered!r}"


# ---------------------------------------------------------------------------
# Loop 5 Remediation Gate: LC-L4-01
# ---------------------------------------------------------------------------


def test_loop5_lc_l4_01_win32_extended_device_mixed_slash_and_possessive_redaction() -> None:
    """LC-L4-01: Redacts Win32 extended/device/UNC paths, mixed-slash Windows paths, and quoted/unquoted possessive apostrophes in strict O(N) time."""
    exact_cases: List[Tuple[str, List[str], str]] = [
        # 6 canonical LC-L4-01 repros
        (
            r"Failed on \\?\C:\Users\Alice\secret.db",
            ["\\\\?\\", "C:", ":\\", "Users", "Alice", "secret.db"],
            "Failed on <redacted>",
        ),
        (
            r"Failed on \\.\C:\Users\Alice\secret.db",
            ["\\\\.\\", "C:", ":\\", "Users", "Alice", "secret.db"],
            "Failed on <redacted>",
        ),
        (
            r"Failed on \\?\UNC\srv\share\alice\vpp.toml",
            ["\\\\?\\", "UNC", "srv", "share", "alice", "vpp.toml"],
            "Failed on <redacted>",
        ),
        (
            r"Failed on C:/Users/alice/this is not secret\vpp.toml",
            ["C:", "Users", "alice", "this", "not secret", "vpp.toml"],
            "Failed on <redacted>",
        ),
        (
            "Failed reading '/Users/James' Docs/secret.db'",
            ["Users", "James", "Docs", "secret.db"],
            "Failed reading '<redacted>'",
        ),
        (
            "Failed reading '/Users/devs'/secret.db'",
            ["Users", "devs", "secret.db"],
            "Failed reading '<redacted>'",
        ),
        # Forward-slash, device, file://, quoted, and unquoted possessive variants
        (
            r"Failed on \\?\C:/Users/Alice/secret.db",
            ["\\\\?\\", "C:", "Users", "Alice", "secret.db"],
            "Failed on <redacted>",
        ),
        (
            r"Failed on \\.\C:/Users/Alice/secret.db",
            ["\\\\.\\", "C:", "Users", "Alice", "secret.db"],
            "Failed on <redacted>",
        ),
        (
            r"Failed on \\.\UNC\srv\share\alice\vpp.toml",
            ["\\\\.\\", "UNC", "srv", "share", "alice", "vpp.toml"],
            "Failed on <redacted>",
        ),
        (
            r"Failed on //?/C:/Users/Alice/secret.db",
            ["//?/", "C:", "Users", "Alice", "secret.db"],
            "Failed on <redacted>",
        ),
        (
            r"Failed on //?/UNC/srv/share/alice/vpp.toml",
            ["//?/", "UNC", "srv", "share", "alice", "vpp.toml"],
            "Failed on <redacted>",
        ),
        (
            r"Failed on file://\\?\C:\Users\Alice\secret.db",
            ["file://", "\\\\?\\", "C:", "Users", "Alice", "secret.db"],
            "Failed on <redacted>",
        ),
        (
            r"Failed on file://\\?\UNC\srv\share\alice\vpp.toml",
            ["file://", "\\\\?\\", "UNC", "srv", "share", "alice", "vpp.toml"],
            "Failed on <redacted>",
        ),
        (
            r"Failed on '\\?\C:\Users\Alice\secret.db' and `\\?\UNC\srv\share\alice\vpp.toml`",
            ["\\\\?\\", "C:", "UNC", "srv", "share", "Alice", "alice", "secret.db", "vpp.toml"],
            "Failed on '<redacted>' and `<redacted>`",
        ),
        (
            r"Failed reading '\\?\C:\Users\James' Docs\secret.db' due to 'permission denied'",
            ["\\\\?\\", "C:", "Users", "James", "Docs", "secret.db"],
            "Failed reading '<redacted>' due to 'permission denied'",
        ),
        (
            "Failed reading '/Users/James' Docs/secret.db' due to 'permission denied'",
            ["Users", "James", "Docs", "secret.db"],
            "Failed reading '<redacted>' due to 'permission denied'",
        ),
        (
            "Failed reading '/Users/O'Brien/secret.db' and 'other message'",
            ["Users", "O'Brien", "Brien", "secret.db"],
            "Failed reading '<redacted>' and 'other message'",
        ),
        (
            "Failed reading '/Users/James' Docs'/secret.db' and '/Users/Bob' Files/other.db'",
            ["Users", "James", "Docs", "secret.db", "Bob", "Files", "other.db"],
            "Failed reading '<redacted>' and '<redacted>'",
        ),
        (
            "Failed reading /Users/James' Docs/secret.db: denied",
            ["Users", "James", "Docs", "secret.db"],
            "Failed reading <redacted>: denied",
        ),
        (
            "Failed reading /Users/devs'/secret.db",
            ["Users", "devs", "secret.db"],
            "Failed reading <redacted>",
        ),
        (
            r"Failed reading C:\Users\James' Docs\secret.db: denied",
            ["C:", "Users", "James", "Docs", "secret.db"],
            "Failed reading <redacted>: denied",
        ),
        (
            r"Failed reading C:\Users\devs'\secret.db",
            ["C:", "Users", "devs", "secret.db"],
            "Failed reading <redacted>",
        ),
        # Non-greedy preservation & URL preservation
        (
            "Failed reading '/Users/alice/a.db' via overview/read and 'permission denied'",
            ["Users", "alice", "a.db"],
            "Failed reading '<redacted>' via overview/read and 'permission denied'",
        ),
        (
            "Path '/Users/alice/a.db' exceeds users' quota",
            ["Users", "alice", "a.db"],
            "Path '<redacted>' exceeds users' quota",
        ),
        (
            "Message: 'failed on /Users/alice/secret.db' and 'other'",
            ["Users", "alice", "secret.db"],
            "Message: 'failed on <redacted>' and 'other'",
        ),
        (
            r"See \\?\C:\Users\Alice\secret.db and https://example.com/ok?v=1",
            ["\\\\?\\", "C:", "Users", "Alice", "secret.db"],
            "See <redacted> and https://example.com/ok?v=1",
        ),
        (
            "Failed reading '/Users/James' Docs/secret.db' see https://example.com/ok and 'permission denied'",
            ["Users", "James", "Docs", "secret.db"],
            "Failed reading '<redacted>' see https://example.com/ok and 'permission denied'",
        ),
    ]
    for raw, forbidden, expected_exact in exact_cases:
        out = redact_http_error_message(raw)
        assert out == expected_exact, (
            f"Unexpected redaction for {raw!r}: got {out!r}, expected {expected_exact!r}"
        )
        for tok in forbidden:
            assert tok not in out, f"Forbidden token {tok!r} leaked in {out!r} (from {raw!r})"

    # Linear-time O(N) scaling gates (5k -> 10k: < 200ms and < 2.5x with zero leaks)
    redact_http_error_message(r"\\?\C:\a \\.\C:\a \\?\UNC\s\p C:/a\b '/Users/a'")

    def _best_ms(payload: str) -> Tuple[float, str]:
        best = float("inf")
        last_out = ""
        for _ in range(2):
            t0 = time.perf_counter()
            last_out = redact_http_error_message(payload)
            dt = (time.perf_counter() - t0) * 1000.0
            if dt < best:
                best = dt
        return best, last_out

    flood_cases: List[Tuple[str, str, Tuple[str, ...]]] = [
        ("win32-ext-drive", r"\\?\C:\a ", (r"\\?\C:\a", "C:\\a", ":\\a")),
        ("win32-dev-drive", r"\\.\C:\a ", (r"\\.\C:\a", "C:\\a", ":\\a")),
        ("win32-ext-unc", r"\\?\UNC\s\p ", (r"\\?\UNC", "UNC", "\\s\\p")),
        ("win-mixed-slash", "C:/a\\b ", ("C:/a", "a\\b", "\\b")),
        ("quoted-posix-flood", "'/Users/a' ", ("/Users/a", "Users")),
        ("quoted-poss-space-flood", "'/Users/James' Docs/a' ", ("Users", "James", "Docs")),
        ("quoted-poss-sep-flood", "'/Users/devs'/a' ", ("Users", "devs")),
        ("unquoted-poss-flood", "/Users/a' ", ("/Users/a", "Users")),
    ]
    for label, unit, forbidden_tokens in flood_cases:
        dt5, _ = _best_ms(unit * 5_000)
        dt10, out10 = _best_ms(unit * 10_000)
        ratio = dt10 / max(dt5, 0.001)
        assert dt10 < 200.0, f"{label} 10k redaction took {dt10:.2f}ms (cap 200ms)"
        assert ratio < 2.5 or dt10 < 15.0, (
            f"{label} non-linear scaling: 5k={dt5:.2f}ms -> 10k={dt10:.2f}ms ({ratio:.2f}x)"
        )
        for forbidden in forbidden_tokens:
            assert forbidden not in out10, f"{label} leaked token {forbidden!r}"
        assert "<redacted>" in out10

    # Adversarial unclosed single-quote flood must also stay strictly linear O(N)
    dt5_unclosed, _ = _best_ms("'/Users/a'x" * 5_000)
    dt10_unclosed, _ = _best_ms("'/Users/a'x" * 10_000)
    ratio_unclosed = dt10_unclosed / max(dt5_unclosed, 0.001)
    assert dt10_unclosed < 200.0, f"unclosed-sq-flood took {dt10_unclosed:.2f}ms (cap 200ms)"
    assert ratio_unclosed < 2.5 or dt10_unclosed < 15.0, (
        f"unclosed-sq-flood non-linear scaling: 5k={dt5_unclosed:.2f}ms -> 10k={dt10_unclosed:.2f}ms ({ratio_unclosed:.2f}x)"
    )


# ---------------------------------------------------------------------------
# Loop 6 Remediation Gate: LC-R5-03
# ---------------------------------------------------------------------------


def test_loop6_lc_r5_03_spaced_leaf_colon_leaf_possessive_and_https_drive_segment() -> None:
    """LC-R5-03: Redacts spaced leaf filenames before `:`, leaf-level possessive apostrophes, and preserves http(s):// single-letter `:/` segments in strict O(N) time."""
    exact_cases: List[Tuple[str, List[str], str]] = [
        # 1. Spaced leaf filenames before `:` across POSIX, Windows, mixed-slash, file://, Win32 extended, and UNC
        (
            "Cannot open /Users/alice/my secret.db: permission denied",
            ["Users", "alice", "my secret", "secret.db"],
            "Cannot open <redacted>: permission denied",
        ),
        (
            r"Cannot open C:\Users\James Bond\secret key.pem: denied",
            ["C:", "Users", "James", "Bond", "secret", "key.pem"],
            "Cannot open <redacted>: denied",
        ),
        (
            r"Cannot open C:/Users/James Bond\secret key.pem: denied",
            ["C:", "Users", "James", "Bond", "secret", "key.pem"],
            "Cannot open <redacted>: denied",
        ),
        (
            "Cannot open file:///Users/alice/my secret.db: denied",
            ["file://", "Users", "alice", "my secret", "secret.db"],
            "Cannot open <redacted>: denied",
        ),
        (
            r"Cannot open \\?\C:\Users\James Bond\secret key.pem: denied",
            ["\\\\?\\", "C:", "Users", "James", "Bond", "secret", "key.pem"],
            "Cannot open <redacted>: denied",
        ),
        (
            r"Cannot open \\srv\share\James Bond\secret key.pem: denied",
            ["srv", "share", "James", "Bond", "secret", "key.pem"],
            "Cannot open <redacted>: denied",
        ),
        (
            "Cannot open /Users/alice/my secret (prod): permission denied",
            ["Users", "alice", "my secret", "(prod)"],
            "Cannot open <redacted>: permission denied",
        ),
        (
            "Cannot open /Users/alice/my secret.db:42: syntax error",
            ["Users", "alice", "my secret", "secret.db"],
            "Cannot open <redacted>:42: syntax error",
        ),
        # Clean breaks before adjacent drives, URI schemes, and prose diagnostic labels
        (
            r"Conflict C:\Users\alice\a C:\Users\bob\secret\vpp.db",
            ["C:", ":\\", "Users", "alice", "bob", "secret", "vpp.db"],
            "Conflict <redacted> <redacted>",
        ),
        (
            "See /Users/alice/dir https://example.com/ok",
            ["Users", "alice", "/dir"],
            "See <redacted> https://example.com/ok",
        ),
        (
            "Failed file:///Users/alice/a file:///Users/bob/secret/vpp.db",
            ["file://", "Users", "alice", "bob", "secret", "vpp.db"],
            "Failed <redacted> <redacted>",
        ),
        (
            "/Users/alice/vpp.db Reason: denied",
            ["Users", "alice", "vpp.db"],
            "<redacted> Reason: denied",
        ),
        (
            "/Users/alice/dir Reason: denied",
            ["Users", "alice", "/dir"],
            "<redacted> Reason: denied",
        ),
        (
            "/Users/alice/dir Error: permission denied",
            ["Users", "alice", "/dir"],
            "<redacted> Error: permission denied",
        ),
        (
            "/Users/alice/dir Details: outside allowed directories",
            ["Users", "alice", "/dir"],
            "<redacted> Details: outside allowed directories",
        ),
        (
            "/Users/alice/dir sha256:0123456789abcdef",
            ["Users", "alice", "/dir"],
            "<redacted> sha256:0123456789abcdef",
        ),
        (
            "/Users/alice/dir ftp://files.example.com/pub",
            ["Users", "alice", "/dir"],
            "<redacted> ftp://files.example.com/pub",
        ),
        (
            "/Users/alice/dir ssh://git@example.com/repo",
            ["Users", "alice", "/dir"],
            "<redacted> ssh://git@example.com/repo",
        ),
        (
            "/Users/alice/vpp.db host.example.com:8080",
            ["Users", "alice", "vpp.db"],
            "<redacted> host.example.com:8080",
        ),
        # 2. Leaf-level possessive apostrophes (unquoted & quoted) + enclosing quote preservation
        (
            "Failed reading /Users/alice/James' file.db (denied)",
            ["Users", "alice", "James", "file.db"],
            "Failed reading <redacted> (denied)",
        ),
        (
            r"Failed reading C:\Users\alice\James' file.db (denied)",
            ["C:", "Users", "alice", "James", "file.db"],
            "Failed reading <redacted> (denied)",
        ),
        (
            "Failed reading /Users/alice/James' secret file.db: permission denied",
            ["Users", "alice", "James", "secret", "file.db"],
            "Failed reading <redacted>: permission denied",
        ),
        (
            r"Failed reading C:\Users\alice\James' secret key.pem: denied",
            ["C:", "Users", "alice", "James", "secret", "key.pem"],
            "Failed reading <redacted>: denied",
        ),
        (
            "Failed reading file:///Users/alice/James' file.db (denied)",
            ["file://", "Users", "alice", "James", "file.db"],
            "Failed reading <redacted> (denied)",
        ),
        (
            "Failed reading '/Users/alice/James' file.db'",
            ["Users", "alice", "James", "file.db"],
            "Failed reading '<redacted>'",
        ),
        (
            "Failed reading '/Users/alice/James' file.db' due to 'permission denied'",
            ["Users", "alice", "James", "file.db"],
            "Failed reading '<redacted>' due to 'permission denied'",
        ),
        (
            "Message: 'failed on /Users/alice/secret.db' and 'other'",
            ["Users", "alice", "secret.db"],
            "Message: 'failed on <redacted>' and 'other'",
        ),
        (
            "Message: 'failed on /Users/alice/dir' file.db",
            ["Users", "alice", "/dir"],
            "Message: 'failed on <redacted>' file.db",
        ),
        (
            "Message: 'failed on /Users/alice/secret.db' via overview/read and 'other'",
            ["Users", "alice", "secret.db"],
            "Message: 'failed on <redacted>' via overview/read and 'other'",
        ),
        (
            r"Message: 'failed on C:\Users\alice\secret.db' and 'other'",
            ["C:", "Users", "alice", "secret.db"],
            "Message: 'failed on <redacted>' and 'other'",
        ),
        (
            "Path /Users/alice/James' file.db users' other.db",
            ["Users", "alice", "James", "file.db"],
            "Path <redacted> users' other.db",
        ),
        # 3. Preserve http(s):// URLs with single-letter `:/` segments while redacting leaked POSIX host roots
        (
            "See https://example.com/a:/Users/alice/secret.db",
            ["Users", "alice", "secret.db"],
            "See https://example.com/a:<redacted>",
        ),
        (
            "See https://example.com/v1/c:/foo/bar",
            ["<redacted>"],
            "See https://example.com/v1/c:/foo/bar",
        ),
        (
            "See http://example.com:8443/v1/c:/foo/bar",
            ["<redacted>"],
            "See http://example.com:8443/v1/c:/foo/bar",
        ),
        (
            "See HTTPS://EXAMPLE.COM/v1/c:/foo/bar",
            ["<redacted>"],
            "See HTTPS://EXAMPLE.COM/v1/c:/foo/bar",
        ),
        (
            "See https://example.com/v1/c:/etc/passwd",
            ["etc", "passwd"],
            "See https://example.com/v1/c:<redacted>",
        ),
        (
            "See https://example.com/a:/home/alice/vpp.db and https://example.com/v1/c:/foo/bar",
            ["home", "alice", "vpp.db"],
            "See https://example.com/a:<redacted> and https://example.com/v1/c:/foo/bar",
        ),
        (
            "See https://example.com/a:/c:/Users/alice/secret.db",
            ["Users", "alice", "secret.db"],
            "See https://example.com/a:/c:<redacted>",
        ),
        (
            "See https://example.com/a:/Users/alice/my secret.db: denied",
            ["Users", "alice", "my secret", "secret.db"],
            "See https://example.com/a:<redacted>: denied",
        ),
        (
            "See https://example.com/v1/c:/foo/bar and C:/Users/alice/secret.db",
            ["C:/", "Users", "alice", "secret.db"],
            "See https://example.com/v1/c:/foo/bar and <redacted>",
        ),
        (
            "Error:/Users/alice/secret/vpp.db",
            ["Users", "alice", "secret", "vpp.db"],
            "Error:<redacted>",
        ),
        (
            "Error:/custom/secret/vpp.db",
            ["custom", "secret", "vpp.db"],
            "Error:<redacted>",
        ),
    ]
    for raw, forbidden, expected_exact in exact_cases:
        out = redact_http_error_message(raw)
        assert out == expected_exact, (
            f"Unexpected redaction for {raw!r}: got {out!r}, expected {expected_exact!r}"
        )
        for tok in forbidden:
            assert tok not in out, f"Forbidden token {tok!r} leaked in {out!r} (from {raw!r})"

    # Known-prefix parity with spaced leaf before `:`, leaf possessive, and enclosing single quotes
    cfg_mock = SimpleNamespace(workspace_root=Path("/custom_ws_root_r6"))
    assert (
        redact_http_error_message(
            "Cannot open /custom_ws_root_r6/my secret.db: permission denied",
            config=cfg_mock,
        )
        == "Cannot open <redacted>: permission denied"
    )
    assert (
        redact_http_error_message(
            "Failed reading /custom_ws_root_r6/James' file.db (denied)",
            config=cfg_mock,
        )
        == "Failed reading <redacted> (denied)"
    )
    assert (
        redact_http_error_message(
            "Message: 'failed on /custom_ws_root_r6/dir' file.db",
            config=cfg_mock,
        )
        == "Message: 'failed on <redacted>' file.db"
    )

    # Linear-time O(N) scaling gates (5k -> 10k: < 200ms and < 2.5x with zero leaks)
    redact_http_error_message(
        "Cannot open /Users/a/my secret.db: denied https://example.com/a:/Users/a/b.db"
    )

    def _best_ms(payload: str) -> Tuple[float, str]:
        best = float("inf")
        last_out = ""
        for _ in range(2):
            t0 = time.perf_counter()
            last_out = redact_http_error_message(payload)
            dt = (time.perf_counter() - t0) * 1000.0
            if dt < best:
                best = dt
        return best, last_out

    flood_cases: List[Tuple[str, str, Tuple[str, ...], bool]] = [
        (
            "spaced-leaf-colon-posix",
            "/Users/a/my secret.db: denied ",
            ("Users", "my secret", "secret.db"),
            True,
        ),
        (
            "spaced-leaf-colon-win",
            r"C:\Users\a\secret key.pem: denied ",
            ("C:", "Users", "secret", "key.pem"),
            True,
        ),
        (
            "leaf-possessive-unquoted",
            "/Users/a/James' file.db (denied) ",
            ("Users", "James", "file.db"),
            True,
        ),
        (
            "leaf-possessive-quoted",
            "'/Users/a/James' file.db' ",
            ("Users", "James", "file.db"),
            True,
        ),
        (
            "enclosing-sq-flood",
            "Message: 'failed on /Users/a/secret.db' and 'other' ",
            ("Users", "secret.db"),
            True,
        ),
        (
            "https-drive-seg-benign",
            "https://example.com/v1/c:/foo/bar ",
            ("<redacted>",),
            False,
        ),
        (
            "https-drive-seg-leaked-root",
            "https://example.com/a:/Users/alice/secret.db ",
            ("Users", "alice", "secret.db"),
            True,
        ),
    ]
    for label, unit, forbidden_tokens, expect_redacted in flood_cases:
        dt5, _ = _best_ms(unit * 5_000)
        dt10, out10 = _best_ms(unit * 10_000)
        ratio = dt10 / max(dt5, 0.001)
        assert dt10 < 200.0, f"{label} 10k redaction took {dt10:.2f}ms (cap 200ms)"
        assert ratio < 2.5 or dt10 < 15.0, (
            f"{label} non-linear scaling: 5k={dt5:.2f}ms -> 10k={dt10:.2f}ms ({ratio:.2f}x)"
        )
        for forbidden in forbidden_tokens:
            assert forbidden not in out10, f"{label} leaked token {forbidden!r}"
        if expect_redacted:
            assert "<redacted>" in out10
        else:
            assert "https://example.com/v1/c:/foo/bar" in out10

    # Single-URL repeated `a:/` and unquoted possessive chain floods must also stay strictly O(N)
    for label, p5, p10 in (
        (
            "single-url-colon-slash-flood",
            "https://example.com/" + ("a:/" * 5_000),
            "https://example.com/" + ("a:/" * 10_000),
        ),
        (
            "possessive-chain-flood",
            "/Users/a " + ("b' " * 5_000) + "file.db",
            "/Users/a " + ("b' " * 10_000) + "file.db",
        ),
    ):
        dt5, _ = _best_ms(p5)
        dt10, _ = _best_ms(p10)
        ratio = dt10 / max(dt5, 0.001)
        assert dt10 < 200.0, f"{label} 10k redaction took {dt10:.2f}ms (cap 200ms)"
        assert ratio < 2.5 or dt10 < 15.0, (
            f"{label} non-linear scaling: 5k={dt5:.2f}ms -> 10k={dt10:.2f}ms ({ratio:.2f}x)"
        )


def test_loop7_lc_r6_01_linear_paren_lookahead_under_stopword_flood() -> None:
    """LC-R6-01: Memoized forward paren lookahead keeps stop-word floods before `(a)/b` strictly O(N)."""
    # Warm up regex caches
    assert redact_http_error_message("/a/x is is (a)/b") == "<redacted>"
    assert redact_http_error_message("C:/a is is (a)/b") == "<redacted>"
    assert redact_http_error_message("/a/x is is (denied)/b") == "<redacted> is is (denied)/b"

    def _best_ms(payload: str) -> Tuple[float, str]:
        best = float("inf")
        last_out = ""
        for _ in range(3):
            t0 = time.perf_counter()
            last_out = redact_http_error_message(payload)
            dt = (time.perf_counter() - t0) * 1000.0
            if dt < best:
                best = dt
        return best, last_out

    for label, prefix in (
        ("posix-stopword-paren-flood", "/a/x "),
        ("win-stopword-paren-flood", "C:/a "),
    ):
        dt5, out5 = _best_ms(prefix + ("is " * 5_000) + "(a)/b")
        dt10, out10 = _best_ms(prefix + ("is " * 10_000) + "(a)/b")
        assert out5 == "<redacted>" and out10 == "<redacted>"
        ratio_small = dt10 / max(dt5, 0.001)
        assert dt10 < 200.0, f"{label} 10k took {dt10:.2f}ms (cap 200ms)"
        assert ratio_small < 2.5 or dt10 < 15.0, (
            f"{label} 5k->10k non-linear: {dt5:.2f}ms -> {dt10:.2f}ms ({ratio_small:.2f}x)"
        )

        dt40, out40 = _best_ms(prefix + ("is " * 40_000) + "(a)/b")
        dt80, out80 = _best_ms(prefix + ("is " * 80_000) + "(a)/b")
        assert out40 == "<redacted>" and out80 == "<redacted>"
        ratio_large = dt80 / max(dt40, 0.001)
        assert dt80 < 200.0, f"{label} 80k took {dt80:.2f}ms (cap 200ms)"
        assert ratio_large < 2.5, (
            f"{label} 40k->80k non-linear: {dt40:.2f}ms -> {dt80:.2f}ms ({ratio_large:.2f}x)"
        )


def test_loop7_lc_r6_02_mcp_export_handoff_and_gui_handoff_protect_anchored_workspace_decisions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LC-R6-02: MCP export/handoff and GUI handoff protect anchored workspace_config.decisions even with cwd != workspace_root and overridden decisions_path."""
    from vulnparse_pin.core.workspace_config import WorkspaceConfig, load_workspace_config

    ws = tmp_path / "lc_r6_02_ws"
    db_path = _seed_minimal_demo_db(ws)
    other_cwd = tmp_path / "unrelated_cwd"
    other_cwd.mkdir()
    other_dec = ws / "other.yaml"
    other_dec.write_text("version: v2\ndecisions: []\n", encoding="utf-8")

    vpp_toml = ws / "vpp.toml"
    vpp_toml.write_text(
        'version = 1\ndb = "vpp_ergo.db"\ndecisions = "custom_waivers"\n',
        encoding="utf-8",
    )
    loaded_ws_cfg = load_workspace_config(vpp_toml)
    rel_ws_cfg = WorkspaceConfig(
        config_path=vpp_toml,
        workspace_root=ws,
        db=Path("vpp_ergo.db"),
        decisions=Path("custom_waivers"),
    )

    monkeypatch.chdir(other_cwd)
    custom_waivers_dir = ws / "custom_waivers"

    for ws_cfg_case in (loaded_ws_cfg, rel_ws_cfg):
        for dec_override in (other_dec, None):
            mcp_disp = McpToolDispatcher(
                McpServerConfig(
                    db_path=db_path,
                    workspace_root=ws,
                    decisions_path=dec_override,
                    workspace_config=ws_cfg_case,
                    workspace_config_path=vpp_toml,
                    allow_write=True,
                    portable=True,
                    enforce_root_read=True,
                    enforce_root_write=True,
                    mcp_scopes=VALID_MCP_SCOPES,
                )
            )
            gui_app = VppGuiApp(
                GuiServerConfig(
                    db_path=db_path,
                    workspace_root=ws,
                    decisions_path=dec_override,
                    workspace_config=ws_cfg_case,
                    workspace_config_path=vpp_toml,
                    allow_write=True,
                    portable=True,
                    enforce_root_read=True,
                    enforce_root_write=True,
                )
            )

            # 1. MCP vpp_export_dossier("custom_waivers/dossier.html") -> FilePathError
            with pytest.raises(FilePathError):
                mcp_disp._handle_export_dossier(
                    {"output_path": "custom_waivers/dossier.html", "format": "dossier-html"}
                )
            res_exp = mcp_disp.call_tool(
                "vpp_export_dossier",
                {"output_path": "custom_waivers/dossier.html", "format": "dossier-html"},
            )
            assert res_exp.get("isError") is True

            # 2. MCP vpp_create_handoff(output_path="custom_waivers/handoff.json") -> FilePathError
            with pytest.raises(FilePathError):
                mcp_disp._prevalidate_handoff_write_targets("custom_waivers/handoff.json", None)
            res_hof_out = mcp_disp.call_tool(
                "vpp_create_handoff",
                {"run_id": "demo-current", "top_n": 1, "output_path": "custom_waivers/handoff.json"},
            )
            assert res_hof_out.get("isError") is True

            # 3. MCP vpp_create_handoff(bundle_dir="custom_waivers") -> FilePathError
            with pytest.raises(FilePathError):
                mcp_disp._prevalidate_handoff_write_targets(None, "custom_waivers")
            res_hof_bdir = mcp_disp.call_tool(
                "vpp_create_handoff",
                {"run_id": "demo-current", "top_n": 1, "bundle_dir": "custom_waivers"},
            )
            assert res_hof_bdir.get("isError") is True

            # 4. GUI gui_create_handoff(bundle_dir="custom_waivers") -> FilePathError
            with pytest.raises(FilePathError):
                gui_app.dispatch(
                    "gui_create_handoff",
                    {"run_id": "demo-current", "top_n": 1, "bundle_dir": "custom_waivers"},
                )

            assert not custom_waivers_dir.exists()

    # Bidirectional containment when decisions is nested under a parent dir ("nested/custom_waivers")
    nested_ws_cfg = WorkspaceConfig(
        config_path=vpp_toml,
        workspace_root=ws,
        db=Path("vpp_ergo.db"),
        decisions=Path("nested/custom_waivers"),
    )
    mcp_nested = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws,
            decisions_path=None,
            workspace_config=nested_ws_cfg,
            workspace_config_path=vpp_toml,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )
    gui_nested = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            workspace_root=ws,
            decisions_path=None,
            workspace_config=nested_ws_cfg,
            workspace_config_path=vpp_toml,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
        )
    )
    with pytest.raises(FilePathError):
        mcp_nested._prevalidate_handoff_write_targets(None, "nested")
    with pytest.raises(FilePathError):
        gui_nested.dispatch(
            "gui_create_handoff",
            {"run_id": "demo-current", "top_n": 1, "bundle_dir": "nested"},
        )
    assert not (ws / "nested").exists()


def test_loop7_lc_r6_03_fragment_writers_protect_monolithic_workspace_decisions_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LC-R6-03: Fragment writers refuse clobbering monolithic workspace_config.decisions files while still allowing overlay directory emission."""
    from vulnparse_pin.core.workspace_config import WorkspaceConfig, load_workspace_config

    ws = tmp_path / "lc_r6_03_ws"
    db_path = _seed_minimal_demo_db(ws)
    other_cwd = tmp_path / "unrelated_cwd_r6_03"
    other_cwd.mkdir()

    custom_waivers_file = ws / "custom_waivers.yaml"
    sentinel_yaml = (
        "version: v2\n"
        "decisions:\n"
        "  - id: dec-keep\n"
        "    asset_pattern: web-prod.acme.test\n"
        "    cve_or_rule_id: CVE-2024-9999\n"
        "    status: deferred\n"
        "    rationale: Existing team waiver that must survive\n"
        "    owner: secops\n"
        f"    expires_at: '{_future_iso_date(120)}'\n"
    )
    custom_waivers_file.write_text(sentinel_yaml, encoding="utf-8")
    sentinel_bytes = custom_waivers_file.read_bytes()

    other_dec = ws / "other.yaml"
    other_dec.write_text("version: v2\ndecisions: []\n", encoding="utf-8")

    vpp_toml = ws / "vpp.toml"
    vpp_toml.write_text(
        'version = 1\ndb = "vpp_ergo.db"\ndecisions = "custom_waivers.yaml"\n',
        encoding="utf-8",
    )
    loaded_ws_cfg = load_workspace_config(vpp_toml)
    rel_ws_cfg = WorkspaceConfig(
        config_path=vpp_toml,
        workspace_root=ws,
        db=Path("vpp_ergo.db"),
        decisions=Path("custom_waivers.yaml"),
    )

    monkeypatch.chdir(other_cwd)
    future_exp = _future_iso_date(90)

    # Seed one valid triage plan & artifacts dir for GUI pack fragment emission tests
    seed_gui = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            workspace_root=ws,
            workspace_config=loaded_ws_cfg,
            workspace_config_path=vpp_toml,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
        )
    )
    plan_res = seed_gui.dispatch(
        "gui_create_triage_plan",
        {"run_id": "demo-current", "output_dir": str(ws / "plan_r6_03")},
    )
    triage_id = str(plan_res["triage_id"])
    arts_dir = ws / "arts_r6_03"
    arts_dir.mkdir()
    (arts_dir / "check.log").write_text("clean host check\n", encoding="utf-8")

    for ws_cfg_case in (loaded_ws_cfg, rel_ws_cfg):
        for dec_override in (other_dec, None):
            mcp_disp = McpToolDispatcher(
                McpServerConfig(
                    db_path=db_path,
                    workspace_root=ws,
                    decisions_path=dec_override,
                    workspace_config=ws_cfg_case,
                    workspace_config_path=vpp_toml,
                    allow_write=True,
                    portable=True,
                    enforce_root_read=True,
                    enforce_root_write=True,
                    mcp_scopes=VALID_MCP_SCOPES,
                )
            )
            gui_app = VppGuiApp(
                GuiServerConfig(
                    db_path=db_path,
                    workspace_root=ws,
                    decisions_path=dec_override,
                    workspace_config=ws_cfg_case,
                    workspace_config_path=vpp_toml,
                    allow_write=True,
                    portable=True,
                    enforce_root_read=True,
                    enforce_root_write=True,
                )
            )

            # 1. MCP vpp_propose_deferral(output_fragment=custom_waivers.yaml) -> FilePathError
            with pytest.raises(FilePathError):
                mcp_disp._handle_propose_deferral(
                    {
                        "asset_pattern": "web-prod.acme.test",
                        "cve_or_rule_id": "CVE-2024-3094",
                        "status": "deferred",
                        "rationale": "Attempted fragment overwrite",
                        "owner": "secops",
                        "expires_at": future_exp,
                        "assumptions": {"in_kev": False},
                        "output_fragment": str(custom_waivers_file),
                    }
                )
            res_mcp = mcp_disp.call_tool(
                "vpp_propose_deferral",
                {
                    "asset_pattern": "web-prod.acme.test",
                    "cve_or_rule_id": "CVE-2024-3094",
                    "status": "deferred",
                    "rationale": "Attempted fragment overwrite",
                    "owner": "secops",
                    "expires_at": future_exp,
                    "assumptions": {"in_kev": False},
                    "output_fragment": "custom_waivers.yaml",
                },
            )
            assert res_mcp.get("isError") is True

            # 2. GUI gui_pack_triage_evidence(emit_decision_fragment=custom_waivers.yaml) -> FilePathError
            with pytest.raises(FilePathError):
                gui_app.dispatch(
                    "gui_pack_triage_evidence",
                    {
                        "plan": triage_id,
                        "run_id": "demo-current",
                        "artifacts_dir": str(arts_dir),
                        "output_dir": str(ws / "ev_blocked_r6_03"),
                        "emit_decision_fragment": str(custom_waivers_file),
                    },
                )
            assert not (ws / "ev_blocked_r6_03").exists()

            # 3. prevalidate_emit_decision_target(custom_waivers.yaml) -> ValueError
            rt_stub = SimpleNamespace(
                pfh=mcp_disp.pfh,
                cfg_yaml=None,
                cfg_yaml_path=None,
                cfg_score_path=None,
                cfg_topn_path=None,
                paths=SimpleNamespace(config_dir=ws),
                workspace_config=ws_cfg_case,
                workspace_config_path=vpp_toml,
            )
            with pytest.raises(ValueError, match="Refusing protected"):
                prevalidate_emit_decision_target(
                    str(custom_waivers_file),
                    runtime=rt_stub,
                    pfh=mcp_disp.pfh,
                    db_arg=str(db_path),
                    workspace_config=ws_cfg_case,
                    workspace_config_path=vpp_toml,
                )

            assert custom_waivers_file.read_bytes() == sentinel_bytes

    # 4. Directory fragment emission into decisions.d and custom_waivers_dir MUST still succeed
    ws_dir_mode = tmp_path / "lc_r6_03_dir_ws"
    db_dir_mode = _seed_minimal_demo_db(ws_dir_mode)
    custom_waivers_dir = ws_dir_mode / "custom_waivers_dir"
    custom_waivers_dir.mkdir()
    dec_d_dir = ws_dir_mode / "decisions.d"
    dec_d_dir.mkdir()
    vpp_toml_dir = ws_dir_mode / "vpp.toml"
    vpp_toml_dir.write_text(
        'version = 1\ndb = "vpp_ergo.db"\ndecisions = "custom_waivers_dir"\n',
        encoding="utf-8",
    )
    ws_cfg_dir = load_workspace_config(vpp_toml_dir)

    mcp_dir = McpToolDispatcher(
        McpServerConfig(
            db_path=db_dir_mode,
            workspace_root=ws_dir_mode,
            decisions_path=custom_waivers_dir,
            workspace_config=ws_cfg_dir,
            workspace_config_path=vpp_toml_dir,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )
    for target_dir in (dec_d_dir, custom_waivers_dir):
        res_ok = mcp_dir.call_tool(
            "vpp_propose_deferral",
            {
                "asset_pattern": "web-prod.acme.test",
                "cve_or_rule_id": "CVE-2024-3094",
                "status": "deferred",
                "rationale": "Legitimate overlay fragment",
                "owner": "secops",
                "expires_at": future_exp,
                "assumptions": {"in_kev": False},
                "fragment_dir": str(target_dir),
            },
        )
        assert res_ok.get("isError") is not True, f"Expected overlay dir {target_dir} to succeed: {res_ok}"
        assert any(target_dir.glob("*.yaml"))

        rt_dir_stub = SimpleNamespace(
            pfh=mcp_dir.pfh,
            cfg_yaml=None,
            cfg_yaml_path=None,
            cfg_score_path=None,
            cfg_topn_path=None,
            paths=SimpleNamespace(config_dir=ws_dir_mode),
            workspace_config=ws_cfg_dir,
            workspace_config_path=vpp_toml_dir,
        )
        norm_p, is_dir_flag, _, _, _ = prevalidate_emit_decision_target(
            str(target_dir),
            runtime=rt_dir_stub,
            pfh=mcp_dir.pfh,
            db_arg=str(db_dir_mode),
            workspace_config=ws_cfg_dir,
            workspace_config_path=vpp_toml_dir,
        )
        assert norm_p == target_dir.resolve() and is_dir_flag is True

    gui_dir = VppGuiApp(
        GuiServerConfig(
            db_path=db_dir_mode,
            workspace_root=ws_dir_mode,
            decisions_path=custom_waivers_dir,
            workspace_config=ws_cfg_dir,
            workspace_config_path=vpp_toml_dir,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
        )
    )
    norm_gui_d, is_dir_gui_d, _, _, _ = gui_dir._prevalidate_emit_fragment_target(str(dec_d_dir))
    assert norm_gui_d == dec_d_dir.resolve() and is_dir_gui_d is True
    norm_gui_c, is_dir_gui_c, _, _, _ = gui_dir._prevalidate_emit_fragment_target(str(custom_waivers_dir))
    assert norm_gui_c == custom_waivers_dir.resolve() and is_dir_gui_c is True


def test_loop7_lc_r6_04_gui_pack_protects_artifacts_child_and_tui_export_protects_workspace_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LC-R6-04: GUI pack pre-validates out_dir/artifacts before mkdir, and TUI/CLI UI export rejects protected workspace targets."""
    from vulnparse_pin.core.workspace_config import load_workspace_config
    from vulnparse_pin.ui.app import VppApp

    # (a) GUI _handle_pack_triage_evidence rejects output_dir when workspace_config=None and
    # assets_path or decisions_path is an uncreated out_dir/artifacts BEFORE creating out_dir.
    ws_pack = tmp_path / "lc_r6_04_pack_ws"
    db_pack = _seed_minimal_demo_db(ws_pack)
    plan_gui = VppGuiApp(
        GuiServerConfig(
            db_path=db_pack,
            workspace_root=ws_pack,
            allow_write=True,
            portable=True,
            enforce_root_read=True,
            enforce_root_write=True,
        )
    )
    plan_out = plan_gui.dispatch(
        "gui_create_triage_plan",
        {"run_id": "demo-current", "output_dir": str(ws_pack / "plan_r6_04")},
    )
    triage_id = str(plan_out["triage_id"])
    arts_src = ws_pack / "arts_src_r6_04"
    arts_src.mkdir()
    (arts_src / "host.log").write_text("clean\n", encoding="utf-8")

    for field_name in ("assets_path", "decisions_path"):
        out_dir = ws_pack / f"ev_blocked_{field_name}"
        uncreated_artifacts = out_dir / "artifacts"
        assert not out_dir.exists()
        assert not uncreated_artifacts.exists()

        cfg_kwargs: Dict[str, Any] = {
            "db_path": db_pack,
            "workspace_root": ws_pack,
            "workspace_config": None,
            "workspace_config_path": None,
            "allow_write": True,
            "portable": True,
            "enforce_root_read": True,
            "enforce_root_write": True,
            field_name: uncreated_artifacts,
        }
        gui_pack = VppGuiApp(GuiServerConfig(**cfg_kwargs))
        with pytest.raises(FilePathError):
            gui_pack.dispatch(
                "gui_pack_triage_evidence",
                {
                    "plan": triage_id,
                    "run_id": "demo-current",
                    "artifacts_dir": str(arts_src),
                    "output_dir": str(out_dir),
                },
            )
        assert not out_dir.exists(), f"out_dir should not be created when {field_name}=out_dir/artifacts"

    # (b) VppApp._export_dossier and surfaces_cmd.run_ui_command reject protected workspace dirs/files
    ws_tui = tmp_path / "lc_r6_04_tui_ws"
    db_tui = _seed_minimal_demo_db(ws_tui)
    vpp_toml = ws_tui / "vpp.toml"
    vpp_toml.write_text(
        'version = 1\n'
        'db = "vpp_ergo.db"\n'
        'assets = "assets.d"\n'
        'decisions = "custom_waivers"\n'
        'intel_cache_dir = "intel_cache"\n'
        'output_dir = "reports"\n',
        encoding="utf-8",
    )
    ws_cfg = load_workspace_config(vpp_toml)
    vpp_toml_bytes = vpp_toml.read_bytes()

    protected_targets = (
        ws_tui / "assets.d",
        ws_tui / "custom_waivers",
        ws_tui / "intel_cache",
        vpp_toml,
    )
    for bad_out in protected_targets:
        app = VppApp(
            db_path=db_tui,
            run_id="demo-current",
            output_dir=bad_out,
            workspace_config=ws_cfg,
            workspace_config_path=vpp_toml,
        )
        statuses: List[str] = []
        setattr(app, "_set_status", lambda msg, _s=statuses: _s.append(msg))
        app._export_dossier(finding_id=None)
        assert statuses and statuses[-1].startswith("[ERR] Export failed:"), (
            f"Expected VppApp._export_dossier to refuse {bad_out}, got {statuses}"
        )
        if bad_out == vpp_toml:
            assert vpp_toml.read_bytes() == vpp_toml_bytes
        else:
            assert not bad_out.exists(), f"Protected dir {bad_out} must not be created"

    # Legitimate VppApp._export_dossier to workspace_cfg.output_dir ("reports") succeeds cleanly
    reports_dir = ws_tui / "reports"
    app_ok = VppApp(
        db_path=db_tui,
        run_id="demo-current",
        output_dir=reports_dir,
        workspace_config=ws_cfg,
        workspace_config_path=vpp_toml,
    )
    ok_statuses: List[str] = []
    setattr(app_ok, "_set_status", lambda msg: ok_statuses.append(msg))
    app_ok._export_dossier(finding_id=None)
    assert ok_statuses and ok_statuses[-1].startswith("[OK] Exported run"), (
        f"Expected legitimate export to reports/ to succeed, got {ok_statuses}"
    )
    assert (reports_dir / "dossier.html").is_file() and (reports_dir / "dossier.md").is_file()

    # surfaces_cmd.run_ui_command fails closed on protected --output-dir BEFORE launching VppApp
    launched_dirs: List[str] = []

    class _StubVppApp:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            launched_dirs.append(str(kwargs.get("output_dir")))
            self._exception = None

        def run(self) -> None:
            return

    monkeypatch.setitem(sys.modules, "textual", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "vulnparse_pin.ui.app", SimpleNamespace(VppApp=_StubVppApp))

    for bad_out in protected_targets:
        ui_ns = SimpleNamespace(
            portable=True,
            debug_path_policy=False,
            no_nvd=True,
            db=str(db_tui),
            run_id="demo-current",
            decisions=None,
            assets=None,
            output_dir=str(bad_out),
            template_dir=None,
            forbid_symlinks_read=True,
            forbid_symlinks_write=True,
            enforce_root_read=False,
            enforce_root_write=True,
            file_mode=0o600,
            dir_mode=0o700,
            _workspace_config=ws_cfg,
            _workspace_config_path=vpp_toml,
        )
        with pytest.raises(VppError) as exc_info:
            surfaces_cmd.run_ui_command(ui_ns)
        assert exc_info.value.exit_code == 1
        assert not launched_dirs, f"VppApp must not launch for protected output_dir {bad_out}"

    # Legitimate run_ui_command to reports/ and unrelated temp dir succeeds cleanly
    unrelated_out = tmp_path / "tui_unrelated_out"
    for good_out in (reports_dir, unrelated_out):
        launched_dirs.clear()
        ui_ok_ns = SimpleNamespace(
            portable=True,
            debug_path_policy=False,
            no_nvd=True,
            db=str(db_tui),
            run_id="demo-current",
            decisions=None,
            assets=None,
            output_dir=str(good_out),
            template_dir=None,
            forbid_symlinks_read=True,
            forbid_symlinks_write=True,
            enforce_root_read=False,
            enforce_root_write=True,
            file_mode=0o600,
            dir_mode=0o700,
            _workspace_config=ws_cfg,
            _workspace_config_path=vpp_toml,
        )
        assert surfaces_cmd.run_ui_command(ui_ok_ns) == 0
        assert launched_dirs == [str(good_out)]

