# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit, integration, and security gate tests for Overlay #2 (`Drop & Diff` streaming upload)."""

from __future__ import annotations

from http.client import HTTPConnection
from io import BytesIO
import json
import os
from pathlib import Path
import socket
import stat
import threading
from typing import Any, Dict, Iterator, List, Tuple
from unittest.mock import patch

import pytest

from tests.operational.test_prod_sim_jira_ops import _seed_opsim_run
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import list_runs
from vulnparse_pin.ui.gui_drop_ingest import (
    DropUploadError,
    MAX_DROP_MULTIPART_OVERHEAD_BYTES,
    MAX_DROP_TOTAL_BYTES,
    StagedUploadFile,
    cleanup_staging_dir,
    create_private_staging_dir,
    execute_drop_and_diff_ingest,
    parse_multipart_boundary,
    parse_multipart_stream_to_staging_dir,
    prevalidate_staged_files,
    validate_drop_filename,
)
from vulnparse_pin.ui.gui_server import GuiServerConfig, create_gui_http_server
from vulnparse_pin.utils.feed_cache import FeedChecksumError
from vulnparse_pin.utils.http_hardening import MAX_MESSAGE_BYTES


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _minimal_sarif_bytes(cve_id: str = "CVE-2024-8096", target_uri: str = "pkg:deb/curl@8.5.0") -> bytes:
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Trivy",
                        "rules": [
                            {
                                "id": cve_id,
                                "shortDescription": {"text": f"{cve_id} test vulnerability"},
                                "properties": {"security-severity": "8.8"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": cve_id,
                        "level": "error",
                        "message": {"text": f"Detected {cve_id} in {target_uri}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": target_uri},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    return json.dumps(payload).encode("utf-8")


def _build_multipart_body(
    files: List[Tuple[str, bytes]],
    *,
    boundary: str = "----VppDropBoundary777",
    fields: Dict[str, str] | None = None,
) -> bytes:
    chunks: List[bytes] = []
    b = boundary.encode("ascii")
    for k, v in (fields or {}).items():
        chunks.append(
            b"--" + b + b"\r\n"
            + f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode("utf-8")
            + v.encode("utf-8")
            + b"\r\n"
        )
    for fname, content in files:
        chunks.append(
            b"--" + b + b"\r\n"
            + f'Content-Disposition: form-data; name="files"; filename="{fname}"\r\n'.encode("utf-8")
            + b"Content-Type: application/octet-stream\r\n\r\n"
            + content
            + b"\r\n"
        )
    chunks.append(b"--" + b + b"--\r\n")
    return b"".join(chunks)


def _seed_baseline_db(db_path: Path, run_id: str = "baseline-run-001") -> None:
    _seed_opsim_run(
        db_path,
        run_id=run_id,
        manifest_digest="sha256:" + "1" * 64,
        assets=[("asset-1", "pay-01.corp", "10.42.0.10", "")],
        findings=[("f-base-1", "asset-1", "CVE-2024-5535", "OpenSSL KEV", "P1", 0.95, True)],
        actions=[
            {
                "action_id": "act_openssl_base",
                "rank": 1,
                "action_type": "upgrade_package",
                "target_key": "pkg:deb/openssl@3.0.15",
                "title": "Upgrade openssl to 3.0.15",
                "summary": "Patches TLS flaw",
                "finding_count": 1,
                "asset_count": 1,
                "kev_count": 1,
                "p1_count": 1,
                "p2_count": 0,
                "pre_kev_count": 0,
                "operational_risk_reduced": 95.0,
                "cumulative_risk_share": 1.0,
                "finding_ids": ["f-base-1"],
            }
        ],
    )


@pytest.fixture()
def gui_drop_env(tmp_path: Path) -> Iterator[Dict[str, Any]]:
    workspace_root = tmp_path / "workspace"
    workspace_root.mkdir(parents=True, exist_ok=True)
    db_path = workspace_root / "drop.vpp.db"
    _seed_baseline_db(db_path, run_id="baseline-run-001")

    cfg = GuiServerConfig(
        db_path=db_path,
        run_id="baseline-run-001",
        allow_write=True,
        offline=False,
        workspace_root=workspace_root,
        enforce_root_read=True,
    )
    srv = create_gui_http_server(cfg, host="127.0.0.1", port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield {
            "srv": srv,
            "port": int(srv.server_address[1]),
            "csrf": str(getattr(srv, "csrf_token")),
            "db_path": db_path,
            "workspace_root": workspace_root,
        }
    finally:
        srv.shutdown()
        srv.server_close()


def _post_drop_http(
    port: int,
    csrf: str,
    body: bytes,
    *,
    boundary: str = "----VppDropBoundary777",
    extra_headers: Dict[str, str] | None = None,
) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
    conn = HTTPConnection("127.0.0.1", port, timeout=30)
    headers = {
        "Host": f"127.0.0.1:{port}",
        "Origin": f"http://127.0.0.1:{port}",
        "X-VPP-CSRF": csrf,
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "Content-Length": str(len(body)),
    }
    if extra_headers:
        headers.update(extra_headers)
    conn.request("POST", "/api/workflows/drop-ingest", body=body, headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8")
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, json.loads(raw), resp_headers


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics & Closed Filename / Boundary Validation
# ---------------------------------------------------------------------------

def test_validate_drop_filename_closed_allowlist() -> None:
    for ok_name in ("scan.nessus", "report.sarif", "openvas.xml", "nuclei.jsonl", "trivy.json", "export.csv"):
        assert validate_drop_filename(ok_name) == ok_name

    for bad_name in ("", "../evil.nessus", "sub/scan.xml", "evil.gz", "evil.ndjson", "evil.exe", "evil\x00.json", " evil.xml"):
        with pytest.raises(DropUploadError):
            validate_drop_filename(bad_name)


def test_parse_multipart_boundary_strict() -> None:
    assert parse_multipart_boundary("multipart/form-data; boundary=----Boundary123") == b"----Boundary123"
    for bad_ct in (
        "application/json",
        "multipart/form-data",
        "multipart/form-data; boundary=a; boundary=b",
        "multipart/form-data; boundary=bad boundary!",
        "multipart/form-data; boundary=" + ("a" * 71),
    ):
        with pytest.raises(DropUploadError):
            parse_multipart_boundary(bad_ct)


def test_staging_dir_permissions_and_cleanup(tmp_path: Path) -> None:
    staging_dir = create_private_staging_dir(tmp_path)
    assert stat.S_IMODE(os.stat(staging_dir).st_mode) == 0o700
    (staging_dir / "probe.sarif").write_text("{}", encoding="utf-8")
    cleanup_staging_dir(staging_dir)
    assert not staging_dir.exists()
    cleanup_staging_dir(None)


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (Zero-Baseline, Size Caps, Part Caps, Deadlines)
# ---------------------------------------------------------------------------

def test_drop_ingest_zero_baseline_workspace_succeeds(tmp_path: Path) -> None:
    """Empty workspace DB (0 prior runs) completes Drop & Diff cleanly with base_run_id=None."""
    ws_root = tmp_path / "empty_ws"
    ws_root.mkdir()
    fresh_db = ws_root / "fresh.vpp.db"
    with VppDatabase(fresh_db, read_only=False):
        pass  # Initialized schema, 0 runs

    cfg = GuiServerConfig(
        db_path=fresh_db,
        run_id=None,
        allow_write=True,
        offline=True,
        workspace_root=ws_root,
        enforce_root_read=True,
    )
    srv = create_gui_http_server(cfg, host="127.0.0.1", port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        body = _build_multipart_body([("initial.sarif", _minimal_sarif_bytes())])
        st, data, _ = _post_drop_http(int(srv.server_address[1]), str(getattr(srv, "csrf_token")), body)
        assert st == 200, f"Unexpected status {st}: {data}"
        assert data["ok"] is True
        assert data["base_run_id"] is None
        assert data["new_run_id"].startswith("drop_")
        assert data["what_changed"]["has_baseline"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_multipart_parser_caps_and_deadline_fail_closed(tmp_path: Path) -> None:
    boundary = "----CapBoundary"
    ct = f"multipart/form-data; boundary={boundary}"

    # 1. Truncated stream missing closing '--boundary--'
    d1 = create_private_staging_dir(tmp_path)
    trunc = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="files"; filename="a.sarif"\r\n\r\n'
        f"{{\"version\":\"2.1.0\"}}"
    ).encode("utf-8")
    with pytest.raises(DropUploadError, match="closing boundary") as e_trunc:
        parse_multipart_stream_to_staging_dir(BytesIO(trunc), content_type=ct, content_length=len(trunc), staging_dir=d1)
    assert e_trunc.value.status_code == 400
    assert list(d1.iterdir()) == []
    cleanup_staging_dir(d1)

    # 2. >10 files (11 files) -> 413
    d2 = create_private_staging_dir(tmp_path)
    eleven = _build_multipart_body([(f"f{i}.sarif", b"{}") for i in range(11)], boundary=boundary)
    with pytest.raises(DropUploadError, match="Too many uploaded files") as e_many:
        parse_multipart_stream_to_staging_dir(BytesIO(eleven), content_type=ct, content_length=len(eleven), staging_dir=d2)
    assert e_many.value.status_code == 413
    cleanup_staging_dir(d2)

    # 3. Duplicate Content-Disposition header
    d3 = create_private_staging_dir(tmp_path)
    dup_cd = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="files"; filename="a.sarif"\r\n'
        f'Content-Disposition: form-data; name="files"; filename="b.sarif"\r\n\r\n'
        f"{{}}\r\n--{boundary}--\r\n"
    ).encode("utf-8")
    with pytest.raises(DropUploadError, match="exactly one Content-Disposition"):
        parse_multipart_stream_to_staging_dir(BytesIO(dup_cd), content_type=ct, content_length=len(dup_cd), staging_dir=d3)
    cleanup_staging_dir(d3)

    # 4. filename* collision rejected
    d4 = create_private_staging_dir(tmp_path)
    fstar = (
        f"--{boundary}\r\n"
        f"Content-Disposition: form-data; name=\"files\"; filename=\"a.sarif\"; filename*=UTF-8''b.sarif\r\n\r\n"
        f"{{}}\r\n--{boundary}--\r\n"
    ).encode("utf-8")
    with pytest.raises(DropUploadError, match="filename\\*"):
        parse_multipart_stream_to_staging_dir(BytesIO(fstar), content_type=ct, content_length=len(fstar), staging_dir=d4)
    cleanup_staging_dir(d4)

    # 5. >16 part headers rejected
    d5 = create_private_staging_dir(tmp_path)
    extra_hdrs = "".join(f"X-Hdr-{i}: v\r\n" for i in range(17))
    too_many_hdrs = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="files"; filename="a.sarif"\r\n'
        f"{extra_hdrs}\r\n{{}}\r\n--{boundary}--\r\n"
    ).encode("utf-8")
    with pytest.raises(DropUploadError, match="header count"):
        parse_multipart_stream_to_staging_dir(BytesIO(too_many_hdrs), content_type=ct, content_length=len(too_many_hdrs), staging_dir=d5)
    cleanup_staging_dir(d5)

    # 6. Per-file size cap (> max_file_bytes) -> 413
    d6 = create_private_staging_dir(tmp_path)
    big_body = _build_multipart_body([("big.sarif", b"A" * 2048)], boundary=boundary)
    with pytest.raises(DropUploadError, match="per-file limit") as e_big:
        parse_multipart_stream_to_staging_dir(
            BytesIO(big_body),
            content_type=ct,
            content_length=len(big_body),
            staging_dir=d6,
            max_file_bytes=512,
        )
    assert e_big.value.status_code == 413
    cleanup_staging_dir(d6)

    # 7. Monotonic upload deadline exceeded -> 408 (deterministic fake clock, zero sleeps)
    d7 = create_private_staging_dir(tmp_path)
    valid_body = _build_multipart_body([("slow.sarif", b"{}")], boundary=boundary)
    ticks = iter([100.0, 200.0, 200.5])
    with patch("vulnparse_pin.ui.gui_drop_ingest.time.monotonic", side_effect=lambda: next(ticks, 200.5)):
        with pytest.raises(DropUploadError, match="deadline") as e_dl:
            parse_multipart_stream_to_staging_dir(
                BytesIO(valid_body),
                content_type=ct,
                content_length=len(valid_body),
                staging_dir=d7,
                deadline_seconds=1.0,
            )
    assert e_dl.value.status_code == 408
    cleanup_staging_dir(d7)


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (PFH Confinement, Offline-Only Live Drop & Diff)
# ---------------------------------------------------------------------------

def test_p1_06_live_drop_and_diff_offline_socket_poisoned_and_zero_orphans(
    gui_drop_env: Dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    P1-06 Gate:
    Live HTTP POST /api/workflows/drop-ingest with workspace_root + enforce_roots_on_read=True,
    poisoning socket.create_connection for any non-127.0.0.1 target -> 200 OK, new run_id,
    What Changed diff summary, 0 outbound sockets, and 0 leftover .vpp-drop-* dirs!
    """
    port = gui_drop_env["port"]
    csrf = gui_drop_env["csrf"]
    ws_root: Path = gui_drop_env["workspace_root"]
    orig_create_conn = socket.create_connection

    def _poisoned_create_connection(address: Tuple[str, int], *args: Any, **kwargs: Any) -> Any:
        host = str(address[0])
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise AssertionError(f"Forbidden outbound network connection to {address!r} during offline Drop & Diff")
        return orig_create_conn(address, *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", _poisoned_create_connection)

    body = _build_multipart_body([("scan_new.sarif", _minimal_sarif_bytes("CVE-2024-8096"))])
    st, data, _ = _post_drop_http(port, csrf, body)
    assert st == 200, f"Expected 200, got {st}: {data}"
    assert data["ok"] is True
    assert data["base_run_id"] == "baseline-run-001"
    assert data["new_run_id"].startswith("drop_")
    assert data["files_ingested"] == ["scan_new.sarif"]
    assert data["what_changed"]["has_baseline"] is True

    # Zero leftover staging dirs inside workspace_root
    leftovers = [p for p in ws_root.iterdir() if p.name.startswith(".vpp-drop-")]
    assert leftovers == []


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests (P1-01, P1-02, P1-06 Rollback & Tampered Cache)
# ---------------------------------------------------------------------------

def test_p1_01_rejects_gz_ndjson_traversal_utf16_xxe_and_oversized_without_sysexit(
    gui_drop_env: Dict[str, Any],
) -> None:
    """
    P1-01 Adversarial Gate:
    Uploading .gz, .ndjson, ../evil.nessus, BOM-less UTF-16LE, XML XXE DTD/ENTITY,
    or oversized Content-Length fails closed (400/413/415) with 0 sys.exit, 0 leftover
    staging dirs, and 0 new runs in DuckDB.
    """
    port = gui_drop_env["port"]
    csrf = gui_drop_env["csrf"]
    db_path: Path = gui_drop_env["db_path"]
    ws_root: Path = gui_drop_env["workspace_root"]

    with VppDatabase(db_path, read_only=True) as db:
        runs_before = len(list_runs(db))

    cases = [
        ("archive.gz", b"\x1f\x8b\x08\x00fake", (400, 415)),
        ("stream.ndjson", b'{"a":1}\n', (400, 415)),
        ("../evil.nessus", b"<NessusClientData_v2/>", (400, 415)),
        ("utf16.xml", "<report><item>x</item></report>".encode("utf-16-le"), (400, 415)),
        (
            "xxe.xml",
            b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><report>&xxe;</report>',
            (400, 415),
        ),
    ]
    for fname, payload, expected_codes in cases:
        body = _build_multipart_body([(fname, payload)])
        st, data, resp_hdrs = _post_drop_http(port, csrf, body)
        assert st in expected_codes, f"{fname}: expected {expected_codes}, got {st} ({data})"
        assert data["ok"] is False
        assert resp_hdrs.get("connection", "").lower() == "close"

    # Oversized Content-Length (> 100 MiB + overhead) rejected pre-body with 413 + Connection: close
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        too_big = MAX_DROP_TOTAL_BYTES + MAX_DROP_MULTIPART_OVERHEAD_BYTES + 1024
        req = (
            f"POST /api/workflows/drop-ingest HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Origin: http://127.0.0.1:{port}\r\n"
            f"X-VPP-CSRF: {csrf}\r\n"
            f"Content-Type: multipart/form-data; boundary=----Big\r\n"
            f"Content-Length: {too_big}\r\n"
            f"Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        raw_resp = sock.recv(4096)
    finally:
        sock.close()
    assert b"413" in raw_resp.splitlines()[0]
    assert b"connection: close" in raw_resp.lower()

    # Zero partial runs & zero leftover staging directories
    with VppDatabase(db_path, read_only=True) as db:
        assert len(list_runs(db)) == runs_before
    assert [p for p in ws_root.iterdir() if p.name.startswith(".vpp-drop-")] == []


def test_p1_02_keepalive_smuggling_100_continue_and_rpc_4mib_cap(gui_drop_env: Dict[str, Any]) -> None:
    """
    P1-02 Adversarial Gate:
    (1) Keep-alive POST /api/workflows/drop-ingest rejected pre-body (bad CSRF) with smuggled
        second request 'POST /api/jira/reopen' in the unread stream MUST send Connection: close
        and close the TCP socket so the smuggled request NEVER executes.
    (2) Expect: 100-continue with bad CSRF returns 403 WITHOUT emitting '100 Continue'.
    (3) /api/rpc STILL enforces MAX_MESSAGE_BYTES (4 MiB) -> 413.
    """
    port = gui_drop_env["port"]
    csrf = gui_drop_env["csrf"]

    smuggled = (
        f"POST /api/jira/reopen HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"Origin: http://127.0.0.1:{port}\r\n"
        f"X-VPP-CSRF: {csrf}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: 2\r\n\r\n"
        f"{{}}"
    ).encode("ascii")

    # (1) Keep-alive smuggling on rejected upload
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        req1 = (
            f"POST /api/workflows/drop-ingest HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Origin: http://127.0.0.1:{port}\r\n"
            f"X-VPP-CSRF: invalid-token\r\n"
            f"Content-Type: multipart/form-data; boundary=----Smuggle\r\n"
            f"Content-Length: {len(smuggled)}\r\n"
            f"Connection: keep-alive\r\n\r\n"
        ).encode("ascii") + smuggled
        sock.sendall(req1)
        chunks: List[bytes] = []
        while True:
            c = sock.recv(4096)
            if not c:
                break
            chunks.append(c)
        full_resp = b"".join(chunks)
    finally:
        sock.close()

    assert full_resp.count(b"HTTP/1.1 ") == 1, f"Smuggled second HTTP response detected: {full_resp!r}"
    assert b"403" in full_resp.splitlines()[0]
    assert b"connection: close" in full_resp.lower()

    # (2) Expect: 100-continue with bad CSRF must NEVER emit '100 Continue'
    sock2 = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        req2 = (
            f"POST /api/workflows/drop-ingest HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Origin: http://127.0.0.1:{port}\r\n"
            f"X-VPP-CSRF: wrong-csrf\r\n"
            f"Expect: 100-continue\r\n"
            f"Content-Type: multipart/form-data; boundary=----Exp\r\n"
            f"Content-Length: 64\r\n\r\n"
        ).encode("ascii")
        sock2.sendall(req2)
        resp2 = b""
        while True:
            c = sock2.recv(4096)
            if not c:
                break
            resp2 += c
    finally:
        sock2.close()
    assert b"100 Continue" not in resp2
    assert b"403" in resp2.splitlines()[0]
    assert b"connection: close" in resp2.lower()

    # (3) /api/rpc preserves 4 MiB MAX_MESSAGE_BYTES limit
    sock3 = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        req3 = (
            f"POST /api/rpc HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Origin: http://127.0.0.1:{port}\r\n"
            f"X-VPP-CSRF: {csrf}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {MAX_MESSAGE_BYTES + 1}\r\n\r\n"
        ).encode("ascii")
        sock3.sendall(req3)
        resp3 = sock3.recv(4096)
    finally:
        sock3.close()
    assert b"413" in resp3.splitlines()[0]


def test_p1_06_baseexception_rollback_and_tampered_cache_fail_closed(
    gui_drop_env: Dict[str, Any],
) -> None:
    """
    P1-06 Rollback & Cache-Integrity Gate:
    (1) Mid-pipeline BaseException (KeyboardInterrupt) propagates, deletes 100% of orphan run rows,
        and leaves 0 .vpp-drop-* directories.
    (2) Tampered local intel cache (FeedChecksumError) inside _load_duckdb_sources MUST fail closed
        (never silently swallowed into {}).
    """
    db_path: Path = gui_drop_env["db_path"]
    ws_root: Path = gui_drop_env["workspace_root"]

    with VppDatabase(db_path, read_only=True) as db:
        runs_before = [r["run_id"] for r in list_runs(db)]

    # (1) BaseException rollback
    sdir1 = create_private_staging_dir(ws_root)
    f1 = sdir1 / "crash.sarif"
    f1.write_bytes(_minimal_sarif_bytes())
    staged1 = [StagedUploadFile("crash.sarif", "crash.sarif", f1, f1.stat().st_size)]
    try:
        with patch(
            "vulnparse_pin.ui.gui_drop_ingest._call_v2_duckdb_pipeline",
            side_effect=KeyboardInterrupt("simulated mid-pipeline interrupt"),
        ):
            with pytest.raises(KeyboardInterrupt):
                execute_drop_and_diff_ingest(
                    db_path=db_path,
                    staged_files=staged1,
                    staging_dir=sdir1,
                )
    finally:
        cleanup_staging_dir(sdir1)

    with VppDatabase(db_path, read_only=True) as db:
        assert [r["run_id"] for r in list_runs(db)] == runs_before
    assert [p for p in ws_root.iterdir() if p.name.startswith(".vpp-drop-")] == []

    # (2) FeedChecksumError MUST fail closed (NOT fall back to sources={})
    sdir2 = create_private_staging_dir(ws_root)
    f2 = sdir2 / "tampered.sarif"
    f2.write_bytes(_minimal_sarif_bytes())
    staged2 = [StagedUploadFile("tampered.sarif", "tampered.sarif", f2, f2.stat().st_size)]
    try:
        with patch(
            "vulnparse_pin.ui.gui_drop_ingest._load_duckdb_sources",
            side_effect=FeedChecksumError("tampered local KEV cache"),
        ):
            with pytest.raises(FeedChecksumError, match="tampered local KEV cache"):
                execute_drop_and_diff_ingest(
                    db_path=db_path,
                    staged_files=staged2,
                    staging_dir=sdir2,
                )
    finally:
        cleanup_staging_dir(sdir2)

    with VppDatabase(db_path, read_only=True) as db:
        assert [r["run_id"] for r in list_runs(db)] == runs_before


# ---------------------------------------------------------------------------
# Round 1 Adversarial Regression Gate Tests (R1-01, R1-02, R1-03, R1-05, R1-07)
# ---------------------------------------------------------------------------

def test_r1_01_unmocked_offline_enrichment_real_kev_and_tampered_cache_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    R1-01 (C-01 / LENS-A-01) P0 Gate:
    Unmocked _load_duckdb_sources inside execute_drop_and_diff_ingest():
      (1) Valid local KEV cache enriches dropped KEV SARIF (`in_kev=True`, BOD 26-04 3-day P1)
          with poisoned outbound sockets and dummy `./False` file in CWD never touched.
      (2) Tampered local KEV cache (checksum mismatch) fails closed with 0 new runs.
    """
    from datetime import datetime, timezone
    import hashlib
    from vulnparse_pin.core.apppaths import AppPaths
    from vulnparse_pin.core.classes.dataclass import FeedCachePolicy, FeedSpec
    from vulnparse_pin.io.pfhandler import PermFileHandler
    from vulnparse_pin.mcp.handlers.common import _SilentFeedLogger
    from vulnparse_pin.utils.feed_cache import FeedCacheManager

    ws = tmp_path / "r1_01_ws"
    ws.mkdir()
    cache_base = tmp_path / "vpp_cache"
    cache_base.mkdir()
    active_paths = AppPaths.resolve(portable=False, cache_dir_override=cache_base)

    # Plant dummy ./False in CWD to prove osv=None/euvd=None never stats "False"
    monkeypatch.chdir(tmp_path)
    (tmp_path / "False").write_text("SHOULD_NEVER_BE_READ", encoding="utf-8")

    # Seed a valid checksum-verified local KEV cache via canonical FeedCacheManager
    kev_payload = {
        "catalogVersion": "2026.01.01",
        "dateReleased": "2026-01-01T00:00:00Z",
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-5535",
                "vendorProject": "OpenSSL",
                "product": "OpenSSL",
                "vulnerabilityName": "OpenSSL KEV Test",
                "dateAdded": "2024-07-01",
                "shortDescription": "Test KEV entry",
                "requiredAction": "Patch",
                "dueDate": "2024-07-22",
            }
        ],
    }
    seed_logger = _SilentFeedLogger()
    seed_pfh = PermFileHandler(
        seed_logger,
        allowed_roots=[active_paths.cache_dir, active_paths.kev_dir, active_paths.nvd_feeds_dir, ws],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )
    fc = FeedCacheManager(
        cache_dir=active_paths.cache_dir,
        policy=FeedCachePolicy(default_ttl_hours=24, ttl_hours={"kev": 24}),
        specs={"kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV")},
        logger=seed_logger,
        pfh=seed_pfh,
        nvd_feeds_dir=active_paths.nvd_feeds_dir,
    )
    kev_path, kev_sha_path, kev_meta_path = fc.resolve("kev")
    kev_path.parent.mkdir(parents=True, exist_ok=True)
    kev_bytes = json.dumps(kev_payload).encode("utf-8")
    kev_path.write_bytes(kev_bytes)
    os.chmod(kev_path, 0o600)
    kev_hex = hashlib.sha256(kev_bytes).hexdigest()
    assert kev_sha_path is not None and kev_meta_path is not None
    kev_sha_path.write_text(kev_hex, encoding="utf-8")
    os.chmod(kev_sha_path, 0o600)
    fc._write_feed_integrity("kev", kev_path, kev_hex)
    kev_meta_path.write_text(
        json.dumps({"last_updated": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}),
        encoding="utf-8",
    )
    os.chmod(kev_meta_path, 0o600)

    db_path = ws / "r101.vpp.db"
    with VppDatabase(db_path, read_only=False):
        pass

    orig_create_conn = socket.create_connection

    def _poison_net(address: Tuple[str, int], *args: Any, **kwargs: Any) -> Any:
        if str(address[0]) not in ("127.0.0.1", "localhost", "::1"):
            raise AssertionError(f"Unexpected outbound socket during offline Drop & Diff: {address!r}")
        return orig_create_conn(address, *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", _poison_net)

    # (1) Valid local KEV cache -> real KEV enrichment applied!
    sdir1 = create_private_staging_dir(ws)
    f1 = sdir1 / "kev_scan.sarif"
    f1.write_bytes(_minimal_sarif_bytes("CVE-2024-5535", "pkg:deb/openssl@3.0.10"))
    try:
        res = execute_drop_and_diff_ingest(
            db_path=db_path,
            staged_files=[StagedUploadFile("kev_scan.sarif", "kev_scan.sarif", f1, f1.stat().st_size)],
            staging_dir=sdir1,
            profile="bod-26-04",
            app_paths=active_paths,
        )
    finally:
        cleanup_staging_dir(sdir1)

    assert res["ok"] is True
    with VppDatabase(db_path, read_only=True) as db:
        row = db.execute(
            "SELECT in_kev FROM enrichment_snapshots WHERE run_id = ? AND cve_id = 'CVE-2024-5535'",
            [res["new_run_id"]],
        ).fetchone()
        assert row is not None and bool(row[0]) is True
        runs_before_tamper = len(list_runs(db))

    # (2) Tamper the local KEV cache bytes without updating sidecar -> MUST fail closed with 0 new runs!
    kev_path.write_bytes(b'{"vulnerabilities": [{"cveID": "CVE-2099-0000"}]}')
    sdir2 = create_private_staging_dir(ws)
    f2 = sdir2 / "kev_scan2.sarif"
    f2.write_bytes(_minimal_sarif_bytes("CVE-2024-5535", "pkg:deb/openssl@3.0.10"))
    try:
        with pytest.raises(Exception):
            execute_drop_and_diff_ingest(
                db_path=db_path,
                staged_files=[StagedUploadFile("kev_scan2.sarif", "kev_scan2.sarif", f2, f2.stat().st_size)],
                staging_dir=sdir2,
                profile="bod-26-04",
                app_paths=active_paths,
            )
    finally:
        cleanup_staging_dir(sdir2)

    with VppDatabase(db_path, read_only=True) as db:
        assert len(list_runs(db)) == runs_before_tamper


def test_r1_02_slowloris_live_tcp_408_and_multipart_epilogue_rfc2231_short_write(
    gui_drop_env: Dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    R1-02 (LENS-A-02 / LENS-A-04 / ADV-01 / ADV-02) Gate:
    (a) Live TCP socket Slowloris trickle -> HTTP 408 + Connection: close + 0 staging dirs.
    (b) Content-Length: 0 + Expect: 100-continue -> HTTP 400 without 100 Continue.
    (c) Oversized/non-whitespace epilogue, short EOF after closing boundary, repeated metadata parts,
        RFC 2231 filename*0, and invalid profile -> fail closed 400.
    (d) Short os.write (17 bytes/call) writes 100% intact staged file.
    """
    import vulnparse_pin.ui.gui_drop_ingest as drop_mod

    port = gui_drop_env["port"]
    csrf = gui_drop_env["csrf"]
    ws_root: Path = gui_drop_env["workspace_root"]

    # (a) Live TCP Slowloris under tightened 0.35s deadline
    orig_parse = drop_mod.parse_multipart_stream_to_staging_dir

    def _fast_deadline_parse(*args: Any, **kwargs: Any) -> Any:
        kwargs["deadline_seconds"] = 0.35
        return orig_parse(*args, **kwargs)

    import vulnparse_pin.ui.gui_server as gui_srv_mod
    monkeypatch.setattr(gui_srv_mod, "parse_multipart_stream_to_staging_dir", _fast_deadline_parse)

    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        hdr = (
            f"POST /api/workflows/drop-ingest HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Origin: http://127.0.0.1:{port}\r\n"
            f"X-VPP-CSRF: {csrf}\r\n"
            f"Content-Type: multipart/form-data; boundary=----Slow\r\n"
            f"Content-Length: 131072\r\n\r\n"
            f"------Slow\r\n"
        ).encode("ascii")
        sock.sendall(hdr)
        resp = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            resp += chunk
    finally:
        sock.close()
    assert b"408" in resp.splitlines()[0], f"Expected 408 Slowloris abort, got: {resp!r}"
    assert b"connection: close" in resp.lower()
    assert [p for p in ws_root.iterdir() if p.name.startswith(".vpp-drop-")] == []

    # Restore parser before remaining checks
    monkeypatch.setattr(gui_srv_mod, "parse_multipart_stream_to_staging_dir", orig_parse)

    # (b) Content-Length: 0 + Expect: 100-continue -> 400 WITHOUT 100 Continue
    sock0 = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        req0 = (
            f"POST /api/workflows/drop-ingest HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Origin: http://127.0.0.1:{port}\r\n"
            f"X-VPP-CSRF: {csrf}\r\n"
            f"Expect: 100-continue\r\n"
            f"Content-Type: multipart/form-data; boundary=----Zero\r\n"
            f"Content-Length: 0\r\n\r\n"
        ).encode("ascii")
        sock0.sendall(req0)
        resp0 = sock0.recv(4096)
    finally:
        sock0.close()
    assert b"100 Continue" not in resp0
    assert b"400" in resp0.splitlines()[0]

    # (c) Epilogue, short EOF, repeated metadata parts, RFC 2231 filename*0
    boundary = "----StrictB"
    ct = f"multipart/form-data; boundary={boundary}"
    base_ok = _build_multipart_body([("a.sarif", b'{"version":"2.1.0"}')], boundary=boundary)

    d = create_private_staging_dir(tmp_path)
    try:
        # Non-whitespace trailing data after --boundary--
        bad_epi = base_ok + b"TRAILING_SMUGGLE"
        with pytest.raises(DropUploadError, match="Unexpected trailing data"):
            parse_multipart_stream_to_staging_dir(BytesIO(bad_epi), content_type=ct, content_length=len(bad_epi), staging_dir=d)

        # Oversized whitespace epilogue (> 1024B) even when remaining == 0
        big_epi = base_ok + (b" " * 1500)
        with pytest.raises(DropUploadError, match="Oversized multipart epilogue"):
            parse_multipart_stream_to_staging_dir(BytesIO(big_epi), content_type=ct, content_length=len(big_epi), staging_dir=d)

        # Short EOF: declared Content-Length > actual bytes sent after --boundary--
        with pytest.raises(DropUploadError, match="Truncated multipart upload"):
            parse_multipart_stream_to_staging_dir(BytesIO(base_ok), content_type=ct, content_length=len(base_ok) + 10, staging_dir=d)

        # Duplicate profile field rejected
        dup_prof = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="profile"\r\n\r\ndefault\r\n'
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="profile"\r\n\r\nbod-26-04\r\n'
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="files"; filename="a.sarif"\r\n\r\n{{}}\r\n'
            f"--{boundary}--\r\n"
        ).encode("utf-8")
        with pytest.raises(DropUploadError, match="Duplicate multipart metadata field"):
            parse_multipart_stream_to_staging_dir(BytesIO(dup_prof), content_type=ct, content_length=len(dup_prof), staging_dir=d)

        # RFC 2231 filename*0 rejected
        rfc2231 = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="files"; filename="a.sarif"; filename*0="evil.exe"\r\n\r\n'
            f"{{}}\r\n--{boundary}--\r\n"
        ).encode("utf-8")
        with pytest.raises(DropUploadError, match="filename\\*"):
            parse_multipart_stream_to_staging_dir(BytesIO(rfc2231), content_type=ct, content_length=len(rfc2231), staging_dir=d)

        # (d) Short os.write (17 bytes per call) preserves 100% file bytes intact
        orig_os_write = os.write
        payload_bytes = b"0123456789abcdef" * 20

        def _short_write(fd: int, data: Any) -> int:
            mv = memoryview(data)
            return orig_os_write(fd, mv[:17])

        monkeypatch.setattr(os, "write", _short_write)
        body_sw = _build_multipart_body([("short.sarif", payload_bytes)], boundary=boundary)
        staged_sw, _ = parse_multipart_stream_to_staging_dir(
            BytesIO(body_sw), content_type=ct, content_length=len(body_sw), staging_dir=d
        )
        assert staged_sw[0].staged_path.read_bytes() == payload_bytes
    finally:
        cleanup_staging_dir(d)


def test_r1_03_staging_dir_rejects_symlink_base_and_handles_dup_filenames(tmp_path: Path) -> None:
    """R1-03 (LENS-A-05 / C-03): Symlinked staging base fails closed; duplicate filenames stage uniquely 0o600."""
    from vulnparse_pin.io.pfhandler import FilePathError

    real_outside = tmp_path / "outside"
    real_outside.mkdir()
    sym_parent = tmp_path / "sym_workspace"
    sym_parent.symlink_to(real_outside)

    with pytest.raises((FilePathError, ValueError), match="symlink"):
        create_private_staging_dir(sym_parent)
    assert list(real_outside.iterdir()) == []

    clean_ws = tmp_path / "clean_ws"
    clean_ws.mkdir()
    sdir = create_private_staging_dir(clean_ws)
    try:
        boundary = "----DupB"
        dup_body = _build_multipart_body(
            [("scan.sarif", b'{"a":1}'), ("scan.sarif", b'{"a":2}')],
            boundary=boundary,
        )
        staged, _ = parse_multipart_stream_to_staging_dir(
            BytesIO(dup_body),
            content_type=f"multipart/form-data; boundary={boundary}",
            content_length=len(dup_body),
            staging_dir=sdir,
        )
        assert len(staged) == 2
        assert staged[0].staged_path != staged[1].staged_path
        for sf in staged:
            assert stat.S_IMODE(os.lstat(sf.staged_path).st_mode) == 0o600
    finally:
        cleanup_staging_dir(sdir)


def test_r1_06_what_changed_verified_remediated_non_act_p2_and_rollback_error(
    tmp_path: Path,
) -> None:
    """R1-06 (C-05 / C-06 / LENS-A-07): Drop & Diff reports exact verified_remediated & new_act=0 for P2, and surfaces rollback errors."""
    ws = tmp_path / "wc_ws"
    ws.mkdir()
    db_path = ws / "wc.vpp.db"
    # Baseline with 1 finding on pkg:deb/curl@8.5.0
    sdir0 = create_private_staging_dir(ws)
    f0 = sdir0 / "base.sarif"
    f0.write_bytes(_minimal_sarif_bytes("CVE-2024-8096", "pkg:deb/curl@8.5.0"))
    try:
        r0 = execute_drop_and_diff_ingest(
            db_path=db_path,
            staged_files=[StagedUploadFile("base.sarif", "base.sarif", f0, f0.stat().st_size)],
            staging_dir=sdir0,
            profile="default",
        )
        assert r0["ok"] is True
    finally:
        cleanup_staging_dir(sdir0)

    # Follow-up scan fixes CVE-2024-8096 on the same target and adds low/medium CVE-2024-9998 (non-ACT)
    low_sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Trivy",
                        "rules": [
                            {
                                "id": "CVE-2024-9998",
                                "shortDescription": {"text": "Medium severity test vuln"},
                                "properties": {"security-severity": "5.3"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "CVE-2024-9998",
                        "level": "warning",
                        "message": {"text": "Detected CVE-2024-9998 in pkg:deb/curl@8.5.0"},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "pkg:deb/curl@8.5.0"}}}
                        ],
                    }
                ],
            }
        ],
    }
    sdir1 = create_private_staging_dir(ws)
    f1 = sdir1 / "followup.sarif"
    f1.write_bytes(json.dumps(low_sarif).encode("utf-8"))
    try:
        r1 = execute_drop_and_diff_ingest(
            db_path=db_path,
            staged_files=[StagedUploadFile("followup.sarif", "followup.sarif", f1, f1.stat().st_size)],
            staging_dir=sdir1,
            profile="default",
        )
    finally:
        cleanup_staging_dir(sdir1)

    assert r1["what_changed"]["has_baseline"] is True
    assert r1["what_changed"]["fixed"] == 1
    assert r1["what_changed"]["new_act"] == 0

    # Rollback error surfacing (C-05): delete_run failure raises chained RuntimeError instead of silent pass
    sdir2 = create_private_staging_dir(ws)
    f2 = sdir2 / "rb_fail.sarif"
    f2.write_bytes(_minimal_sarif_bytes())
    try:
        with (
            patch("vulnparse_pin.ui.gui_drop_ingest._call_v2_duckdb_pipeline", side_effect=ValueError("boom")),
            patch("vulnparse_pin.ui.gui_drop_ingest.delete_run", side_effect=OSError("disk full")),
        ):
            with pytest.raises(RuntimeError, match="rollback failed"):
                execute_drop_and_diff_ingest(
                    db_path=db_path,
                    staged_files=[StagedUploadFile("rb_fail.sarif", "rb_fail.sarif", f2, f2.stat().st_size)],
                    staging_dir=sdir2,
                )
    finally:
        cleanup_staging_dir(sdir2)


def test_r2_01_sqlite_tamper_preflight_and_missing_staging_parent(tmp_path: Path) -> None:
    """R2-01 (LENS-A-R2-01 + LENS-C-01): Missing nested staging parent creation (0o700) and tampered SQLite cache fail-closed preflight."""
    from vulnparse_pin.cli.errors import VppError
    from vulnparse_pin.core.apppaths import AppPaths

    # (a) LENS-C-01: Create nested missing parent path -> succeeds without TypeError and creates 0o700 staging dir
    ws = tmp_path / "ws_nested"
    ws.mkdir()
    missing_parent = ws / "missing" / "nested"
    assert not missing_parent.exists()

    sdir = create_private_staging_dir(missing_parent)
    try:
        assert sdir.exists() and sdir.is_dir()
        mode = stat.S_IMODE(os.lstat(sdir).st_mode)
        assert mode == 0o700, f"Expected 0o700, got {oct(mode)}"
        assert missing_parent.exists() and missing_parent.is_dir()
    finally:
        cleanup_staging_dir(sdir)

    # (b) LENS-A-R2-01: Tampered nvd_cache.sqlite3 fails closed in preflight BEFORE initialize_runtime can reset/re-sign it!
    ws_tamper = tmp_path / "ws_tamper"
    ws_tamper.mkdir()
    db_path = ws_tamper / "test.vpp.db"
    intel_cache_dir = ws_tamper / "intel_cache"
    intel_cache_dir.mkdir()

    tampered_sqlite = intel_cache_dir / "nvd_cache.sqlite3"
    tampered_sqlite.write_bytes(b"TAMPERED_NOT_SQLITE_BYTES")
    (intel_cache_dir / "nvd_cache.sqlite3.sha256").write_text("0" * 64 + "\n", encoding="utf-8")

    tamper_paths = AppPaths.resolve(portable=False, cache_dir_override=intel_cache_dir)
    sdir_tamper = create_private_staging_dir(ws_tamper)
    f_tamper = sdir_tamper / "base.sarif"
    f_tamper.write_bytes(_minimal_sarif_bytes("CVE-2024-8096", "pkg:deb/curl@8.5.0"))

    try:
        with pytest.raises((VppError, FeedChecksumError)) as exc_info:
            execute_drop_and_diff_ingest(
                db_path=db_path,
                staged_files=[StagedUploadFile("base.sarif", "base.sarif", f_tamper, f_tamper.stat().st_size)],
                staging_dir=sdir_tamper,
                app_paths=tamper_paths,
            )
        # Tampered bytes MUST NOT be wiped, quarantined, or re-signed empty by initialize_runtime
        assert tampered_sqlite.exists()
        assert tampered_sqlite.read_bytes() == b"TAMPERED_NOT_SQLITE_BYTES"
        assert not db_path.exists()
        err_l = str(exc_info.value).lower()
        assert any(tok in err_l for tok in ("integrity", "checksum", "tamper", "sqlite", "sig"))
    finally:
        cleanup_staging_dir(sdir_tamper)


def test_r2_02_portable_pfh_excludes_cwd_and_baseexception_rollback(tmp_path: Path) -> None:
    """R2-02 (LENS-C-02 + LENS-C-05): Portable staging_pfh excludes CWD base_dir/data_dir, and KeyboardInterrupt retries outer rollback unmodified."""
    from dataclasses import replace as dc_replace
    from vulnparse_pin.io.pfhandler import PermFileHandler
    from vulnparse_pin.core.apppaths import AppPaths

    # (a) LENS-C-02: Portable AppPaths base_dir & data_dir MUST NOT be added to staging_pfh.allowed_roots
    ws_port = tmp_path / "ws_port"
    ws_port.mkdir()
    cwd_root = tmp_path / "cwd_portable_root"
    cwd_root.mkdir()
    data_dir = cwd_root / "data"
    data_dir.mkdir()
    cache_dir = cwd_root / "cache"
    cache_dir.mkdir()

    base_paths = AppPaths.resolve(portable=False, cache_dir_override=cache_dir)
    portable_paths = dc_replace(base_paths, base_dir=cwd_root, data_dir=data_dir)

    sdir_port = create_private_staging_dir(ws_port)
    f_port = sdir_port / "base.sarif"
    f_port.write_bytes(_minimal_sarif_bytes("CVE-2024-8096", "pkg:deb/curl@8.5.0"))

    captured_roots: List[List[Path]] = []
    orig_pfh_init = PermFileHandler.__init__

    def _spy_pfh_init(self_pfh: Any, *args: Any, **kwargs: Any) -> None:
        if "allowed_roots" in kwargs and kwargs["allowed_roots"]:
            captured_roots.append([Path(r).resolve() for r in kwargs["allowed_roots"]])
        orig_pfh_init(self_pfh, *args, **kwargs)

    try:
        with patch.object(PermFileHandler, "__init__", _spy_pfh_init):
            res = execute_drop_and_diff_ingest(
                db_path=ws_port / "portable_test.vpp.db",
                staged_files=[StagedUploadFile("base.sarif", "base.sarif", f_port, f_port.stat().st_size)],
                staging_dir=sdir_port,
                app_paths=portable_paths,
            )
        assert res["ok"] is True
        assert captured_roots, "Expected staging_pfh to be instantiated with allowed_roots"
        matching_staging = [r for r in captured_roots if sdir_port.resolve() in r]
        assert matching_staging, f"Expected staging_dir {sdir_port.resolve()} in one of {captured_roots}"
        for staging_roots in matching_staging:
            assert cwd_root.resolve() not in staging_roots
            assert data_dir.resolve() not in staging_roots
    finally:
        cleanup_staging_dir(sdir_port)

    # (b) LENS-C-05: KeyboardInterrupt + first in-context delete_run OSError -> retries outer fresh-handle rollback and propagates KeyboardInterrupt unmodified!
    ws_rb = tmp_path / "ws_rb"
    ws_rb.mkdir()
    db_path_rb = ws_rb / "test_rb.vpp.db"
    sdir_rb = create_private_staging_dir(ws_rb)
    f_rb = sdir_rb / "base.sarif"
    f_rb.write_bytes(_minimal_sarif_bytes("CVE-2024-8096", "pkg:deb/curl@8.5.0"))
    try:
        r0 = execute_drop_and_diff_ingest(
            db_path=db_path_rb,
            staged_files=[StagedUploadFile("base.sarif", "base.sarif", f_rb, f_rb.stat().st_size)],
            staging_dir=sdir_rb,
        )
        assert r0["ok"] is True

        from vulnparse_pin.storage.repositories import delete_run as real_delete_run

        delete_calls = {"count": 0}

        def _flaky_first_delete(db: Any, run_id: str) -> Any:
            delete_calls["count"] += 1
            if delete_calls["count"] == 1:
                raise OSError("simulated in-context handle failure")
            return real_delete_run(db, run_id)

        with (
            patch("vulnparse_pin.ui.gui_drop_ingest._call_v2_duckdb_pipeline", side_effect=KeyboardInterrupt("sigint_test")),
            patch("vulnparse_pin.ui.gui_drop_ingest.delete_run", side_effect=_flaky_first_delete),
        ):
            with pytest.raises(KeyboardInterrupt, match="sigint_test"):
                execute_drop_and_diff_ingest(
                    db_path=db_path_rb,
                    staged_files=[StagedUploadFile("base.sarif", "base.sarif", f_rb, f_rb.stat().st_size)],
                    staging_dir=sdir_rb,
                )
        assert delete_calls["count"] == 2, f"Expected outer fresh-handle retry (2 calls), got {delete_calls['count']}"
        with VppDatabase(db_path_rb, read_only=True) as db:
            # Only the baseline run remains — partial KeyboardInterrupt run was cleanly purged!
            assert len(list_runs(db)) == 1
    finally:
        cleanup_staging_dir(sdir_rb)


def test_r2_03_workspace_config_profile_vex_and_baseline_vex_carryforward(tmp_path: Path) -> None:
    """R2-03 (LENS-A-R2-02 + ADV-A-02): GUI Drop & Diff propagates vpp.toml profile, intel_cache_dir, and vendor OpenVEX."""
    from vulnparse_pin.core.vex import load_vex_files
    from vulnparse_pin.core.workspace_config import load_workspace_config

    ws = tmp_path / "ws_vex"
    ws.mkdir()
    db_path = ws / "test_vex.vpp.db"
    intel_cache_dir = ws / ".vpp-cache"
    intel_cache_dir.mkdir()

    # Seed baseline run r0
    sdir0 = create_private_staging_dir(ws)
    f0 = sdir0 / "base.sarif"
    f0.write_bytes(_minimal_sarif_bytes("CVE-2024-8096", "pkg:deb/curl@8.5.0"))
    try:
        r0 = execute_drop_and_diff_ingest(
            db_path=db_path,
            staged_files=[StagedUploadFile("base.sarif", "base.sarif", f0, f0.stat().st_size)],
            staging_dir=sdir0,
            profile="default",
        )
        assert r0["ok"] is True
    finally:
        cleanup_staging_dir(sdir0)

    # Create canonical OpenVEX v0.2.0 vendor file suppressing CVE-2024-8096 on pkg:deb/curl@8.5.0
    vex_dir = ws / "vex"
    vex_dir.mkdir()
    vendor_vex_path = vex_dir / "vendor.openvex.json"
    vendor_vex_doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://vendor.example/openvex/curl-001",
        "author": "Vendor SecOps",
        "timestamp": "2026-01-15T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2024-8096"},
                "products": [{"@id": "pkg:deb/curl@8.5.0"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": "Vulnerable function is not compiled in.",
            }
        ],
    }
    vendor_vex_path.write_text(json.dumps(vendor_vex_doc, indent=2), encoding="utf-8")
    expected_vex_sha = load_vex_files([vendor_vex_path]).aggregate_sha256

    ws_toml = ws / "vpp.toml"
    ws_toml.write_text(
        'version = 1\n'
        'profile = "bod-26-04"\n'
        'vex = ["vex/vendor.openvex.json"]\n'
        'intel_cache_dir = ".vpp-cache"\n',
        encoding="utf-8",
    )
    ws_cfg = load_workspace_config(ws_toml)

    cfg = GuiServerConfig(
        db_path=db_path,
        run_id=r0["new_run_id"],
        allow_write=True,
        offline=True,
        workspace_root=ws,
        workspace_config=ws_cfg,
        workspace_config_path=ws_toml,
        enforce_root_read=True,
    )
    srv = create_gui_http_server(cfg, host="127.0.0.1", port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = int(srv.server_address[1])
        csrf = str(getattr(srv, "csrf_token"))
        body = _build_multipart_body([("scan.sarif", _minimal_sarif_bytes("CVE-2024-8096", "pkg:deb/curl@8.5.0"))])
        st, data, _ = _post_drop_http(port, csrf, body)
        assert st == 200, f"Expected 200, got {st}: {data}"
        assert data["ok"] is True
        assert data["profile"] == "bod-26-04"
        new_run_id = data["new_run_id"]

        with VppDatabase(db_path, read_only=True) as db:
            run_row = db.execute(
                "SELECT profile, vex_sha256 FROM runs WHERE run_id = ?",
                [new_run_id],
            ).fetchone()
            assert run_row is not None
            assert run_row[0] == "bod-26-04"
            expected_prefixed = (
                expected_vex_sha if expected_vex_sha.startswith("sha256:") else f"sha256:{expected_vex_sha}"
            )
            assert run_row[1] == expected_prefixed

            triage_row = db.execute(
                """
                SELECT td.vex_status, td.decision_status
                FROM triage_decisions td
                JOIN findings f ON f.run_id = td.run_id AND f.finding_id = td.finding_id
                WHERE td.run_id = ? AND f.primary_cve = 'CVE-2024-8096'
                """,
                [new_run_id],
            ).fetchone()
            assert triage_row is not None
            assert triage_row[0] == "not_affected"
    finally:
        srv.shutdown()
        srv.server_close()
def test_r3_01_drop_ingest_assets_decisions_sha256_and_workspace_config_dir_preserved(
    tmp_path: Path,
) -> None:
    """R3-01 (LENS-A-R3-01 + LENS-C-R3-02): Drop & Diff persists canonical assets_sha256/decisions_sha256, preserves workspace-local config_dir under intel_cache_dir override, and renders digests in audit-packet."""
    from datetime import datetime, timedelta, timezone
    import hashlib
    from importlib import resources as il_resources

    from vulnparse_pin.core.assets_context import AssetContextMatcher, DecisionsRegistry
    from vulnparse_pin.core.workspace_config import load_workspace_config
    from vulnparse_pin.reporting.audit_packet import render_audit_packet_html

    ws = tmp_path / "ws_config_sha"
    ws.mkdir()
    db_path = ws / "test_config_sha.vpp.db"
    intel_cache_dir = ws / ".vpp-cache"
    intel_cache_dir.mkdir()

    # 1. Valid assets.yaml (v2) + expected canonical SHA-256
    assets_yaml = ws / "assets.yaml"
    assets_yaml.write_text(
        'version: "v2"\n'
        "rules:\n"
        "  - id: R-001\n"
        '    hostnames: ["example.com"]\n'
        "    criticality: high\n"
        "    owner: sec-team\n",
        encoding="utf-8",
    )
    _, expected_assets_sha = AssetContextMatcher.from_file_with_sha256(assets_yaml, prefixed=True)

    # 2. Valid decisions.yaml (v2) + expected canonical SHA-256
    decisions_yaml = ws / "decisions.yaml"
    future_date = (datetime.now(timezone.utc) + timedelta(days=60)).strftime("%Y-%m-%d")
    decisions_yaml.write_text(
        'version: "v2"\n'
        "decisions:\n"
        "  - id: D-001\n"
        "    cve_or_rule_id: CVE-2024-1234\n"
        '    asset_pattern: "example.com"\n'
        "    status: deferred\n"
        "    owner: sec-team\n"
        f'    expires_at: "{future_date}"\n'
        '    rationale: "Pending vendor patch"\n'
        "    assumptions:\n"
        "      in_kev: false\n",
        encoding="utf-8",
    )
    _, expected_decisions_sha = DecisionsRegistry.from_file_with_sha256(decisions_yaml, prefixed=True)

    # 3. Copy packaged config triplet into workspace_root with a distinguishable config.yaml comment
    res_pkg = il_resources.files("vulnparse_pin.resources")
    local_config_yaml = ws / "config.yaml"
    local_config_yaml.write_text(
        res_pkg.joinpath("config.yaml").read_text(encoding="utf-8") + "\n# workspace-local-r3-sentinel\n",
        encoding="utf-8",
    )
    (ws / "scoring.json").write_bytes(res_pkg.joinpath("scoring.json").read_bytes())
    (ws / "tn_triage.json").write_bytes(res_pkg.joinpath("tn_triage.json").read_bytes())
    expected_local_cfg_hex = hashlib.sha256(local_config_yaml.read_bytes()).hexdigest()

    # 4. vpp.toml setting intel_cache_dir override alongside workspace-local config triplet
    ws_toml = ws / "vpp.toml"
    ws_toml.write_text(
        'version = 1\n'
        'profile = "default"\n'
        'intel_cache_dir = ".vpp-cache"\n',
        encoding="utf-8",
    )
    ws_cfg = load_workspace_config(ws_toml)

    cfg = GuiServerConfig(
        db_path=db_path,
        assets_path=assets_yaml,
        decisions_path=decisions_yaml,
        workspace_root=ws,
        workspace_config=ws_cfg,
        workspace_config_path=ws_toml,
        allow_write=True,
        offline=True,
        enforce_root_read=True,
    )
    srv = create_gui_http_server(cfg, host="127.0.0.1", port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = int(srv.server_address[1])
        csrf = str(getattr(srv, "csrf_token"))
        body = _build_multipart_body([("scan.sarif", _minimal_sarif_bytes())])
        st, data, _ = _post_drop_http(port, csrf, body)
        assert st == 200, f"Expected 200, got {st}: {data}"
        assert data["ok"] is True
        new_run_id = data["new_run_id"]

        with VppDatabase(db_path, read_only=True) as db:
            run_row = db.execute(
                "SELECT assets_sha256, decisions_sha256, config_sha256 FROM runs WHERE run_id = ?",
                [new_run_id],
            ).fetchone()
            assert run_row is not None
            assert run_row[0] == expected_assets_sha
            assert run_row[1] == expected_decisions_sha
            assert expected_local_cfg_hex in str(run_row[2] or ""), (
                f"Expected workspace-local config.yaml SHA {expected_local_cfg_hex}, got {run_row[2]!r}"
            )

            html_content = render_audit_packet_html(db, new_run_id)
            assert expected_assets_sha in html_content or expected_assets_sha[:19] in html_content
            assert expected_decisions_sha in html_content or expected_decisions_sha[:19] in html_content
    finally:
        srv.shutdown()
        srv.server_close()


def test_r3_02_baseline_vex_carryforward_canonical_digest_and_tamper_recheck(
    tmp_path: Path,
) -> None:
    """R3-02 (LENS-A-R3-02 / LENS-B-R3-01): Baseline VEX carry-forward delegates to load_vex_registry_from_db preserving canonical digest, multi-doc hashing, and fail-closed suppression re-evaluation."""
    from datetime import datetime, timezone

    from vulnparse_pin.core.vex import load_vex_files
    from vulnparse_pin.storage.workflow_repository import (
        build_merged_vex_registry_with_gui,
        delete_gui_decision,
        upsert_gui_decision,
    )

    ws = tmp_path / "ws_vex_carry"
    ws.mkdir()
    db_path = ws / "test_vex_carry.vpp.db"

    vex_dir = ws / "vex"
    vex_dir.mkdir()
    vendor_vex_path = vex_dir / "vendor.openvex.json"
    vendor_vex_doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://vendor.example/openvex/curl-001",
        "author": "Vendor SecOps",
        "timestamp": "2026-01-15T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2024-8096"},
                "products": [{"@id": "pkg:deb/curl@8.5.0"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": "Vulnerable function is not compiled in.",
            }
        ],
    }
    vendor_vex_path.write_text(json.dumps(vendor_vex_doc, indent=2), encoding="utf-8")
    vendor_reg = load_vex_files([vendor_vex_path])
    expected_prefixed = (
        vendor_reg.aggregate_sha256
        if vendor_reg.aggregate_sha256.startswith("sha256:")
        else f"sha256:{vendor_reg.aggregate_sha256}"
    )

    # Seed baseline run r0 WITH vendor VEX registry
    sdir0 = create_private_staging_dir(ws)
    f0 = sdir0 / "base.sarif"
    f0.write_bytes(_minimal_sarif_bytes("CVE-2024-8096", "pkg:deb/curl@8.5.0"))
    try:
        r0 = execute_drop_and_diff_ingest(
            db_path=db_path,
            staged_files=[StagedUploadFile("base.sarif", "base.sarif", f0, f0.stat().st_size)],
            staging_dir=sdir0,
            profile="default",
            base_vex_registry=vendor_reg,
        )
        assert r0["ok"] is True
    finally:
        cleanup_staging_dir(sdir0)

    r0_id = r0["new_run_id"]
    with VppDatabase(db_path, read_only=True) as db:
        r0_sha = db.execute("SELECT vex_sha256 FROM runs WHERE run_id = ?", [r0_id]).fetchone()[0]
        assert r0_sha == expected_prefixed

    # (a) Drop & Diff with 0 GUI VEX rows and base_vex_registry=None -> exact canonical runs.vex_sha256 parity!
    sdir1 = create_private_staging_dir(ws)
    f1 = sdir1 / "followup.sarif"
    f1.write_bytes(_minimal_sarif_bytes("CVE-2024-8096", "pkg:deb/curl@8.5.0"))
    try:
        r1 = execute_drop_and_diff_ingest(
            db_path=db_path,
            staged_files=[StagedUploadFile("followup.sarif", "followup.sarif", f1, f1.stat().st_size)],
            staging_dir=sdir1,
            profile="default",
        )
        assert r1["ok"] is True
    finally:
        cleanup_staging_dir(sdir1)

    with VppDatabase(db_path, read_only=True) as db:
        r1_sha = db.execute("SELECT vex_sha256 FROM runs WHERE run_id = ?", [r1["new_run_id"]]).fetchone()[0]
        assert r1_sha == expected_prefixed, f"Baseline VEX carry-forward SHA drift: {r1_sha} != {expected_prefixed}"
        triage_row = db.execute(
            """
            SELECT td.vex_status
            FROM triage_decisions td
            JOIN findings f ON f.run_id = td.run_id AND f.finding_id = td.finding_id
            WHERE td.run_id = ? AND f.primary_cve = 'CVE-2024-8096'
            """,
            [r1["new_run_id"]],
        ).fetchone()
        assert triage_row is not None and triage_row[0] == "not_affected"

    # (b) With 1 GUI vex_dismiss row, build_merged_vex_registry_with_gui preserves BOTH vendor doc & gui_openvex doc
    gui_decision = {
        "decision_id": "gui-decision-r3-001",
        "mode": "vex_dismiss",
        "run_id": r0_id,
        "finding_id": "finding-r3-002",
        "asset_pattern": "example.com",
        "cve_or_rule_id": "CVE-2024-9999",
        "status": "not_affected",
        "rationale": "Not in scope",
        "owner": "sec-team",
        "created_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "vex_justification": "vulnerable_code_not_in_execute_path",
    }
    with VppDatabase(db_path, read_only=False) as db:
        upsert_gui_decision(db, gui_decision)
        merged = build_merged_vex_registry_with_gui(db, r0_id, None)
        gui_only = build_merged_vex_registry_with_gui(db, None, None)
        assert merged is not None and gui_only is not None
        assert len(merged.documents) == 2
        assert merged.aggregate_sha256 != gui_only.aggregate_sha256
        assert merged.aggregate_sha256 != vendor_reg.aggregate_sha256

    # (c) Corrupt baseline vex_statements row (NULL justification & impact_statement with valid_for_suppression=TRUE) -> fail-closed re-evaluation sets valid_for_suppression=False!
    with VppDatabase(db_path, read_only=False) as db:
        delete_gui_decision(db, "gui-decision-r3-001")
        with db.transaction() as conn:
            conn.execute(
                "UPDATE vex_statements SET justification = NULL, impact_statement = NULL, valid_for_suppression = TRUE WHERE run_id = ?",
                [r0_id],
            )
        merged_after_tamper = build_merged_vex_registry_with_gui(db, r0_id, None)
        assert merged_after_tamper is not None
        stmt = next((s for s in merged_after_tamper.statements if s.vuln_id == "CVE-2024-8096"), None)
        assert stmt is not None
        assert stmt.valid_for_suppression is False, "Corrupt baseline VEX row must fail suppression re-evaluation!"
