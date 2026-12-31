# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Stateful stdlib HTTPS Mock Jira REST API v3 server for unit tests, CI OpSim, and NAS air-gapped lab."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import threading
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit


def generate_ephemeral_tls_bundle(
    out_dir: Path,
    *,
    common_name: str = "jira-mock",
    san_dns: Tuple[str, ...] = ("jira-mock", "jira-mock.lab.vpp"),
    san_ips: Tuple[str, ...] = ("172.28.50.10", "127.0.0.1"),
) -> Tuple[Path, Path, Path]:
    """Generate an ephemeral self-signed CA + server cert/key with SANs via openssl CLI."""
    out_dir.mkdir(parents=True, exist_ok=True)
    ca_key = out_dir / "ca.key"
    ca_crt = out_dir / "ca.crt"
    srv_key = out_dir / "server.key"
    srv_csr = out_dir / "server.csr"
    srv_crt = out_dir / "server.crt"
    ca_cfg = out_dir / "ca.cnf"
    ext_cfg = out_dir / "ext.cnf"

    ca_cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_ca\n"
        "prompt=no\n"
        "\n"
        "[dn]\n"
        "CN=VPP-Lab-Ephemeral-CA\n"
        "\n"
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )

    san_entries = [f"DNS:{d}" for d in san_dns] + [f"IP:{ip}" for ip in san_ips]
    ext_cfg.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        f"subjectAltName={','.join(san_entries)}\n",
        encoding="utf-8",
    )

    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "2",
            "-config", str(ca_cfg), "-extensions", "v3_ca",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(srv_key), "-out", str(srv_csr),
            "-subj", f"/CN={common_name}",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(srv_csr),
            "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(srv_crt), "-days", "2",
            "-extfile", str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    return ca_crt, srv_crt, srv_key


@dataclass
class MockJiraState:
    """Thread-safe in-memory Jira REST API v3 datastore."""

    valid_email: str = "secops@acme.test"
    valid_token: str = "vpp-mock-jira-secret-token-9941"
    projects: List[Dict[str, str]] = field(
        default_factory=lambda: [
            {"id": "10001", "key": "SEC", "name": "Security Operations"},
            {"id": "10002", "key": "PAY", "name": "Payments Core"},
            {"id": "10003", "key": "DBA", "name": "Database Platform"},
            {"id": "10004", "key": "OPS", "name": "Infrastructure Ops"},
        ]
    )
    users_by_project: Dict[str, List[Dict[str, Any]]] = field(
        default_factory=lambda: {
            "SEC": [
                {
                    "accountId": "acct-sec-001",
                    "displayName": "SecOps Triage",
                    "emailAddress": "secops-triage@acme.test",
                    "active": True,
                },
                {
                    "accountId": "acct-sec-002",
                    "displayName": "Alex Rivera",
                    "emailAddress": "secops@acme.test",
                    "active": True,
                },
            ],
            "PAY": [
                {
                    "accountId": "acct-pay-001",
                    "displayName": "Jane Doe",
                    "emailAddress": "jane.doe@acme.test",
                    "active": True,
                },
            ],
            "DBA": [
                {
                    "accountId": "acct-dba-001",
                    "displayName": "Mike Chen",
                    "emailAddress": "mike.chen@acme.test",
                    "active": True,
                },
            ],
            "OPS": [
                {
                    "accountId": "acct-ops-001",
                    "displayName": "Sam Patel",
                    "emailAddress": "sam.patel@acme.test",
                    "active": True,
                },
            ],
        }
    )
    issues: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    properties: Dict[Tuple[str, str], Dict[str, Any]] = field(default_factory=dict)
    comments: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    counters: Dict[str, int] = field(default_factory=dict)
    request_log: List[Dict[str, Any]] = field(default_factory=list)
    rate_limit_failures_remaining: int = 0
    retry_after_seconds: str = "0"
    redirect_trap_location: Optional[str] = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def reset(self) -> None:
        with self.lock:
            self.issues.clear()
            self.properties.clear()
            self.comments.clear()
            self.counters.clear()
            self.request_log.clear()
            self.rate_limit_failures_remaining = 0
            self.redirect_trap_location = None

    def force_issue_status(self, issue_key: str, status_name: str, category_key: str = "done") -> None:
        with self.lock:
            issue = self.issues[issue_key]
            issue["fields"]["status"] = {
                "name": status_name,
                "statusCategory": {
                    "key": category_key,
                    "name": "Done" if category_key == "done" else "To Do",
                },
            }

    def write_request_count(self) -> int:
        with self.lock:
            return sum(
                1
                for entry in self.request_log
                if entry["method"] in ("POST", "PUT", "DELETE")
                and entry["path"] != "/rest/api/3/search/jql"
                and not entry["path"].startswith("/__mock__")
            )


def _extract_jql_projects(jql: str) -> Optional[set[str]]:
    """Parse ``project IN (...)`` from JQL in strict O(N) time without backtracking regexes."""
    upper = jql.upper()
    n = len(upper)
    pos = 0
    while pos < n:
        idx = upper.find("PROJECT", pos)
        if idx < 0:
            return None
        if idx > 0 and (upper[idx - 1].isalnum() or upper[idx - 1] == "_"):
            pos = idx + 7
            continue
        cursor = idx + 7
        if cursor >= n or not upper[cursor].isspace():
            pos = cursor
            continue
        while cursor < n and upper[cursor].isspace():
            cursor += 1
        if not upper.startswith("IN", cursor):
            pos = cursor
            continue
        cursor += 2
        if cursor < n and (upper[cursor].isalnum() or upper[cursor] == "_"):
            pos = cursor
            continue
        while cursor < n and upper[cursor].isspace():
            cursor += 1
        if cursor >= n or upper[cursor] != "(":
            pos = cursor
            continue
        close_idx = jql.find(")", cursor + 1)
        if close_idx < 0:
            return None
        inner = jql[cursor + 1 : close_idx]
        parsed = {p.strip().strip('"').strip("'").upper() for p in inner.split(",") if p.strip()}
        return parsed if parsed else None
    return None


def _make_handler(state: MockJiraState) -> type[BaseHTTPRequestHandler]:

    class _MockJiraHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:  # pragma: no cover
            return

        def _send_json(
            self,
            status: int,
            payload: Any,
            *,
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            raw = b"" if status == 204 else json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b""
            if not raw.strip():
                return {}
            obj = json.loads(raw.decode("utf-8"))
            return obj if isinstance(obj, dict) else {}

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization") or ""
            if not auth.startswith("Basic "):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"errorMessages": ["Missing Basic Auth"]})
                return False
            try:
                decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
                email, token = decoded.split(":", 1)
            except Exception:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"errorMessages": ["Malformed Basic Auth"]})
                return False
            if email.strip().lower() != state.valid_email.lower() or token != state.valid_token:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"errorMessages": ["Invalid credentials"]})
                return False
            return True

        def _record_and_preflight(self, method: str, req_path: str) -> bool:
            with state.lock:
                state.request_log.append({"method": method, "path": req_path})
                if state.redirect_trap_location:
                    loc = state.redirect_trap_location
                    self.send_response(HTTPStatus.FOUND)
                    self.send_header("Location", loc)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return False
                if state.rate_limit_failures_remaining > 0:
                    state.rate_limit_failures_remaining -= 1
                    retry_after = state.retry_after_seconds
                    self._send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {"errorMessages": ["Rate limited"]},
                        extra_headers={"Retry-After": retry_after},
                    )
                    return False
            return True

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            req_path = parsed.path
            qs = parse_qs(parsed.query)

            # Health/control endpoints for air-gapped lab orchestration (no auth required on /__mock__/health)
            if req_path == "/__mock__/health":
                self._send_json(HTTPStatus.OK, {"status": "ok", "issues": len(state.issues)})
                return
            if req_path == "/__mock__/state":
                with state.lock:
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "issues": state.issues,
                            "properties": {f"{k[0]}::{k[1]}": v for k, v in state.properties.items()},
                            "comments": state.comments,
                            "request_log": state.request_log,
                            "write_requests": sum(
                                1
                                for e in state.request_log
                                if e["method"] in ("POST", "PUT", "DELETE")
                                and e["path"] != "/rest/api/3/search/jql"
                                and not e["path"].startswith("/__mock__")
                            ),
                        },
                    )
                return

            if not self._check_auth():
                return
            if not self._record_and_preflight("GET", req_path):
                return

            if req_path == "/rest/api/3/myself":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "accountId": "acct-sec-002",
                        "emailAddress": state.valid_email,
                        "displayName": "Alex Rivera (Mock Jira)",
                        "active": True,
                    },
                )
                return

            if req_path == "/rest/api/3/project/search":
                self._send_json(
                    HTTPStatus.OK,
                    {"isLast": True, "startAt": 0, "maxResults": 50, "values": state.projects},
                )
                return

            if req_path == "/rest/api/3/user/assignable/search":
                proj = (qs.get("project") or [""])[0].strip().upper()
                self._send_json(HTTPStatus.OK, state.users_by_project.get(proj, []))
                return

            m_tr = re.fullmatch(r"/rest/api/3/issue/([A-Z0-9_]+-\d+)/transitions", req_path)
            if m_tr:
                key = m_tr.group(1)
                with state.lock:
                    if key not in state.issues:
                        self._send_json(HTTPStatus.NOT_FOUND, {"errorMessages": ["Issue not found"]})
                        return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "transitions": [
                            {"id": "11", "name": "To Do", "to": {"name": "To Do", "statusCategory": {"key": "new", "name": "To Do"}}},
                            {"id": "21", "name": "In Progress", "to": {"name": "In Progress", "statusCategory": {"key": "indeterminate", "name": "In Progress"}}},
                            {"id": "31", "name": "Done", "to": {"name": "Done", "statusCategory": {"key": "done", "name": "Done"}}},
                        ]
                    },
                )
                return

            m_prop = re.fullmatch(r"/rest/api/3/issue/([A-Z0-9_]+-\d+)/properties/([A-Za-z0-9._-]+)", req_path)
            if m_prop:
                key, prop_key = m_prop.group(1), m_prop.group(2)
                with state.lock:
                    val = state.properties.get((key, prop_key))
                if val is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"errorMessages": ["Property not found"]})
                else:
                    self._send_json(HTTPStatus.OK, {"key": prop_key, "value": val})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"errorMessages": [f"Unknown GET {req_path}"]})

        def do_POST(self) -> None:
            req_path = urlsplit(self.path).path
            body = self._read_json()

            # Test control endpoints for live container OpSim
            if req_path == "/__mock__/reset":
                state.reset()
                self._send_json(HTTPStatus.OK, {"ok": True})
                return
            if req_path == "/__mock__/force-status":
                key = str(body.get("issue_key") or "")
                st_name = str(body.get("status_name") or "Done")
                cat_key = str(body.get("category_key") or ("done" if st_name.lower() == "done" else "new"))
                try:
                    state.force_issue_status(key, st_name, cat_key)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown issue {key}"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "issue_key": key, "status": st_name})
                return
            if req_path == "/__mock__/inject-429":
                with state.lock:
                    state.rate_limit_failures_remaining = int(body.get("count", 1))
                    state.retry_after_seconds = str(body.get("retry_after", "0"))
                self._send_json(HTTPStatus.OK, {"ok": True})
                return

            if not self._check_auth():
                return
            if not self._record_and_preflight("POST", req_path):
                return

            if req_path == "/rest/api/3/search/jql":
                jql = str(body.get("jql") or "")
                wanted_projects = _extract_jql_projects(jql)
                req_props = set(body.get("properties") or [])
                matched: List[Dict[str, Any]] = []
                with state.lock:
                    for key in sorted(state.issues.keys()):
                        iss = state.issues[key]
                        pkey = str((iss["fields"].get("project") or {}).get("key") or "").upper()
                        labels = set(iss["fields"].get("labels") or [])
                        if wanted_projects is not None and pkey not in wanted_projects:
                            continue
                        if '"vpp-managed"' in jql and "vpp-managed" not in labels:
                            continue
                        item = {
                            "id": iss["id"],
                            "key": key,
                            "fields": dict(iss["fields"]),
                        }
                        if req_props:
                            item["properties"] = {
                                pk: state.properties[(key, pk)]
                                for pk in req_props
                                if (key, pk) in state.properties
                            }
                        matched.append(item)
                self._send_json(HTTPStatus.OK, {"issues": matched, "isLast": True})
                return

            if req_path == "/rest/api/3/issue":
                fields = body.get("fields") or {}
                pkey = str((fields.get("project") or {}).get("key") or "SEC").upper()
                with state.lock:
                    num = state.counters.get(pkey, 0) + 1
                    state.counters[pkey] = num
                    key = f"{pkey}-{num}"
                    issue_obj = {
                        "id": str(10000 + len(state.issues) + 1),
                        "key": key,
                        "fields": {
                            "project": {"key": pkey},
                            "issuetype": fields.get("issuetype") or {"name": "Task"},
                            "summary": fields.get("summary") or "",
                            "description": fields.get("description") or {},
                            "labels": list(fields.get("labels") or []),
                            "components": list(fields.get("components") or []),
                            "assignee": fields.get("assignee"),
                            "status": {
                                "name": "To Do",
                                "statusCategory": {"key": "new", "name": "To Do"},
                            },
                        },
                    }
                    state.issues[key] = issue_obj
                self._send_json(HTTPStatus.CREATED, {"id": issue_obj["id"], "key": key})
                return

            m_cmt = re.fullmatch(r"/rest/api/3/issue/([A-Z0-9_]+-\d+)/comment", req_path)
            if m_cmt:
                key = m_cmt.group(1)
                with state.lock:
                    if key not in state.issues:
                        self._send_json(HTTPStatus.NOT_FOUND, {"errorMessages": ["Issue not found"]})
                        return
                    cmt = {"id": str(len(state.comments.get(key, [])) + 1), "body": body.get("body") or {}}
                    state.comments.setdefault(key, []).append(cmt)
                self._send_json(HTTPStatus.CREATED, cmt)
                return

            m_tr = re.fullmatch(r"/rest/api/3/issue/([A-Z0-9_]+-\d+)/transitions", req_path)
            if m_tr:
                key = m_tr.group(1)
                tid = str((body.get("transition") or {}).get("id") or "")
                tr_map = {
                    "11": ("To Do", "new", "To Do"),
                    "21": ("In Progress", "indeterminate", "In Progress"),
                    "31": ("Done", "done", "Done"),
                }
                if tid not in tr_map:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"errorMessages": [f"Unknown transition {tid}"]})
                    return
                st_name, cat_key, cat_name = tr_map[tid]
                with state.lock:
                    if key not in state.issues:
                        self._send_json(HTTPStatus.NOT_FOUND, {"errorMessages": ["Issue not found"]})
                        return
                    state.issues[key]["fields"]["status"] = {
                        "name": st_name,
                        "statusCategory": {"key": cat_key, "name": cat_name},
                    }
                self._send_json(HTTPStatus.NO_CONTENT, {})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"errorMessages": [f"Unknown POST {req_path}"]})

        def do_PUT(self) -> None:
            req_path = urlsplit(self.path).path
            if not self._check_auth():
                return
            if not self._record_and_preflight("PUT", req_path):
                return
            body = self._read_json()

            m_prop = re.fullmatch(r"/rest/api/3/issue/([A-Z0-9_]+-\d+)/properties/([A-Za-z0-9._-]+)", req_path)
            if m_prop:
                key, prop_key = m_prop.group(1), m_prop.group(2)
                with state.lock:
                    if key not in state.issues:
                        self._send_json(HTTPStatus.NOT_FOUND, {"errorMessages": ["Issue not found"]})
                        return
                    state.properties[(key, prop_key)] = dict(body)
                self._send_json(HTTPStatus.OK, {})
                return

            m_iss = re.fullmatch(r"/rest/api/3/issue/([A-Z0-9_]+-\d+)", req_path)
            if m_iss:
                key = m_iss.group(1)
                fields = body.get("fields") or {}
                with state.lock:
                    if key not in state.issues:
                        self._send_json(HTTPStatus.NOT_FOUND, {"errorMessages": ["Issue not found"]})
                        return
                    state.issues[key]["fields"].update(fields)
                self._send_json(HTTPStatus.NO_CONTENT, {})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"errorMessages": [f"Unknown PUT {req_path}"]})

    return _MockJiraHandler


class MockJiraServer:
    """Context-managed HTTPS Mock Jira REST API v3 server for tests and standalone lab runs."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        state: Optional[MockJiraState] = None,
        tls_dir: Optional[Path] = None,
        san_dns: Tuple[str, ...] = ("jira-mock", "jira-mock.lab.vpp", "jira.acme.test"),
        san_ips: Tuple[str, ...] = ("172.28.50.10", "127.0.0.1"),
    ) -> None:
        self.host = host
        self.port = port
        self.state = state or MockJiraState()
        self._tmp_dir_obj: Optional[tempfile.TemporaryDirectory[str]] = None
        if tls_dir is None:
            self._tmp_dir_obj = tempfile.TemporaryDirectory(prefix="vpp-mock-jira-tls-")
            self.tls_dir = Path(self._tmp_dir_obj.name)
        else:
            self.tls_dir = Path(tls_dir)
        self.ca_cert_path, self.server_cert_path, self.server_key_path = generate_ephemeral_tls_bundle(
            self.tls_dir,
            common_name=san_dns[0],
            san_dns=san_dns,
            san_ips=san_ips,
        )
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def bound_port(self) -> int:
        assert self._httpd is not None
        return int(self._httpd.server_address[1])

    def start(self) -> "MockJiraServer":
        handler_cls = _make_handler(self.state)
        httpd = ThreadingHTTPServer((self.host, self.port), handler_cls)
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(self.server_cert_path), keyfile=str(self.server_key_path))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        self._httpd = httpd
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            finally:
                self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        if self._tmp_dir_obj is not None:
            self._tmp_dir_obj.cleanup()
            self._tmp_dir_obj = None

    def __enter__(self) -> "MockJiraServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run standalone HTTPS Mock Jira REST API v3 server.")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--tls-dir", default="/tmp/jira-mock-tls")
    parser.add_argument("--email", default="secops@acme.test")
    parser.add_argument("--token", default="vpp-mock-jira-secret-token-9941")
    args = parser.parse_args(argv)

    state = MockJiraState(valid_email=args.email, valid_token=args.token)
    srv = MockJiraServer(
        host=args.host,
        port=args.port,
        state=state,
        tls_dir=Path(args.tls_dir),
    )
    srv.start()
    print(f"MockJiraServer listening on https://{args.host}:{srv.bound_port} (CA={srv.ca_cert_path})", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
