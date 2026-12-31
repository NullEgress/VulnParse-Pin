# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Round 2 permanent adversarial regression gate tests (LENS-A-R2-01..06, LB-R2-01..04, LENS-C-01..04)."""

from __future__ import annotations

import base64
from http.client import HTTPConnection
import ipaddress
import json
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple
from unittest import mock

import pytest
import requests

from tests.helpers.mock_jira_server import MockJiraServer, MockJiraState
from tests.operational.test_prod_sim_jira_ops import _gui_http_call, _seed_opsim_run
from tests.test_jira_r1_sync_cli_gui_gates import _make_seeded_workspace, _start_gui_server
from tests.test_webhook_delivery import _make_ctx, _make_scan
from vulnparse_pin.core.assets_context import AssetContextMatcher
from vulnparse_pin.core.classes.dataclass import WebhookEndpointConfig, WebhookRuntimeConfig
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.core.handoff import build_remediation_handoff
from vulnparse_pin.integrations.jira.client import JiraClient
from vulnparse_pin.integrations.jira.owners_csv import import_owners_csv_text
from vulnparse_pin.integrations.jira.routing import (
    AssetDescriptor,
    compile_assets_d_routing_rules,
    overlay_in_memory_assets_rules,
    resolve_asset_route,
)
from vulnparse_pin.integrations.jira.secrets import redact_secret_text
from vulnparse_pin.integrations.jira.sync import (
    JiraSyncEngine,
    evaluate_action_verifications,
    prepare_sync_snapshot,
)
from vulnparse_pin.integrations.jira.validators import (
    JiraApiError,
    JiraSsrfError,
    validate_jira_base_url,
)
from vulnparse_pin.main import main as vpp_main
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.jira_repository import (
    list_owner_routing_rules,
    upsert_jira_config,
)
from vulnparse_pin.storage.repositories import save_remediation_handoff
from vulnparse_pin.utils.http_egress import (
    EgressPolicyError,
    EgressRedirectError,
    EgressSizeLimitError,
    is_disallowed_egress_ip,
    is_rfc1918_or_ula_ip,
)
from vulnparse_pin.utils.webhook_delivery import emit_configured_webhooks


@pytest.fixture()
def mock_jira_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[Tuple[MockJiraServer, str]]:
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


class TestLensAR201AwsIpv6ImdsBlocked:
    """LENS-A-R2-01 (P1): AWS IPv6 IMDS/ECS (fd00:ec2::/32) always blocked even with --allow-private-jira."""

    @pytest.mark.parametrize("addr", ["fd00:ec2::254", "fd00:ec2::23", "fd00:ec2::1"])
    def test_aws_ipv6_imds_unconditionally_blocked(self, addr: str) -> None:
        ip_obj = ipaddress.ip_address(addr)
        assert is_disallowed_egress_ip(ip_obj, allow_private_rfc1918=True) is True
        assert is_rfc1918_or_ula_ip(ip_obj) is False
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url(f"https://[{addr}]/", allow_private_jira=True)

    @pytest.mark.parametrize("addr", ["fd00::1", "fd12:3456::1"])
    def test_ordinary_ula_remains_allowed_with_allow_private(self, addr: str) -> None:
        ip_obj = ipaddress.ip_address(addr)
        assert is_disallowed_egress_ip(ip_obj, allow_private_rfc1918=True) is False
        assert is_rfc1918_or_ula_ip(ip_obj) is True
        assert validate_jira_base_url(f"https://[{addr}]/", allow_private_jira=True) == f"https://[{addr}]"


class TestLensAR202SecretSplitReassemblyRedaction:
    """LENS-A-R2-02 (P1): ANSI/BiDi/ZWSP/NUL split secrets cannot reassemble after sanitization."""

    @pytest.mark.parametrize("splitter", ["\x1b[31m", "\u200b", "\u202e", "\x00"])
    def test_split_token_and_basic_auth_redacted_before_truncation(self, splitter: str) -> None:
        token = "vpp-secret-tok-9876543210"
        email = "secops@acme.test"
        b64 = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")
        split_tok = token[:10] + splitter + token[10:]
        split_hdr = "Basic " + splitter + b64

        client = JiraClient(
            base_url="https://acme.atlassian.net",
            user_email=email,
            api_token=token,
        )
        # Early position + straddling 300-char boundary
        raw_early = json.dumps({"errorMessages": [f"Bad token {split_tok} / {split_hdr}"]}).encode("utf-8")
        detail_early = client._extract_error_detail(raw_early)
        assert token not in detail_early
        assert token[:10] not in detail_early
        assert b64 not in detail_early
        assert "[REDACTED]" in detail_early

        raw_boundary = ("X" * 292 + split_tok + " " + split_hdr).encode("utf-8")
        detail_boundary = client._extract_error_detail(raw_boundary)
        assert token not in detail_boundary
        assert token[:10] not in detail_boundary
        assert b64 not in detail_boundary

        direct = redact_secret_text(f"prefix {split_tok} {split_hdr}", [token, b64], max_chars=256)
        assert token not in direct
        assert b64 not in direct


class TestLensAR203FailClosedJqlPagination:
    """LENS-A-R2-03 (P1): Fail closed on missing/invalid 'issues' or isLast=False without nextPageToken."""

    @pytest.mark.parametrize(
        "bad_page",
        [
            {"issues": [], "isLast": False, "nextPageToken": None},
            {"issues": [], "isLast": False, "nextPageToken": ""},
            {"status": "maintenance"},
            {"issues": "not-a-list", "isLast": True},
            {"issues": [], "isLast": False, "nextPageToken": 12345},
        ],
    )
    def test_search_managed_issues_fails_closed(self, bad_page: Dict[str, Any]) -> None:
        client = JiraClient(
            base_url="https://acme.atlassian.net",
            user_email="secops@acme.test",
            api_token="tok-1234567890",
        )
        with mock.patch.object(client, "_request_json", return_value=bad_page):
            with pytest.raises(JiraApiError):
                client.search_managed_issues(["SEC"])

    @pytest.mark.parametrize("bad_max_pages", [0, -1, True, False])
    def test_search_managed_issues_rejects_invalid_max_pages(self, bad_max_pages: Any) -> None:
        client = JiraClient(
            base_url="https://acme.atlassian.net",
            user_email="secops@acme.test",
            api_token="tok-1234567890",
        )
        with pytest.raises(ValueError):
            client.search_managed_issues(["SEC"], max_pages=bad_max_pages)


class TestLensAR204PositivePathAllowlist:
    """LENS-A-R2-04 (P2): Positive ASCII path allowlist blocks Tomcat '..;' traversal and metacharacters."""

    @pytest.mark.parametrize(
        "bad_url",
        [
            "https://jira.corp.internal/jira/..;/admin",
            "https://acme.atlassian.net//double",
            "https://acme.atlassian.net/jira;jsessionid=1",
            "https://acme.atlassian.net/jira/<script>",
            "https://acme.atlassian.net/.hidden",
        ],
    )
    def test_rejects_traversal_params_and_metacharacters(self, bad_url: str) -> None:
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url(bad_url)

    def test_accepts_clean_ascii_context_paths(self) -> None:
        assert validate_jira_base_url("https://jira.corp.internal/jira") == "https://jira.corp.internal/jira"
        assert (
            validate_jira_base_url("https://jira.corp.internal/tools/jira-dc_1.0")
            == "https://jira.corp.internal/tools/jira-dc_1.0"
        )


class TestLensAR205WebhookPolicyErrorsNeverRetried:
    """LENS-A-R2-05 (P2): Webhook delivery attempts strictly ONCE on SSRF/redirect/size/SSL policy errors."""

    @pytest.mark.parametrize(
        "exc_factory",
        [
            lambda: EgressPolicyError("SSRF blocked"),
            lambda: EgressRedirectError("Redirect refused"),
            lambda: EgressSizeLimitError("Body exceeded cap"),
            lambda: requests.exceptions.SSLError("TLS verify failed"),
        ],
    )
    def test_emit_configured_webhooks_zero_retries_on_policy_errors(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        exc_factory: Any,
    ) -> None:
        import vulnparse_pin.utils.webhook_delivery as wd

        wh_cfg = WebhookRuntimeConfig(
            enabled=True,
            max_retries=3,
            allow_spool=True,
            endpoints=(WebhookEndpointConfig(url="https://hooks.example.org/vpp", oal_filter="P1"),),
        )
        ctx = _make_ctx(tmp_path, wh_cfg)
        scan = _make_scan()
        monkeypatch.setenv("VP_WEBHOOK_HMAC_KEY", "super-secret")

        calls = 0

        def fake_post_pinned(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            raise exc_factory()

        monkeypatch.setattr(wd, "validate_webhook_resolved_dns", lambda url, **kw: ["93.184.216.34"])
        monkeypatch.setattr(wd, "_resolve_and_validate_webhook_ip", lambda h, p, **kw: ["93.184.216.34"])
        monkeypatch.setattr(wd, "_post_pinned_https", fake_post_pinned)

        res = emit_configured_webhooks(
            ctx=ctx,
            scan_result=scan,
            scanner_input=Path("scan.nessus"),
            output_paths={"json": tmp_path / "out.json"},
        )
        assert calls == 1
        assert res["sent"] == 0
        assert res["failed"] == 1


class TestLensAR206NonIdempotentPostNo503Retry:
    """LENS-A-R2-06 (P2): Non-idempotent POST never retries HTTP 503; GET and search/jql do retry 503."""

    def test_create_issue_does_not_retry_503_while_get_and_search_do(self) -> None:
        client = JiraClient(
            base_url="https://acme.atlassian.net",
            user_email="secops@acme.test",
            api_token="tok-1234567890",
            max_retries=3,
            sleep_fn=lambda _s: None,
        )

        def _make_resp(status: int, body_obj: Dict[str, Any]) -> mock.MagicMock:
            r = mock.MagicMock()
            r.status_code = status
            r.headers = {}
            r.history = []
            r.is_redirect = False
            r.is_permanent_redirect = False
            r.url = "https://acme.atlassian.net/rest/api/3/test"
            r.request = mock.MagicMock(url="https://acme.atlassian.net/rest/api/3/test")
            r.iter_content.return_value = [json.dumps(body_obj).encode("utf-8")]
            return r

        # Non-idempotent POST create_issue -> strictly 1 attempt on 503!
        post_calls = 0

        def fake_post_503(method: str, url: str, **kwargs: Any) -> Any:
            nonlocal post_calls
            post_calls += 1
            r = _make_resp(503, {"errorMessages": ["Service Unavailable"]})
            r.url = url
            r.request.url = url
            return r

        with mock.patch(
            "vulnparse_pin.integrations.jira.client.resolve_and_validate_egress_ips",
            return_value=["198.51.100.10"],
        ), mock.patch(
            "vulnparse_pin.integrations.jira.client.request_pinned_https",
            side_effect=fake_post_503,
        ):
            with pytest.raises(JiraApiError) as exc_info:
                client.create_issue({"project": {"key": "SEC"}, "summary": "Test"})
            assert exc_info.value.status_code == 503
        assert post_calls == 1

        # Idempotent GET get_myself -> retries 503 and succeeds on 2nd attempt
        get_calls = 0

        def fake_get_flaky(method: str, url: str, **kwargs: Any) -> Any:
            nonlocal get_calls
            get_calls += 1
            if get_calls == 1:
                r = _make_resp(503, {"errorMessages": ["Temporary"]})
            else:
                r = _make_resp(200, {"displayName": "SecOps"})
            r.url = url
            r.request.url = url
            return r

        with mock.patch(
            "vulnparse_pin.integrations.jira.client.resolve_and_validate_egress_ips",
            return_value=["198.51.100.10"],
        ), mock.patch(
            "vulnparse_pin.integrations.jira.client.request_pinned_https",
            side_effect=fake_get_flaky,
        ):
            res = client.get_myself()
        assert res["displayName"] == "SecOps"
        assert get_calls == 2

        # Idempotent POST /rest/api/3/search/jql -> retries 503 and succeeds on 2nd attempt
        jql_calls = 0

        def fake_jql_flaky(method: str, url: str, **kwargs: Any) -> Any:
            nonlocal jql_calls
            jql_calls += 1
            if jql_calls == 1:
                r = _make_resp(503, {"errorMessages": ["Temporary"]})
            else:
                r = _make_resp(200, {"issues": [], "isLast": True})
            r.url = url
            r.request.url = url
            return r

        with mock.patch(
            "vulnparse_pin.integrations.jira.client.resolve_and_validate_egress_ips",
            return_value=["198.51.100.10"],
        ), mock.patch(
            "vulnparse_pin.integrations.jira.client.request_pinned_https",
            side_effect=fake_jql_flaky,
        ):
            issues = client.search_managed_issues(["SEC"])
        assert issues == []
        assert jql_calls == 2


class TestLBR201Day2SameAndNewProjectPartitions:
    """LB-R2-01 (P1): Day-2 active host in same project prevents false CLOSE; new project gets CREATE."""

    def test_day2_new_host_same_project_updates_and_new_project_creates(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path = tmp_path / "lb_r2_01.vpp.db"
        act_day1 = {
            "action_id": "act_openssl_shared",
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
            "cumulative_risk_share": 1.0,
            "finding_ids": ["f_pay_1"],
        }
        _seed_opsim_run(
            db_path,
            run_id="run_day1",
            manifest_digest="sha256:" + "1" * 64,
            assets=[("asset_pay_1", "pay-web-01.corp", "10.42.0.10", "")],
            findings=[("f_pay_1", "asset_pay_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False)],
            actions=[act_day1],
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
                "pay-web-02.corp,PAY,jane@acme.test\n"
                "ops-01.corp,OPS,ops@acme.test\n",
            )
            hf1 = build_remediation_handoff(db, run_id="run_day1", action_ids=["act_openssl_shared"])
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
        assert len(srv.state.issues) == 1

        # Day 2: pay-web-01 is PATCHED, but same action_id hits pay-web-02 (PAY) AND ops-01 (OPS)!
        act_day2 = dict(
            act_day1,
            finding_count=2,
            asset_count=2,
            finding_ids=["f_pay_2", "f_ops_1"],
        )
        _seed_opsim_run(
            db_path,
            run_id="run_day2",
            manifest_digest="sha256:" + "2" * 64,
            assets=[
                ("asset_pay_1", "pay-web-01.corp", "10.42.0.10", ""),
                ("asset_pay_2", "pay-web-02.corp", "10.42.0.11", ""),
                ("asset_ops_1", "ops-01.corp", "10.60.0.10", ""),
            ],
            findings=[
                ("f_pay_2", "asset_pay_2", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False),
                ("f_ops_1", "asset_ops_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False),
            ],
            actions=[act_day2],
        )
        with VppDatabase(db_path, read_only=False) as db:
            DiffEngine(db).compare("run_day1", "run_day2", verify_handoffs=[hf1], persist=True)
            snap2 = prepare_sync_snapshot(db)

        plan2 = engine.plan_from_snapshot(snap2)
        by_proj = {it.jira_project: it for it in plan2.items}
        assert plan2.counts["CLOSE"] == 0
        assert by_proj["PAY"].action == "UPDATE"
        assert "pay-web-02.corp" in by_proj["PAY"].assets
        assert by_proj["OPS"].action == "CREATE"
        assert "ops-01.corp" in by_proj["OPS"].assets


class TestLBR202FailClosedMissingBaseRunIdAndMalformedHvs:
    """LB-R2-02 (P1): Missing base_run_id or non-mapping handoff_verifications raises ValueError."""

    def test_missing_base_run_id_raises(self, tmp_path: Path) -> None:
        db_path, hf = _make_seeded_workspace(tmp_path, "https://acme.atlassian.net")
        verify_diff = {
            "target_run_id": "run_002",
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
            with pytest.raises(ValueError, match="base_run_id"):
                evaluate_action_verifications(db, hf, verify_diff=verify_diff)

    def test_malformed_handoff_verifications_raises(self, tmp_path: Path) -> None:
        db_path, hf = _make_seeded_workspace(tmp_path, "https://acme.atlassian.net")
        with VppDatabase(db_path, read_only=True) as db:
            with pytest.raises(ValueError, match="handoff_verifications"):
                evaluate_action_verifications(
                    db,
                    hf,
                    verify_diff={"base_run_id": "run_001", "handoff_verifications": ["corrupt"]},
                )


class TestLBR203HostScopedRuleDoesNotLeakEnvTag:
    """LB-R2-03 (P1): Host-scoped assets.yaml rule carrying env: [prod] never hijacks unrelated prod hosts."""

    def test_env_tags_only_projected_when_no_identity_selectors(self) -> None:
        doc = {
            "version": "v2",
            "rules": [
                {
                    "id": "pay-web-rule",
                    "hostnames": ["pay-web-01.corp"],
                    "env": ["prod"],
                    "criticality": "high",
                    "tags": {"jira_project": "PAY"},
                },
                {
                    "id": "blog-rule",
                    "hostnames": ["blog-01.corp"],
                    "env": ["prod"],
                    "criticality": "low",
                },
                {
                    "id": "pci-tag-only",
                    "env": ["pci-only"],
                    "criticality": "critical",
                    "tags": {"jira_project": "PCI"},
                },
            ],
        }
        matcher = AssetContextMatcher(doc)
        rules = compile_assets_d_routing_rules(matcher)
        assert not any(r["match_type"] == "tag" and r["match_pattern"] == "prod" for r in rules)

        r_pay = resolve_asset_route(
            AssetDescriptor(asset_id="a1", display_name="pay-web-01.corp", hostname="pay-web-01.corp", env_tags=("prod",)),
            rules,
            default_project="SEC",
        )
        r_blog = resolve_asset_route(
            AssetDescriptor(asset_id="a2", display_name="blog-01.corp", hostname="blog-01.corp", env_tags=("prod",)),
            rules,
            default_project="SEC",
        )
        r_pci = resolve_asset_route(
            AssetDescriptor(asset_id="a3", display_name="card-01.corp", hostname="card-01.corp", env_tags=("pci-only",)),
            rules,
            default_project="SEC",
        )
        assert r_pay.jira_project == "PAY"
        assert r_blog.jira_project == "SEC"
        assert r_pci.jira_project == "PCI"


class TestLBR204WorkspaceConfigAbsentAssetsAndBareDebugPathPolicy:
    """LB-R2-04 (P2): Bare `vpp jira --debug-path-policy` and vpp.toml absent assets vs dangling symlink / explicit CLI."""

    def test_bare_jira_debug_path_policy_exits_zero(self) -> None:
        assert vpp_main(["jira", "--debug-path-policy"]) == 0

    def test_vpp_toml_absent_assets_tolerated_but_dangling_symlink_and_explicit_cli_fail(
        self,
        tmp_path: Path,
        mock_jira_env: Tuple[MockJiraServer, str],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        _srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)
        toml_path = tmp_path / "vpp.toml"
        toml_path.write_text(
            'version = 1\ndb = "ws.vpp.db"\nassets = "absent_assets.yaml"\n',
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)

        # 1. Inherited absent vpp.toml assets path -> tolerated (exit 0)
        rc_ok = vpp_main(["--config", str(toml_path), "jira", "push", "--dry-run", "--allow-private-jira", "--json"])
        capsys.readouterr()
        assert rc_ok == 0

        # 2. Explicit CLI --assets pointing at missing file -> fail closed (nonzero)
        rc_explicit = vpp_main([
            "--no-config", "jira", "push", "--db", str(db_path),
            "--assets", str(tmp_path / "absent_assets.yaml"),
            "--dry-run", "--allow-private-jira",
        ])
        capsys.readouterr()
        assert rc_explicit != 0

        # 3. vpp.toml assets path replaced by dangling symlink -> fail closed (nonzero)
        (tmp_path / "absent_assets.yaml").symlink_to(tmp_path / "missing_target.yaml")
        rc_sym = vpp_main(["--config", str(toml_path), "jira", "push", "--dry-run", "--allow-private-jira"])
        capsys.readouterr()
        assert rc_sym != 0


class TestLensC01GuiAssetsSymlinkLoopAndBrokenSymlinkFailClosed:
    """LENS-C-01 (P1): GUI assets_path symlink loop (ELOOP), symlinked parent dir, and broken leaf symlink fail closed."""

    def test_gui_runtime_symlink_loop_and_broken_symlink_fail_closed_with_zero_jira_http(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)

        assets_dir = tmp_path / "assets_zone"
        assets_dir.mkdir()
        assets_file = assets_dir / "assets.yaml"
        assets_file.write_text('version: "v2"\nrules: []\n', encoding="utf-8")

        srv_gui, port, csrf = _start_gui_server(db_path, assets_path=assets_file)
        try:
            # 1. Replace assets.yaml with a symlink loop (a -> b -> a -> ELOOP!)
            loop_b = assets_dir / "loop_b.yaml"
            assets_file.unlink()
            assets_file.symlink_to(loop_b)
            loop_b.symlink_to(assets_file)

            before_reqs = len(srv.state.request_log)
            st_loop, body_loop = _gui_http_call(
                port, "POST", "/api/jira/preview", csrf=csrf, body={"patch_group_ids": ["act_openssl_upgrade"]}
            )
            assert st_loop in (400, 403)
            assert len(srv.state.request_log) == before_reqs
            assert str(tmp_path) not in str(body_loop.get("error", ""))

            # 2. Replace with broken leaf symlink
            assets_file.unlink()
            loop_b.unlink()
            assets_file.symlink_to(assets_dir / "does_not_exist.yaml")
            st_broken, _ = _gui_http_call(
                port, "POST", "/api/jira/push", csrf=csrf, body={"patch_group_ids": ["act_openssl_upgrade"]}
            )
            assert st_broken in (400, 403)
            assert len(srv.state.request_log) == before_reqs
        finally:
            srv_gui.shutdown()
            srv_gui.server_close()


class TestLensC02FailedJiraPushNeverPoisonsGuiMemory:
    """LENS-C-02 (P2): Failed Jira push (HTTP 400/403) writes ZERO gui_memory rows."""

    def test_failed_push_writes_zero_gui_memory(
        self,
        tmp_path: Path,
        mock_jira_env: Tuple[MockJiraServer, str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)

        monkeypatch.setattr(
            JiraClient,
            "create_issue",
            lambda self, fields: (_ for _ in ()).throw(JiraApiError("Project forbidden", status_code=403)),
        )

        srv_gui, port, csrf = _start_gui_server(db_path)
        try:
            st, body = _gui_http_call(
                port,
                "POST",
                "/api/jira/push",
                csrf=csrf,
                body={
                    "patch_group_ids": ["act_openssl_upgrade"],
                    "overrides": {"act_openssl_upgrade": {"project": "PAY", "owner_email": "jane@acme.test"}},
                    "remember_owners": True,
                },
            )
            assert st == 200
            result = body["result"]
            assert result["counts"]["ERROR"] == 1
            assert result["remembered_rules"] == 0
        finally:
            srv_gui.shutdown()
            srv_gui.server_close()

        with VppDatabase(db_path, read_only=True) as db:
            mem_rules = list_owner_routing_rules(db, source="gui_memory")
        assert mem_rules == []


class TestLensC03GuiOwnerClearAndJsStateGuards:
    """LENS-C-03 (P2): Explicit empty owner_email clears routed owner while keeping project; JS guards present."""

    def test_gui_override_empty_owner_email_clears_routed_assignee_preserving_project(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        _srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)
        with VppDatabase(db_path, read_only=False) as db:
            import_owners_csv_text(db, "target,jira_project,owner_email\nweb-01.corp,PAY,jane@acme.test\n")

        srv_gui, port, csrf = _start_gui_server(db_path)
        try:
            st_prev, body_prev = _gui_http_call(
                port,
                "POST",
                "/api/jira/preview",
                csrf=csrf,
                body={
                    "patch_group_ids": ["act_openssl_upgrade"],
                    "overrides": {"act_openssl_upgrade": {"owner_email": ""}},
                },
            )
            assert st_prev == 200
            item = body_prev["result"]["items"][0]
            assert item["jira_project"] == "PAY"
            assert item["owner_email"] is None

            # Also verify strict query boolean validation on GET /api/jira/status?refresh=bogus
            conn = HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request(
                "GET",
                "/api/jira/status?refresh=bogus",
                headers={"Host": f"127.0.0.1:{port}", "X-VPP-CSRF": csrf},
            )
            resp = conn.getresponse()
            resp.read()
            conn.close()
            assert resp.status == 400
        finally:
            srv_gui.shutdown()
            srv_gui.server_close()

    def test_vpp_jira_js_contains_required_state_and_url_guards(self) -> None:
        js_path = Path(__file__).resolve().parent.parent / "src" / "vulnparse_pin" / "ui" / "assets" / "vpp-jira.js"
        assert js_path.is_file()
        content = js_path.read_text(encoding="utf-8")
        for symbol in ("resetRowDirtyState", "ensureSelectOption", "ownerDirty", "statusLoadSeq", "isValidJiraBrowseUrl"):
            assert symbol in content


class TestLensC04CanonicalOverlayHelperNoClones:
    """LENS-C-04 (P2): Zero package-local clones; CLI and GUI share routing.overlay_in_memory_assets_rules."""

    def test_cli_and_gui_share_canonical_overlay_in_memory_assets_rules(self) -> None:
        import vulnparse_pin.cli.subcommands.jira_cmd as jira_cmd
        import vulnparse_pin.ui.gui_jira_handlers as gui_handlers

        assert gui_handlers.overlay_in_memory_assets_rules is overlay_in_memory_assets_rules
        assert jira_cmd.overlay_in_memory_assets_rules is overlay_in_memory_assets_rules
        assert not hasattr(gui_handlers, "_overlay_in_memory_assets_rules")
        assert not hasattr(jira_cmd, "_merge_in_memory_assets_rules")


# ---------------------------------------------------------------------------
# Round 3 Permanent Adversarial Regression Gates
# ---------------------------------------------------------------------------


class TestLensAR301ClosedUnicodeNfkcInvariantAndCanonicalUrl:
    """LENS-A-R3-01 (P2): Closed Unicode NFKC/NFC invariant across all BMP dot chars + canonical ASCII URL."""

    @pytest.mark.parametrize(
        "bad_url",
        [
            "https://169\ufe12254\ufe12169\ufe12254",
            "https://localhost\ufe12",
            "https://acme\u2488atlassian.net",
            "https://16\u2490254.169.254",
            "https://acme\u2025atlassian.net",
            "https://acme\ufe19atlassian.net",
            "https://\uff11\uff12\uff17.0.0.1",
        ],
    )
    def test_nfkc_dot_and_fullwidth_spoofing_rejected(self, bad_url: str) -> None:
        from vulnparse_pin.utils.http_egress import validate_https_egress_url

        with pytest.raises(EgressPolicyError):
            validate_https_egress_url(bad_url)
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url(bad_url)

    def test_full_bmp_nfkc_dot_oracle_sweep(self) -> None:
        import unicodedata
        from vulnparse_pin.utils.http_egress import normalize_and_validate_egress_host

        checked = 0
        for cp in range(0x0080, 0x10000):
            ch = chr(cp)
            if unicodedata.category(ch) == "Cs":
                continue
            nfkc = unicodedata.normalize("NFKC", ch)
            if "." in nfkc or "\u3002" in nfkc:
                checked += 1
                with pytest.raises(EgressPolicyError):
                    normalize_and_validate_egress_host(f"acme{ch}example.org")
        assert checked >= 20

    def test_canonical_ascii_clean_url_returned_and_forwarded_by_webhook(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import vulnparse_pin.utils.webhook_delivery as wd
        from vulnparse_pin.utils.http_egress import validate_https_egress_url

        clean_url, host, port = validate_https_egress_url("https://m\u00fcnchen.de/vpp")
        assert host == "xn--mnchen-3ya.de"
        assert port == 443
        assert clean_url == "https://xn--mnchen-3ya.de/vpp"

        wh_cfg = WebhookRuntimeConfig(
            enabled=True,
            max_retries=0,
            allow_spool=False,
            endpoints=(WebhookEndpointConfig(url="https://m\u00fcnchen.de/vpp", oal_filter="P1"),),
        )
        ctx = _make_ctx(tmp_path, wh_cfg)
        scan = _make_scan()
        monkeypatch.setenv("VP_WEBHOOK_HMAC_KEY", "super-secret")

        seen_urls: List[str] = []

        class _OkResp:
            status_code = 200
            url = "https://xn--mnchen-3ya.de/vpp"
            history: List[Any] = []
            is_redirect = False
            is_permanent_redirect = False
            request = mock.MagicMock(url="https://xn--mnchen-3ya.de/vpp")

            def raise_for_status(self) -> None:
                return None

        def fake_post_pinned(url: str, **kwargs: Any) -> Any:
            seen_urls.append(url)
            return _OkResp()

        monkeypatch.setattr(wd, "validate_webhook_resolved_dns", lambda u, **kw: ["93.184.216.34"])
        monkeypatch.setattr(wd, "_resolve_and_validate_webhook_ip", lambda h, p, **kw: ["93.184.216.34"])
        monkeypatch.setattr(wd, "_post_pinned_https", fake_post_pinned)

        res = emit_configured_webhooks(
            ctx=ctx,
            scan_result=scan,
            scanner_input=Path("scan.nessus"),
            output_paths={"json": tmp_path / "out.json"},
        )
        assert res["sent"] == 1
        assert seen_urls == ["https://xn--mnchen-3ya.de/vpp"]


class TestLensAR302StrictIsLastAndIssueTypeValidation:
    """LENS-A-R3-02 (P2): Reject non-boolean isLast and non-dict issue entries fail-closed."""

    @pytest.mark.parametrize(
        "bad_page",
        [
            {"issues": [], "isLast": "false", "nextPageToken": "tok-2"},
            {"issues": [], "isLast": 1, "nextPageToken": "tok-2"},
            {"issues": [], "isLast": 0, "nextPageToken": "tok-2"},
            {"issues": ["corrupt"], "isLast": True},
        ],
    )
    def test_search_managed_issues_rejects_non_bool_is_last_and_non_dict_issues(
        self, bad_page: Dict[str, Any]
    ) -> None:
        client = JiraClient(
            base_url="https://acme.atlassian.net",
            user_email="secops@acme.test",
            api_token="tok-1234567890",
        )
        with mock.patch.object(client, "_request_json", return_value=bad_page):
            with pytest.raises(JiraApiError):
                client.search_managed_issues(["SEC"])


class TestLBR301ChronologicalLatestVerificationDiff:
    """LB-R3-01 (P1): load_latest_verification_diff orders chronologically by target run created_at_utc, not diff_id hash."""

    def test_chronological_order_beats_reverse_diff_id_hash_both_directions(
        self, tmp_path: Path
    ) -> None:
        from vulnparse_pin.core.diff_engine import compute_diff_id
        from vulnparse_pin.integrations.jira.sync import load_latest_verification_diff

        base_run = "run_base_001"
        # Deterministically find two target run IDs where mid_run hashes HIGHER than latest_run
        mid_run = ""
        latest_run = ""
        for i in range(1, 200):
            cand_mid = f"run_mid_{i:03d}"
            cand_lat = f"run_latest_{i:03d}"
            if compute_diff_id(base_run, cand_mid) > compute_diff_id(base_run, cand_lat):
                mid_run = cand_mid
                latest_run = cand_lat
                break
        assert mid_run and latest_run
        assert compute_diff_id(base_run, mid_run) > compute_diff_id(base_run, latest_run)

        # Direction A: mid_run (higher diff_id, older) VERIFIED_CLOSED -> latest_run (lower diff_id, newer) UNRESOLVED
        db_a = tmp_path / "chrono_a.vpp.db"
        act = {
            "action_id": "act_chrono",
            "rank": 1,
            "action_type": "upgrade_package",
            "target_key": "pkg:deb/openssl@3.0.15",
            "title": "Upgrade openssl",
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
            db_a,
            run_id=base_run,
            manifest_digest="sha256:" + "1" * 64,
            assets=[("asset_web_1", "web-01.corp", "10.42.0.10", "")],
            findings=[("f_ssl_1", "asset_web_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False)],
            actions=[act],
        )
        with VppDatabase(db_a, read_only=False) as db:
            hf = build_remediation_handoff(db, run_id=base_run, action_ids=["act_chrono"])
            save_remediation_handoff(db, hf)
            with db.transaction() as conn:
                conn.execute("UPDATE runs SET created_at_utc = '2026-01-01T00:00:00Z' WHERE run_id = ?", [base_run])

        _seed_opsim_run(
            db_a,
            run_id=mid_run,
            manifest_digest="sha256:" + "2" * 64,
            assets=[("asset_web_1", "web-01.corp", "10.42.0.10", "")],
            findings=[],
            actions=[],
        )
        _seed_opsim_run(
            db_a,
            run_id=latest_run,
            manifest_digest="sha256:" + "3" * 64,
            assets=[("asset_web_1", "web-01.corp", "10.42.0.10", "")],
            findings=[("f_ssl_1", "asset_web_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False)],
            actions=[act],
        )
        with VppDatabase(db_a, read_only=False) as db:
            with db.transaction() as conn:
                conn.execute("UPDATE runs SET created_at_utc = '2026-01-02T00:00:00Z' WHERE run_id = ?", [mid_run])
                conn.execute("UPDATE runs SET created_at_utc = '2026-01-03T00:00:00Z' WHERE run_id = ?", [latest_run])
            DiffEngine(db).compare(base_run, mid_run, verify_handoffs=[hf], persist=True)
            DiffEngine(db).compare(base_run, latest_run, verify_handoffs=[hf], persist=True)
            chosen_a = load_latest_verification_diff(db, handoff_id=hf["handoff_id"])
            assert chosen_a is not None
            assert chosen_a["target_run_id"] == latest_run
            verif_a = evaluate_action_verifications(db, hf, verify_diff=chosen_a)
            assert verif_a["act_chrono"].verified_closed is False

        # Direction B: mid_run (higher diff_id, older) UNRESOLVED -> latest_run (lower diff_id, newer) VERIFIED_CLOSED
        db_b = tmp_path / "chrono_b.vpp.db"
        _seed_opsim_run(
            db_b,
            run_id=base_run,
            manifest_digest="sha256:" + "1" * 64,
            assets=[("asset_web_1", "web-01.corp", "10.42.0.10", "")],
            findings=[("f_ssl_1", "asset_web_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False)],
            actions=[act],
        )
        with VppDatabase(db_b, read_only=False) as db:
            hf_b = build_remediation_handoff(db, run_id=base_run, action_ids=["act_chrono"])
            save_remediation_handoff(db, hf_b)
            with db.transaction() as conn:
                conn.execute("UPDATE runs SET created_at_utc = '2026-01-01T00:00:00Z' WHERE run_id = ?", [base_run])
        _seed_opsim_run(
            db_b,
            run_id=mid_run,
            manifest_digest="sha256:" + "2" * 64,
            assets=[("asset_web_1", "web-01.corp", "10.42.0.10", "")],
            findings=[("f_ssl_1", "asset_web_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False)],
            actions=[act],
        )
        _seed_opsim_run(
            db_b,
            run_id=latest_run,
            manifest_digest="sha256:" + "3" * 64,
            assets=[("asset_web_1", "web-01.corp", "10.42.0.10", "")],
            findings=[],
            actions=[],
        )
        with VppDatabase(db_b, read_only=False) as db:
            with db.transaction() as conn:
                conn.execute("UPDATE runs SET created_at_utc = '2026-01-02T00:00:00Z' WHERE run_id = ?", [mid_run])
                conn.execute("UPDATE runs SET created_at_utc = '2026-01-03T00:00:00Z' WHERE run_id = ?", [latest_run])
            DiffEngine(db).compare(base_run, mid_run, verify_handoffs=[hf_b], persist=True)
            DiffEngine(db).compare(base_run, latest_run, verify_handoffs=[hf_b], persist=True)
            chosen_b = load_latest_verification_diff(db, handoff_id=hf_b["handoff_id"])
            assert chosen_b is not None
            assert chosen_b["target_run_id"] == latest_run
            verif_b = evaluate_action_verifications(db, hf_b, verify_diff=chosen_b)
            assert verif_b["act_chrono"].verified_closed is True


class TestLBR302ReopenPrecedenceOverAssetMissingAndExByProj:
    """LB-R3-02 (P1): Confirmed still_active findings always REOPEN a Done ticket even when another host is missing."""

    def test_two_host_partition_one_missing_one_still_active_reopens_done_ticket(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path = tmp_path / "lb_r3_02a.vpp.db"
        act_two = {
            "action_id": "act_two_hosts",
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
            "operational_risk_reduced": 90.0,
            "cumulative_risk_share": 1.0,
            "finding_ids": ["f_ssl_1", "f_ssl_2"],
        }
        _seed_opsim_run(
            db_path,
            run_id="run_day1",
            manifest_digest="sha256:" + "1" * 64,
            assets=[
                ("asset_web_1", "web-01.corp", "10.42.0.10", ""),
                ("asset_web_2", "web-02.corp", "10.42.0.11", ""),
            ],
            findings=[
                ("f_ssl_1", "asset_web_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False),
                ("f_ssl_2", "asset_web_2", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False),
            ],
            actions=[act_two],
        )
        with VppDatabase(db_path, read_only=False) as db:
            cfg = upsert_jira_config(
                db,
                base_url=jira_url,
                user_email=srv.state.valid_email,
                auth_mode="env",
                default_project="SEC",
            )
            hf1 = build_remediation_handoff(db, run_id="run_day1", action_ids=["act_two_hosts"])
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
        rec1, accts1 = engine.execute_http_sync(plan1)
        with VppDatabase(db_path, read_only=False) as db:
            engine.persist_sync_results(db, plan1, rec1, accts1)
        sec_key = rec1[0]["jira_key"]
        srv.state.force_issue_status(sec_key, "Done", "done")

        # Day 2: web-01 disappears (asset_missing=True!), while web-02 is scanned and STILL vulnerable!
        act_rem = dict(act_two, finding_count=1, asset_count=1, finding_ids=["f_ssl_2"])
        _seed_opsim_run(
            db_path,
            run_id="run_day2",
            manifest_digest="sha256:" + "2" * 64,
            assets=[("asset_web_2", "web-02.corp", "10.42.0.11", "")],
            findings=[("f_ssl_2", "asset_web_2", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False)],
            actions=[act_rem],
        )
        with VppDatabase(db_path, read_only=False) as db:
            DiffEngine(db).compare("run_day1", "run_day2", verify_handoffs=[hf1], persist=True)
            snap2 = prepare_sync_snapshot(db)

        plan2 = engine.plan_from_snapshot(snap2)
        assert plan2.counts["REOPEN"] == 1
        assert plan2.items[0].jira_key == sec_key
        assert plan2.items[0].action == "REOPEN"
        # LB-R4-01: unscanned web-01.corp MUST NOT be falsely cited as confirmed active
        assert plan2.items[0].verification.asset_missing is True
        assert plan2.items[0].verification.still_active is True
        assert plan2.items[0].verification.remaining_finding_ids == ("f_ssl_2",)
        assert plan2.items[0].verification.remaining_assets == ("web-02.corp",)

    def test_lb_r4_01_pure_unverified_asset_missing_holds_done_ticket_at_noop(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        """LB-R4-01 (P1): Pure UNVERIFIED_ASSET_MISSING (0 confirmed active findings) holds Done ticket at NOOP."""
        srv, jira_url = mock_jira_env
        db_path = tmp_path / "lb_r4_01.vpp.db"
        act1 = {
            "action_id": "act_missing_only",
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
            hf1 = build_remediation_handoff(db, run_id="run_day1", action_ids=["act_missing_only"])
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
        rec1, accts1 = engine.execute_http_sync(plan1)
        with VppDatabase(db_path, read_only=False) as db:
            engine.persist_sync_results(db, plan1, rec1, accts1)
        sec_key = rec1[0]["jira_key"]
        srv.state.force_issue_status(sec_key, "Done", "done")

        # Day 2 partial scan: asset_web_1 is completely absent (UNVERIFIED_ASSET_MISSING, 0 active findings)
        _seed_opsim_run(
            db_path,
            run_id="run_day2_partial",
            manifest_digest="sha256:" + "2" * 64,
            assets=[("asset_other_9", "other-09.corp", "10.99.0.9", "")],
            findings=[],
            actions=[],
        )
        with VppDatabase(db_path, read_only=False) as db:
            diff_rep = DiffEngine(db).compare("run_day1", "run_day2_partial", verify_handoffs=[hf1], persist=True)
            snap_db = prepare_sync_snapshot(db)
            snap_explicit = prepare_sync_snapshot(
                db, handoff_override=hf1, verify_diff=diff_rep.to_dict()
            )

        for plan_chk in (engine.plan_from_snapshot(snap_db), engine.plan_from_snapshot(snap_explicit)):
            assert plan_chk.counts["NOOP"] == 1
            assert plan_chk.counts["REOPEN"] == 0
            assert plan_chk.counts["CLOSE"] == 0
            verif = plan_chk.items[0].verification
            assert verif.asset_missing is True
            assert verif.still_active is False
            assert verif.verified_closed is False
            assert verif.remaining_finding_ids == ()

    def test_day2_ex_by_proj_reopens_done_ticket_even_when_baseline_was_asset_missing(
        self, tmp_path: Path, mock_jira_env: Tuple[MockJiraServer, str]
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path = tmp_path / "lb_r3_02b.vpp.db"
        act1 = {
            "action_id": "act_pay_reopen",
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
            "cumulative_risk_share": 1.0,
            "finding_ids": ["f_pay_1"],
        }
        _seed_opsim_run(
            db_path,
            run_id="run_day1",
            manifest_digest="sha256:" + "1" * 64,
            assets=[("asset_pay_1", "pay-web-01.corp", "10.42.0.10", "")],
            findings=[("f_pay_1", "asset_pay_1", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False)],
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
            import_owners_csv_text(
                db,
                "target,jira_project,owner_email\n"
                "pay-web-01.corp,PAY,jane@acme.test\n"
                "pay-web-02.corp,PAY,jane@acme.test\n",
            )
            hf1 = build_remediation_handoff(db, run_id="run_day1", action_ids=["act_pay_reopen"])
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
        rec1, accts1 = engine.execute_http_sync(plan1)
        with VppDatabase(db_path, read_only=False) as db:
            engine.persist_sync_results(db, plan1, rec1, accts1)
        pay_key = rec1[0]["jira_key"]
        srv.state.force_issue_status(pay_key, "Done", "done")

        # Day 2: pay-web-01 disappears (asset_missing=True -> verified_closed=False),
        # while pay-web-02 in PAY is actively vulnerable to the SAME action_id!
        act2 = dict(act1, finding_ids=["f_pay_2"])
        _seed_opsim_run(
            db_path,
            run_id="run_day2",
            manifest_digest="sha256:" + "2" * 64,
            assets=[("asset_pay_2", "pay-web-02.corp", "10.42.0.11", "")],
            findings=[("f_pay_2", "asset_pay_2", "CVE-2024-5535", "OpenSSL flaw", "P2", 0.2, False)],
            actions=[act2],
        )
        with VppDatabase(db_path, read_only=False) as db:
            DiffEngine(db).compare("run_day1", "run_day2", verify_handoffs=[hf1], persist=True)
            snap2 = prepare_sync_snapshot(db)

        plan2 = engine.plan_from_snapshot(snap2)
        assert plan2.counts["REOPEN"] == 1
        assert plan2.items[0].jira_key == pay_key
        assert plan2.items[0].action == "REOPEN"


class TestLBR303ZeroEarlyDbWriteAndPreAuthorizedReceiptOut:
    """LB-R3-03 (P2): Circuit-breaker/non-TTY abort writes 0 assets_d rows; bad --receipt-out aborts before Jira HTTP."""

    def test_circuit_breaker_and_non_tty_abort_do_zero_assets_d_db_writes(
        self,
        tmp_path: Path,
        mock_jira_env: Tuple[MockJiraServer, str],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)
        new_assets = tmp_path / "new_assets.yaml"
        new_assets.write_text(
            'version: "v2"\n'
            "rules:\n"
            "  - id: r-new\n"
            "    hostnames: [web-01.corp]\n"
            "    criticality: high\n"
            "    tags:\n"
            "      jira_project: PAY\n",
            encoding="utf-8",
        )

        # 1. Trip circuit breaker (--max-create 1 on 2 planned actions)
        rc_cb = vpp_main([
            "--no-config", "jira", "push", "--db", str(db_path),
            "--assets", str(new_assets), "--max-create", "1", "--yes", "--allow-private-jira",
        ])
        capsys.readouterr()
        assert rc_cb == 2
        assert srv.state.write_request_count() == 0
        with VppDatabase(db_path, read_only=True) as db:
            assert list_owner_routing_rules(db, source="assets_d") == []

        # 2. Abort on non-TTY missing --yes
        rc_tty = vpp_main([
            "--no-config", "jira", "push", "--db", str(db_path),
            "--assets", str(new_assets), "--allow-private-jira",
        ])
        capsys.readouterr()
        assert rc_tty == 2
        assert srv.state.write_request_count() == 0
        with VppDatabase(db_path, read_only=True) as db:
            assert list_owner_routing_rules(db, source="assets_d") == []

    def test_symlink_and_directory_receipt_out_fail_before_jira_http_writes(
        self,
        tmp_path: Path,
        mock_jira_env: Tuple[MockJiraServer, str],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        srv, jira_url = mock_jira_env
        db_path, _ = _make_seeded_workspace(tmp_path, jira_url)

        real_file = tmp_path / "real_rec.json"
        real_file.write_text("{}", encoding="utf-8")
        sym_rec = tmp_path / "sym_rec.json"
        sym_rec.symlink_to(real_file)

        dir_rec = tmp_path / "rec_dir"
        dir_rec.mkdir()

        rc_sym = vpp_main([
            "--no-config", "jira", "push", "--db", str(db_path),
            "--receipt-out", str(sym_rec), "--yes", "--allow-private-jira",
        ])
        capsys.readouterr()
        assert rc_sym != 0
        assert srv.state.write_request_count() == 0

        rc_dir = vpp_main([
            "--no-config", "jira", "push", "--db", str(db_path),
            "--receipt-out", str(dir_rec), "--yes", "--allow-private-jira",
        ])
        capsys.readouterr()
        assert rc_dir != 0
        assert srv.state.write_request_count() == 0

