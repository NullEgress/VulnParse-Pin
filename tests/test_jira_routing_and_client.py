# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Comprehensive tests for Jira routing, client, SSRF validation, secrets, and ADF generation."""

import csv
import io
import ipaddress
import json
import os
import socket
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

import pytest
from ruamel.yaml import YAML

# Ensure helpers are importable
sys.path.insert(0, str(Path(__file__).parent))
from helpers.mock_jira_server import MockJiraServer, MockJiraState

from vulnparse_pin.integrations.jira.adf import (
    build_issue_adf_description,
    build_update_delta_comment_adf,
    MAX_INLINE_ASSETS,
    MAX_INLINE_CVES,
)
from vulnparse_pin.integrations.jira.client import JiraClient
from vulnparse_pin.integrations.jira.owners_csv import (
    classify_owner_target,
    export_owners_csv_text,
    export_owners_yaml_text,
    import_owners_csv_text,
    parse_owners_csv_text,
    read_owners_csv_file,
)
from vulnparse_pin.integrations.jira.routing import (
    AssetDescriptor,
    ResolvedRoute,
    resolve_asset_route,
    route_patch_group_assets,
    load_effective_routing_rules,
)
from vulnparse_pin.integrations.jira.secrets import (
    JiraAuthError,
    is_keyring_available,
    load_jira_token,
    redact_secret_text,
)
from vulnparse_pin.integrations.jira.sync import compute_vpp_id, compute_payload_hash
from vulnparse_pin.integrations.jira.validators import (
    JiraSsrfError,
    MATCH_TYPE_SPECIFICITY,
    SOURCE_PRECEDENCE,
    validate_jira_base_url,
)
from vulnparse_pin.utils.http_egress import (
    is_disallowed_egress_ip,
    validate_https_egress_url,
    resolve_and_validate_egress_ips,
    assert_no_redirect,
    canonicalize_request_url,
)
from vulnparse_pin.core.workspace_config import FORBIDDEN_PRIVILEGED_KEYS


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics & Invalid Inputs
# ---------------------------------------------------------------------------

class TestOwnersCsvAutoClassification:
    """Test classify_owner_target auto-classification logic."""

    def test_host_classification(self):
        mtype, pattern, spec = classify_owner_target("db-prod-01.corp")
        assert mtype == "host"
        assert pattern == "db-prod-01.corp"
        assert spec == MATCH_TYPE_SPECIFICITY["host"]

    def test_ipv4_cidr_classification(self):
        mtype, pattern, spec = classify_owner_target("10.42.0.0/16")
        assert mtype == "cidr"
        assert pattern == "10.42.0.0/16"
        assert spec == MATCH_TYPE_SPECIFICITY["cidr"]

    def test_ipv6_cidr_classification(self):
        mtype, pattern, spec = classify_owner_target("2001:db8::/32")
        assert mtype == "cidr"
        assert pattern == "2001:db8::/32"
        assert spec == MATCH_TYPE_SPECIFICITY["cidr"]

    def test_repo_classification(self):
        mtype, pattern, spec = classify_owner_target("org/payments-*")
        assert mtype == "repo"
        assert pattern == "org/payments-*"
        assert spec == 250
        mtype2, pattern2, spec2 = classify_owner_target("org/payments")
        assert mtype2 == "repo"
        assert pattern2 == "org/payments"
        assert spec2 == MATCH_TYPE_SPECIFICITY["repo"]

    def test_tag_classification(self):
        mtype, pattern, spec = classify_owner_target("tag:pci")
        assert mtype == "tag"
        assert pattern == "pci"
        assert spec == MATCH_TYPE_SPECIFICITY["tag"]

    def test_wildcard_classification(self):
        mtype, pattern, spec = classify_owner_target("*")
        assert mtype == "wildcard"
        assert pattern == "*"
        assert spec == MATCH_TYPE_SPECIFICITY["wildcard"]

    def test_invalid_target_raises(self):
        with pytest.raises(ValueError, match="non-empty"):
            classify_owner_target("")


class TestNonDestructiveUpsert:
    """Test that importing owners.csv does NOT overwrite gui_memory or assets_d rows."""

    def test_upsert_does_not_overwrite_gui_memory(self, tmp_path: Path):
        from vulnparse_pin.storage.db import VppDatabase
        from vulnparse_pin.storage.jira_repository import upsert_owner_routing_rules

        db_path = tmp_path / "test.vpp.db"
        with VppDatabase(db_path, read_only=False) as db:
            upsert_owner_routing_rules(
                db,
                [
                    {
                        "rule_id": "gui_memory:host:abc",
                        "source": "gui_memory",
                        "match_type": "host",
                        "match_pattern": "db.corp",
                        "jira_project": "SEC",
                        "owner_email": "sec@corp.com",
                        "specificity": 300,
                    }
                ],
            )
            csv_text = "target,jira_project,owner_email\ndb-prod-01.corp,SEC,sec@corp.com\n"
            result = import_owners_csv_text(db, csv_text, strict=True)
            assert result["imported"] == 1

            row = db.conn.execute(
                "SELECT source, match_pattern FROM owner_routing WHERE rule_id='gui_memory:host:abc'"
            ).fetchone()
            assert row is not None
            assert row[0] == "gui_memory"
            assert row[1] == "db.corp"

    def test_upsert_does_not_overwrite_assets_d(self, tmp_path: Path):
        from vulnparse_pin.storage.db import VppDatabase
        from vulnparse_pin.storage.jira_repository import upsert_owner_routing_rules

        db_path = tmp_path / "test.vpp.db"
        with VppDatabase(db_path, read_only=False) as db:
            upsert_owner_routing_rules(
                db,
                [
                    {
                        "rule_id": "assets_d:cidr:def",
                        "source": "assets_d",
                        "match_type": "cidr",
                        "match_pattern": "10.0.0.0/8",
                        "jira_project": "OPS",
                        "owner_email": "ops@corp.com",
                        "specificity": 200,
                    }
                ],
            )
            csv_text = "target,jira_project,owner_email\n10.42.0.0/16,OPS,ops@corp.com\n"
            result = import_owners_csv_text(db, csv_text, strict=True)
            assert result["imported"] == 1

            row = db.conn.execute(
                "SELECT source, match_pattern FROM owner_routing WHERE rule_id='assets_d:cidr:def'"
            ).fetchone()
            assert row is not None
            assert row[0] == "assets_d"
            assert row[1] == "10.0.0.0/8"


class TestPrecedenceResolution:
    """Test specificity and source tie-breaker precedence."""

    def test_specificity_precedence(self):
        rules = [
            {"rule_id": "r1", "source": "owners_csv", "match_type": "wildcard", "match_pattern": "*", "specificity": 100, "jira_project": "LOW", "owner_email": "low@corp.com"},
            {"rule_id": "r2", "source": "owners_csv", "match_type": "cidr", "match_pattern": "10.0.0.0/8", "specificity": 200, "jira_project": "MED", "owner_email": "med@corp.com"},
            {"rule_id": "r3", "source": "owners_csv", "match_type": "host", "match_pattern": "db.corp", "specificity": 300, "jira_project": "HIGH", "owner_email": "high@corp.com"},
        ]
        asset = AssetDescriptor(asset_id="1", display_name="db.corp", hostname="db.corp")
        route = resolve_asset_route(asset, rules, default_project="DEFAULT")
        assert route.jira_project == "HIGH"
        assert route.specificity == 300

    def test_source_tie_breaker(self):
        rules = [
            {"rule_id": "r1", "source": "owners_csv", "match_type": "host", "match_pattern": "db.corp", "specificity": 300, "jira_project": "CSV", "owner_email": "csv@corp.com"},
            {"rule_id": "r2", "source": "gui_memory", "match_type": "host", "match_pattern": "db.corp", "specificity": 300, "jira_project": "GUI", "owner_email": "gui@corp.com"},
        ]
        asset = AssetDescriptor(asset_id="1", display_name="db.corp", hostname="db.corp")
        route = resolve_asset_route(asset, rules, default_project="DEFAULT")
        assert route.jira_project == "GUI"
        assert route.matched_source == "gui_memory"

    def test_default_project_fallback(self):
        rules = []
        asset = AssetDescriptor(asset_id="1", display_name="unknown.corp", hostname="unknown.corp")
        route = resolve_asset_route(asset, rules, default_project="DEFAULT")
        assert route.jira_project == "DEFAULT"
        assert route.matched_source == "default_project"


class TestCsvExportFormulaInjection:
    """Test CSV export formula-injection neutralization."""

    def test_formula_injection_neutralized(self):
        rules = [
            {"rule_id": "r1", "source": "owners_csv", "match_type": "host", "match_pattern": "=CMD|'calc'", "jira_project": "SEC", "owner_email": "sec@corp.com", "components": [], "labels": []},
        ]
        csv_out = export_owners_csv_text(rules)
        # The cell MUST be strictly prefixed with a single quote to neutralize formula execution
        assert "'=CMD" in csv_out

    def test_plus_prefix_neutralized(self):
        rules = [
            {"rule_id": "r1", "source": "owners_csv", "match_type": "host", "match_pattern": "+1+1", "jira_project": "SEC", "owner_email": "sec@corp.com", "components": [], "labels": []},
        ]
        csv_out = export_owners_csv_text(rules)
        assert "'+1+1" in csv_out

    def test_at_prefix_neutralized(self):
        rules = [
            {"rule_id": "r1", "source": "owners_csv", "match_type": "host", "match_pattern": "@SUM(1,1)", "jira_project": "SEC", "owner_email": "sec@corp.com", "components": [], "labels": []},
        ]
        csv_out = export_owners_csv_text(rules)
        assert "'@SUM(1,1)" in csv_out


class TestYamlExport:
    """Test YAML export producing schema-valid assets.d/ v2 YAML."""

    def test_valid_yaml_structure(self):
        rules = [
            {"rule_id": "r1", "source": "owners_csv", "match_type": "host", "match_pattern": "db.corp", "jira_project": "SEC", "owner_email": "sec@corp.com", "components": [], "labels": []},
        ]
        yaml_out = export_owners_yaml_text(rules)
        parsed = YAML(typ="safe", pure=True).load(yaml_out)
        assert parsed["version"] == "v2"
        assert "rules" in parsed
        assert len(parsed["rules"]) == 1
        assert parsed["rules"][0]["hostnames"] == ["db.corp"]


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases
# ---------------------------------------------------------------------------

class TestDeterministicCompute:
    """Test deterministic compute_vpp_id and compute_payload_hash stability."""

    def test_vpp_id_deterministic(self):
        id1 = compute_vpp_id("SEC", "action-1")
        id2 = compute_vpp_id("SEC", "action-1")
        assert id1 == id2
        assert len(id1) == 12

    def test_payload_hash_deterministic_across_reordering(self):
        assets1 = ["host-a", "host-b"]
        assets2 = ["host-b", "host-a"]
        cves1 = ["CVE-1", "CVE-2"]
        cves2 = ["CVE-2", "CVE-1"]
        h1 = compute_payload_hash(assets=assets1, cves=cves1, ssvc_decision="Act", fix_action="fix")
        h2 = compute_payload_hash(assets=assets2, cves=cves2, ssvc_decision="Act", fix_action="fix")
        assert h1 == h2
        assert len(h1) == 16


class TestAdfSnapshot:
    """Test ADF snapshot tests: leads with Patch Action, includes SSVC/SLA/KEV/EPSS, caps assets, strips ANSI/BiDi."""

    def test_leads_with_patch_action(self):
        adf = build_issue_adf_description(
            action_title="Test Action",
            action_summary="Summary",
            fix_action="Apply Fix",
            ssvc_decision="Act",
            sla_bucket="P1",
            kev_count=1,
            p1_count=1,
            p2_count=0,
            pre_kev_count=0,
            max_epss=0.9,
            assets=["host-a"],
            cves=["CVE-1"],
            handoff_id="h1",
            handoff_sha256="abc123",
            run_id="r1",
            vpp_id="v1",
            payload_hash="p1",
        )
        content = adf["content"]
        assert content[0]["type"] == "heading"
        assert content[0]["attrs"]["level"] == 2
        assert content[0]["content"][0]["text"] == "Patch Action"

    def test_includes_ssvc_and_kev_epss(self):
        adf = build_issue_adf_description(
            action_title="Test",
            action_summary="",
            fix_action="Fix",
            ssvc_decision="Attend",
            sla_bucket="P2",
            kev_count=2,
            p1_count=0,
            p2_count=1,
            pre_kev_count=0,
            max_epss=0.5,
            assets=[],
            cves=[],
            handoff_id="h1",
            handoff_sha256="abc123",
            run_id="r1",
            vpp_id="v1",
            payload_hash="p1",
        )
        # Find the SSVC heading and inspect its following bulletList sibling node
        nodes = adf["content"]
        ssvc_idx = next(
            (
                i
                for i, item in enumerate(nodes)
                if item.get("type") == "heading" and "SSVC" in item.get("content", [{}])[0].get("text", "")
            ),
            None,
        )
        assert ssvc_idx is not None
        bullet_list = nodes[ssvc_idx + 1]
        assert bullet_list.get("type") == "bulletList"
        bullet_texts = [b["content"][0]["content"][0]["text"] for b in bullet_list["content"]]
        assert any("SSVC Decision: Attend" in t for t in bullet_texts)
        assert any("KEV=2" in t for t in bullet_texts)
        assert any("Max EPSS Probability: 0.5000" in t for t in bullet_texts)

    def test_caps_affected_assets_at_15(self):
        assets = [f"host-{i}" for i in range(20)]
        adf = build_issue_adf_description(
            action_title="Test",
            action_summary="",
            fix_action="Fix",
            ssvc_decision="Track",
            sla_bucket=None,
            kev_count=0,
            p1_count=0,
            p2_count=0,
            pre_kev_count=0,
            max_epss=None,
            assets=assets,
            cves=[],
            handoff_id="h1",
            handoff_sha256="abc123",
            run_id="r1",
            vpp_id="v1",
            payload_hash="p1",
        )
        nodes = adf["content"]
        asset_idx = next(
            (
                i
                for i, item in enumerate(nodes)
                if item.get("type") == "heading" and "Affected Assets" in item.get("content", [{}])[0].get("text", "")
            ),
            None,
        )
        assert asset_idx is not None
        bullet_list = nodes[asset_idx + 1]
        assert bullet_list.get("type") == "bulletList"
        assert len(bullet_list["content"]) == 16  # 15 hosts + 1 overflow notice
        overflow_notice = bullet_list["content"][-1]["content"][0]["content"][0]["text"]
        assert "... and 5 more" in overflow_notice
        assert "abc123" in overflow_notice

    def test_strips_ansi_bidi_from_titles(self):
        # ANSI escape codes and BiDi control characters
        dirty_title = "\x1b[31mRed\x1b[0m \u202eReverse\u202c"
        adf = build_issue_adf_description(
            action_title=dirty_title,
            action_summary="",
            fix_action="Fix",
            ssvc_decision="Track",
            sla_bucket=None,
            kev_count=0,
            p1_count=0,
            p2_count=0,
            pre_kev_count=0,
            max_epss=None,
            assets=[],
            cves=[],
            handoff_id="h1",
            handoff_sha256="abc123",
            run_id="r1",
            vpp_id="v1",
            payload_hash="p1",
        )
        # The text should be sanitized
        for item in adf["content"]:
            if item.get("type") == "heading" and "Patch Action" in item.get("content", [{}])[0].get("text", ""):
                continue
            if item.get("type") == "paragraph":
                for node in item.get("content", []):
                    if "text" in node:
                        assert "\x1b" not in node["text"]
                        assert "\u202e" not in node["text"]


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries
# ---------------------------------------------------------------------------

class TestRoutingPrecedence:
    """Test routing precedence specificity 300>200>100 & gui_memory > assets_d > owners_csv > default_project."""

    def test_specificity_300_over_200(self):
        rules = [
            {"rule_id": "r1", "source": "owners_csv", "match_type": "cidr", "match_pattern": "10.0.0.0/8", "specificity": 200, "jira_project": "CIDR", "owner_email": "cidr@corp.com"},
            {"rule_id": "r2", "source": "owners_csv", "match_type": "host", "match_pattern": "db.corp", "specificity": 300, "jira_project": "HOST", "owner_email": "host@corp.com"},
        ]
        asset = AssetDescriptor(asset_id="1", display_name="db.corp", hostname="db.corp")
        route = resolve_asset_route(asset, rules, default_project="DEFAULT")
        assert route.jira_project == "HOST"
        assert route.specificity == 300

    def test_source_precedence_gui_memory(self):
        rules = [
            {"rule_id": "r1", "source": "owners_csv", "match_type": "host", "match_pattern": "db.corp", "specificity": 300, "jira_project": "CSV", "owner_email": "csv@corp.com"},
            {"rule_id": "r2", "source": "gui_memory", "match_type": "host", "match_pattern": "db.corp", "specificity": 300, "jira_project": "GUI", "owner_email": "gui@corp.com"},
        ]
        asset = AssetDescriptor(asset_id="1", display_name="db.corp", hostname="db.corp")
        route = resolve_asset_route(asset, rules, default_project="DEFAULT")
        assert route.jira_project == "GUI"
        assert route.matched_source == "gui_memory"

    def test_source_precedence_assets_d(self):
        rules = [
            {"rule_id": "r1", "source": "owners_csv", "match_type": "host", "match_pattern": "db.corp", "specificity": 300, "jira_project": "CSV", "owner_email": "csv@corp.com"},
            {"rule_id": "r2", "source": "assets_d", "match_type": "host", "match_pattern": "db.corp", "specificity": 300, "jira_project": "ASSETS", "owner_email": "assets@corp.com"},
        ]
        asset = AssetDescriptor(asset_id="1", display_name="db.corp", hostname="db.corp")
        route = resolve_asset_route(asset, rules, default_project="DEFAULT")
        assert route.jira_project == "ASSETS"
        assert route.matched_source == "assets_d"


class TestSecretsKeyringFallback:
    """Test keyring-absent fallback to JIRA_API_TOKEN."""

    def test_keyring_unavailable_falls_back_to_env(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("JIRA_API_TOKEN", "env-token-123")
        with mock.patch("vulnparse_pin.integrations.jira.secrets.is_keyring_available", return_value=False):
            token = load_jira_token("https://example.atlassian.net", "user@example.com", auth_mode="keyring")
            assert token == "env-token-123"

    def test_missing_both_raises_jira_auth_error(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("JIRA_API_TOKEN", raising=False)
        with mock.patch("vulnparse_pin.integrations.jira.secrets.is_keyring_available", return_value=False):
            with pytest.raises(JiraAuthError) as exc_info:
                load_jira_token("https://example.atlassian.net", "user@example.com", auth_mode="keyring")
            assert "VPP_JIRA_AUTH_MISSING" in str(exc_info.value) or "auth" in str(exc_info.value).lower()

    def test_redact_secret_text_masks_token_and_basic(self):
        token = "super-secret-token-123"
        text = f"Error: token={token} Authorization: Basic dXNlcjpzdXBlci1zZWNyZXQtdG9rZW4tMTIz"
        redacted = redact_secret_text(text, [token])
        assert token not in redacted
        assert "[REDACTED]" in redacted


class TestVppTomlForbiddenKeys:
    """Test vpp.toml forbidden keys: workspace_config rejects jira_url, jira_api_token, allow_private_jira."""

    def test_jira_url_forbidden(self):
        assert "jira_url" in FORBIDDEN_PRIVILEGED_KEYS

    def test_jira_api_token_forbidden(self):
        assert "jira_api_token" in FORBIDDEN_PRIVILEGED_KEYS

    def test_allow_private_jira_forbidden(self):
        assert "allow_private_jira" in FORBIDDEN_PRIVILEGED_KEYS


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Fail-Closed Gate Tests
# ---------------------------------------------------------------------------

class TestSsrfUrlHardening:
    """Test SSRF & URL hardening: rejects http://, 169.254.169.254, fe80::1, 127.0.0.1, ::1, localhost, metadata.google.internal, :0, :65536, CRLF, user:pass@host."""

    def test_rejects_http_scheme(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("http://example.atlassian.net")

    def test_rejects_imds(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://169.254.169.254/latest/meta-data/")

    def test_rejects_link_local_ipv6(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://[fe80::1]/")

    def test_rejects_loopback_ipv4(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://127.0.0.1/")

    def test_rejects_loopback_ipv6(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://[::1]/")

    def test_rejects_localhost(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://localhost/")

    def test_rejects_metadata_google(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://metadata.google.internal/")

    def test_rejects_port_zero(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://example.atlassian.net:0/")

    def test_rejects_port_65536(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://example.atlassian.net:65536/")

    def test_rejects_crlf_in_url(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://example.atlassian.net/path%0d%0aHeader: value")

    def test_rejects_embedded_credentials(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://user:pass@example.atlassian.net/")

    def test_rejects_private_without_allow(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://10.0.0.5/")

    def test_allows_private_with_allow_private_jira(self):
        url = validate_jira_base_url("https://10.0.0.5/", allow_private_jira=True)
        assert "10.0.0.5" in url
        url = validate_jira_base_url("https://172.28.50.10/", allow_private_jira=True)
        assert "172.28.50.10" in url
        url = validate_jira_base_url("https://192.168.1.5/", allow_private_jira=True)
        assert "192.168.1.5" in url
        url = validate_jira_base_url("https://[fd00::1]/", allow_private_jira=True)
        assert "fd00::1" in url

    def test_allows_private_still_blocks_imds_loopback(self):
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://169.254.169.254/", allow_private_jira=True)
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://127.0.0.1/", allow_private_jira=True)
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://[::1]/", allow_private_jira=True)
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://localhost/", allow_private_jira=True)
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://metadata.google.internal/", allow_private_jira=True)
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("http://example.atlassian.net/", allow_private_jira=True)

    def test_vp_webhook_allow_private_does_not_relax_jira_ssrf(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("VP_WEBHOOK_ALLOW_PRIVATE", "1")
        with pytest.raises(JiraSsrfError):
            validate_jira_base_url("https://10.0.0.5/")


class TestPre01RedirectCheck:
    """Test assert_no_redirect accepts host-case/trailing-slash normalization while rejecting HTTP 302 or off-host response.url."""

    def test_accepts_case_normalization(self):
        class MockResponse:
            status_code = 200
            url = "https://example.atlassian.net/browse/PAY-1"
            request = type('obj', (object,), {'url': 'https://EXAMPLE.atlassian.net/browse/PAY-1'})()
        assert_no_redirect(MockResponse(), requested_url="https://example.atlassian.net/browse/PAY-1")

    def test_accepts_trailing_slash_normalization(self):
        class MockResponse:
            status_code = 200
            url = "https://example.atlassian.net/"
            request = type("obj", (object,), {"url": "https://Example.Atlassian.net/"})()
        assert_no_redirect(MockResponse(), requested_url="https://Example.Atlassian.net")

    def test_rejects_http_302(self):
        class MockResponse:
            status_code = 302
            url = "https://other.atlassian.net/"
            request = type('obj', (object,), {'url': 'https://example.atlassian.net/'})()
        with pytest.raises(RuntimeError, match="redirect"):
            assert_no_redirect(MockResponse(), requested_url="https://example.atlassian.net/")

    def test_rejects_off_host_redirect(self):
        class MockResponse:
            status_code = 200
            url = "https://evil.attacker.com/"
            request = type('obj', (object,), {'url': 'https://example.atlassian.net/'})()
        with pytest.raises(RuntimeError, match="redirect"):
            assert_no_redirect(MockResponse(), requested_url="https://example.atlassian.net/")


class TestMockJiraServerLiveClient:
    """Test MockJiraServer live client tests: HTTP 429 backoff, 302 redirect trap, 401 error message redaction, offline=True fails closed."""

    @staticmethod
    def _enable_local_mock_dns(monkeypatch: pytest.MonkeyPatch) -> None:
        import vulnparse_pin.utils.http_egress as egress_mod
        import vulnparse_pin.integrations.jira.client as client_mod

        orig_resolve = egress_mod.resolve_and_validate_egress_ips
        orig_disallowed = egress_mod.is_disallowed_egress_ip

        def _fake_resolve(host: str, port: int, **kwargs: Any) -> list[str]:
            if host == "jira-mock.lab.vpp" and kwargs.get("allow_private_rfc1918"):
                return ["127.0.0.1"]
            return orig_resolve(host, port, **kwargs)

        def _fake_disallowed(ip_obj: Any, *, allow_private_rfc1918: bool = False) -> bool:
            if allow_private_rfc1918 and str(ip_obj) == "127.0.0.1":
                return False
            return orig_disallowed(ip_obj, allow_private_rfc1918=allow_private_rfc1918)

        monkeypatch.setattr(egress_mod, "resolve_and_validate_egress_ips", _fake_resolve)
        monkeypatch.setattr(egress_mod, "is_disallowed_egress_ip", _fake_disallowed)
        monkeypatch.setattr(client_mod, "resolve_and_validate_egress_ips", _fake_resolve)

    def test_http_429_retry_after_backoff_succeeds(self, monkeypatch: pytest.MonkeyPatch):
        self._enable_local_mock_dns(monkeypatch)
        with MockJiraServer() as srv:
            srv.state.rate_limit_failures_remaining = 1
            srv.state.retry_after_seconds = "0.1"

            sleep_calls = []

            def mock_sleep(sec):
                sleep_calls.append(sec)

            client = JiraClient(
                base_url=f"https://jira-mock.lab.vpp:{srv.bound_port}",
                user_email="secops@acme.test",
                api_token="vpp-mock-jira-secret-token-9941",
                allow_private_jira=True,
                sleep_fn=mock_sleep,
                ca_bundle=str(srv.ca_cert_path),
            )
            res = client.get_myself()
            assert res.get("emailAddress") == "secops@acme.test"
            assert len(sleep_calls) == 1
            assert sleep_calls[0] > 0

    def test_http_302_redirect_trap_fails_closed(self, monkeypatch: pytest.MonkeyPatch):
        self._enable_local_mock_dns(monkeypatch)
        with MockJiraServer() as srv:
            srv.state.redirect_trap_location = "https://evil.attacker.com/"

            client = JiraClient(
                base_url=f"https://jira-mock.lab.vpp:{srv.bound_port}",
                user_email="secops@acme.test",
                api_token="vpp-mock-jira-secret-token-9941",
                allow_private_jira=True,
                ca_bundle=str(srv.ca_cert_path),
            )
            with pytest.raises(Exception) as exc_info:
                client.get_myself()
            assert "redirect" in str(exc_info.value).lower()

    def test_http_401_error_message_never_leaks_token(self, monkeypatch: pytest.MonkeyPatch):
        self._enable_local_mock_dns(monkeypatch)
        with MockJiraServer() as srv:
            client = JiraClient(
                base_url=f"https://jira-mock.lab.vpp:{srv.bound_port}",
                user_email="secops@acme.test",
                api_token="wrong-token-secret-xyz",
                allow_private_jira=True,
                ca_bundle=str(srv.ca_cert_path),
            )
            with pytest.raises(JiraAuthError) as exc_info:
                client.get_myself()
            error_msg = str(exc_info.value)
            assert "wrong-token-secret-xyz" not in error_msg
            assert "Basic " not in error_msg or "[REDACTED]" in error_msg

    def test_offline_true_fails_closed_with_jira_offline_error(self):
        with pytest.raises(Exception) as exc_info:
            JiraClient(
                base_url="https://example.atlassian.net/",
                user_email="secops@acme.test",
                api_token="token",
                offline=True,
            )
        assert "JiraOfflineError" in str(type(exc_info.value))

    def test_mock_jira_tls_verify_x509_strict_and_linear_jql_parser(self):
        import socket
        import ssl
        import time
        from tests.helpers.mock_jira_server import _extract_jql_projects

        with MockJiraServer() as srv:
            ctx = ssl.create_default_context(cafile=str(srv.ca_cert_path))
            ctx.verify_flags |= ssl.VERIFY_X509_STRICT
            with socket.create_connection(("127.0.0.1", srv.bound_port), timeout=5.0) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname="jira-mock.lab.vpp") as tls_sock:
                    assert tls_sock.version() in ("TLSv1.2", "TLSv1.3")

        t0 = time.monotonic()
        assert _extract_jql_projects("project\tin((" * 5000) is None
        assert (time.monotonic() - t0) < 0.5
        assert _extract_jql_projects('labels = "vpp-managed" AND project IN ("SEC", "PAY")') == {"SEC", "PAY"}
        assert _extract_jql_projects("project in (sec)") == {"SEC"}


class TestSymlinkOwnersCsvRejected:
    """Test symlink owners.csv rejected fail-closed."""

    def test_symlink_rejected(self, tmp_path: Path):
        real_file = tmp_path / "real.csv"
        real_file.write_text("target,jira_project,owner_email\ndb.corp,SEC,sec@corp.com\n")
        link_file = tmp_path / "link.csv"
        link_file.symlink_to(real_file)
        with pytest.raises(ValueError, match="symlink"):
            read_owners_csv_file(link_file)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])