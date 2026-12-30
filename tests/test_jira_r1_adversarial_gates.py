# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Round 1 adversarial regression gates for Jira integration security findings.

Covers:
- LENS-A-01: Fullwidth dot and path traversal rejection
- LENS-A-02: Request pinned HTTPS rejects HTTP and empty pins
- LENS-A-03: POST not retried and SSRF not retried
- LENS-A-05: CA bundle bool and symlink rejected
- LENS-A-06: JQL quotes, reserved project keys, and detects token cycle
- LENS-A-07: Error detail redacts before truncation
- LENS-A-08: Email control chars and reserved vpp labels rejected
- LENS-A-09: Owners CSV export strips BOM before formula escape and rejects extra columns
- LENS-A-10: ADF sanitizes control chars and nonfinite EPSS
- LB-04: YAML v2 and wildcard specificity and images routing
- LB-06: Keyring precedence and explicit 401 error preserved
- LENS-C-04: Account ID cleared on email or base URL change
- ADV-LB-02: vpp.toml rejects [jira]/jira_*/allow_private* with VPP_CONFIG_PRIVILEGED_KEY
- ADV-LB-04: persist_gui_memory_overrides skips glob metacharacters
- LENS-C-05/LENS-C-06: vpp-jira.js dirty tracking and strict browse URL check
"""

import ipaddress
import json
import os
import socket
import sys
import textwrap
from pathlib import Path
from unittest import mock

import pytest

# Ensure source is importable
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from vulnparse_pin.integrations.jira.adf import build_issue_adf_description
from vulnparse_pin.integrations.jira.client import JiraClient
from vulnparse_pin.integrations.jira.owners_csv import (
    classify_owner_target,
    export_owners_csv_text,
    export_owners_yaml_text,
    parse_owners_csv_text,
)
from vulnparse_pin.integrations.jira.routing import (
    AssetDescriptor,
    compile_assets_d_routing_rules,
    persist_gui_memory_overrides,
    resolve_asset_route,
)
from vulnparse_pin.integrations.jira.secrets import (
    JIRA_API_TOKEN_ENV,
    is_keyring_available,
    keyring_account_key,
    load_jira_token,
)
from vulnparse_pin.integrations.jira.validators import (
    JiraAuthError,
    JiraSsrfError,
    validate_jira_base_url,
    validate_jira_label,
    validate_owner_email,
    validate_project_key,
    validate_short_text_field,
    validate_vpp_id,
    validate_issue_key,
    WILDCARD_MATCH_TOKEN,
)
from vulnparse_pin.storage.jira_repository import (
    get_jira_config,
    upsert_jira_config,
    update_owner_account_id,
)
from vulnparse_pin.utils.http_egress import (
    EgressPolicyError,
    EgressRedirectError,
    has_forbidden_url_chars,
    normalize_and_validate_egress_host,
    parse_ip_literal,
    validate_ca_bundle_path,
    validate_https_egress_url,
)


def _mock_getaddrinfo_success(host, port, *args, **kwargs):
    """Return a mock socket address info list for a safe documentation IP."""
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.10", port))]


def _mock_getaddrinfo_fail(host, port, *args, **kwargs):
    """Raise socket.gaierror to simulate DNS failure."""
    raise socket.gaierror("DNS resolution failed")


class TestLensA01FullwidthDotAndPathTraversalRejected:
    """LENS-A-01: Fullwidth dot and path traversal rejection."""

    def test_fullwidth_dot_in_hostname_rejected(self):
        """Fullwidth dots in hostname must be rejected or normalized to ASCII before validation."""
        # Fullwidth dot U+FF0E
        host_with_fullwidth = "acme\uff0eatlassian\uff0enet"
        with pytest.raises(EgressPolicyError, match=r"U\+FF0E"):
            normalize_and_validate_egress_host(host_with_fullwidth)

    def test_path_traversal_in_jira_base_url_rejected(self):
        """Path traversal segments in Jira base URL must be rejected."""
        url = "https://acme.atlassian.net/browse/../etc"
        with pytest.raises(JiraSsrfError, match="traversal segments"):
            validate_jira_base_url(url)

    def test_percent_escape_in_jira_base_url_rejected(self):
        """Percent-escapes in Jira base URL path must be rejected."""
        url = "https://acme.atlassian.net/browse/%2e%2e"
        with pytest.raises(JiraSsrfError, match="traversal segments"):
            validate_jira_base_url(url)


class TestLensA02RequestPinnedHttpsRejectsHttpAndEmptyPins:
    """LENS-A-02: Request pinned HTTPS rejects HTTP and empty pins."""

    def test_http_url_rejected(self):
        """HTTP scheme must be rejected by request_pinned_https."""
        from vulnparse_pin.utils.http_egress import request_pinned_https
        with pytest.raises(EgressPolicyError, match="refuses non-HTTPS URL scheme"):
            request_pinned_https(
                "GET",
                "http://acme.atlassian.net/rest/api/3/myself",
                pinned_ips=["198.51.100.10"],
            )

    def test_empty_pinned_ips_rejected(self):
        """Empty pinned_ips list must be rejected."""
        from vulnparse_pin.utils.http_egress import request_pinned_https
        with pytest.raises(EgressPolicyError, match="requires at least one pre-validated pinned IP"):
            request_pinned_https(
                "GET",
                "https://acme.atlassian.net/rest/api/3/myself",
                pinned_ips=[],
            )

    def test_none_pinned_ips_rejected(self):
        """None pinned_ips must be rejected."""
        from vulnparse_pin.utils.http_egress import request_pinned_https
        with pytest.raises(EgressPolicyError, match="requires at least one pre-validated pinned IP"):
            request_pinned_https(
                "GET",
                "https://acme.atlassian.net/rest/api/3/myself",
                pinned_ips=None,
            )


class TestLensA03PostNotRetriedAndSsrfNotRetried:
    """LENS-A-03: POST transport errors not retried and SSRF errors not retried."""

    def test_post_transport_error_not_retried(self):
        """POST requests must not retry on transport errors to prevent duplicate ticket creation."""
        import requests
        from vulnparse_pin.integrations.jira.client import JiraClient
        from vulnparse_pin.integrations.jira.validators import JiraApiError

        client = JiraClient(
            base_url="https://acme.atlassian.net",
            user_email="secops@acme.test",
            api_token="tok-1234567890",
            max_retries=3,
        )
        call_count = 0

        def fake_pinned(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            raise requests.ConnectionError("transient reset")

        with mock.patch(
            "vulnparse_pin.integrations.jira.client.resolve_and_validate_egress_ips",
            return_value=["198.51.100.10"],
        ), mock.patch(
            "vulnparse_pin.integrations.jira.client.request_pinned_https",
            side_effect=fake_pinned,
        ):
            with pytest.raises(JiraApiError):
                client._request_json("POST", "/rest/api/3/issue", json_body={"fields": {}})
        assert call_count == 1

    def test_ssrf_error_not_retried(self):
        """SSRF/egress policy errors must raise JiraSsrfError immediately with zero retries."""
        from vulnparse_pin.integrations.jira.client import JiraClient
        from vulnparse_pin.integrations.jira.validators import JiraSsrfError

        client = JiraClient(
            base_url="https://acme.atlassian.net",
            user_email="secops@acme.test",
            api_token="tok-1234567890",
            max_retries=3,
        )
        call_count = 0

        def fake_resolve(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            raise EgressPolicyError("Refused private/IMDS IP")

        with mock.patch(
            "vulnparse_pin.integrations.jira.client.resolve_and_validate_egress_ips",
            side_effect=fake_resolve,
        ):
            with pytest.raises(JiraSsrfError):
                client._request_json("GET", "/rest/api/3/myself")
        assert call_count == 1


class TestLensA05CaBundleBoolAndSymlinkRejected:
    """LENS-A-05: CA bundle bool and symlink rejected."""

    def test_ca_bundle_bool_rejected(self):
        """Boolean CA bundle must be rejected."""
        with pytest.raises(EgressPolicyError, match="must be a filesystem path string or None, not boolean"):
            validate_ca_bundle_path(True)

    def test_ca_bundle_symlink_rejected(self, tmp_path):
        """Symlink CA bundle must be rejected fail-closed."""
        real_file = tmp_path / "real.pem"
        real_file.write_text("-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----")
        link_file = tmp_path / "link.pem"
        link_file.symlink_to(real_file)
        with pytest.raises(EgressPolicyError, match="(?i)symlink"):
            validate_ca_bundle_path(str(link_file))


class TestLensA06JqlQuotesReservedProjectKeysAndDetectsTokenCycle:
    """LENS-A-06: JQL quotes reserved project keys and detects nextPageToken cycles."""

    def test_reserved_project_key_rejected(self):
        with pytest.raises(ValueError, match="Invalid Jira project key"):
            validate_project_key("123INVALID")

    def test_jql_quotes_reserved_project_keys_and_detects_token_cycle(self):
        from vulnparse_pin.integrations.jira.client import JiraClient
        from vulnparse_pin.integrations.jira.validators import JiraApiError

        client = JiraClient(
            base_url="https://acme.atlassian.net",
            user_email="secops@acme.test",
            api_token="tok-1234567890",
        )
        seen_jql = []

        def fake_req(method, path, **kwargs):
            json_body = kwargs.get("json_body") or {}
            seen_jql.append(json_body.get("jql", ""))
            return {"issues": [], "isLast": False, "nextPageToken": "loop-tok"}

        with mock.patch.object(client, "_request_json", side_effect=fake_req):
            with pytest.raises(JiraApiError, match="(?i)cyclic"):
                client.search_managed_issues(["IS", "PAY"])
        assert seen_jql and 'project IN ("IS", "PAY")' in seen_jql[0]

    def test_issue_key_validation(self):
        assert validate_issue_key("PAY-142") == "PAY-142"

    def test_invalid_issue_key_rejected(self):
        with pytest.raises(ValueError, match="Invalid Jira issue key"):
            validate_issue_key("PAY-abc")

    def test_vpp_id_validation(self):
        assert validate_vpp_id("abcdef012345") == "abcdef012345"

    def test_invalid_vpp_id_rejected(self):
        with pytest.raises(ValueError, match="Invalid vpp_id"):
            validate_vpp_id("not-hex-1234")


class TestLensA07ErrorDetailRedactsBeforeTruncation:
    """LENS-A-07: Error detail redacts secrets across full bounded body before truncation."""

    def test_error_detail_redacts_token(self):
        from vulnparse_pin.integrations.jira.client import JiraClient

        token = "secret-token-12345-xyz"
        client = JiraClient(
            base_url="https://acme.atlassian.net",
            user_email="secops@acme.test",
            api_token=token,
        )
        # Token positioned right across the 300-char boundary must never leak a prefix
        raw_body = ("A" * 290 + token + " tail").encode("utf-8")
        detail = client._extract_error_detail(raw_body)
        assert token[:8] not in detail
        assert token not in detail


class TestLensA08EmailControlCharsAndReservedVppLabelsRejected:
    """LENS-A-08: Email control chars and reserved vpp labels rejected."""

    def test_email_with_control_char_rejected(self):
        """Email with control characters must be rejected."""
        with pytest.raises(ValueError, match="Invalid email address"):
            validate_owner_email("user\x00@acme.com")

    def test_reserved_vpp_label_rejected(self):
        """Reserved vpp label 'vpp-managed' must be rejected."""
        with pytest.raises(ValueError, match="uses a reserved VulnParse-Pin idempotency prefix"):
            validate_jira_label("vpp-managed")

    def test_reserved_vpp_id_label_rejected(self):
        """Reserved vpp label 'vpp-id:123' must be rejected."""
        with pytest.raises(ValueError, match="uses a reserved VulnParse-Pin idempotency prefix"):
            validate_jira_label("vpp-id:123")


class TestLensA09OwnersCsvExportStripsBomBeforeFormulaEscapeAndRejectsExtraColumns:
    """LENS-A-09: Owners CSV export strips BOM before formula escape and rejects extra columns."""

    def test_csv_export_strips_bom(self):
        """CSV export must not include BOM."""
        rules = [
            {
                "rule_id": "test:rule:1",
                "source": "owners_csv",
                "match_type": "host",
                "match_pattern": "test.example.com",
                "jira_project": "TEST",
                "owner_email": "test@example.com",
                "owner_account_id": None,
                "issue_type": None,
                "components": [],
                "labels": [],
                "specificity": 300,
            }
        ]
        csv_text = export_owners_csv_text(rules)
        assert not csv_text.startswith("\ufeff")

    def test_csv_export_formula_escape(self):
        """CSV export must strip BOM/control prefixes and escape formula injection characters."""
        rules = [
            {
                "rule_id": "test:rule:2",
                "source": "owners_csv",
                "match_type": "host",
                "match_pattern": "\ufeff=CMD('calc')",
                "jira_project": "TEST",
                "owner_email": "test@example.com",
                "owner_account_id": None,
                "issue_type": None,
                "components": [],
                "labels": [],
                "specificity": 300,
            }
        ]
        csv_text = export_owners_csv_text(rules)
        row_line = csv_text.split("\n")[1]
        assert "\ufeff" not in row_line
        assert row_line.startswith("'=CMD")

    def test_csv_extra_columns_rejected(self):
        """CSV row with extra unquoted columns beyond header must be rejected."""
        csv_text = "target,jira_project,owner_email\ntest.example.com,TEST,test@example.com,unexpected_extra\n"
        rules, errors = parse_owners_csv_text(csv_text)
        assert len(errors) > 0
        assert not rules


class TestLensA10AdfSanitizesControlCharsAndNonfiniteEpss:
    """LENS-A-10: ADF sanitizes control chars and nonfinite EPSS."""

    def test_adf_sanitizes_control_chars(self):
        """ADF description must sanitize control characters."""
        adf = build_issue_adf_description(
            action_title="Test Action",
            action_summary="Summary with control char\x00",
            fix_action="Fix",
            ssvc_decision="Track",
            sla_bucket="SLA",
            kev_count=1,
            p1_count=1,
            p2_count=1,
            pre_kev_count=1,
            max_epss=0.5,
            assets=["test.example.com"],
            cves=["CVE-2024-1234"],
            handoff_id="handoff123",
            handoff_sha256="abcdef0123456789abcdef0123456789",
            run_id="run123",
            vpp_id="abcdef012345",
            payload_hash="abcdef0123456789",
        )
        # Control chars should be sanitized
        content_str = json.dumps(adf)
        assert "\x00" not in content_str

    def test_adf_sanitizes_nonfinite_epss(self):
        """ADF description must handle non-finite EPSS."""
        adf = build_issue_adf_description(
            action_title="Test Action",
            action_summary="Summary",
            fix_action="Fix",
            ssvc_decision="Track",
            sla_bucket="SLA",
            kev_count=1,
            p1_count=1,
            p2_count=1,
            pre_kev_count=1,
            max_epss=float("nan"),
            assets=["test.example.com"],
            cves=["CVE-2024-1234"],
            handoff_id="handoff123",
            handoff_sha256="abcdef0123456789abcdef0123456789",
            run_id="run123",
            vpp_id="abcdef012345",
            payload_hash="abcdef0123456789",
        )
        # Non-finite EPSS should not appear in rationale
        content_str = json.dumps(adf)
        assert "NaN" not in content_str


class TestLb04YamlV2AndWildcardSpecificityAndImagesRouting:
    """LB-04: YAML v2 and wildcard specificity and images routing."""

    def test_yaml_v2_export(self):
        """YAML export must use v2 format."""
        rules = [
            {
                "rule_id": "test:rule:1",
                "source": "owners_csv",
                "match_type": "host",
                "match_pattern": "test.example.com",
                "jira_project": "TEST",
                "owner_email": "test@example.com",
                "owner_account_id": None,
                "issue_type": None,
                "components": [],
                "labels": [],
                "specificity": 300,
            }
        ]
        yaml_text = export_owners_yaml_text(rules)
        assert "version: v2" in yaml_text

    def test_wildcard_specificity(self):
        """Wildcard match type must have specificity 100."""
        from vulnparse_pin.integrations.jira.validators import MATCH_TYPE_SPECIFICITY
        assert MATCH_TYPE_SPECIFICITY["wildcard"] == 100

    def test_images_routing(self):
        """Images in assets_d must be routed as repo."""
        class MockRule:
            def __init__(self):
                self.hostnames = []
                self.repos = []
                self.images = ["docker.io/library/nginx"]
                self.cidrs = []
                self.env_tags = []
                self.tags = {"jira_project": "TEST"}
                self.owner = None

        class MockRegistry:
            def __init__(self):
                self.rules = [MockRule()]

        rules = compile_assets_d_routing_rules(MockRegistry())
        assert len(rules) > 0
        assert rules[0]["match_type"] == "repo"


class TestLb06KeyringPrecedenceAndExplicit401ErrorPreserved:
    """LB-06: Keyring precedence and explicit 401 error preserved."""

    def test_keyring_precedence(self):
        """Keyring must take precedence over env if available."""
        # Mock keyring availability
        with mock.patch("vulnparse_pin.integrations.jira.secrets.is_keyring_available", return_value=True):
            with mock.patch("vulnparse_pin.integrations.jira.secrets._import_keyring") as mock_kr:
                mock_instance = mock.MagicMock()
                mock_instance.get_password.return_value = "keyring-token"
                mock_kr.return_value = mock_instance

                with mock.patch.dict(os.environ, {JIRA_API_TOKEN_ENV: "env-token"}):
                    token = load_jira_token("https://acme.atlassian.net", "test@example.com", auth_mode="keyring")
                    assert token == "keyring-token"

    def test_explicit_401_error_preserved(self):
        """Explicit 401/403 JiraAuthError message must not be overwritten with missing-token diagnostic."""
        err = JiraAuthError("Jira authentication failed (HTTP 401): invalid token", auth_mode="keyring")
        assert "HTTP 401" in err.message
        assert "HTTP 401" in str(err)
        assert err.diagnostic is None


class TestLensC04AccountIdClearedOnEmailOrBaseUrlChange:
    """LENS-C-04: Account ID cleared on email or base URL change."""

    def test_account_id_cleared_on_base_url_change(self, tmp_path):
        """Account ID must be cleared on base URL change."""
        import duckdb
        db_path = str(tmp_path / "test.db")
        db = duckdb.connect(db_path)
        db.execute("CREATE TABLE jira_config (id INTEGER PRIMARY KEY, base_url TEXT, user_email TEXT, auth_mode TEXT, default_project TEXT, default_issue_type TEXT, reopen_status TEXT, close_status TEXT, max_create INTEGER, auto_reopen BOOLEAN, auto_close BOOLEAN, updated_at TIMESTAMP)")
        db.execute("CREATE TABLE owner_routing (rule_id TEXT PRIMARY KEY, source TEXT, match_type TEXT, match_pattern TEXT, jira_project TEXT, owner_email TEXT, owner_account_id TEXT, issue_type TEXT, components_json TEXT, labels_json TEXT, specificity INTEGER, updated_at TIMESTAMP)")

        # Insert initial config
        upsert_jira_config(
            db,
            base_url="https://acme.atlassian.net",
            user_email="test@example.com",
            default_project="TEST",
        )

        # Insert owner routing with account_id
        db.execute("INSERT INTO owner_routing (rule_id, source, match_type, match_pattern, jira_project, owner_email, owner_account_id, issue_type, components_json, labels_json, specificity, updated_at) VALUES ('test:rule:1', 'owners_csv', 'host', 'test.example.com', 'TEST', 'test@example.com', 'acct123', NULL, '[]', '[]', 300, CURRENT_TIMESTAMP)")

        # Change base URL
        upsert_jira_config(
            db,
            base_url="https://newacme.atlassian.net",
            user_email="test@example.com",
            default_project="TEST",
        )

        # Check account_id is cleared on base_url change
        row = db.execute("SELECT owner_account_id FROM owner_routing WHERE rule_id = 'test:rule:1'").fetchone()
        assert row[0] is None

    def test_account_id_cleared_on_owner_email_change_preserved_when_unchanged(self, tmp_path):
        """Reassigning owner_email on an existing rule_id clears stale owner_account_id."""
        import duckdb
        from vulnparse_pin.storage.jira_repository import upsert_owner_routing_rules

        db = duckdb.connect(str(tmp_path / "email_swap.db"))
        db.execute(
            "CREATE TABLE owner_routing (rule_id TEXT PRIMARY KEY, source TEXT, match_type TEXT, "
            "match_pattern TEXT, jira_project TEXT, owner_email TEXT, owner_account_id TEXT, "
            "issue_type TEXT, components_json TEXT, labels_json TEXT, specificity INTEGER, updated_at TIMESTAMP)"
        )
        base_rule = {
            "rule_id": "owners_csv:host:db.corp",
            "source": "owners_csv",
            "match_type": "host",
            "match_pattern": "db.corp",
            "jira_project": "DBA",
            "owner_email": "alice@acme.test",
            "owner_account_id": "acct-alice-1",
            "issue_type": None,
            "components": [],
            "labels": [],
            "specificity": 300,
        }
        upsert_owner_routing_rules(db, [base_rule])

        # Same email (case-insensitive) without account_id -> preserved
        same_email_rule = dict(base_rule, owner_email="ALICE@acme.test", owner_account_id=None)
        upsert_owner_routing_rules(db, [same_email_rule])
        row_same = db.execute(
            "SELECT owner_account_id FROM owner_routing WHERE rule_id = 'owners_csv:host:db.corp'"
        ).fetchone()
        assert row_same[0] == "acct-alice-1"

        # Different email -> stale account_id MUST be cleared to NULL
        reassigned_rule = dict(base_rule, owner_email="bob@acme.test", owner_account_id=None)
        upsert_owner_routing_rules(db, [reassigned_rule])
        row_diff = db.execute(
            "SELECT owner_email, owner_account_id FROM owner_routing WHERE rule_id = 'owners_csv:host:db.corp'"
        ).fetchone()
        assert row_diff == ("bob@acme.test", None)


class TestAdvLb02VppTomlRejectsJiraAndAllowPrivateKeys:
    """ADV-LB-02: vpp.toml rejects [jira]/jira_*/allow_private* with VPP_CONFIG_PRIVILEGED_KEY."""

    @pytest.mark.parametrize(
        "toml_body",
        [
            'version = 1\n[jira]\nbase_url = "https://acme.atlassian.net"\n',
            'version = 1\njira_custom_flag = "enabled"\n',
            'version = 1\nallow_private_endpoints = true\n',
        ],
    )
    def test_vpp_toml_rejects_jira_and_allow_private_keys(self, tmp_path, toml_body):
        from vulnparse_pin.core.workspace_config import WorkspaceConfigError, load_workspace_config

        cfg_file = tmp_path / "vpp.toml"
        cfg_file.write_text(toml_body, encoding="utf-8")
        with pytest.raises(WorkspaceConfigError) as exc_info:
            load_workspace_config(cfg_file)
        assert exc_info.value.diagnostic is not None
        assert exc_info.value.diagnostic.error_code == "VPP_CONFIG_PRIVILEGED_KEY"


class TestAdvLb04PersistGuiMemoryOverridesSkipsGlobMetacharacters:
    """ADV-LB-04: persist_gui_memory_overrides skips glob metacharacters."""

    def test_persist_gui_memory_overrides_skips_glob(self, tmp_path):
        """persist_gui_memory_overrides must skip patterns with glob metacharacters."""
        import duckdb
        db_path = str(tmp_path / "test.db")
        db = duckdb.connect(db_path)
        db.execute("CREATE TABLE owner_routing (rule_id TEXT PRIMARY KEY, source TEXT, match_type TEXT, match_pattern TEXT, jira_project TEXT, owner_email TEXT, owner_account_id TEXT, issue_type TEXT, components_json TEXT, labels_json TEXT, specificity INTEGER, updated_at TIMESTAMP)")

        asset = AssetDescriptor(
            asset_id="test-asset",
            display_name="test*example.com",
            hostname=None,
            ip_address=None,
            image_or_repo=None,
            target_uri=None,
            env_tags=(),
            owner=None,
        )

        count = persist_gui_memory_overrides(
            db,
            [(asset, "TEST", "test@example.com", None)],
        )
        assert count == 0  # Should be skipped due to glob metacharacter


class TestLensC05C06VppJiraJsDirtyTrackingAndStrictBrowseUrlCheck:
    """LENS-C-05/LENS-C-06: vpp-jira.js dirty tracking and strict browse URL check."""

    def test_dirty_tracking(self):
        """Dirty tracking must be implemented in vpp-jira.js."""
        # This is a JS file, so we test the concept via regex/static analysis.
        js_path = Path(__file__).resolve().parent.parent / "src" / "vulnparse_pin" / "ui" / "assets" / "vpp-jira.js"
        js_content = js_path.read_text()
        assert "dirty" in js_content

    def test_strict_browse_url_check(self):
        """Strict browse URL check must validate origin and path."""
        # Test the isValidJiraBrowseUrl function via regex/static analysis.
        js_path = Path(__file__).resolve().parent.parent / "src" / "vulnparse_pin" / "ui" / "assets" / "vpp-jira.js"
        js_content = js_path.read_text()
        assert "u.origin !== base.origin" in js_content
        assert "u.pathname === (basePath + '/browse/' + key)" in js_content


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
