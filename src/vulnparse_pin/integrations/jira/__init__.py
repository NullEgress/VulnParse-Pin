# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Stateless, offline-first Jira REST API v3 handoff integration for VulnParse-Pin."""

from __future__ import annotations

from vulnparse_pin.integrations.jira.adf import (
    MAX_INLINE_ASSETS,
    MAX_INLINE_CVES,
    build_close_comment_adf,
    build_issue_adf_description,
    build_reopen_comment_adf,
    build_update_delta_comment_adf,
)
from vulnparse_pin.integrations.jira.client import JiraClient
from vulnparse_pin.integrations.jira.owners_csv import (
    classify_owner_target,
    export_owners_csv_text,
    export_owners_yaml_text,
    import_owners_csv_file,
    import_owners_csv_text,
    parse_owners_csv_text,
)
from vulnparse_pin.integrations.jira.routing import (
    AssetDescriptor,
    ResolvedRoute,
    load_effective_routing_rules,
    persist_gui_memory_overrides,
    resolve_asset_route,
    route_patch_group_assets,
    sync_assets_d_rules_to_db,
)
from vulnparse_pin.integrations.jira.secrets import (
    JIRA_API_TOKEN_ENV,
    KEYRING_SERVICE_NAME,
    is_keyring_available,
    load_jira_token,
    redact_secret_text,
    store_jira_token,
)
from vulnparse_pin.integrations.jira.sync import (
    JiraSyncEngine,
    JiraSyncPlan,
    PlannedJiraSyncItem,
    compute_payload_hash,
    compute_vpp_id,
    load_or_build_handoff,
    require_jira_config,
)
from vulnparse_pin.integrations.jira.validators import (
    JiraApiError,
    JiraAuthError,
    JiraCircuitBreakerError,
    JiraError,
    JiraNotConfiguredError,
    JiraOfflineError,
    JiraSsrfError,
    build_safe_jira_browse_url,
    validate_jira_base_url,
    validate_project_key,
)

__all__ = [
    "AssetDescriptor",
    "JIRA_API_TOKEN_ENV",
    "JiraApiError",
    "JiraAuthError",
    "JiraCircuitBreakerError",
    "JiraClient",
    "JiraError",
    "JiraNotConfiguredError",
    "JiraOfflineError",
    "JiraSsrfError",
    "JiraSyncEngine",
    "JiraSyncPlan",
    "KEYRING_SERVICE_NAME",
    "MAX_INLINE_ASSETS",
    "MAX_INLINE_CVES",
    "PlannedJiraSyncItem",
    "ResolvedRoute",
    "build_close_comment_adf",
    "build_issue_adf_description",
    "build_reopen_comment_adf",
    "build_safe_jira_browse_url",
    "build_update_delta_comment_adf",
    "classify_owner_target",
    "compute_payload_hash",
    "compute_vpp_id",
    "export_owners_csv_text",
    "export_owners_yaml_text",
    "import_owners_csv_file",
    "import_owners_csv_text",
    "is_keyring_available",
    "load_effective_routing_rules",
    "load_jira_token",
    "load_or_build_handoff",
    "parse_owners_csv_text",
    "persist_gui_memory_overrides",
    "redact_secret_text",
    "require_jira_config",
    "resolve_asset_route",
    "route_patch_group_assets",
    "store_jira_token",
    "sync_assets_d_rules_to_db",
    "validate_jira_base_url",
    "validate_project_key",
]
