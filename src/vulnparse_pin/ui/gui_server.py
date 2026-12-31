# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Localhost fail-closed HTTP GUI server for the VulnParse-Pin v2.1 Workbench."""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass, is_dataclass
from datetime import datetime, timezone
import hashlib
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
import inspect
import io
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import stat
import sys
from types import SimpleNamespace
from typing import Any, Dict, FrozenSet, Iterator, List, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qs, urlsplit
import webbrowser

from ruamel.yaml import YAML, YAMLError

from vulnparse_pin import __version__
from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    MAX_YAML_OVERLAY_DIR_BYTES,
    AssetContextMatcher,
    DecisionsRegistry,
    _norm_path_for_compare,
    _to_json_compatible,
    _validate_against_schema,
    assert_decision_target_not_protected,
    atomic_write_yaml_bytes,
    collect_workspace_config_protected_targets,
    compute_yaml_target_sha256,
    discover_yaml_overlay_files,
    locked_yaml_file,
    locked_yaml_target,
    make_deterministic_decision_id,
    merge_decisions_registries,
    read_regular_yaml_bytes_safe,
    render_decision_fragment_yaml,
    validate_safe_fragment_id,
)
from vulnparse_pin.core.classes.dataclass import RunContext, Services
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.app.runtime_helpers import validate_uncreated_ancestor
from vulnparse_pin.core.deferral_tx import (
    ABSENT_OCC_SENTINEL,
    DeferralOccConflictError,
    DeferralTxRequest,
    _cleanup_new_lock_and_dirs_on_error,
    compute_file_sha256_pfh,
    execute_transactional_deferral,
    restore_db_run_snapshot,
    rollback_yaml_file_safely,
    snapshot_db_run_state,
)
from vulnparse_pin.core.diagnostics import diag_occ_conflict
from vulnparse_pin.core.diff_engine import DiffEngine, NoBaselineRunError
from vulnparse_pin.core.handoff import (
    _BUNDLE_FILENAMES,
    HANDOFF_GOALS,
    _atomic_restore_bytes,
    _cleanup_missing_dirs,
    _collect_missing_dirs,
    _safe_unlink_regular_file,
    _snapshot_existing_regular_bytes,
    build_remediation_handoff,
    regular_file_matches_snapshot_strict,
    render_handoff_checklist,
    render_handoff_pr_brief,
    write_agent_pr_bundle,
)
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Scoring.scoringPass import ScoringV3Pass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.mcp.handlers.common import (
    _ExactTargetPermFileHandler,
    _normalize_forensic_evidence_input,
)
from vulnparse_pin.mcp.tools import (
    _ALLOWED_STATUSES,
    McpServerConfig,
    McpToolDispatcher,
    ToolDisabledError,
    _build_silent_mcp_logger,
    _normalize_assumptions,
    _parse_future_iso_expiry,
    _resolve_run_id,
)
from vulnparse_pin.mcp.ui_app import render_workbench_html
from vulnparse_pin.integrations.jira.validators import (
    JiraCircuitBreakerError,
    JiraError,
    JiraOfflineError,
)
from vulnparse_pin.ui.gui_drop_ingest import (
    DropUploadError,
    MAX_DROP_MULTIPART_OVERHEAD_BYTES,
    MAX_DROP_TOTAL_BYTES,
    cleanup_staging_dir,
    create_private_staging_dir,
    parse_multipart_boundary,
    parse_multipart_stream_to_staging_dir,
    prevalidate_staged_files,
)
from vulnparse_pin.ui.gui_jira_handlers import GuiJiraHandlersMixin
from vulnparse_pin.ui.gui_triage_handlers import GuiTriageHandlersMixin
from vulnparse_pin.ui.gui_workflow_handlers import GuiWorkflowHandlersMixin
from vulnparse_pin.storage.workflow_repository import (
    list_gui_decisions,
    load_gui_decisions_as_registry,
)
from vulnparse_pin.storage.db import (
    _check_no_symlinks_or_loops,
    _dir_fd_supported,
    open_dir_pinned_nofollow,
)
from vulnparse_pin.storage.repositories import (
    _table_columns,
    _table_exists,
    get_run_summary_counts,
    get_shadow_assets,
    list_remediation_handoffs,
    list_runs,
    list_vex_statements,
    query_findings_page,
    query_remediation_actions,
    save_remediation_handoff,
)
from vulnparse_pin.utils.http_hardening import (
    HTTP_SOCKET_TIMEOUT,
    MAX_HTTP_CONCURRENCY,
    MAX_MESSAGE_BYTES,
    BoundedThreadingHTTPServer,
    HardenedLocalHttpHandlerBase,
    HttpSecurityPolicy,
    _redact_http_error_message,
    _redact_http_error_payload,
    build_http_security_policy,
    exceeds_json_depth,
    normalize_host_literal as _normalize_host_literal,
    parse_ascii_uint,
    safe_finite_nonneg,
)
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

_GUI_LOGGER = logging.getLogger("vulnparse_pin.ui.gui_server")
_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ALLOWED_CRITICALITIES = frozenset({"critical", "high", "medium", "low"})
_OCC_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")

_READONLY_MCP_METHODS = frozenset({
    "vpp_run_overview",
    "vpp_query_findings",
    "vpp_explain_finding",
    "vpp_remediation_plan",
    "vpp_simulate_remediation",
    "vpp_diff_and_drift",
    "vpp_verify_manifest",
    "vpp_list_triage_runs",
})

_RUN_DEFAULTED_MCP_METHODS = frozenset({
    "vpp_run_overview",
    "vpp_query_findings",
    "vpp_explain_finding",
    "vpp_remediation_plan",
    "vpp_simulate_remediation",
    "vpp_list_triage_runs",
})

_MUTATING_RPC_METHODS: FrozenSet[str] = frozenset({
    "gui_propose_deferral",
    "gui_promote_shadow_asset",
    "gui_create_handoff",
    "gui_create_triage_plan",
    "gui_pack_triage_evidence",
    "gui_verify_triage_bundle",
    "gui_jira_config",
    "gui_jira_owners_import",
    "gui_jira_preview",
    "gui_jira_push",
    "gui_jira_zombies",
    "gui_jira_reopen",
    "gui_workflow_dismiss",
    "gui_workflow_bulk_assign_owners",
})

_LOOPBACK_JS_ASSETS: Dict[str, str] = {
    "/assets/vpp-jira.js": "vpp-jira.js",
    "/assets/vpp-workflows.js": "vpp-workflows.js",
}

_GUI_EXPORT_FORMATS: Dict[str, Tuple[str, str]] = {
    "dossier-html": ("dossier.html", "text/html; charset=utf-8"),
    "dossier-md": ("dossier.md", "text/markdown; charset=utf-8"),
    "roadmap-html": ("roadmap.html", "text/html; charset=utf-8"),
    "roadmap-md": ("roadmap.md", "text/markdown; charset=utf-8"),
    "remediation-md": ("remediation.md", "text/markdown; charset=utf-8"),
    "remediation-json": ("remediation.json", "application/json; charset=utf-8"),
    "simulator-html": ("simulator.html", "text/html; charset=utf-8"),
    "handoff-json": ("handoff.json", "application/json; charset=utf-8"),
    "handoff-pr-brief": ("PR_BRIEF.md", "text/markdown; charset=utf-8"),
    "audit-packet": ("audit_packet.html", "text/html; charset=utf-8"),
}

_GUI_CSP_HEADER = (
    "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data:; connect-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'none'; object-src 'none'"
)


@dataclass(frozen=True)
class GuiServerConfig:
    """Configuration for the local VulnParse-Pin HTTP GUI workbench server."""

    db_path: Path
    run_id: Optional[str] = None
    allow_write: bool = False
    assets_path: Optional[Path] = None
    decisions_path: Optional[Path] = None
    workspace_root: Optional[Path] = None
    template_dir: Optional[Path] = None
    pfh: Optional[PermFileHandler] = None
    portable: bool = False
    forbid_symlinks_read: bool = True
    forbid_symlinks_write: bool = True
    enforce_root_read: Optional[bool] = None
    enforce_root_write: bool = True
    workspace_config: Optional[Any] = None
    workspace_config_path: Optional[Path] = None
    offline: bool = False
    allow_private_jira: bool = False


def _safe_display_basename(path_val: Optional[Path | str]) -> Optional[str]:
    """Return a sanitized basename-only display label (strips both / and \\ directory prefixes)."""
    if path_val is None:
        return None
    raw = sanitize_terminal_text(str(path_val), multiline=False).strip()
    if not raw:
        return None
    trimmed = raw.rstrip("/\\")
    if not trimmed:
        return None
    parts = [seg for seg in re.split(r"[\\/]", trimmed) if seg]
    if not parts:
        return None
    base = parts[-1].strip()
    if not base or base in (".", "..") or re.fullmatch(r"[A-Za-z]:", base):
        return None
    cleaned = sanitize_terminal_text(base, max_chars=96, multiline=False).strip()
    return cleaned or None


class _NonFiniteJsonError(ValueError):
    """Raised when incoming HTTP JSON contains non-RFC8259 constants (NaN/Infinity/-Infinity)."""


class OccConflictError(Exception):
    """Raised when an optimistic concurrency check (expected SHA-256 / If-Match / If-None-Match) fails."""

    def __init__(
        self,
        message: str,
        *,
        expected_sha256: Optional[str] = None,
        current_sha256: Optional[str] = None,
        diagnostic: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.expected_sha256 = expected_sha256
        self.current_sha256 = current_sha256
        self.diagnostic = dict(diagnostic) if diagnostic is not None else None


def _normalize_sha256_token(raw: str) -> str:
    """Normalize a SHA-256 token to lowercase `sha256:<hex>` form for constant-time comparison."""
    s = str(raw or "").strip()
    if s.lower().startswith("sha256:"):
        s = s[7:]
    return f"sha256:{s.lower()}" if s else ""


def _normalize_occ_expectation(raw: Any, *, field_name: str) -> str:
    """Validate and normalize an OCC expectation token (`sha256:<64hex>` or `'absent'`)."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"'{field_name}' must be a non-empty SHA-256 string when provided.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"'{field_name}' contains invalid control characters.")
    cleaned = raw.strip()
    if cleaned.lower() == ABSENT_OCC_SENTINEL:
        return ABSENT_OCC_SENTINEL
    norm = _normalize_sha256_token(cleaned)
    if not norm or not _OCC_SHA256_HEX_RE.fullmatch(norm[7:]):
        raise ValueError(
            f"'{field_name}' must be a 64-character hex SHA-256 digest (optional 'sha256:' prefix) or 'absent'."
        )
    return norm


def _parse_if_match_header(raw_val: Optional[str]) -> Optional[str]:
    """Parse an HTTP `If-Match` entity-tag header fail-closed (RFC 9110 strong comparison; rejects weak `W/` and `*`)."""
    if raw_val is None:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_val):
        raise ValueError("Invalid If-Match header: control characters are not permitted.")
    s = raw_val.strip()
    if not s:
        raise ValueError("Invalid If-Match header: must not be empty.")
    if "," in s:
        raise ValueError("Invalid If-Match header: multiple entity tags are not supported.")
    if s == chr(42):
        raise ValueError("Invalid If-Match header: wildcard entity tag is not permitted.")
    if s.startswith(("W/", "w/")):
        raise ValueError(
            "Invalid If-Match header: weak entity tags ('W/') are not permitted for write preconditions."
        )
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1].strip()
    if not s or '"' in s or s == chr(42) or any(ch.isspace() for ch in s):
        raise ValueError("Invalid If-Match header syntax.")
    return s


def _parse_if_none_match_header(raw_val: Optional[str]) -> Optional[str]:
    """Parse an HTTP `If-None-Match` header fail-closed; only `*` (absent-target create precondition) is supported."""
    if raw_val is None:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_val):
        raise ValueError("Invalid If-None-Match header: control characters are not permitted.")
    s = raw_val.strip()
    if s == chr(42):
        return ABSENT_OCC_SENTINEL
    raise ValueError(
        "Invalid If-None-Match header: only wildcard asterisk is supported for create-only preconditions."
    )


def _extract_expected_sha256(args: Dict[str, Any], *, specific_key: str) -> Optional[str]:
    """Extract and strictly validate optional OCC expected SHA-256 (or `'absent'`) parameters."""
    raw_specific = args.get(specific_key)
    raw_generic = args.get("expected_sha256")
    vals: List[str] = []
    for key_name, raw in ((specific_key, raw_specific), ("expected_sha256", raw_generic)):
        if raw is None:
            continue
        vals.append(_normalize_occ_expectation(raw, field_name=key_name))
    if len(vals) == 2 and not hmac.compare_digest(vals[0], vals[1]):
        raise ValueError(f"Conflicting OCC digests provided in '{specific_key}' and 'expected_sha256'.")
    return vals[0] if vals else None


def _compute_handoff_bundle_artifacts(
    handoff: Dict[str, Any],
    *,
    db_hint: str,
) -> Tuple[str, str, str, str]:
    """Render deterministic `handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, and `SHA256SUMS` in memory."""
    handoff_json_text = (
        json.dumps(handoff, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
    )
    pr_brief_text = render_handoff_pr_brief(handoff, db_hint=db_hint)
    checklist_text = render_handoff_checklist(handoff)
    artifacts = {
        "CHECKLIST.md": checklist_text,
        "PR_BRIEF.md": pr_brief_text,
        "handoff.json": handoff_json_text,
    }
    sha_lines = [
        f"{hashlib.sha256(artifacts[fname].encode('utf-8')).hexdigest()}  {fname}"
        for fname in sorted(artifacts.keys())
    ]
    sha256sums_text = "\n".join(sha_lines) + "\n"
    return handoff_json_text, pr_brief_text, checklist_text, sha256sums_text


def _resolve_effective_run_id(args: Dict[str, Any], default_run_id: Optional[str]) -> Any:
    """Resolve run_id from args, falling back to pinned default_run_id on omission, None, or blank string."""
    raw = args.get("run_id")
    if raw is None:
        return default_run_id
    if isinstance(raw, str) and not raw.strip():
        return default_run_id if default_run_id is not None else raw
    return raw


def _validate_handoff_selector_args(
    args: Dict[str, Any],
    *,
    default_run_id: Optional[str],
) -> Tuple[Optional[str], Optional[List[str]], Optional[str], Optional[int], Optional[float]]:
    """Validate optional handoff selector parameters strictly fail-closed."""
    req_run = _resolve_effective_run_id(args, default_run_id)
    if req_run is not None:
        if not isinstance(req_run, str) or not req_run.strip():
            raise ValueError("'run_id' must be a non-empty string.")
        req_run = req_run.strip()

    raw_action_ids = args.get("action_ids")
    action_ids: Optional[List[str]] = None
    if raw_action_ids is not None:
        if not isinstance(raw_action_ids, list):
            raise ValueError("'action_ids' must be a list of non-empty strings.")
        cleaned_aids: List[str] = []
        for item in raw_action_ids:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("'action_ids' entries must be non-empty strings.")
            cleaned_aids.append(item.strip())
        action_ids = cleaned_aids

    raw_goal = args.get("goal")
    goal: Optional[str] = None
    if raw_goal is not None:
        if not isinstance(raw_goal, str) or not raw_goal.strip():
            raise ValueError(f"'goal' must be one of: {', '.join(sorted(HANDOFF_GOALS))}.")
        goal_norm = raw_goal.strip().lower()
        if goal_norm not in HANDOFF_GOALS:
            raise ValueError(
                f"Unsupported handoff goal '{raw_goal}'. Expected one of: {', '.join(sorted(HANDOFF_GOALS))}."
            )
        goal = goal_norm

    raw_top_n = args.get("top_n")
    top_n: Optional[int] = None
    if raw_top_n is not None:
        if isinstance(raw_top_n, bool) or not isinstance(raw_top_n, int):
            raise ValueError("'top_n' must be an integer between 1 and 500.")
        if raw_top_n < 1 or raw_top_n > 500:
            raise ValueError("'top_n' must be between 1 and 500.")
        top_n = raw_top_n

    raw_target_pct = args.get("target_risk_pct")
    target_risk_pct: Optional[float] = None
    if raw_target_pct is not None:
        if isinstance(raw_target_pct, bool) or not isinstance(raw_target_pct, (int, float)):
            raise ValueError("'target_risk_pct' must be a finite number between 0 and 100.")
        pct_val = float(raw_target_pct)
        if not math.isfinite(pct_val) or pct_val <= 0.0 or pct_val > 100.0:
            raise ValueError("'target_risk_pct' must be > 0 and <= 100.")
        if goal != "risk-pct":
            raise ValueError("'target_risk_pct' requires goal='risk-pct'.")
        target_risk_pct = pct_val

    return req_run, action_ids, goal, top_n, target_risk_pct


def _parse_asset_rule_inputs(
    args: Dict[str, Any],
    *,
    method_name: str,
    allow_occ: bool = False,
) -> Dict[str, Any]:
    """Validate and normalize asset rule selector and tagging parameters strictly fail-closed."""
    allowed_keys = {
        "rule_id",
        "id",
        "asset_id",
        "ip_address",
        "ip",
        "cidrs",
        "hostname",
        "hostnames",
        "target_uri",
        "uri",
        "uris",
        "image_or_repo",
        "image",
        "images",
        "repos",
        "aliases",
        "criticality",
        "internet_facing",
        "owner",
        "env",
        "env_tags",
        "tags",
        "notes",
        "run_id",
    }
    if allow_occ:
        allowed_keys |= {"expected_assets_sha256", "expected_sha256"}
    extra = set(args.keys()) - allowed_keys
    if extra:
        raise ValueError(f"Unexpected parameter(s) for {method_name}: {', '.join(sorted(extra))}.")

    raw_rule_id = args.get("rule_id") if args.get("rule_id") is not None else args.get("id")
    if raw_rule_id is not None:
        if not isinstance(raw_rule_id, str) or not raw_rule_id.strip():
            raise ValueError("'rule_id' must be a non-empty string.")
        cleaned_rid = _strip_ansi_fallback(raw_rule_id).strip()
        if not cleaned_rid:
            raise ValueError("'rule_id' must be a non-empty string.")
        raw_rule_id = cleaned_rid

    asset_id = args.get("asset_id")
    if asset_id is not None:
        if not isinstance(asset_id, str) or not asset_id.strip():
            raise ValueError("'asset_id' must be a non-empty string.")
        asset_id = _strip_ansi_fallback(asset_id).strip()
        if not asset_id:
            raise ValueError("'asset_id' must be a non-empty string.")

    raw_crit = args.get("criticality")
    criticality: Optional[str] = None
    if raw_crit is not None:
        if not isinstance(raw_crit, str) or raw_crit.strip().lower() not in _ALLOWED_CRITICALITIES:
            raise ValueError(
                f"'criticality' must be one of: {', '.join(sorted(_ALLOWED_CRITICALITIES))}."
            )
        criticality = raw_crit.strip().lower()

    internet_facing = args.get("internet_facing")
    if internet_facing is not None and not isinstance(internet_facing, bool):
        raise ValueError("'internet_facing' must be a boolean.")

    owner = args.get("owner")
    if owner is not None:
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("'owner' must be a non-empty string.")
        owner = _strip_ansi_fallback(owner).strip()
        if not owner:
            raise ValueError("'owner' must be a non-empty string.")

    env_list_raw = _normalize_str_list(args.get("env"), field_name="env")
    env_tags_raw = _normalize_str_list(args.get("env_tags"), field_name="env_tags")
    env_list = list(
        dict.fromkeys(
            cleaned
            for cleaned in (_strip_ansi_fallback(x).strip() for x in [*env_list_raw, *env_tags_raw])
            if cleaned
        )
    )

    raw_tags = args.get("tags")
    tags: Dict[str, str] = {}
    if raw_tags is not None:
        if not isinstance(raw_tags, dict):
            raise ValueError("'tags' must be an object mapping strings to strings.")
        for k, v in raw_tags.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ValueError("'tags' keys and values must be strings.")
            sk = _strip_ansi_fallback(k).strip()
            sv = _strip_ansi_fallback(v).strip()
            if not sk:
                raise ValueError("'tags' keys must be non-empty strings.")
            if sk in tags:
                raise ValueError(f"'tags' contains colliding key after sanitization: {sk!r}.")
            tags[sk] = sv

    raw_notes = args.get("notes")
    notes: Optional[str] = None
    if raw_notes is not None:
        if not isinstance(raw_notes, str) or not raw_notes.strip():
            raise ValueError("'notes' must be a non-empty string when provided.")
        cleaned_notes = _strip_ansi_fallback(raw_notes).strip()
        if not cleaned_notes:
            raise ValueError("'notes' must be a non-empty string when provided.")
        if len(cleaned_notes) > 1024:
            raise ValueError("'notes' must not exceed 1024 characters.")
        notes = cleaned_notes
        tags["notes"] = cleaned_notes

    raw_cidrs = _normalize_str_list(args.get("cidrs"), field_name="cidrs")
    for ip_key in ("ip_address", "ip"):
        ip_val = args.get(ip_key)
        if ip_val is not None:
            if not isinstance(ip_val, str) or not ip_val.strip():
                raise ValueError(f"'{ip_key}' must be a non-empty string.")
            raw_cidrs.append(ip_val.strip())
    cidrs = [_normalize_cidr_entry(c) for c in dict.fromkeys(raw_cidrs)]

    hostnames = _normalize_str_list(args.get("hostnames"), field_name="hostnames")
    if args.get("hostname") is not None:
        if not isinstance(args["hostname"], str) or not args["hostname"].strip():
            raise ValueError("'hostname' must be a non-empty string.")
        hostnames.append(args["hostname"].strip())
    hostnames = list(
        dict.fromkeys(c for c in (_strip_ansi_fallback(h).strip() for h in hostnames) if c)
    )

    uris = _normalize_str_list(args.get("uris"), field_name="uris")
    for uri_key in ("target_uri", "uri"):
        uri_val = args.get(uri_key)
        if uri_val is not None:
            if not isinstance(uri_val, str) or not uri_val.strip():
                raise ValueError(f"'{uri_key}' must be a non-empty string.")
            uris.append(uri_val.strip())
    uris = list(dict.fromkeys(c for c in (_strip_ansi_fallback(u).strip() for u in uris) if c))

    images = _normalize_str_list(args.get("images"), field_name="images")
    for img_key in ("image_or_repo", "image"):
        img_val = args.get(img_key)
        if img_val is not None:
            if not isinstance(img_val, str) or not img_val.strip():
                raise ValueError(f"'{img_key}' must be a non-empty string.")
            images.append(img_val.strip())
    images = list(dict.fromkeys(c for c in (_strip_ansi_fallback(im).strip() for im in images) if c))

    repos = list(
        dict.fromkeys(
            c
            for c in (_strip_ansi_fallback(r).strip() for r in _normalize_str_list(args.get("repos"), field_name="repos"))
            if c
        )
    )
    aliases = list(
        dict.fromkeys(
            c
            for c in (_strip_ansi_fallback(a).strip() for a in _normalize_str_list(args.get("aliases"), field_name="aliases"))
            if c
        )
    )

    return {
        "raw_rule_id": raw_rule_id,
        "asset_id": asset_id,
        "criticality": criticality,
        "internet_facing": internet_facing,
        "owner": owner,
        "env_list": env_list,
        "tags": tags,
        "notes": notes,
        "cidrs": cidrs,
        "hostnames": hostnames,
        "uris": uris,
        "images": images,
        "repos": repos,
        "aliases": aliases,
    }


def _assemble_asset_rule_entry(parsed: Dict[str, Any], *, id_prefix: str = "promoted") -> Tuple[str, Dict[str, Any]]:
    """Assemble and schema-validate a single AssetRule mapping from normalized inputs."""
    cidrs: List[str] = parsed["cidrs"]
    hostnames: List[str] = parsed["hostnames"]
    uris: List[str] = parsed["uris"]
    images: List[str] = parsed["images"]
    repos: List[str] = parsed["repos"]
    aliases: List[str] = parsed["aliases"]
    asset_id: Optional[str] = parsed["asset_id"]
    raw_rule_id: Optional[str] = parsed["raw_rule_id"]

    if not (cidrs or hostnames or uris or images or repos or aliases):
        raise ValueError(
            "At least one asset selector (ip_address/ip/cidrs, hostname/hostnames, "
            "target_uri/uri/uris, image_or_repo/image/images, repos, aliases, or asset_id) is required."
        )

    if raw_rule_id is not None:
        rule_id = raw_rule_id.strip()[:128]
    else:
        seed = (
            (hostnames[0] if hostnames else None)
            or (cidrs[0] if cidrs else None)
            or (uris[0] if uris else None)
            or (images[0] if images else None)
            or asset_id
            or "shadow"
        )
        slug = re.sub(r"[^a-z0-9]+", "-", str(seed).lower()).strip("-")[:48] or "asset"
        rule_id = f"{id_prefix}-{slug}"

    rule_entry: Dict[str, Any] = {"id": rule_id}
    if cidrs:
        rule_entry["cidrs"] = cidrs
    if hostnames:
        rule_entry["hostnames"] = hostnames
    if uris:
        rule_entry["uris"] = uris
    if images:
        rule_entry["images"] = images
    if repos:
        rule_entry["repos"] = repos
    if aliases:
        rule_entry["aliases"] = aliases
    if parsed["criticality"] is not None:
        rule_entry["criticality"] = parsed["criticality"]
    if parsed["internet_facing"] is not None:
        rule_entry["internet_facing"] = parsed["internet_facing"]
    if parsed["owner"] is not None:
        rule_entry["owner"] = parsed["owner"]
    if parsed["env_list"]:
        rule_entry["env"] = parsed["env_list"]
    if parsed["tags"]:
        rule_entry["tags"] = dict(parsed["tags"])
    return rule_id, rule_entry


def _reject_non_finite_json_constant(token: str) -> Any:
    raise _NonFiniteJsonError(f"Invalid JSON: non-finite constant '{token}' is not permitted.")


def _safe_filename_stem(raw: str) -> str:
    cleaned = _SAFE_STEM_RE.sub("_", str(raw or "").strip()).lstrip(".")
    return cleaned or "run"


def _json_loads_safe(raw: Any, default: Any) -> Any:
    if not raw:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if parsed is not None else default
    except Exception:
        return default


_safe_finite_nonneg = safe_finite_nonneg


def _coerce_result_dict(obj: Any) -> Dict[str, Any]:
    if obj is None:
        return {}
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        res = obj.to_dict()
        return dict(res) if isinstance(res, dict) else {"value": res}
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, dict):
        return dict(obj)
    if hasattr(obj, "__dict__"):
        return dict(vars(obj))
    return {"value": obj}


def _invoke_with_matching_kwargs(fn: Any, candidate_pool: Dict[str, Any]) -> Tuple[bool, Any]:
    """Call `fn` by matching its declared signature parameters against `candidate_pool`."""
    sig = inspect.signature(fn)
    pos_args: List[Any] = []
    call_kwargs: Dict[str, Any] = {}
    for pname, param in sig.parameters.items():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        if pname in candidate_pool:
            val = candidate_pool[pname]
            if param.kind == inspect.Parameter.POSITIONAL_ONLY:
                pos_args.append(val)
            else:
                if val is None and param.default is not inspect.Parameter.empty:
                    continue
                call_kwargs[pname] = val
        elif param.default is inspect.Parameter.empty:
            return False, None
    return True, fn(*pos_args, **call_kwargs)


_compute_file_sha256 = compute_file_sha256_pfh


def _normalize_str_list(raw: Any, *, field_name: str) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        s = raw.strip()
        return [s] if s else []
    if isinstance(raw, list):
        out: List[str] = []
        for item in raw:
            if not isinstance(item, str) or not item.strip():
                raise ValueError(f"'{field_name}' entries must be non-empty strings.")
            out.append(item.strip())
        return out
    raise ValueError(f"'{field_name}' must be a string or list of non-empty strings.")


def _normalize_cidr_entry(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        raise ValueError("CIDR/IP entry must not be empty.")
    try:
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
            return str(net)
        addr = ipaddress.ip_address(s)
        prefix = 32 if addr.version == 4 else 128
        return f"{addr}/{prefix}"
    except ValueError as exc:
        raise ValueError(f"Invalid IP or CIDR selector '{s}': {exc}") from exc


def _safe_lstat_optional(path: Path, *, label: str) -> Optional[os.stat_result]:
    """Perform os.lstat returning None only on FileNotFoundError; normalize other OSErrors to FilePathError."""
    try:
        return os.lstat(str(path))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise FilePathError(f"Could not inspect {label}: {path.name} ({exc})") from exc


def _upsert_asset_rule_fallback(
    assets_path: Path,
    rule_entry: Dict[str, Any],
    *,
    pfh: PermFileHandler,
    hold_lock: bool = True,
) -> Dict[str, Any]:
    """Schema-validated, ruamel.yaml round-trip, PFH-confined atomic fallback for promoting a shadow asset rule."""
    clean_rule = _to_json_compatible(rule_entry)
    rt_yaml = YAML(typ="rt")
    rt_yaml.preserve_quotes = True
    rt_yaml.indent(mapping=2, sequence=4, offset=2)
    safe_yaml = YAML(typ="safe", pure=True)

    lock_cm = locked_yaml_file(assets_path, label="Assets Config", pfh=pfh) if hold_lock else nullcontext(assets_path)
    with lock_cm as target_path:
        data: Any = None
        if _safe_lstat_optional(target_path, label="Assets Config") is not None:
            raw_bytes = read_regular_yaml_bytes_safe(
                target_path,
                label="Assets Config",
                pfh=pfh,
            )
            raw_text = raw_bytes.decode("utf-8")
            if raw_text.strip():
                safe_obj = safe_yaml.load(raw_text)
                if safe_obj is not None and not isinstance(safe_obj, dict):
                    raise ValueError("assets.yaml root must be a mapping/object.")
                data = rt_yaml.load(raw_text)

        if data is None:
            data = {"version": "v2", "rules": []}
        if not isinstance(data, dict):
            raise ValueError("assets.yaml root must be a mapping/object.")
        if "version" not in data or not data["version"]:
            data["version"] = "v2"
        if "rules" not in data or data["rules"] is None:
            data["rules"] = []
        if not isinstance(data["rules"], list):
            raise ValueError("assets.yaml 'rules' field must be a list.")

        rule_id = str(clean_rule["id"]).strip()
        rule_id_low = rule_id.lower()
        replaced = False
        for idx, existing in enumerate(data["rules"]):
            if isinstance(existing, dict) and str(existing.get("id", "")).strip().lower() == rule_id_low:
                data["rules"][idx] = clean_rule
                replaced = True
                break
        if not replaced:
            data["rules"].append(clean_rule)

        plain_doc = _to_json_compatible(dict(data))
        _validate_against_schema(plain_doc, "assets.schema.json", "Assets config")
        AssetContextMatcher(plain_doc)

        buf = io.StringIO()
        rt_yaml.dump(data, buf)
        atomic_write_yaml_bytes(
            target_path,
            buf.getvalue().encode("utf-8"),
            label="Assets Config",
            pfh=pfh,
        )

    return clean_rule


def _authorize_uncreated_overlay_dir_for_gui(
    pfh: PermFileHandler,
    raw_dir: Path,
    *,
    label: str,
) -> Path:
    """Authorize a non-existent `*.d` directory and `<dir>/.vpp.lock` without mutating disk."""
    _check_no_symlinks_or_loops(raw_dir, label=label)
    pfh._assert_not_forbidden_symlink(raw_dir, label, op="write")
    target_dir = pfh.normalize(raw_dir)
    lock_path = target_dir / ".vpp.lock"
    pfh._assert_not_forbidden_symlink(lock_path, f"{label} lock file", op="write")
    if isinstance(pfh, _ExactTargetPermFileHandler):
        pfh._assert_exact_dir(target_dir, label)
        pfh._assert_exact_write_file(lock_path, f"{label} lock file")
    elif pfh.enforce_roots_on_write:
        pfh._assert_within_roots(target_dir, label)
        pfh._assert_within_roots(lock_path, f"{label} lock file")
        pfh._assert_parent_within_roots(lock_path, f"{label} lock file")
    validate_uncreated_ancestor(
        target_dir,
        label=label,
        require_write=True,
        forbid_symlinks=pfh.forbid_symlinks_write,
        is_dir_target=True,
    )
    return target_dir


def _authorize_uncreated_yaml_file_for_gui(
    pfh: PermFileHandler,
    raw_file: Path,
    *,
    label: str,
) -> Path:
    """Authorize a non-existent regular YAML file without creating parent directories before OCC."""
    _check_no_symlinks_or_loops(raw_file, label=label)
    pfh._assert_not_forbidden_symlink(raw_file, label, op="write")
    target_file = pfh.normalize(raw_file)
    if isinstance(pfh, _ExactTargetPermFileHandler):
        pfh._assert_exact_write_file(target_file, label)
    if pfh.enforce_roots_on_write:
        pfh._assert_within_roots(target_file, label)
        pfh._assert_parent_within_roots(target_file, label)
    validate_uncreated_ancestor(
        target_file,
        label=label,
        require_write=True,
        forbid_symlinks=pfh.forbid_symlinks_write,
        is_dir_target=False,
    )
    return target_file


def _resolve_directory_asset_rule_target(
    dir_path: Path,
    rule_id: str,
    *,
    pfh: PermFileHandler,
) -> Tuple[Path, bool]:
    """Resolve the fragment file inside `assets.d/` that owns `rule_id`, or `<safe_rule_id>.yaml`."""
    is_dir, fragments = discover_yaml_overlay_files(dir_path, label="Assets Config", pfh=pfh)
    if not is_dir:
        raise ValueError(f"Expected directory for Assets Config overlay, found file: {dir_path}")

    resolved_dir = pfh.ensure_readable_dir(dir_path, label="Assets Config", log=False)
    clean_id = str(rule_id).strip()
    clean_id_low = clean_id.lower()
    safe_yaml = YAML(typ="safe", pure=True)
    matching_fragments: List[Path] = []
    aggregate_bytes = 0

    for frag in fragments:
        raw_bytes = read_regular_yaml_bytes_safe(
            frag,
            label="Assets Config",
            pfh=pfh,
            aggregate_remaining=MAX_YAML_OVERLAY_DIR_BYTES - aggregate_bytes,
            aggregate_dir_path=resolved_dir,
        )
        aggregate_bytes += len(raw_bytes)
        raw_text = raw_bytes.decode("utf-8")
        loaded = safe_yaml.load(raw_text) if raw_text.strip() else {}
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise ValueError(f"Assets config fragment '{frag.name}' root must be a mapping/object.")
        rules_list = loaded.get("rules")
        if rules_list is None:
            continue
        if not isinstance(rules_list, list):
            raise ValueError(f"Assets config fragment '{frag.name}' 'rules' field must be a list.")
        if any(
            isinstance(item, dict) and str(item.get("id", "")).strip().lower() == clean_id_low
            for item in rules_list
        ):
            matching_fragments.append(frag)

    if len(matching_fragments) > 1:
        names = ", ".join(p.name for p in matching_fragments)
        raise ValueError(
            f"Conflicting duplicate asset rule id '{clean_id}' found in multiple fragments: {names}."
        )
    if len(matching_fragments) == 1:
        return matching_fragments[0], True

    safe_id = validate_safe_fragment_id(clean_id)
    return resolved_dir / f"{safe_id}.yaml", False


def _query_all_run_assets(db: Any, run_id: str) -> List[Dict[str, Any]]:
    """Query all assets (matched + unmatched_shadow) for `run_id` with finding/KEV aggregates."""
    conn = getattr(db, "conn", db)
    rid = str(run_id)
    cur = conn.execute(
        """
        WITH fc_kev AS (
            SELECT DISTINCT fc.finding_id
            FROM finding_cves fc
            JOIN enrichment_snapshots es
              ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
            WHERE fc.run_id = ? AND COALESCE(es.in_kev, FALSE)
        )
        SELECT
            a.asset_id,
            a.canonical_key,
            a.hostname,
            a.ip_address,
            a.target_uri,
            a.image_or_repo,
            a.os,
            a.declared_criticality,
            a.derived_criticality,
            a.internet_facing,
            a.owner,
            a.env_tags_json,
            a.inventory_status,
            a.matched_rule_id,
            a.open_ports_json,
            COUNT(f.finding_id) AS finding_count,
            MAX(s.operational_score) AS max_operational_score,
            SUM(
                CASE
                    WHEN COALESCE(e.in_kev, FALSE)
                      OR fc_kev.finding_id IS NOT NULL
                      OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
                    THEN 1 ELSE 0
                END
            ) AS kev_count
        FROM assets a
        LEFT JOIN findings f ON f.run_id = a.run_id AND f.asset_id = a.asset_id
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        LEFT JOIN enrichment_snapshots e
          ON e.run_id = f.run_id
         AND UPPER(e.cve_id) = COALESCE(
             UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')),
             UPPER(f.primary_cve)
         )
        LEFT JOIN fc_kev ON fc_kev.finding_id = f.finding_id
        WHERE a.run_id = ?
        GROUP BY
            a.asset_id, a.canonical_key, a.hostname, a.ip_address, a.target_uri,
            a.image_or_repo, a.os, a.declared_criticality, a.derived_criticality,
            a.internet_facing, a.owner, a.env_tags_json, a.inventory_status,
            a.matched_rule_id, a.open_ports_json
        ORDER BY
            CASE WHEN a.inventory_status = 'unmatched_shadow' THEN 0 ELSE 1 END ASC,
            max_operational_score DESC NULLS LAST,
            finding_count DESC,
            a.asset_id ASC
        """,
        [rid, rid],
    )
    cols = [d[0] for d in cur.description]
    out: List[Dict[str, Any]] = []
    for raw in cur.fetchall():
        item = dict(zip(cols, raw))
        item["env_tags"] = _json_loads_safe(item.pop("env_tags_json", None), {})
        item["open_ports"] = _json_loads_safe(item.pop("open_ports_json", None), [])
        item["finding_count"] = int(item.get("finding_count") or 0)
        item["kev_count"] = int(item.get("kev_count") or 0)
        out.append(item)
    return out


def _strip_ansi_fallback(value: Any) -> str:
    """Strip ANSI/OSC escape sequences and control characters via renderer helper."""
    from vulnparse_pin.reporting.renderer import _strip_ansi_and_control

    return _strip_ansi_and_control(value, preserve_newlines=False)


def _parse_sanitized_ports_fallback(raw_ports: Any) -> List[Any]:
    parsed = _json_loads_safe(raw_ports, [])
    if not isinstance(parsed, list):
        return []
    out: List[Any] = []
    for item in parsed:
        if isinstance(item, int) and not isinstance(item, bool):
            out.append(item)
        elif item is not None:
            clean = _strip_ansi_fallback(item).strip()
            if clean:
                out.append(clean)
    return out


def _extract_sanitized_env_fallback(raw_env: Any) -> Optional[str]:
    parsed = _json_loads_safe(raw_env, None)
    items: List[str] = []
    if isinstance(parsed, list):
        for elem in parsed:
            c = _strip_ansi_fallback(elem).strip()
            if c and c not in items:
                items.append(c)
    elif isinstance(parsed, dict):
        val = parsed.get("environment") or parsed.get("env") or parsed.get("env_tags")
        if val is None and isinstance(parsed.get("tags"), dict):
            val = parsed["tags"].get("environment") or parsed["tags"].get("env")
        if isinstance(val, list):
            for elem in val:
                c = _strip_ansi_fallback(elem).strip()
                if c and c not in items:
                    items.append(c)
        elif isinstance(val, str):
            c = _strip_ansi_fallback(val).strip()
            if c:
                items.append(c)
    elif isinstance(raw_env, str):
        raw_s = raw_env.strip()
        if raw_s and raw_s not in ("{}", "[]", "null"):
            c = _strip_ansi_fallback(raw_s).strip()
            if c:
                items.append(c)
    return ", ".join(items) if items else None


def _render_simulator_html_fallback(db: Any, run_id: str) -> str:
    """In-memory static-simulator HTML builder using compact finding-index set-cover snapshot."""
    conn = getattr(db, "conn", db)
    rid = str(run_id)
    summary = dict(get_run_summary_counts(db, rid))
    run_row = conn.execute(
        "SELECT run_id, created_at_utc, vpp_version, profile, manifest_digest FROM runs WHERE run_id = ?",
        [rid],
    ).fetchone()
    run_meta = {
        "run_id": rid,
        "created_at_utc": run_row[1] if run_row else None,
        "vpp_version": (run_row[2] if run_row and run_row[2] else __version__),
        "profile": (run_row[3] if run_row and run_row[3] else "default"),
        "manifest_digest": run_row[4] if run_row else None,
    }

    asset_agg: Dict[str, Dict[str, Any]] = {}
    if _table_exists(conn, "assets"):
        a_cols = _table_columns(conn, "assets")
        sel_host = "hostname" if "hostname" in a_cols else "NULL"
        sel_ip = "ip_address" if "ip_address" in a_cols else "NULL"
        sel_uri = "target_uri" if "target_uri" in a_cols else "NULL"
        sel_img = "image_or_repo" if "image_or_repo" in a_cols else "NULL"
        sel_inv = "inventory_status" if "inventory_status" in a_cols else "'unknown'"
        sel_decl = "declared_criticality" if "declared_criticality" in a_cols else "NULL"
        sel_der = "derived_criticality" if "derived_criticality" in a_cols else "NULL"
        sel_rule = "matched_rule_id" if "matched_rule_id" in a_cols else "NULL"
        sel_facing = "internet_facing" if "internet_facing" in a_cols else "NULL"
        sel_ports = "open_ports_json" if "open_ports_json" in a_cols else "NULL"
        sel_owner = "owner" if "owner" in a_cols else "NULL"
        sel_env = "env_tags_json" if "env_tags_json" in a_cols else "NULL"
        a_rows = conn.execute(
            f"""
            SELECT
                asset_id, {sel_host}, {sel_ip}, {sel_uri}, {sel_img}, {sel_inv},
                {sel_decl}, {sel_der}, {sel_rule}, {sel_facing}, {sel_ports},
                {sel_owner}, {sel_env}
            FROM assets
            WHERE run_id = ?
            ORDER BY asset_id ASC
            """,
            [rid],
        ).fetchall()
        for (
            raw_aid, raw_host, raw_ip, raw_uri, raw_img, raw_inv,
            raw_decl, raw_der, raw_rule, raw_facing, raw_ports,
            raw_owner, raw_env,
        ) in a_rows:
            clean_aid = _strip_ansi_fallback(raw_aid or "")
            clean_host = _strip_ansi_fallback(raw_host) if raw_host else None
            clean_ip = _strip_ansi_fallback(raw_ip) if raw_ip else None
            clean_uri = _strip_ansi_fallback(raw_uri) if raw_uri else None
            clean_img = _strip_ansi_fallback(raw_img) if raw_img else None
            clean_label = clean_host or clean_ip or clean_uri or clean_img or clean_aid
            clean_inv = _strip_ansi_fallback(raw_inv or "") or "unknown"
            asset_agg[clean_aid] = {
                "asset_id": clean_aid,
                "label": clean_label,
                "hostname": clean_host,
                "ip_address": clean_ip,
                "inventory_status": clean_inv,
                "declared_criticality": _strip_ansi_fallback(raw_decl) if raw_decl else None,
                "derived_criticality": _strip_ansi_fallback(raw_der) if raw_der else None,
                "matched_rule_id": _strip_ansi_fallback(raw_rule) if raw_rule else None,
                "internet_facing": bool(raw_facing) if raw_facing is not None else None,
                "open_ports": _parse_sanitized_ports_fallback(raw_ports),
                "owner": _strip_ansi_fallback(raw_owner) if raw_owner else None,
                "environment": _extract_sanitized_env_fallback(raw_env),
                "finding_count": 0,
                "kev_count": 0,
                "p1_count": 0,
                "pre_kev_count": 0,
                "total_risk_raw": 0.0,
            }

    snap_cols = _table_columns(conn, "enrichment_snapshots")
    has_pre_kev = "pre_kev_flag" in snap_cols
    fc_pk_sql = "BOOL_OR(COALESCE(es.pre_kev_flag, FALSE))" if has_pre_kev else "FALSE"
    e_pk_sql = "(COALESCE(e.pre_kev_flag, FALSE) OR COALESCE(fc_agg.any_pre_kev, FALSE))" if has_pre_kev else "FALSE"

    finding_rows = conn.execute(
        f"""
        WITH fc_agg AS (
            SELECT
                fc.finding_id,
                BOOL_OR(COALESCE(es.in_kev, FALSE)) AS any_in_kev,
                {fc_pk_sql} AS any_pre_kev
            FROM finding_cves fc
            JOIN enrichment_snapshots es
              ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
            WHERE fc.run_id = ?
            GROUP BY fc.finding_id
        )
        SELECT
            f.finding_id,
            COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), f.primary_cve) AS primary_cve,
            f.title,
            f.scoring_track,
            COALESCE(a.hostname, a.ip_address, a.target_uri, a.image_or_repo, f.asset_id) AS asset_label,
            COALESCE(a.inventory_status, 'matched') AS inventory_status,
            COALESCE(s.operational_score, 0.0) AS op_score,
            (
                COALESCE(e.in_kev, FALSE)
                OR COALESCE(fc_agg.any_in_kev, FALSE)
                OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
            ) AS in_kev,
            {e_pk_sql} AS pre_kev_flag,
            COALESCE(td.priority_tier, '') AS priority_tier,
            COALESCE(td.sla_bucket, 'Unclassified') AS sla_bucket,
            COALESCE(td.decision_status, 'active') AS decision_status,
            td.decision_id,
            f.asset_id
        FROM findings f
        LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        LEFT JOIN enrichment_snapshots e
          ON e.run_id = f.run_id
         AND UPPER(e.cve_id) = COALESCE(
             UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')),
             UPPER(f.primary_cve)
         )
        LEFT JOIN fc_agg ON fc_agg.finding_id = f.finding_id
        LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
        WHERE f.run_id = ?
          AND LOWER(TRIM(COALESCE(td.decision_status, 'active'))) NOT IN (
              'deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted', 'vex_not_affected'
          )
        ORDER BY s.operational_score DESC NULLS LAST, f.finding_id ASC
        """,
        [rid, rid],
    ).fetchall()

    compact_findings: List[Dict[str, Any]] = []
    fid_to_idx: Dict[str, int] = {}
    for idx, row in enumerate(finding_rows):
        fid = _strip_ansi_fallback(row[0])
        fid_to_idx[str(row[0])] = idx
        clean_aid = _strip_ansi_fallback(row[13] or "")
        clean_label = _strip_ansi_fallback(row[4] or "")
        clean_inv = _strip_ansi_fallback(row[5] or "matched") or "matched"
        op_score = round(_safe_finite_nonneg(row[6]), 4)
        in_kev_flag = bool(row[7])
        pre_kev_val = bool(row[8])
        tier_str = _strip_ansi_fallback(row[9] or "")
        compact_findings.append(
            {
                "finding_id": fid,
                "primary_cve": _strip_ansi_fallback(row[1]).upper() if row[1] else None,
                "title": _strip_ansi_fallback(row[2] or ""),
                "scoring_track": _strip_ansi_fallback(row[3] or "cve_threat"),
                "asset_id": clean_aid,
                "hostname": clean_label,
                "inventory_status": clean_inv,
                "operational_score": op_score,
                "in_kev": in_kev_flag,
                "pre_kev_flag": pre_kev_val,
                "priority_tier": tier_str,
                "sla_bucket": _strip_ansi_fallback(row[10] or "Unclassified"),
                "decision_status": _strip_ansi_fallback(row[11] or "active"),
                "decision_id": _strip_ansi_fallback(row[12]) if row[12] else None,
            }
        )
        a_entry = asset_agg.get(clean_aid)
        if a_entry is None:
            a_entry = {
                "asset_id": clean_aid,
                "label": clean_label or clean_aid,
                "hostname": clean_label or None,
                "ip_address": None,
                "inventory_status": clean_inv,
                "declared_criticality": None,
                "derived_criticality": None,
                "matched_rule_id": None,
                "internet_facing": None,
                "open_ports": [],
                "owner": None,
                "environment": None,
                "finding_count": 0,
                "kev_count": 0,
                "p1_count": 0,
                "pre_kev_count": 0,
                "total_risk_raw": 0.0,
            }
            asset_agg[clean_aid] = a_entry
        a_entry["finding_count"] += 1
        if in_kev_flag:
            a_entry["kev_count"] += 1
        if tier_str.upper() in ("P1", "P1B"):
            a_entry["p1_count"] += 1
        if pre_kev_val:
            a_entry["pre_kev_count"] += 1
        a_entry["total_risk_raw"] += float(op_score)

    assets_list: List[Dict[str, Any]] = []
    for entry in asset_agg.values():
        assets_list.append(
            {
                "asset_id": entry["asset_id"],
                "label": entry["label"],
                "hostname": entry["hostname"],
                "ip_address": entry["ip_address"],
                "inventory_status": entry["inventory_status"],
                "declared_criticality": entry["declared_criticality"],
                "derived_criticality": entry["derived_criticality"],
                "matched_rule_id": entry["matched_rule_id"],
                "internet_facing": entry["internet_facing"],
                "open_ports": entry["open_ports"],
                "owner": entry["owner"],
                "environment": entry["environment"],
                "finding_count": int(entry["finding_count"]),
                "kev_count": int(entry["kev_count"]),
                "p1_count": int(entry["p1_count"]),
                "pre_kev_count": int(entry["pre_kev_count"]),
                "total_risk": round(float(entry["total_risk_raw"]), 4),
            }
        )
    assets_list.sort(key=lambda item: (-item["total_risk"], -item["finding_count"], item["asset_id"]))

    non_active_rows, total_deferred_raw = query_findings_page(
        db, rid, decision_status="non_active", limit=10_000, offset=0
    )
    total_deferred_findings = max(0, int(total_deferred_raw or 0))
    deferred_findings = [
        {
            "finding_id": _strip_ansi_fallback(item.get("finding_id") or ""),
            "primary_cve": _strip_ansi_fallback(item.get("primary_cve")).upper() if item.get("primary_cve") else None,
            "title": _strip_ansi_fallback(item.get("title") or ""),
            "hostname": _strip_ansi_fallback(
                item.get("hostname")
                or item.get("ip_address")
                or item.get("target_uri")
                or item.get("image_or_repo")
                or item.get("asset_id")
                or ""
            ),
            "priority_tier": _strip_ansi_fallback(item.get("priority_tier") or ""),
            "sla_bucket": _strip_ansi_fallback(item.get("sla_bucket") or "Unclassified"),
            "operational_score": round(_safe_finite_nonneg(item.get("operational_score")), 4),
            "in_kev": bool(item.get("in_kev")),
            "decision_status": _strip_ansi_fallback(item.get("decision_status") or "active"),
            "decision_id": _strip_ansi_fallback(item.get("decision_id")) if item.get("decision_id") else None,
            "rationale_summary": _strip_ansi_fallback(item.get("rationale_summary") or ""),
        }
        for item in non_active_rows
    ]
    deferred_truncated = total_deferred_findings > len(deferred_findings)

    actions = query_remediation_actions(db, rid, limit=10_000)
    total_remediation_actions = len(actions)
    if _table_exists(conn, "remediation_actions"):
        cnt_row = conn.execute(
            "SELECT COUNT(*) FROM remediation_actions WHERE run_id = ?",
            [rid],
        ).fetchone()
        if cnt_row and cnt_row[0] is not None:
            total_remediation_actions = max(0, int(cnt_row[0]))
    action_idx_map: Dict[str, List[int]] = {}
    if _table_exists(conn, "remediation_action_findings"):
        link_rows = conn.execute(
            """
            SELECT action_id, finding_id
            FROM remediation_action_findings
            WHERE run_id = ?
            ORDER BY action_id ASC, finding_id ASC
            """,
            [rid],
        ).fetchall()
        for aid, fid in link_rows:
            fidx = fid_to_idx.get(str(fid))
            if fidx is not None:
                action_idx_map.setdefault(str(aid), []).append(fidx)

    enriched_actions: List[Dict[str, Any]] = []
    for act in actions:
        item = dict(act)
        item["finding_indices"] = sorted(set(action_idx_map.get(str(act["action_id"]), [])))
        enriched_actions.append(item)

    all_shadow_assets = [a for a in assets_list if a["inventory_status"] == "unmatched_shadow"]
    shadow_assets_total = len(all_shadow_assets)
    shadow_assets = all_shadow_assets[:50]
    shadow_assets_truncated = shadow_assets_total > len(shadow_assets)

    summary["remediation_action_count"] = len(enriched_actions)
    summary["total_remediation_actions"] = total_remediation_actions
    summary["actions_truncated"] = total_remediation_actions > len(enriched_actions)
    summary["total_deferred_findings"] = total_deferred_findings
    summary["deferred_truncated"] = deferred_truncated
    summary["total_assets"] = len(assets_list)
    summary["shadow_assets"] = shadow_assets_total
    summary["shadow_assets_total"] = shadow_assets_total
    summary["shadow_assets_truncated"] = shadow_assets_truncated

    snapshot = {
        "schema_version": "vpp.simulator.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "run_id": _strip_ansi_fallback(rid),
        "profile": _strip_ansi_fallback(run_meta["profile"]),
        "run_meta": run_meta,
        "summary": summary,
        "findings": compact_findings,
        "deferred_findings": deferred_findings,
        "actions": enriched_actions,
        "assets": assets_list,
        "shadow_assets": shadow_assets,
    }
    raw_json = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    snap_json = (
        raw_json.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return render_workbench_html(
        mode="static-simulator",
        embedded_snapshot_json=snap_json,
        initial_run_id=rid,
    )


class VppGuiApp(GuiTriageHandlersMixin, GuiJiraHandlersMixin, GuiWorkflowHandlersMixin):
    """Backend dispatcher for the local VulnParse-Pin GUI workbench."""

    def __init__(self, config: GuiServerConfig) -> None:
        self.config = config
        self._init_jira_cache()
        if config.template_dir is not None:
            raw_tpl = Path(config.template_dir).expanduser()
            if config.forbid_symlinks_read:
                _check_no_symlinks_or_loops(raw_tpl, label="Template Directory")
            st_tpl = _safe_lstat_optional(raw_tpl, label="Template Directory")
            if st_tpl is None:
                raise FilePathError(f"Template directory does not exist: {raw_tpl.name}")
            if stat.S_ISLNK(st_tpl.st_mode):
                if config.forbid_symlinks_read:
                    raise FilePathError(f"Refusing symlink Template Directory: {raw_tpl.name}")
                try:
                    st_tpl = os.stat(raw_tpl)
                except OSError as exc:
                    raise FilePathError(
                        f"Template directory symlink target cannot be accessed: {raw_tpl.name}"
                    ) from exc
            if not stat.S_ISDIR(st_tpl.st_mode):
                raise FilePathError(f"Template directory is not a directory: {raw_tpl.name}")
            if config.forbid_symlinks_read and _dir_fd_supported(os.open):
                dir_fd = open_dir_pinned_nofollow(
                    raw_tpl, label="Template Directory", error_cls=FilePathError
                )
                os.close(dir_fd)
            resolved_tpl = raw_tpl.resolve(strict=True)
            if resolved_tpl == resolved_tpl.parent:
                raise FilePathError("Refusing filesystem root as Template Directory.")

        mcp_cfg = McpServerConfig(
            db_path=Path(config.db_path),
            allow_write=bool(config.allow_write),
            assets_path=Path(config.assets_path) if config.assets_path is not None else None,
            decisions_path=Path(config.decisions_path) if config.decisions_path is not None else None,
            workspace_root=Path(config.workspace_root) if config.workspace_root is not None else None,
            pfh=config.pfh,
            portable=bool(config.portable),
            forbid_symlinks_read=bool(config.forbid_symlinks_read),
            forbid_symlinks_write=bool(config.forbid_symlinks_write),
            enforce_root_read=config.enforce_root_read,
            enforce_root_write=bool(config.enforce_root_write),
            workspace_config=config.workspace_config,
            workspace_config_path=(
                Path(config.workspace_config_path) if config.workspace_config_path is not None else None
            ),
        )
        self.dispatcher = McpToolDispatcher(mcp_cfg)
        self.pfh = self.dispatcher.pfh
        self._exec_lock = self.dispatcher._exec_lock

    def dispatch(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute an allowlisted GUI or read-only MCP RPC method."""
        if not isinstance(method, str) or not method.strip():
            raise ValueError("'method' must be a non-empty string.")
        if params is not None and not isinstance(params, dict):
            raise ValueError("'params' must be a JSON object.")
        name = method.strip()
        args: Dict[str, Any] = dict(params or {})

        if name in _READONLY_MCP_METHODS:
            if self.config.run_id:
                if name in _RUN_DEFAULTED_MCP_METHODS:
                    raw_r = args.get("run_id")
                    if raw_r is None or (isinstance(raw_r, str) and not raw_r.strip()):
                        args["run_id"] = self.config.run_id
                elif name == "vpp_diff_and_drift":
                    raw_tr = args.get("target_run_id")
                    if raw_tr is None or (isinstance(raw_tr, str) and not raw_tr.strip()):
                        args["target_run_id"] = self.config.run_id
            tool_res = self.dispatcher.call_tool(name, args)
            if tool_res.get("isError") is True:
                sc = tool_res.get("structuredContent") or {}
                err_text = sc.get("error") or "Tool returned an error."
                if sc.get("error_type") == "FilePermissionError":
                    raise FilePermissionError(str(err_text))
                raise ValueError(str(err_text))
            sc = tool_res.get("structuredContent")
            return dict(sc) if isinstance(sc, dict) else {}

        if name == "gui_list_runs":
            return self._handle_list_runs(args)
        if name == "gui_assets_overview":
            return self._handle_assets_overview(args)
        if name == "gui_deferrals_overview":
            return self._handle_deferrals_overview(args)
        if name == "gui_render_export":
            return self._handle_render_export(args)
        if name == "gui_preview_handoff":
            return self._handle_preview_handoff(args)
        if name == "gui_list_handoffs":
            return self._handle_list_handoffs(args)
        if name == "gui_render_asset_fragment":
            return self._handle_render_asset_fragment(args)
        if name == "gui_render_decision_fragment":
            return self._handle_render_decision_fragment(args)
        if name == "gui_preview_triage_plan":
            return self._handle_preview_triage_plan(args)
        if name == "gui_inspect_triage_artifact":
            return self._handle_inspect_triage_artifact(args)
        if name == "gui_verify_triage_bundle":
            return self._handle_verify_triage_bundle(args)
        if name == "gui_create_triage_plan":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_create_triage_plan' requires --allow-write.")
            return self._handle_create_triage_plan(args)
        if name == "gui_pack_triage_evidence":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_pack_triage_evidence' requires --allow-write.")
            return self._handle_pack_triage_evidence(args)
        if name == "gui_create_handoff":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_create_handoff' requires --allow-write.")
            return self._handle_create_handoff(args)
        if name == "gui_propose_deferral":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_propose_deferral' requires --allow-write.")
            return self._handle_propose_deferral(args)
        if name == "gui_promote_shadow_asset":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_promote_shadow_asset' requires --allow-write.")
            return self._handle_promote_shadow_asset(args)
        if name == "gui_jira_status":
            return self._handle_jira_status(args)
        if name == "gui_jira_preview":
            return self._handle_jira_preview(args)
        if name == "gui_jira_config":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_jira_config' requires --allow-write.")
            return self._handle_jira_config(args)
        if name == "gui_jira_owners_import":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_jira_owners_import' requires --allow-write.")
            return self._handle_jira_owners_import(args)
        if name == "gui_jira_push":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_jira_push' requires --allow-write.")
            return self._handle_jira_push(args)
        if name == "gui_jira_zombies":
            return self._handle_jira_zombies(args)
        if name == "gui_jira_reopen":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_jira_reopen' requires --allow-write.")
            return self._handle_jira_reopen(args)
        if name == "gui_workflow_dismiss":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_workflow_dismiss' requires --allow-write.")
            return self._handle_workflow_dismiss(args)
        if name == "gui_workflow_decisions_export":
            return self._handle_workflow_decisions_export(args)
        if name == "gui_workflow_unassigned_assets":
            return self._handle_workflow_unassigned_assets(args)
        if name == "gui_workflow_bulk_assign_owners":
            if not self.config.allow_write:
                raise PermissionError(
                    "Write operation 'gui_workflow_bulk_assign_owners' requires --allow-write."
                )
            return self._handle_workflow_bulk_assign_owners(args)

        raise ValueError(f"Unknown GUI RPC method: '{name}'.")

    # ------------------------------------------------------------------
    # GUI-specific read-only handlers
    # ------------------------------------------------------------------

    def _is_within_pfh_roots(self, candidate: Path) -> bool:
        if not self.pfh.enforce_roots_on_read or not self.pfh.allowed_roots:
            return True
        try:
            resolved = candidate.expanduser().resolve()
        except OSError:
            return False
        for root in self.pfh.allowed_roots:
            try:
                resolved.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    def _default_config_dir(self) -> Path:
        if self.config.workspace_root is not None:
            return Path(self.config.workspace_root).expanduser()
        return Path(self.config.db_path).expanduser().parent

    def _resolve_existing_assets_path(self) -> Optional[Path]:
        """Resolve configured assets.yaml/assets.d/ or default workspace_root / sibling assets target if present."""
        if self.config.assets_path is not None:
            candidate = Path(self.config.assets_path).expanduser()
            return candidate if _safe_lstat_optional(candidate, label="Assets Config") is not None else None
        base = self._default_config_dir()
        fallback = base / "assets.yaml"
        if _safe_lstat_optional(fallback, label="Assets Config") is not None:
            if self.config.workspace_root is not None or self._is_within_pfh_roots(fallback):
                return fallback
        fallback_dir = base / "assets.d"
        st_fb = _safe_lstat_optional(fallback_dir, label="Assets Config directory")
        if st_fb is not None and stat.S_ISDIR(st_fb.st_mode):
            if self.config.workspace_root is not None or self._is_within_pfh_roots(fallback_dir):
                return fallback_dir
        return None

    def _resolve_existing_decisions_path(self) -> Optional[Path]:
        """Resolve configured decisions.yaml/decisions.d/ or default workspace_root / sibling decisions target if present."""
        if self.config.decisions_path is not None:
            candidate = Path(self.config.decisions_path).expanduser()
            return candidate if _safe_lstat_optional(candidate, label="Decisions Config") is not None else None
        base = self._default_config_dir()
        fallback = base / "decisions.yaml"
        if _safe_lstat_optional(fallback, label="Decisions Config") is not None:
            if self.config.workspace_root is not None or self._is_within_pfh_roots(fallback):
                return fallback
        fallback_dir = base / "decisions.d"
        st_fb = _safe_lstat_optional(fallback_dir, label="Decisions Config directory")
        if st_fb is not None and stat.S_ISDIR(st_fb.st_mode):
            if self.config.workspace_root is not None or self._is_within_pfh_roots(fallback_dir):
                return fallback_dir
        return None

    def _load_effective_decisions_registry(self) -> Optional[DecisionsRegistry]:
        """Load decisions.yaml (or decisions.d/) merged with inline assets.yaml (or assets.d/) waivers via PFH."""
        file_reg: Optional[DecisionsRegistry] = None
        raw_dec = self._resolve_existing_decisions_path()
        if raw_dec is not None:
            dec_pfh = self.dispatcher._pfh_for_decisions(raw_dec)
            discover_yaml_overlay_files(raw_dec, label="Decisions Config", pfh=dec_pfh)
            file_reg = DecisionsRegistry.from_file(raw_dec, pfh=dec_pfh)

        inline_reg: Optional[DecisionsRegistry] = None
        raw_assets = self._resolve_existing_assets_path()
        if raw_assets is not None:
            assets_pfh = self.dispatcher._pfh_for_assets(raw_assets)
            discover_yaml_overlay_files(raw_assets, label="Assets Config", pfh=assets_pfh)
            matcher = AssetContextMatcher.from_file(raw_assets, pfh=assets_pfh)
            if matcher.inline_decisions:
                inline_reg = matcher.inline_decisions_registry()

        return merge_decisions_registries(file_reg, inline_reg)

    def _handle_list_runs(self, args: Dict[str, Any]) -> Dict[str, Any]:
        if args:
            raise ValueError(f"Unexpected parameter(s) for gui_list_runs: {', '.join(sorted(args))}.")
        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                runs = list_runs(db)
                vex_stmt_by_run: Dict[str, int] = {}
                vex_na_by_run: Dict[str, int] = {}
                vex_ov_by_run: Dict[str, int] = {}
                if runs:
                    if _table_exists(db.conn, "vex_statements"):
                        for rid_v, cnt_v in db.execute(
                            "SELECT run_id, COUNT(*) FROM vex_statements GROUP BY run_id"
                        ).fetchall():
                            vex_stmt_by_run[str(rid_v)] = int(cnt_v or 0)
                    if _table_exists(db.conn, "triage_decisions"):
                        td_cols = _table_columns(db.conn, "triage_decisions")
                        has_vex_status = "vex_status" in td_cols
                        ov_expr = (
                            "SUM(CASE WHEN LOWER(TRIM(COALESCE(vex_status, ''))) = 'conflict_override' THEN 1 ELSE 0 END)"
                            if has_vex_status
                            else "0"
                        )
                        for rid_v, na_v, ov_v in db.execute(
                            f"""
                            SELECT
                                run_id,
                                SUM(CASE WHEN LOWER(TRIM(COALESCE(decision_status, 'active'))) = 'vex_not_affected' THEN 1 ELSE 0 END),
                                {ov_expr}
                            FROM triage_decisions
                            GROUP BY run_id
                            """
                        ).fetchall():
                            vex_na_by_run[str(rid_v)] = int(na_v or 0)
                            vex_ov_by_run[str(rid_v)] = int(ov_v or 0)
                enriched_runs: List[Dict[str, Any]] = []
                for r in runs:
                    r_out = dict(r)
                    rid_k = str(r_out.get("run_id") or "")
                    r_out.setdefault("vex_sha256", None)
                    r_out["vex_statement_count"] = vex_stmt_by_run.get(rid_k, 0)
                    r_out["vex_not_affected_count"] = vex_na_by_run.get(rid_k, 0)
                    r_out["vex_conflict_override_count"] = vex_ov_by_run.get(rid_k, 0)
                    enriched_runs.append(r_out)
                runs = enriched_runs
            resolved_assets = self._resolve_existing_assets_path()
            resolved_decisions = self._resolve_existing_decisions_path()
        default_run_id: Optional[str] = None
        if self.config.run_id and any(r.get("run_id") == self.config.run_id for r in runs):
            default_run_id = self.config.run_id
        elif runs:
            selected = next((r for r in runs if int(r.get("finding_count") or 0) > 0), runs[0])
            default_run_id = str(selected["run_id"])
        return {
            "runs": runs,
            "default_run_id": default_run_id,
            "allow_write": bool(self.config.allow_write),
            "has_assets_path": bool(self.config.assets_path is not None or resolved_assets is not None),
            "has_decisions_path": bool(self.config.decisions_path is not None or resolved_decisions is not None),
        }

    def _handle_assets_overview(self, args: Dict[str, Any]) -> Dict[str, Any]:
        extra = set(args.keys()) - {"run_id"}
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_assets_overview: {', '.join(sorted(extra))}.")
        req_run = _resolve_effective_run_id(args, self.config.run_id)
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")

        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                run_id, _, _ = _resolve_run_id(db, req_run)
                checked_assets: Optional[Path] = None
                assets_sha256: Optional[str] = None
                matcher: Optional[AssetContextMatcher] = None
                raw_assets_candidate = self._resolve_existing_assets_path()
                if raw_assets_candidate is not None:
                    assets_pfh = self.dispatcher._pfh_for_assets(raw_assets_candidate)
                    matcher, assets_sha256 = AssetContextMatcher.from_file_with_sha256(
                        raw_assets_candidate, pfh=assets_pfh, prefixed=True
                    )
                    checked_assets = assets_pfh.normalize(raw_assets_candidate)

                audit_fn = None
                try:
                    from vulnparse_pin.core.inventory_compiler import audit_assets_against_db as audit_fn
                except ImportError:
                    audit_fn = None

                if callable(audit_fn):
                    audit_dict = _coerce_result_dict(audit_fn(db, run_id, asset_matcher=matcher))
                    stale_rules = list(audit_dict.get("stale_rules") or [])
                    return {
                        **audit_dict,
                        "run_id": run_id,
                        "assets_path": str(checked_assets) if checked_assets is not None else None,
                        "assets_sha256": assets_sha256,
                        "stale_rule_count": len(stale_rules),
                        "stale_rules_count": len(stale_rules),
                    }

                all_assets = _query_all_run_assets(db, run_id)
                shadow_rows = [a for a in all_assets if a.get("inventory_status") == "unmatched_shadow"]
                matched_rows = [a for a in all_assets if a.get("inventory_status") == "matched"]
                stale_rules_fb: List[Dict[str, Any]] = []
                if matcher is not None:
                    matched_rule_ids = {
                        str(a["matched_rule_id"])
                        for a in all_assets
                        if a.get("matched_rule_id")
                    }
                    for rule in matcher.rules:
                        if rule.rule_id not in matched_rule_ids:
                            stale_rules_fb.append(
                                {
                                    "id": rule.rule_id,
                                    "rule_id": rule.rule_id,
                                    "owner": rule.owner,
                                    "criticality": rule.criticality,
                                    "internet_facing": rule.internet_facing,
                                }
                            )

        total_assets = len(all_assets)
        matched_count = len(matched_rows)
        shadow_count = len(shadow_rows)
        coverage_pct = round((matched_count / total_assets) * 100.0, 2) if total_assets > 0 else 100.0
        return {
            "run_id": run_id,
            "assets_path": str(checked_assets) if checked_assets is not None else None,
            "assets_sha256": assets_sha256,
            "total_assets": total_assets,
            "matched_assets": matched_count,
            "shadow_assets_count": shadow_count,
            "coverage_pct": coverage_pct,
            "assets": all_assets,
            "shadow_assets": shadow_rows,
            "stale_rules": stale_rules_fb,
            "stale_rule_count": len(stale_rules_fb),
            "stale_rules_count": len(stale_rules_fb),
        }

    def _handle_deferrals_overview(self, args: Dict[str, Any]) -> Dict[str, Any]:
        extra = set(args.keys()) - {"run_id"}
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_deferrals_overview: {', '.join(sorted(extra))}.")
        req_run = _resolve_effective_run_id(args, self.config.run_id)
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")

        with self._exec_lock:
            checked_decisions: Optional[Path] = None
            decisions_sha256: Optional[str] = None
            raw_decisions = self._resolve_existing_decisions_path()
            file_entries: List[Tuple[str, Any]] = []
            if raw_decisions is not None:
                dec_pfh = self.dispatcher._pfh_for_decisions(raw_decisions)
                dec_reg, decisions_sha256 = DecisionsRegistry.from_file_with_sha256(
                    raw_decisions, pfh=dec_pfh, prefixed=True
                )
                checked_decisions = dec_pfh.normalize(raw_decisions)
                st_dec_list = _safe_lstat_optional(checked_decisions, label="Decisions Config")
                dec_is_dir = bool(st_dec_list is not None and stat.S_ISDIR(st_dec_list.st_mode))
                dec_source_label = f"{checked_decisions.name}/" if dec_is_dir else checked_decisions.name
                for ent in dec_reg.entries:
                    file_entries.append((dec_source_label, ent))

            raw_assets = self._resolve_existing_assets_path()
            if raw_assets is not None:
                assets_pfh = self.dispatcher._pfh_for_assets(raw_assets)
                assets_is_dir, _ = discover_yaml_overlay_files(
                    raw_assets, label="Assets Config", pfh=assets_pfh
                )
                inline_reg = AssetContextMatcher.from_file(raw_assets, pfh=assets_pfh).inline_decisions_registry()
                if inline_reg is not None:
                    inline_source_label = (
                        f"{Path(raw_assets).name}/ (inline)" if assets_is_dir else "assets.yaml (inline)"
                    )
                    for ent in inline_reg.entries:
                        file_entries.append((inline_source_label, ent))

            rule_meta_by_id: Dict[str, Dict[str, Any]] = {}
            rules_out: List[Dict[str, Any]] = []
            for source_label, ent in file_entries:
                r_obj = {
                    "id": ent.id,
                    "source": source_label,
                    "status": ent.status,
                    "cve_or_rule_id": ent.cve_or_rule_id,
                    "asset_pattern": ent.asset_pattern,
                    "asset_id": ent.asset_id,
                    "owner": ent.owner,
                    "created_at": ent.created_at,
                    "expires_at": ent.expires_at,
                    "rationale": ent.rationale,
                    "assumptions": dict(ent.assumptions or {}),
                    "matched_findings_count": 0,
                    "effective_statuses": {},
                }
                if ent.id not in rule_meta_by_id:
                    rule_meta_by_id[ent.id] = r_obj
                rules_out.append(r_obj)

            resolved_run_id: Optional[str] = None
            resolved_vex_sha256: Optional[str] = None
            vex_statements: List[Dict[str, Any]] = []
            vex_conflict_override_count = 0
            tagged_findings: List[Dict[str, Any]] = []
            matched_counts_by_id: Dict[str, Dict[str, int]] = {}
            status_counts: Dict[str, int] = {}
            total_non_active_sql = 0
            with self.dispatcher._open_db_ro() as db:
                runs = list_runs(db)
                if runs:
                    resolved_run_id, resolved_run_meta, _ = _resolve_run_id(db, req_run)
                    resolved_vex_sha256 = resolved_run_meta.get("vex_sha256")
                    vex_statements = list_vex_statements(db, resolved_run_id)
                    for gd in list_gui_decisions(db, mode="snooze"):
                        gd_id = str(gd["decision_id"])
                        if gd_id not in rule_meta_by_id:
                            g_obj = {
                                "id": gd_id,
                                "source": "gui_decisions (DuckDB)",
                                "status": gd.get("status"),
                                "cve_or_rule_id": gd.get("cve_or_rule_id"),
                                "asset_pattern": gd.get("asset_pattern"),
                                "asset_id": gd.get("asset_id"),
                                "owner": gd.get("owner"),
                                "created_at": gd.get("created_at_utc"),
                                "expires_at": gd.get("expires_at_utc"),
                                "rationale": gd.get("rationale"),
                                "assumptions": dict(gd.get("assumptions") or {}),
                                "matched_findings_count": 0,
                                "effective_statuses": {},
                            }
                            rule_meta_by_id[gd_id] = g_obj
                            rules_out.append(g_obj)
                    raw_rows, total_non_active_raw = query_findings_page(
                        db,
                        resolved_run_id,
                        decision_status="non_active",
                        limit=10_000,
                        offset=0,
                    )
                    total_non_active_sql = max(0, int(total_non_active_raw or 0))
                    raw_fids = {str(r.get("finding_id") or "") for r in raw_rows}
                    assumed_by_fid: Dict[str, Dict[str, Any]] = {}
                    if _table_exists(db.conn, "triage_decisions"):
                        td_cols = _table_columns(db.conn, "triage_decisions")
                        if "vex_status" in td_cols:
                            ov_row = db.execute(
                                """
                                SELECT COUNT(*)
                                FROM triage_decisions
                                WHERE run_id = ? AND LOWER(TRIM(COALESCE(vex_status, ''))) = 'conflict_override'
                                """,
                                [resolved_run_id],
                            ).fetchone()
                            vex_conflict_override_count = int(ov_row[0] or 0) if ov_row else 0
                        stat_rows = db.execute(
                            """
                            SELECT
                                LOWER(TRIM(COALESCE(td.decision_status, 'active'))) AS dstat,
                                COUNT(*) AS cnt
                            FROM findings f
                            LEFT JOIN triage_decisions td
                              ON td.run_id = f.run_id AND td.finding_id = f.finding_id
                            WHERE f.run_id = ?
                              AND LOWER(TRIM(COALESCE(td.decision_status, 'active'))) != 'active'
                            GROUP BY 1
                            """,
                            [resolved_run_id],
                        ).fetchall()
                        for dstat, cnt in stat_rows:
                            status_counts[str(dstat or "")] = int(cnt or 0)

                        td_rows = db.execute(
                            """
                            SELECT finding_id, assumed_state_json
                            FROM triage_decisions
                            WHERE run_id = ? AND LOWER(TRIM(COALESCE(decision_status, 'active'))) != 'active'
                            """,
                            [resolved_run_id],
                        ).fetchall()
                        for td_fid, td_assumed in td_rows:
                            td_fid_s = str(td_fid)
                            if td_assumed and td_fid_s in raw_fids:
                                try:
                                    parsed = json.loads(str(td_assumed))
                                    if isinstance(parsed, dict):
                                        assumed_by_fid[td_fid_s] = parsed
                                except Exception:
                                    pass
                        cnt_rows = db.execute(
                            """
                            SELECT decision_id, LOWER(TRIM(COALESCE(decision_status, 'active'))), COUNT(*)
                            FROM triage_decisions
                            WHERE run_id = ? AND decision_id IS NOT NULL AND TRIM(decision_id) != ''
                            GROUP BY 1, 2
                            """,
                            [resolved_run_id],
                        ).fetchall()
                        for did, dstat, cnt in cnt_rows:
                            did_s = str(did)
                            dstat_s = str(dstat or "active")
                            matched_counts_by_id.setdefault(did_s, {})[dstat_s] = int(cnt or 0)

                    for row in raw_rows:
                        fid = str(row.get("finding_id") or "")
                        did = str(row.get("decision_id") or "") or None
                        assumed_obj = assumed_by_fid.get(fid, {})
                        rule_meta = rule_meta_by_id.get(did) if did else None
                        violated = assumed_obj.get("violated_predicates")
                        if not isinstance(violated, list):
                            violated = []
                        reasons = assumed_obj.get("reasons")
                        if not isinstance(reasons, list):
                            reasons = []
                        tagged_findings.append(
                            {
                                "finding_id": fid,
                                "primary_cve": row.get("primary_cve"),
                                "title": str(row.get("title") or ""),
                                "asset_id": str(row.get("asset_id") or ""),
                                "hostname": str(
                                    row.get("hostname")
                                    or row.get("ip_address")
                                    or row.get("target_uri")
                                    or row.get("image_or_repo")
                                    or row.get("asset_id")
                                    or ""
                                ),
                                "ip_address": row.get("ip_address"),
                                "priority_tier": str(row.get("priority_tier") or ""),
                                "sla_bucket": str(row.get("sla_bucket") or "Unclassified"),
                                "operational_score": round(_safe_finite_nonneg(row.get("operational_score")), 4),
                                "in_kev": bool(row.get("in_kev")),
                                "pre_kev_flag": bool(row.get("pre_kev_flag")),
                                "decision_status": str(row.get("decision_status") or "active").lower(),
                                "decision_id": did,
                                "vex_status": row.get("vex_status"),
                                "vex_statement_id": row.get("vex_statement_id"),
                                "vex_rationale": row.get("vex_rationale"),
                                "rationale_summary": str(row.get("rationale_summary") or ""),
                                "owner": (rule_meta.get("owner") if rule_meta else None) or assumed_obj.get("owner"),
                                "expires_at": (rule_meta.get("expires_at") if rule_meta else None) or assumed_obj.get("expires_at"),
                                "rationale": (rule_meta.get("rationale") if rule_meta else None) or assumed_obj.get("rationale"),
                                "source": rule_meta.get("source") if rule_meta else None,
                                "assumptions": (rule_meta.get("assumptions") if rule_meta else {}) or {},
                                "violated_predicates": [str(v) for v in violated],
                                "violation_reasons": [str(r) for r in reasons],
                            }
                        )
                elif req_run is not None and str(req_run).strip():
                    raise ValueError(f"Run '{req_run}' does not exist in workspace.")

        for r_obj in rules_out:
            eff_map = dict(matched_counts_by_id.get(r_obj["id"], {}))
            r_obj["effective_statuses"] = eff_map
            r_obj["matched_findings_count"] = sum(eff_map.values())

        deferred_valid_count = status_counts.get("deferred_valid", 0) + status_counts.get("deferred", 0)
        accepted_valid_count = status_counts.get("accepted_valid", 0) + status_counts.get("accepted", 0)
        mitigated_count = status_counts.get("mitigated", 0)
        vex_not_affected_count = status_counts.get("vex_not_affected", 0)
        invalidated_count = (
            status_counts.get("deferred_invalidated", 0)
            + status_counts.get("accepted_invalidated", 0)
            + status_counts.get("mitigated_invalidated", 0)
        )
        waived_total = deferred_valid_count + accepted_valid_count + mitigated_count
        total_tagged_findings = max(total_non_active_sql, sum(status_counts.values()))
        findings_truncated = total_tagged_findings > len(tagged_findings)
        unmatched_rule_count = sum(1 for r in rules_out if int(r["matched_findings_count"]) == 0)

        return {
            "run_id": resolved_run_id,
            "decisions_path": str(checked_decisions) if checked_decisions is not None else None,
            "decisions_sha256": decisions_sha256,
            "vex_sha256": resolved_vex_sha256,
            "findings_truncated": findings_truncated,
            "summary": {
                "deferred_valid_count": deferred_valid_count,
                "accepted_valid_count": accepted_valid_count,
                "mitigated_count": mitigated_count,
                "waived_total": waived_total,
                "invalidated_count": invalidated_count,
                "vex_statement_count": len(vex_statements),
                "vex_not_affected_count": vex_not_affected_count,
                "vex_conflict_override_count": vex_conflict_override_count,
                "total_tagged_findings": total_tagged_findings,
                "returned_tagged_findings": len(tagged_findings),
                "findings_truncated": findings_truncated,
                "registry_rule_count": len(rules_out),
                "unmatched_rule_count": unmatched_rule_count,
            },
            "findings": tagged_findings,
            "rules": rules_out,
            "vex_statements": vex_statements,
        }

    def _handle_render_export(self, args: Dict[str, Any]) -> Dict[str, Any]:
        allowed_keys = {"format", "run_id", "finding_id", "action_ids", "goal", "top_n", "target_risk_pct"}
        extra = set(args.keys()) - allowed_keys
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_render_export: {', '.join(sorted(extra))}.")
        raw_fmt = args.get("format")
        if not isinstance(raw_fmt, str) or not raw_fmt.strip():
            raise ValueError("'format' is required and must be a non-empty string.")
        fmt = raw_fmt.strip().lower()
        if fmt not in _GUI_EXPORT_FORMATS:
            raise ValueError(
                f"Unsupported export format '{raw_fmt}'. Allowed: {', '.join(sorted(_GUI_EXPORT_FORMATS))}."
            )
        req_run = _resolve_effective_run_id(args, self.config.run_id)
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")
        finding_id = args.get("finding_id")
        if finding_id is not None:
            if not isinstance(finding_id, str) or not finding_id.strip():
                raise ValueError("'finding_id' must be a non-empty string.")
            finding_id = finding_id.strip()
            if fmt not in ("dossier-html", "dossier-md"):
                raise ValueError("'finding_id' only applies to dossier-html and dossier-md formats.")

        handoff_selector_keys = {"action_ids", "goal", "top_n", "target_risk_pct"}
        used_handoff_keys = [k for k in handoff_selector_keys if args.get(k) is not None]
        if used_handoff_keys and fmt not in ("handoff-json", "handoff-pr-brief"):
            raise ValueError(
                f"Parameter(s) {', '.join(sorted(used_handoff_keys))} only apply to handoff-json and handoff-pr-brief formats."
            )

        h_action_ids: Optional[List[str]] = None
        h_goal: Optional[str] = None
        h_top_n: Optional[int] = None
        h_target_pct: Optional[float] = None
        if fmt in ("handoff-json", "handoff-pr-brief"):
            req_run, h_action_ids, h_goal, h_top_n, h_target_pct = _validate_handoff_selector_args(
                args, default_run_id=self.config.run_id
            )

        from vulnparse_pin.reporting import renderer as _renderer

        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                run_id, _, runs = _resolve_run_id(db, req_run)
                diff_report = None
                if fmt in ("dossier-html", "dossier-md", "roadmap-html", "roadmap-md", "audit-packet") and len(runs) >= 2:
                    eff_reg = self._load_effective_decisions_registry()
                    try:
                        diff_report = DiffEngine(db, decisions_registry=eff_reg).compare(
                            target_run_id=run_id,
                            persist=False,
                            db_path_hint=self.dispatcher._mcp_diff_db_hint(),
                        )
                    except NoBaselineRunError:
                        diff_report = None

                if fmt == "audit-packet":
                    from vulnparse_pin.reporting.audit_packet import render_audit_packet_html

                    content = render_audit_packet_html(
                        db,
                        run_id,
                        diff_report=diff_report,
                        allow_private_jira=self._allow_private_jira(),
                    )
                elif fmt == "dossier-html":
                    content = _renderer.render_dossier_html(
                        db, run_id, finding_id=finding_id, diff_report=diff_report, template_dir=self.config.template_dir
                    )
                elif fmt == "dossier-md":
                    content = _renderer.render_dossier_markdown(
                        db, run_id, finding_id=finding_id, diff_report=diff_report, template_dir=self.config.template_dir
                    )
                elif fmt == "roadmap-html":
                    content = _renderer.render_executive_roadmap_html(
                        db, run_id, diff_report=diff_report, template_dir=self.config.template_dir
                    )
                elif fmt == "roadmap-md":
                    content = _renderer.render_executive_roadmap_markdown(
                        db, run_id, diff_report=diff_report, template_dir=self.config.template_dir
                    )
                elif fmt == "remediation-md":
                    content = _renderer.render_remediation_markdown(db, run_id)
                elif fmt == "remediation-json":
                    content = _renderer.render_remediation_json(db, run_id)
                elif fmt in ("handoff-json", "handoff-pr-brief"):
                    handoff = build_remediation_handoff(
                        db,
                        run_id=run_id,
                        action_ids=h_action_ids,
                        goal=h_goal,
                        top_n=h_top_n,
                        target_risk_pct=h_target_pct,
                    )
                    if fmt == "handoff-json":
                        content = (
                            json.dumps(handoff, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
                            + "\n"
                        )
                    else:
                        content = render_handoff_pr_brief(handoff, db_hint=Path(self.config.db_path).name)
                else:  # simulator-html
                    render_sim = getattr(_renderer, "render_simulator_html", None)
                    rendered = None
                    if callable(render_sim):
                        ok_call, sim_html = _invoke_with_matching_kwargs(
                            render_sim,
                            {
                                "db": db,
                                "run_id": run_id,
                                "template_dir": self.config.template_dir,
                            },
                        )
                        if ok_call and isinstance(sim_html, str):
                            rendered = sim_html
                    content = rendered if rendered is not None else _render_simulator_html_fallback(db, run_id)

        suffix_name, mime_type = _GUI_EXPORT_FORMATS[fmt]
        stem = _safe_filename_stem(run_id)
        if finding_id:
            filename = f"vpp_{stem}_{_safe_filename_stem(finding_id)}_{suffix_name}"
        else:
            filename = f"vpp_{stem}_{suffix_name}"
        return {
            "run_id": run_id,
            "format": fmt,
            "filename": filename,
            "mime_type": mime_type,
            "content": content,
        }

    def _handle_preview_handoff(self, args: Dict[str, Any]) -> Dict[str, Any]:
        """Strictly read-only preview of a RemediationHandoff@1.0 contract, PR brief, checklist, and SHA256SUMS."""
        extra = set(args.keys()) - {"run_id", "action_ids", "goal", "top_n", "target_risk_pct"}
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_preview_handoff: {', '.join(sorted(extra))}.")
        req_run, action_ids, goal, top_n, target_risk_pct = _validate_handoff_selector_args(
            args, default_run_id=self.config.run_id
        )

        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                run_id, _, _ = _resolve_run_id(db, req_run)
                handoff = build_remediation_handoff(
                    db,
                    run_id=run_id,
                    action_ids=action_ids,
                    goal=goal,
                    top_n=top_n,
                    target_risk_pct=target_risk_pct,
                )

        handoff_json_text, pr_brief, checklist, sha256sums = _compute_handoff_bundle_artifacts(
            handoff, db_hint=Path(self.config.db_path).name
        )
        return {
            "run_id": run_id,
            "handoff_id": handoff["handoff_id"],
            "payload_sha256": handoff["integrity"]["payload_sha256"],
            "handoff": handoff,
            "handoff_json": handoff_json_text,
            "pr_brief": pr_brief,
            "checklist": checklist,
            "sha256sums": sha256sums,
            "persisted": False,
        }

    def _handle_list_handoffs(self, args: Dict[str, Any]) -> Dict[str, Any]:
        """Strictly read-only listing of persisted RemediationHandoff@1.0 records."""
        extra = set(args.keys()) - {"run_id", "limit"}
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_list_handoffs: {', '.join(sorted(extra))}.")
        req_run = _resolve_effective_run_id(args, self.config.run_id)
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")
        raw_limit = args.get("limit", 50)
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, int) or raw_limit < 1 or raw_limit > 500:
            raise ValueError("'limit' must be an integer between 1 and 500.")

        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                resolved_run: Optional[str] = None
                if req_run is not None and str(req_run).strip():
                    resolved_run, _, _ = _resolve_run_id(db, str(req_run).strip())
                items = list_remediation_handoffs(db, run_id=resolved_run, limit=raw_limit)
        return {
            "run_id": resolved_run,
            "count": len(items),
            "handoffs": items,
        }

    def _handle_render_asset_fragment(self, args: Dict[str, Any]) -> Dict[str, Any]:
        """Strictly read-only GitOps `assets.d/<slug>.yaml` renderer with zero disk writes."""
        parsed = _parse_asset_rule_inputs(args, method_name="gui_render_asset_fragment", allow_occ=False)
        req_run = _resolve_effective_run_id(args, self.config.run_id)
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")

        asset_id: Optional[str] = parsed["asset_id"]
        if asset_id and not (
            parsed["cidrs"]
            or parsed["hostnames"]
            or parsed["uris"]
            or parsed["images"]
            or parsed["repos"]
            or parsed["aliases"]
        ):
            with self._exec_lock:
                with self.dispatcher._open_db_ro() as db:
                    target_run_id, _, _ = _resolve_run_id(db, req_run)
                    a_row = db.execute(
                        """
                        SELECT ip_address, hostname, target_uri, image_or_repo
                        FROM assets WHERE run_id = ? AND asset_id = ?
                        """,
                        [target_run_id, asset_id],
                    ).fetchone()
                    if a_row is None:
                        raise ValueError(f"Asset '{asset_id}' was not found in run '{target_run_id}'.")
                    if a_row[0]:
                        clean_ip = _strip_ansi_fallback(str(a_row[0])).strip()
                        if clean_ip:
                            parsed["cidrs"].append(_normalize_cidr_entry(clean_ip))
                    if a_row[1]:
                        clean_h = _strip_ansi_fallback(str(a_row[1])).strip()
                        if clean_h:
                            parsed["hostnames"].append(clean_h)
                    if a_row[2]:
                        clean_u = _strip_ansi_fallback(str(a_row[2])).strip()
                        if clean_u:
                            parsed["uris"].append(clean_u)
                    if a_row[3]:
                        clean_i = _strip_ansi_fallback(str(a_row[3])).strip()
                        if clean_i:
                            parsed["images"].append(clean_i)

        rule_id, rule_entry = _assemble_asset_rule_entry(parsed, id_prefix="shadow")
        clean_rule = _to_json_compatible(rule_entry)
        fragment_doc: Dict[str, Any] = {
            "version": "v2",
            "rules": [clean_rule],
        }
        _validate_against_schema(fragment_doc, "assets.schema.json", "Assets config")
        AssetContextMatcher(fragment_doc)

        rt_yaml = YAML(typ="rt")
        rt_yaml.default_flow_style = False
        rt_yaml.indent(mapping=2, sequence=4, offset=2)
        buf = io.StringIO()
        rt_yaml.dump(fragment_doc, buf)
        yaml_text = (
            "# VulnParse-Pin GitOps asset fragment (assets.yaml v2 / schema_version: 2)\n"
            + buf.getvalue()
        )

        raw_slug = re.sub(r"[^a-z0-9._-]+", "-", rule_id.lower()).strip("-.")[:64]
        slug = raw_slug or "asset"
        suggested_filename = f"assets.d/{slug}.yaml"
        return {
            "rule_id": rule_id,
            "rule": clean_rule,
            "filename": suggested_filename,
            "suggested_filename": suggested_filename,
            "yaml": yaml_text,
            "content": yaml_text,
            "mime_type": "application/yaml; charset=utf-8",
            "version": "v2",
            "persisted": False,
        }

    def _handle_render_decision_fragment(self, args: Dict[str, Any]) -> Dict[str, Any]:
        """Strictly read-only GitOps `decisions.d/<id>.yaml` renderer with zero disk or DB writes."""
        allowed_keys = {
            "id",
            "decision_id",
            "asset_pattern",
            "asset_id",
            "cve_or_rule_id",
            "status",
            "rationale",
            "owner",
            "created_at",
            "expires_at",
            "assumptions",
            "forensic_evidence",
            "run_id",
        }
        extra = set(args.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_render_decision_fragment: {', '.join(sorted(extra))}."
            )

        cve_or_rule_id = args.get("cve_or_rule_id")
        rationale = args.get("rationale")
        owner = args.get("owner")
        status = args.get("status")
        expires_at = args.get("expires_at")
        raw_assumptions = args.get("assumptions")
        asset_pattern = args.get("asset_pattern")
        asset_id = args.get("asset_id")

        for field_name, val in (
            ("cve_or_rule_id", cve_or_rule_id),
            ("rationale", rationale),
            ("owner", owner),
        ):
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"'{field_name}' is required and must be a non-empty string.")

        clean_asset_pattern: Optional[str] = None
        if asset_pattern is not None:
            if not isinstance(asset_pattern, str) or not asset_pattern.strip():
                raise ValueError("'asset_pattern' must be a non-empty string when provided.")
            clean_asset_pattern = sanitize_terminal_text(asset_pattern, multiline=False).strip()
            if not clean_asset_pattern:
                raise ValueError("'asset_pattern' must be a non-empty string when provided.")

        clean_asset_id: Optional[str] = None
        if asset_id is not None:
            if not isinstance(asset_id, str) or not asset_id.strip():
                raise ValueError("'asset_id' must be a non-empty string when provided.")
            clean_asset_id = sanitize_terminal_text(asset_id, multiline=False).strip()
            if not clean_asset_id:
                raise ValueError("'asset_id' must be a non-empty string when provided.")

        if clean_asset_pattern is None and clean_asset_id is None:
            raise ValueError("At least one of 'asset_pattern' or 'asset_id' is required.")

        status_norm = str(status or "").strip().lower()
        if status_norm not in _ALLOWED_STATUSES:
            raise ValueError(f"'status' must be one of: {', '.join(sorted(_ALLOWED_STATUSES))}.")

        expires_str, _ = _parse_future_iso_expiry(expires_at)
        assumptions = _normalize_assumptions(raw_assumptions)
        forensic_evidence = _normalize_forensic_evidence_input(args.get("forensic_evidence"))

        raw_id = args.get("decision_id") if args.get("decision_id") is not None else args.get("id")
        clean_id: Optional[str] = None
        if raw_id is not None:
            if not isinstance(raw_id, str) or not raw_id.strip():
                raise ValueError("'decision_id' must be a non-empty string when provided.")
            clean_id = validate_safe_fragment_id(raw_id.strip())

        raw_created = args.get("created_at")
        if raw_created is not None:
            if not isinstance(raw_created, str) or not raw_created.strip():
                raise ValueError("'created_at' must be a non-empty string when provided.")
            created_str = sanitize_terminal_text(raw_created, multiline=False).strip()
        else:
            created_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        clean_cve_or_rule_id = sanitize_terminal_text(cve_or_rule_id, multiline=False).strip()
        clean_rationale = sanitize_terminal_text(rationale, multiline=True).strip()
        clean_owner = sanitize_terminal_text(owner, multiline=False).strip()
        for field_name, clean_val in (
            ("cve_or_rule_id", clean_cve_or_rule_id),
            ("rationale", clean_rationale),
            ("owner", clean_owner),
        ):
            if not clean_val:
                raise ValueError(f"'{field_name}' is required and must be a non-empty string.")

        entry: Dict[str, Any] = {
            "cve_or_rule_id": clean_cve_or_rule_id,
            "status": status_norm,
            "rationale": clean_rationale,
            "owner": clean_owner,
            "created_at": created_str,
            "expires_at": expires_str,
            "assumptions": assumptions,
        }
        if clean_id is not None:
            entry["id"] = clean_id
        if clean_asset_pattern is not None:
            entry["asset_pattern"] = clean_asset_pattern
        if clean_asset_id is not None:
            entry["asset_id"] = clean_asset_id
        if forensic_evidence is not None:
            entry["forensic_evidence"] = forensic_evidence

        normalized, fragment_yaml = render_decision_fragment_yaml(entry)
        safe_id = validate_safe_fragment_id(normalized["id"])
        frag_sha = f"sha256:{hashlib.sha256(fragment_yaml.encode('utf-8')).hexdigest()}"
        suggested_filename = f"{safe_id}.yaml"
        return {
            "decision": normalized,
            "fragment_yaml": fragment_yaml,
            "yaml": fragment_yaml,
            "content": fragment_yaml,
            "suggested_filename": suggested_filename,
            "filename": f"decisions.d/{suggested_filename}",
            "sha256": frag_sha,
            "mime_type": "application/yaml; charset=utf-8",
            "version": "v2",
            "persisted": False,
        }

    def _handle_create_handoff(self, args: Dict[str, Any]) -> Dict[str, Any]:
        """Write-gated creation & persistence of a signed RemediationHandoff@1.0 with hash-chained ledger event."""
        allowed_keys = {
            "run_id",
            "action_ids",
            "goal",
            "top_n",
            "target_risk_pct",
            "bundle_dir",
            "write_bundle",
        }
        extra = set(args.keys()) - allowed_keys
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_create_handoff: {', '.join(sorted(extra))}.")

        req_run, action_ids, goal, top_n, target_risk_pct = _validate_handoff_selector_args(
            args, default_run_id=self.config.run_id
        )

        raw_bundle_dir = args.get("bundle_dir")
        if raw_bundle_dir is not None:
            if not isinstance(raw_bundle_dir, str) or not raw_bundle_dir.strip():
                raise ValueError("'bundle_dir' must be a non-empty path string when provided.")
            if "\x00" in raw_bundle_dir:
                raise ValueError("'bundle_dir' contains forbidden NUL byte.")
            raw_bundle_dir = raw_bundle_dir.strip()

        write_bundle = args.get("write_bundle", False)
        if not isinstance(write_bundle, bool):
            raise ValueError("'write_bundle' must be a boolean.")

        protected_paths, protected_dirs = self._gui_triage_protected_sets(
            include_workspace_decisions=True,
        )
        if self.config.workspace_root is not None:
            ws_res = Path(self.config.workspace_root).expanduser().resolve(strict=False)
            protected_dirs.add(ws_res / "assets.d")
            protected_dirs.add(ws_res / "decisions.d")

        with self._exec_lock:
            self.dispatcher._prevalidate_db_run(req_run, require_runs=True)
            _, paths = self.dispatcher._resolve_active_config_bundle_and_paths()
            bundle_target: Optional[Path] = None
            bundle_missing_dirs: List[Path] = []
            preexisting_bundle_files: Dict[str, Optional[bytes]] = {}
            fmode = int(self.pfh.file_mode) if self.pfh.file_mode is not None else 0o600
            written_files: Dict[str, Path] = {}
            db_snapshot = None
            mutated = False
            rolled_back = False

            def _rollback_gui_handoff_fs(rb_errors: List[str]) -> None:
                if bundle_target is None:
                    return
                for fname in reversed(_BUNDLE_FILENAMES):
                    fpath = bundle_target / fname
                    try:
                        if fname in preexisting_bundle_files:
                            orig_b = preexisting_bundle_files[fname]
                            if orig_b is not None and not regular_file_matches_snapshot_strict(
                                fpath, orig_b, label=f"Agent PR bundle {fname}"
                            ):
                                _atomic_restore_bytes(
                                    fpath, orig_b, fmode=fmode, label=f"Agent PR bundle {fname}"
                                )
                        elif _safe_lstat_optional(fpath, label=f"Agent PR bundle {fname}") is not None:
                            _safe_unlink_regular_file(fpath, label=f"Agent PR bundle {fname}")
                    except Exception as bdir_rb_exc:
                        rb_errors.append(f"Bundle rollback failed ({fname}): {bdir_rb_exc}")
                try:
                    _cleanup_missing_dirs(bundle_missing_dirs)
                except Exception as dir_rb_exc:
                    rb_errors.append(f"Bundle directory rollback failed: {dir_rb_exc}")

            try:
                with self.dispatcher._open_db_rw() as db:
                    run_id, _, _ = _resolve_run_id(db, req_run)
                    handoff = build_remediation_handoff(
                        db,
                        run_id=run_id,
                        action_ids=action_ids,
                        goal=goal,
                        top_n=top_n,
                        target_risk_pct=target_risk_pct,
                    )

                    st_bundle: Optional[os.stat_result] = None
                    if raw_bundle_dir is not None or write_bundle:
                        if raw_bundle_dir is not None:
                            cand = Path(raw_bundle_dir).expanduser()
                            bundle_target = cand if cand.is_absolute() else (self._default_config_dir() / cand)
                        else:
                            bundle_target = (
                                self._default_config_dir()
                                / "handoffs"
                                / _safe_filename_stem(handoff["handoff_id"])
                            )
                        _check_no_symlinks_or_loops(bundle_target, label="agent PR bundle directory")
                        st_bundle = _safe_lstat_optional(bundle_target, label="agent PR bundle directory")
                        if st_bundle is not None:
                            if stat.S_ISLNK(st_bundle.st_mode):
                                raise FilePathError(
                                    f"Refusing symlink agent PR bundle directory: {bundle_target}"
                                )
                            if not stat.S_ISDIR(st_bundle.st_mode):
                                raise ValueError(
                                    f"Expected directory for agent PR bundle directory, found non-directory: {bundle_target}"
                                )
                        resolved_bundle = bundle_target.resolve(strict=False)
                        norm_abs_bundle = Path(os.path.normpath(os.path.abspath(str(bundle_target))))
                        norm_protected_paths = {_norm_path_for_compare(p) for p in protected_paths}
                        norm_protected_dirs = {_norm_path_for_compare(d) for d in protected_dirs}

                        for cand_bundle in (resolved_bundle, norm_abs_bundle):
                            cand_bundle_cmp = _norm_path_for_compare(cand_bundle)
                            if any(
                                anc.name.lower() in ("assets.d", "decisions.d")
                                for anc in (cand_bundle, *cand_bundle.parents)
                            ):
                                raise FilePathError(
                                    f"Refusing to use protected overlay directory as bundle_dir: {bundle_target}"
                                )
                            if (
                                any(
                                    _norm_path_for_compare(anc) in norm_protected_paths
                                    or anc.name.lower() == "vpp.toml"
                                    or anc.suffix.lower() == ".toml"
                                    for anc in (cand_bundle, *cand_bundle.parents)
                                )
                                or any(
                                    cand_bundle_cmp == pp_cmp
                                    or cand_bundle_cmp.is_relative_to(pp_cmp)
                                    or pp_cmp.is_relative_to(cand_bundle_cmp)
                                    for pp_cmp in norm_protected_paths
                                )
                                or any(
                                    cand_bundle_cmp == pdir_cmp
                                    or cand_bundle_cmp.is_relative_to(pdir_cmp)
                                    or pdir_cmp.is_relative_to(cand_bundle_cmp)
                                    for pdir_cmp in norm_protected_dirs
                                )
                            ):
                                raise FilePathError(
                                    f"Refusing to use protected workspace path as bundle_dir: {bundle_target}"
                                )
                        for fname in ("handoff.json", "PR_BRIEF.md", "CHECKLIST.md", "SHA256SUMS"):
                            for cand_file in (
                                (resolved_bundle / fname).resolve(strict=False),
                                Path(os.path.normpath(os.path.abspath(str(norm_abs_bundle / fname)))),
                            ):
                                cand_file_cmp = _norm_path_for_compare(cand_file)
                                if (
                                    cand_file_cmp in norm_protected_paths
                                    or any(
                                        cand_file_cmp == pp_cmp
                                        or cand_file_cmp.is_relative_to(pp_cmp)
                                        or pp_cmp.is_relative_to(cand_file_cmp)
                                        for pp_cmp in norm_protected_paths
                                    )
                                    or any(
                                        cand_file_cmp == pdir_cmp
                                        or cand_file_cmp.is_relative_to(pdir_cmp)
                                        or pdir_cmp.is_relative_to(cand_file_cmp)
                                        for pdir_cmp in norm_protected_dirs
                                    )
                                ):
                                    raise FilePathError(
                                        f"Refusing to overwrite protected workspace file via bundle_dir: {cand_file}"
                                    )
                        if self.pfh.enforce_roots_on_write and self.pfh.allowed_roots:
                            if not any(
                                resolved_bundle == root or root in resolved_bundle.parents
                                for root in self.pfh.allowed_roots
                            ):
                                raise FilePathError(
                                    f"Refusing agent PR bundle write outside workspace_root: {bundle_target}"
                                )

                    db_snapshot = snapshot_db_run_state(
                        db,
                        run_id,
                        run_columns=(),
                        tables=("remediation_handoffs", "ledger_events"),
                    )

                    bundle_dir_written: Optional[Path] = (
                        bundle_target.resolve(strict=False) if bundle_target is not None else None
                    )
                    if bundle_target is not None:
                        bundle_missing_dirs = _collect_missing_dirs(bundle_target)
                        if st_bundle is not None and stat.S_ISDIR(st_bundle.st_mode):
                            for fname in _BUNDLE_FILENAMES:
                                existed, orig_bytes = _snapshot_existing_regular_bytes(bundle_target / fname)
                                if existed:
                                    preexisting_bundle_files[fname] = orig_bytes
                    try:
                        mutated = True
                        save_remediation_handoff(
                            db,
                            handoff,
                            bundle_path=str(bundle_dir_written) if bundle_dir_written is not None else None,
                            metadata={"source": "gui"},
                        )

                        ledger = LedgerService()
                        services = Services(db=db, run_id=run_id, ledger=ledger)
                        ctx = RunContext(
                            paths=paths,
                            pfh=self.pfh,
                            logger=_build_silent_mcp_logger(),
                            services=services,
                            db=db,
                            run_id=run_id,
                        )
                        ledger.append_event(
                            component="GUI",
                            event_type="REMEDIATION_HANDOFF_CREATED",
                            subject_ref=f"handoff:{handoff['handoff_id']}",
                            reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                            reason_text=(
                                f"GUI created RemediationHandoff@1.0 '{handoff['handoff_id']}' "
                                f"for run '{run_id}' ({len(handoff['actions'])} action(s))."
                            ),
                            evidence={
                                "handoff_id": handoff["handoff_id"],
                                "payload_sha256": handoff["integrity"]["payload_sha256"],
                                "action_ids": [a["action_id"] for a in handoff["actions"]],
                                "findings_closed": handoff["projected_impact"]["findings_closed"],
                                "risk_reduced": handoff["projected_impact"]["risk_reduced"],
                                "bundle_path": str(bundle_dir_written) if bundle_dir_written is not None else None,
                            },
                        )
                        ledger_appended = _append_rechained_ledger_events_to_db(db, run_id, ctx)

                        if bundle_target is not None:
                            written_files = write_agent_pr_bundle(
                                handoff,
                                bundle_target,
                                pfh=self.pfh,
                                db_hint=Path(self.config.db_path).name,
                            )
                    except BaseException as orig_exc:
                        rb_errors: List[str] = []
                        _rollback_gui_handoff_fs(rb_errors)
                        if db_snapshot is not None:
                            try:
                                restore_db_run_snapshot(db, db_snapshot)
                            except Exception as db_rb_exc:
                                rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                        rolled_back = True
                        if rb_errors:
                            raise RuntimeError(
                                f"Handoff creation failed ({orig_exc}) and rollback encountered error(s): "
                                f"{'; '.join(rb_errors)}"
                            ) from orig_exc
                        raise
            except BaseException as close_exc:
                if mutated and not rolled_back:
                    close_rb_errors: List[str] = []
                    _rollback_gui_handoff_fs(close_rb_errors)
                    if db_snapshot is not None:
                        try:
                            with self.dispatcher._open_db_rw() as rb_db:
                                restore_db_run_snapshot(rb_db, db_snapshot)
                        except Exception as db_rb_exc:
                            close_rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                    if close_rb_errors:
                        raise RuntimeError(
                            f"Handoff DB close failed ({close_exc}) and rollback encountered error(s): "
                            f"{'; '.join(close_rb_errors)}"
                        ) from close_exc
                raise
            self._invalidate_workflow_caches()

        handoff_json_text, pr_brief, checklist, sha256sums = _compute_handoff_bundle_artifacts(
            handoff, db_hint=Path(self.config.db_path).name
        )
        return {
            "run_id": run_id,
            "handoff_id": handoff["handoff_id"],
            "payload_sha256": handoff["integrity"]["payload_sha256"],
            "handoff": handoff,
            "handoff_json": handoff_json_text,
            "pr_brief": pr_brief,
            "checklist": checklist,
            "sha256sums": sha256sums,
            "persisted": True,
            "bundle_dir": str(bundle_dir_written) if bundle_dir_written is not None else None,
            "bundle_files": {k: str(v) for k, v in written_files.items()},
            "ledger_event_type": "REMEDIATION_HANDOFF_CREATED",
            "ledger_events_appended": ledger_appended,
        }

    # ------------------------------------------------------------------
    # GUI write-gated handlers (require allow_write=True)
    # ------------------------------------------------------------------

    def _assert_not_inside_template_dir(self, target: Path, *, label: str) -> None:
        """Fail closed if a write target resolves to or inside the configured read-only template_dir."""
        if self.config.template_dir is None:
            return
        tpl_res = Path(self.config.template_dir).expanduser().resolve(strict=False)
        cand_res = Path(target).expanduser().resolve(strict=False)
        if cand_res == tpl_res or cand_res.is_relative_to(tpl_res):
            raise FilePathError(f"Refusing protected template directory for {label}: {target.name}")

    def _handle_propose_deferral(self, args: Dict[str, Any]) -> Dict[str, Any]:
        extra = set(args.keys()) - {
            "asset_pattern",
            "cve_or_rule_id",
            "status",
            "rationale",
            "owner",
            "expires_at",
            "assumptions",
            "forensic_evidence",
            "run_id",
            "expected_decisions_sha256",
            "expected_sha256",
        }
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_propose_deferral: {', '.join(sorted(extra))}.")

        expected_sha = _extract_expected_sha256(args, specific_key="expected_decisions_sha256")
        asset_pattern = args.get("asset_pattern")
        cve_or_rule_id = args.get("cve_or_rule_id")
        status = args.get("status")
        rationale = args.get("rationale")
        owner = args.get("owner")
        expires_at = args.get("expires_at")
        raw_assumptions = args.get("assumptions")
        requested_run = _resolve_effective_run_id(args, self.config.run_id)
        if requested_run is not None and not isinstance(requested_run, str):
            raise ValueError("'run_id' must be a string.")

        for field_name, val in (
            ("asset_pattern", asset_pattern),
            ("cve_or_rule_id", cve_or_rule_id),
            ("rationale", rationale),
            ("owner", owner),
        ):
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"'{field_name}' is required and must be a non-empty string.")

        clean_asset_pattern = sanitize_terminal_text(asset_pattern, multiline=False).strip()
        clean_cve_or_rule_id = sanitize_terminal_text(cve_or_rule_id, multiline=False).strip()
        clean_rationale = sanitize_terminal_text(rationale, multiline=True).strip()
        clean_owner = sanitize_terminal_text(owner, multiline=False).strip()
        for field_name, clean_val in (
            ("asset_pattern", clean_asset_pattern),
            ("cve_or_rule_id", clean_cve_or_rule_id),
            ("rationale", clean_rationale),
            ("owner", clean_owner),
        ):
            if not clean_val:
                raise ValueError(f"'{field_name}' is required and must be a non-empty string.")

        status_norm = str(status or "").strip().lower()
        if status_norm not in _ALLOWED_STATUSES:
            raise ValueError(f"'status' must be one of: {', '.join(sorted(_ALLOWED_STATUSES))}.")

        expires_str, _ = _parse_future_iso_expiry(expires_at)
        assumptions = _normalize_assumptions(raw_assumptions)
        forensic_evidence = _normalize_forensic_evidence_input(args.get("forensic_evidence"))

        with self._exec_lock:
            ws_cfg_obj = getattr(self.config, "workspace_config", None)
            ws_cfg_path = self.config.workspace_config_path
            ws_p_paths, ws_p_dirs, ws_root_cfg = collect_workspace_config_protected_targets(
                ws_cfg_obj,
                ws_cfg_path,
                include_output_dir=False,
            )
            eff_ws_root = self.config.workspace_root if self.config.workspace_root is not None else ws_root_cfg
            eff_assets_path = (
                self.config.assets_path
                if self.config.assets_path is not None
                else getattr(ws_cfg_obj, "assets", None)
            )
            decisions_raw = self.dispatcher._resolve_default_decisions_path()
            _check_no_symlinks_or_loops(decisions_raw, label="Decisions Config")
            self._assert_not_inside_template_dir(decisions_raw, label="Decisions Config")
            assert_decision_target_not_protected(
                decisions_raw,
                label="Decisions Config",
                allow_dir_target=True,
                protected_paths=ws_p_paths,
                protected_dirs=ws_p_dirs,
                db_path=self.config.db_path,
                workspace_root=eff_ws_root,
                assets_path=eff_assets_path,
                config_dirs=(
                    self.dispatcher._default_config_dir(),
                    self.dispatcher._resolve_active_app_paths().config_dir,
                ),
                workspace_config=ws_cfg_obj,
                workspace_config_path=ws_cfg_path,
            )
            dec_pfh = self.dispatcher._pfh_for_decisions(decisions_raw)
            st_dec = _safe_lstat_optional(decisions_raw, label="Decisions Config")
            if st_dec is not None:
                if stat.S_ISLNK(st_dec.st_mode):
                    raise FilePathError(f"Refusing symlink Decisions Config: {decisions_raw}")
                if stat.S_ISDIR(st_dec.st_mode):
                    decisions_target = dec_pfh.ensure_readable_dir(
                        decisions_raw, label="Decisions Config", log=False
                    )
                    dec_pfh.ensure_writable_file(
                        decisions_target / ".vpp.lock",
                        label="Decisions Config lock file",
                        create_parents=False,
                        overwrite=True,
                        log=False,
                    )
                elif stat.S_ISREG(st_dec.st_mode):
                    decisions_target = dec_pfh.ensure_writable_file(
                        decisions_raw,
                        label="Decisions Config",
                        create_parents=False,
                        overwrite=True,
                    )
                else:
                    raise FilePathError(f"Refusing non-regular file for Decisions Config: {decisions_raw}")
            elif decisions_raw.name.endswith(".d"):
                decisions_target = _authorize_uncreated_overlay_dir_for_gui(
                    dec_pfh, decisions_raw, label="Decisions Config"
                )
            else:
                decisions_target = _authorize_uncreated_yaml_file_for_gui(
                    dec_pfh, decisions_raw, label="Decisions Config"
                )
            self._assert_not_inside_template_dir(decisions_target, label="Decisions Config")

            safe_dec_label = _safe_display_basename(decisions_target) or "decisions.yaml"
            self.dispatcher._prevalidate_db_run(requested_run, require_runs=False)
            if (
                expected_sha is not None
                and expected_sha != ABSENT_OCC_SENTINEL
                and _safe_lstat_optional(decisions_target, label="Decisions Config") is None
            ):
                raise OccConflictError(
                    f"Optimistic concurrency conflict on {safe_dec_label}: expected {expected_sha}, "
                    "current on-disk digest is absent.",
                    expected_sha256=expected_sha,
                    current_sha256=None,
                    diagnostic=diag_occ_conflict(
                        safe_dec_label,
                        expected_sha256=expected_sha,
                        current_sha256=None,
                        surface="gui",
                    ).to_dict(),
                )
            bundle, paths = self.dispatcher._resolve_active_config_bundle_and_paths()

            clean_decision_id = sanitize_terminal_text(
                make_deterministic_decision_id(clean_cve_or_rule_id, clean_asset_pattern),
                multiline=False,
            ).strip()
            entry: Dict[str, Any] = {
                "id": clean_decision_id,
                "asset_pattern": clean_asset_pattern,
                "cve_or_rule_id": clean_cve_or_rule_id,
                "status": status_norm,
                "rationale": clean_rationale,
                "owner": clean_owner,
                "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                "expires_at": expires_str,
                "assumptions": assumptions,
            }
            if forensic_evidence is not None:
                entry["forensic_evidence"] = forensic_evidence

            def _load_inline_decisions() -> Optional[DecisionsRegistry]:
                raw_assets = self._resolve_existing_assets_path()
                if raw_assets is not None:
                    assets_pfh = self.dispatcher._pfh_for_assets(raw_assets)
                    discover_yaml_overlay_files(raw_assets, label="Assets Config", pfh=assets_pfh)
                    return AssetContextMatcher.from_file(raw_assets, pfh=assets_pfh).inline_decisions_registry()
                return None

            try:
                tx_result = execute_transactional_deferral(
                    DeferralTxRequest(
                        decisions_path=decisions_target,
                        entry=entry,
                        decisions_pfh=dec_pfh,
                        ctx_pfh=self.pfh,
                        db_opener=self.dispatcher._open_db_rw,
                        requested_run_id=requested_run,
                        bundle=bundle,
                        paths=paths,
                        inline_decisions_loader=_load_inline_decisions,
                        logger=_build_silent_mcp_logger(),
                        label="Decisions Config",
                        ledger_component="GUI",
                        ledger_event_type="GUI_DEFERRAL_RECORDED",
                        ledger_reason_text=lambda saved_dec: (
                            f"GUI recorded {saved_dec['status']} decision '{saved_dec['id']}' for "
                            f"{saved_dec['cve_or_rule_id']} on '{saved_dec['asset_pattern']}' "
                            f"(owner={saved_dec['owner']})."
                        ),
                        ledger_append_fn=_append_rechained_ledger_events_to_db,
                        triage_pass_cls=TriageDecisionPass,
                        remediation_pass_cls=RemediationPass,
                        expected_decisions_sha256=expected_sha,
                        diagnostic_surface="gui",
                        diagnostic_target=safe_dec_label,
                        workspace_config=ws_cfg_obj,
                        workspace_config_path=Path(ws_cfg_path) if ws_cfg_path is not None else None,
                        assets_path=Path(eff_assets_path) if eff_assets_path is not None else None,
                        workspace_root=Path(eff_ws_root) if eff_ws_root is not None else None,
                        protected_paths=ws_p_paths,
                        protected_dirs=ws_p_dirs,
                    )
                )
            except DeferralOccConflictError as exc:
                eff_exp = exc.expected_sha256 or expected_sha
                raise OccConflictError(
                    str(exc),
                    expected_sha256=eff_exp,
                    current_sha256=exc.current_sha256,
                    diagnostic=diag_occ_conflict(
                        safe_dec_label,
                        expected_sha256=eff_exp,
                        current_sha256=exc.current_sha256,
                        surface="gui",
                    ).to_dict(),
                ) from exc
            self._invalidate_workflow_caches()

        res_payload: Dict[str, Any] = {
            "decision": tx_result.decision,
            "decisions_path": str(decisions_target),
            "decisions_sha256": tx_result.decisions_sha256,
            "run_id": tx_result.run_id,
            "matched_findings_count": tx_result.matched_findings_count,
            "effective_statuses": tx_result.effective_statuses,
            "ledger_event_type": "GUI_DEFERRAL_RECORDED",
            "ledger_events_appended": tx_result.ledger_events_appended,
        }
        if tx_result.written_fragment_path is not None:
            res_payload["written_fragment_path"] = str(tx_result.written_fragment_path)
        return res_payload

    def _handle_promote_shadow_asset(self, args: Dict[str, Any]) -> Dict[str, Any]:
        parsed = _parse_asset_rule_inputs(args, method_name="gui_promote_shadow_asset", allow_occ=True)
        expected_sha = _extract_expected_sha256(args, specific_key="expected_assets_sha256")

        requested_run = _resolve_effective_run_id(args, self.config.run_id)
        if requested_run is not None and not isinstance(requested_run, str):
            raise ValueError("'run_id' must be a string.")

        asset_id: Optional[str] = parsed["asset_id"]
        criticality: Optional[str] = parsed["criticality"]
        internet_facing: Optional[bool] = parsed["internet_facing"]
        owner: Optional[str] = parsed["owner"]
        env_list: List[str] = parsed["env_list"]
        tags: Dict[str, str] = parsed["tags"]
        cidrs: List[str] = parsed["cidrs"]
        hostnames: List[str] = parsed["hostnames"]
        uris: List[str] = parsed["uris"]
        images: List[str] = parsed["images"]
        repos: List[str] = parsed["repos"]
        aliases: List[str] = parsed["aliases"]

        with self._exec_lock:
            if self.config.assets_path is not None:
                assets_raw = Path(self.config.assets_path).expanduser()
            else:
                existing_assets = self._resolve_existing_assets_path()
                assets_raw = (
                    existing_assets
                    if existing_assets is not None
                    else (self._default_config_dir() / "assets.yaml")
                )
            _check_no_symlinks_or_loops(assets_raw, label="Assets Config")
            self._assert_not_inside_template_dir(assets_raw, label="Assets Config")
            assets_res_chk = assets_raw.resolve(strict=False)
            assets_abs_chk = Path(os.path.normpath(os.path.abspath(str(assets_raw))))
            for cand_assets in (assets_res_chk, assets_abs_chk):
                if any(
                    anc.name.lower() in ("vpp.toml", "decisions.d") or anc.suffix.lower() == ".toml"
                    for anc in (cand_assets, *cand_assets.parents)
                ):
                    raise FilePathError(
                        f"Refusing protected workspace config path for Assets Config: {assets_raw.name}"
                    )
            ws_cfg_promote = getattr(self.config, "workspace_config", None)
            ws_cfg_non_assets = (
                SimpleNamespace(
                    config_path=getattr(ws_cfg_promote, "config_path", None),
                    workspace_root=getattr(ws_cfg_promote, "workspace_root", None),
                    db=getattr(ws_cfg_promote, "db", None),
                    assets=None,
                    vex=getattr(ws_cfg_promote, "vex", ()),
                    intel_cache_dir=getattr(ws_cfg_promote, "intel_cache_dir", None),
                    output_dir=getattr(ws_cfg_promote, "output_dir", None),
                )
                if ws_cfg_promote is not None
                else None
            )
            ws_promote_paths, ws_promote_dirs, ws_promote_root = collect_workspace_config_protected_targets(
                ws_cfg_non_assets,
                self.config.workspace_config_path,
                include_output_dir=False,
            )
            promote_blocked: List[Path] = [*ws_promote_paths, *ws_promote_dirs]

            def _add_promote_blocked(
                raw_val: Optional[Union[Path, str]],
                *,
                anchor_root: Optional[Path] = None,
            ) -> None:
                if raw_val is None or not str(raw_val).strip():
                    return
                p_exp = Path(str(raw_val)).expanduser()
                if anchor_root is not None and not p_exp.is_absolute():
                    p_exp = anchor_root / p_exp
                promote_blocked.append(Path(os.path.normpath(os.path.abspath(str(p_exp)))))
                promote_blocked.append(p_exp.resolve(strict=False))

            # Anchor relative workspace_config.decisions against workspace_root (never CWD)
            raw_ws_dec = getattr(ws_cfg_promote, "decisions", None)
            dec_anchor = ws_promote_root or (
                Path(self.config.workspace_root).expanduser().resolve(strict=False)
                if self.config.workspace_root is not None
                else None
            )
            _add_promote_blocked(raw_ws_dec, anchor_root=dec_anchor)

            # Always protect active CLI/config db_path (+ .wal/.tmp), decisions_path, and config files
            # even when workspace_config is None or CLI overrides --db/--decisions.
            db_raw_promote = Path(self.config.db_path).expanduser()
            for db_cand in (
                Path(os.path.normpath(os.path.abspath(str(db_raw_promote)))),
                db_raw_promote.resolve(strict=False),
            ):
                _add_promote_blocked(db_cand)
                _add_promote_blocked(Path(f"{db_cand}.wal"))
                _add_promote_blocked(Path(f"{db_cand}.tmp"))

            _add_promote_blocked(self.config.decisions_path)

            promote_cfg_dirs: List[Optional[Union[Path, str]]] = [
                getattr(self.config, "config_dir", None),
                self._default_config_dir(),
                db_raw_promote.parent,
                self.config.workspace_root,
                ws_promote_root,
                self.dispatcher._resolve_active_app_paths().config_dir,
                AppPaths.resolve(portable=bool(getattr(self.config, "portable", False))).config_dir,
                AppPaths.resolve(portable=True).config_dir,
            ]

            for base_dir_item in (
                self._default_config_dir(),
                db_raw_promote.parent,
                self.config.workspace_root,
                ws_promote_root,
            ):
                if base_dir_item is None or not str(base_dir_item).strip():
                    continue
                b_exp = Path(str(base_dir_item)).expanduser()
                for b_cand in (
                    Path(os.path.normpath(os.path.abspath(str(b_exp)))),
                    b_exp.resolve(strict=False),
                ):
                    for dec_name in ("decisions.yaml", "decisions.yml", "decisions.d"):
                        _add_promote_blocked(b_cand / dec_name)

            for cfg_dir_item in promote_cfg_dirs:
                if cfg_dir_item is None or not str(cfg_dir_item).strip():
                    continue
                c_exp = Path(str(cfg_dir_item)).expanduser()
                for c_cand in (
                    Path(os.path.normpath(os.path.abspath(str(c_exp)))),
                    c_exp.resolve(strict=False),
                ):
                    for cfg_name in ("config.yaml", "config.yml", "scoring.json", "tn_triage.json", "vpp.toml"):
                        _add_promote_blocked(c_cand / cfg_name)

            for cand_assets_cmp in (
                _norm_path_for_compare(assets_res_chk),
                _norm_path_for_compare(assets_abs_chk),
            ):
                for blocked_p in promote_blocked:
                    blocked_cmp = _norm_path_for_compare(blocked_p)
                    if (
                        cand_assets_cmp == blocked_cmp
                        or cand_assets_cmp.is_relative_to(blocked_cmp)
                        or blocked_cmp.is_relative_to(cand_assets_cmp)
                    ):
                        raise FilePathError(
                            f"Refusing protected workspace config path for Assets Config: {assets_raw.name}"
                        )
            assets_pfh = self.dispatcher._pfh_for_assets(assets_raw)
            assets_is_dir = False
            st_assets = _safe_lstat_optional(assets_raw, label="Assets Config")
            if st_assets is not None:
                if stat.S_ISLNK(st_assets.st_mode):
                    raise FilePathError(f"Refusing symlink Assets Config: {assets_raw}")
                if stat.S_ISDIR(st_assets.st_mode):
                    assets_is_dir = True
                    assets_target = assets_pfh.ensure_readable_dir(assets_raw, label="Assets Config", log=False)
                    assets_pfh.ensure_writable_file(
                        assets_target / ".vpp.lock",
                        label="Assets Config lock file",
                        create_parents=False,
                        overwrite=True,
                        log=False,
                    )
                elif stat.S_ISREG(st_assets.st_mode):
                    assets_target = assets_pfh.ensure_writable_file(
                        assets_raw,
                        label="Assets Config",
                        create_parents=False,
                        overwrite=True,
                    )
                else:
                    raise FilePathError(f"Refusing non-regular file for Assets Config: {assets_raw}")
            elif assets_raw.name.endswith(".d"):
                assets_is_dir = True
                assets_target = _authorize_uncreated_overlay_dir_for_gui(
                    assets_pfh, assets_raw, label="Assets Config"
                )
            else:
                assets_target = _authorize_uncreated_yaml_file_for_gui(
                    assets_pfh, assets_raw, label="Assets Config"
                )
            self._assert_not_inside_template_dir(assets_target, label="Assets Config")

            with self.dispatcher._open_db_ro() as probe_db:
                probe_runs = list_runs(probe_db)
                probe_run_id: Optional[str] = None
                if probe_runs:
                    probe_run_id, _, _ = _resolve_run_id(probe_db, requested_run)
                elif requested_run is not None and str(requested_run).strip():
                    raise ValueError(f"Run '{requested_run}' does not exist in workspace.")
                if asset_id and not (cidrs or hostnames or uris or images or repos or aliases):
                    if not probe_run_id:
                        raise ValueError("No runs recorded in DuckDB workspace.")
                    if (
                        probe_db.execute(
                            "SELECT 1 FROM assets WHERE run_id = ? AND asset_id = ?",
                            [probe_run_id, asset_id],
                        ).fetchone()
                        is None
                    ):
                        raise ValueError(f"Asset '{asset_id}' was not found in run '{probe_run_id}'.")

            safe_assets_label = _safe_display_basename(assets_target) or "assets.yaml"
            pre_lock_assets_st = _safe_lstat_optional(assets_target, label="Assets Config")
            if (
                expected_sha is not None
                and expected_sha != ABSENT_OCC_SENTINEL
                and pre_lock_assets_st is None
            ):
                raise OccConflictError(
                    f"Optimistic concurrency conflict on {safe_assets_label}: expected {expected_sha}, "
                    "current on-disk digest is absent.",
                    expected_sha256=expected_sha,
                    current_sha256=None,
                    diagnostic=diag_occ_conflict(
                        safe_assets_label,
                        expected_sha256=expected_sha,
                        current_sha256=None,
                        surface="gui",
                    ).to_dict(),
                )
            bundle, paths = self.dispatcher._resolve_active_config_bundle_and_paths()

            written_fragment_path: Optional[Path] = None
            with locked_yaml_target(
                assets_target,
                label="Assets Config",
                pfh=assets_pfh,
                is_dir=assets_is_dir,
                unlink_if_created_on_error=True,
            ) as locked_assets:
                locked_assets_label = _safe_display_basename(locked_assets) or safe_assets_label
                if expected_sha == ABSENT_OCC_SENTINEL:
                    if not assets_is_dir:
                        if _safe_lstat_optional(locked_assets, label="Assets Config") is not None:
                            cur_sha = compute_yaml_target_sha256(
                                locked_assets, label="Assets Config", pfh=assets_pfh, prefixed=True
                            )
                            raise OccConflictError(
                                f"Optimistic concurrency conflict on {locked_assets_label}: expected absent, "
                                f"current on-disk digest is {cur_sha}.",
                                expected_sha256=ABSENT_OCC_SENTINEL,
                                current_sha256=cur_sha,
                                diagnostic=diag_occ_conflict(
                                    locked_assets_label,
                                    expected_sha256=ABSENT_OCC_SENTINEL,
                                    current_sha256=cur_sha,
                                    surface="gui",
                                ).to_dict(),
                            )
                    else:
                        _, existing_overlays = discover_yaml_overlay_files(
                            locked_assets, label="Assets Config", pfh=assets_pfh
                        )
                        if existing_overlays:
                            cur_sha = compute_yaml_target_sha256(
                                locked_assets, label="Assets Config", pfh=assets_pfh, prefixed=True
                            )
                            raise OccConflictError(
                                f"Optimistic concurrency conflict on {locked_assets_label}: expected absent, "
                                f"current on-disk digest is {cur_sha}.",
                                expected_sha256=ABSENT_OCC_SENTINEL,
                                current_sha256=cur_sha,
                                diagnostic=diag_occ_conflict(
                                    locked_assets_label,
                                    expected_sha256=ABSENT_OCC_SENTINEL,
                                    current_sha256=cur_sha,
                                    surface="gui",
                                ).to_dict(),
                            )
                elif expected_sha is not None:
                    current_sha256: Optional[str] = None
                    if assets_is_dir or _safe_lstat_optional(locked_assets, label="Assets Config") is not None:
                        current_sha256 = compute_yaml_target_sha256(
                            locked_assets, label="Assets Config", pfh=assets_pfh, prefixed=True
                        )
                    if current_sha256 is None or not hmac.compare_digest(expected_sha, current_sha256):
                        raise OccConflictError(
                            f"Optimistic concurrency conflict on {locked_assets_label}: expected {expected_sha}, "
                            f"current on-disk digest is {current_sha256 or 'absent'}.",
                            expected_sha256=expected_sha,
                            current_sha256=current_sha256,
                            diagnostic=diag_occ_conflict(
                                locked_assets_label,
                                expected_sha256=expected_sha,
                                current_sha256=current_sha256,
                                surface="gui",
                            ).to_dict(),
                        )

                existing_decisions_reg: Optional[DecisionsRegistry] = None
                raw_dec_path = self._resolve_existing_decisions_path()
                if raw_dec_path is not None:
                    dec_pfh = self.dispatcher._pfh_for_decisions(raw_dec_path)
                    discover_yaml_overlay_files(raw_dec_path, label="Decisions Config", pfh=dec_pfh)
                    existing_decisions_reg = DecisionsRegistry.from_file(raw_dec_path, pfh=dec_pfh)

                target_run_id: Optional[str] = None
                ledger_appended = 0
                assets_matched_count = 0
                from vulnparse_pin.core.deferral_tx import (
                    _capture_parent_dir_identity,
                    _parent_identity_matches,
                )
                write_file_target: Optional[Path] = None
                existed_before = False
                orig_parent_identity: Optional[Tuple[int, int]] = None
                orig_bytes: Optional[bytes] = None
                db_snapshot = None
                yaml_mutated = False
                rolled_back = False

                try:
                    with self.dispatcher._open_db_rw() as db:
                        runs = list_runs(db)
                        run_meta: Dict[str, Any] = {}
                        if runs:
                            target_run_id, run_meta, _ = _resolve_run_id(db, requested_run)
                        elif requested_run is not None and str(requested_run).strip():
                            raise ValueError(f"Run '{requested_run}' does not exist in workspace.")

                        # Hydrate selectors from DuckDB asset row when asset_id is supplied without explicit selectors
                        if asset_id and target_run_id and not (cidrs or hostnames or uris or images or repos or aliases):
                            a_row = db.execute(
                                """
                                SELECT ip_address, hostname, target_uri, image_or_repo
                                FROM assets WHERE run_id = ? AND asset_id = ?
                                """,
                                [target_run_id, asset_id],
                            ).fetchone()
                            if a_row is None:
                                raise ValueError(f"Asset '{asset_id}' was not found in run '{target_run_id}'.")
                            if a_row[0]:
                                clean_ip = _strip_ansi_fallback(str(a_row[0])).strip()
                                if clean_ip:
                                    cidrs.append(_normalize_cidr_entry(clean_ip))
                            if a_row[1]:
                                clean_h = _strip_ansi_fallback(str(a_row[1])).strip()
                                if clean_h:
                                    hostnames.append(clean_h)
                            if a_row[2]:
                                clean_u = _strip_ansi_fallback(str(a_row[2])).strip()
                                if clean_u:
                                    uris.append(clean_u)
                            if a_row[3]:
                                clean_i = _strip_ansi_fallback(str(a_row[3])).strip()
                                if clean_i:
                                    images.append(clean_i)

                        rule_id, rule_entry = _assemble_asset_rule_entry(parsed, id_prefix="promoted")

                        if assets_is_dir:
                            write_file_target, _ = _resolve_directory_asset_rule_target(
                                locked_assets, rule_id, pfh=assets_pfh
                            )
                            written_fragment_path = write_file_target
                        else:
                            write_file_target = locked_assets

                        existed_before = _safe_lstat_optional(write_file_target, label="Assets Config") is not None
                        orig_parent_identity = _capture_parent_dir_identity(write_file_target)
                        if existed_before:
                            orig_bytes = read_regular_yaml_bytes_safe(
                                write_file_target,
                                label="Assets Config",
                                pfh=assets_pfh,
                            )

                        db_snapshot = (
                            snapshot_db_run_state(
                                db,
                                target_run_id,
                                run_columns=("assets_sha256", "manifest_digest"),
                                tables=(
                                    "assets",
                                    "findings",
                                    "scores",
                                    "triage_decisions",
                                    "remediation_actions",
                                    "remediation_action_findings",
                                    "ledger_events",
                                ),
                            )
                            if runs and target_run_id is not None
                            else None
                        )

                        try:
                            promote_fn = None
                            try:
                                from vulnparse_pin.core.inventory_compiler import promote_shadow_asset_rule as promote_fn
                            except ImportError:
                                promote_fn = None

                            promoted_ok = False
                            saved_rule: Dict[str, Any] = dict(rule_entry)
                            if callable(promote_fn):
                                primary_ip = cidrs[0].split("/", 1)[0] if cidrs else None
                                ok_call, res = _invoke_with_matching_kwargs(
                                    promote_fn,
                                    {
                                        "assets_path": write_file_target,
                                        "path": write_file_target,
                                        "output_path": write_file_target,
                                        "rule": rule_entry,
                                        "entry": rule_entry,
                                        "rule_id": rule_id,
                                        "id": rule_id,
                                        "db": db,
                                        "run_id": target_run_id,
                                        "asset_id": asset_id,
                                        "ip_address": primary_ip,
                                        "ip": primary_ip,
                                        "cidr": cidrs[0] if cidrs else None,
                                        "cidrs": cidrs or None,
                                        "hostnames": hostnames or None,
                                        "hostname": hostnames[0] if hostnames else None,
                                        "uris": uris or None,
                                        "target_uri": uris[0] if uris else None,
                                        "images": images or None,
                                        "image_or_repo": images[0] if images else None,
                                        "repos": repos or None,
                                        "aliases": aliases or None,
                                        "criticality": criticality,
                                        "internet_facing": internet_facing,
                                        "owner": owner,
                                        "env": env_list or None,
                                        "tags": tags or None,
                                        "pfh": assets_pfh,
                                        "hold_lock": False,
                                    },
                                )
                                if ok_call:
                                    promoted_ok = True
                                    if res is not None and not isinstance(res, (Path, str)):
                                        res_dict = _coerce_result_dict(res)
                                        cand = res_dict.get("rule") if isinstance(res_dict.get("rule"), dict) else res_dict
                                        if isinstance(cand, dict) and cand:
                                            saved_rule = dict(cand)
                                            if isinstance(saved_rule.get("id"), str) and saved_rule["id"].strip():
                                                rule_id = saved_rule["id"].strip()

                            if not promoted_ok:
                                saved_rule = _upsert_asset_rule_fallback(
                                    write_file_target, rule_entry, pfh=assets_pfh, hold_lock=False
                                )
                            yaml_mutated = True

                            # Fail-closed single-pass validation + SHA-256 of full merged assets target (file or assets.d/)
                            matcher, assets_sha256 = AssetContextMatcher.from_file_with_sha256(
                                locked_assets, pfh=assets_pfh, prefixed=True
                            )

                            if runs and target_run_id is not None:
                                aliases_by_asset: Dict[str, List[str]] = {}
                                if _table_exists(db.conn, "asset_aliases"):
                                    for aid_al, aval in db.execute(
                                        "SELECT asset_id, alias_value FROM asset_aliases WHERE run_id = ?",
                                        [target_run_id],
                                    ).fetchall():
                                        if aid_al and aval:
                                            aliases_by_asset.setdefault(str(aid_al), []).append(str(aval))

                                asset_rows = db.execute(
                                    """
                                    SELECT asset_id, hostname, ip_address, target_uri, image_or_repo,
                                           internet_facing, declared_criticality, owner, env_tags_json,
                                           inventory_status, matched_rule_id
                                    FROM assets
                                    WHERE run_id = ?
                                    """,
                                    [target_run_id],
                                ).fetchall()
                                defined_rule_ids_lower = {r.rule_id.lower() for r in matcher.rules}

                                with db.transaction():
                                    db.execute(
                                        "UPDATE runs SET assets_sha256 = ?, manifest_digest = NULL WHERE run_id = ?",
                                        [assets_sha256, target_run_id],
                                    )
                                    for (
                                        aid_val,
                                        h_val,
                                        ip_val,
                                        uri_val,
                                        img_val,
                                        prev_facing,
                                        prev_crit,
                                        prev_owner,
                                        prev_env_json,
                                        prev_inv_status,
                                        prev_matched_rule_id,
                                    ) in asset_rows:
                                        live_ctx = matcher.resolve(
                                            ip=ip_val,
                                            hostname=h_val,
                                            target_uri=uri_val,
                                            image_or_repo=img_val,
                                            asset_id=aid_val,
                                        )
                                        if live_ctx.inventory_status != "matched":
                                            for alias_val in aliases_by_asset.get(str(aid_val), ()):
                                                probe = matcher.resolve(asset_id=alias_val)
                                                if probe.inventory_status == "matched":
                                                    live_ctx = probe
                                                    break

                                        if live_ctx.inventory_status == "matched" and live_ctx.matched_rule_id:
                                            assets_matched_count += 1
                                            new_facing = (
                                                live_ctx.internet_facing
                                                if live_ctx.internet_facing is not None
                                                else prev_facing
                                            )
                                            new_crit = (
                                                live_ctx.declared_criticality
                                                if live_ctx.declared_criticality is not None
                                                else prev_crit
                                            )
                                            new_owner = live_ctx.owner if live_ctx.owner is not None else prev_owner
                                            if live_ctx.env_tags or live_ctx.tags:
                                                new_env_json = json.dumps(
                                                    {"env": list(live_ctx.env_tags), "tags": dict(live_ctx.tags)},
                                                    sort_keys=True,
                                                    allow_nan=False,
                                                )
                                            else:
                                                new_env_json = prev_env_json
                                            db.execute(
                                                """
                                                UPDATE assets
                                                SET inventory_status = 'matched',
                                                    matched_rule_id = ?,
                                                    internet_facing = ?,
                                                    declared_criticality = ?,
                                                    owner = ?,
                                                    env_tags_json = ?
                                                WHERE run_id = ? AND asset_id = ?
                                                """,
                                                [
                                                    live_ctx.matched_rule_id,
                                                    new_facing,
                                                    new_crit,
                                                    new_owner,
                                                    new_env_json,
                                                    target_run_id,
                                                    aid_val,
                                                ],
                                            )
                                        elif (
                                            prev_matched_rule_id
                                            and str(prev_matched_rule_id).strip().lower() in defined_rule_ids_lower
                                        ):
                                            db.execute(
                                                """
                                                UPDATE assets
                                                SET inventory_status = 'unmatched_shadow',
                                                    matched_rule_id = NULL
                                                WHERE run_id = ? AND asset_id = ?
                                                """,
                                                [target_run_id, aid_val],
                                            )
                                        elif prev_inv_status == "matched":
                                            assets_matched_count += 1

                                eff_decisions = merge_decisions_registries(existing_decisions_reg, matcher.inline_decisions_registry())
                                ledger = LedgerService()
                                services = Services(
                                    db=db,
                                    run_id=target_run_id,
                                    decisions_registry=eff_decisions,
                                    ledger=ledger,
                                )
                                ctx = RunContext(
                                    paths=paths,
                                    pfh=self.pfh,
                                    logger=_build_silent_mcp_logger(),
                                    services=services,
                                    db=db,
                                    run_id=target_run_id,
                                    decisions_registry=eff_decisions,
                                )
                                f_count = db.execute(
                                    "SELECT COUNT(*) FROM findings WHERE run_id = ?", [target_run_id]
                                ).fetchone()[0]
                                if int(f_count or 0) > 0:
                                    ScoringV3Pass(
                                        bundle.scoring_policy,
                                        ml_policy=getattr(bundle, "ml_policy", None),
                                    ).run(ctx)
                                    TriageDecisionPass(
                                        bundle.triage_policy,
                                        profile=run_meta.get("profile") or "default",
                                        decisions_registry=eff_decisions,
                                    ).run(ctx)
                                    RemediationPass().run(ctx)

                                promo_dest_label = (
                                    f"{locked_assets.name}/{write_file_target.name}"
                                    if assets_is_dir
                                    else locked_assets.name
                                )
                                promo_evidence: Dict[str, Any] = {
                                    "rule_id": rule_id,
                                    "asset_id": asset_id,
                                    "rule": saved_rule,
                                    "assets_sha256": assets_sha256,
                                    "matched_assets_after": assets_matched_count,
                                }
                                if written_fragment_path is not None:
                                    promo_evidence["written_fragment_path"] = str(written_fragment_path)
                                ledger.append_event(
                                    component="GUI",
                                    event_type="GUI_ASSET_RULE_PROMOTED",
                                    subject_ref=f"asset_rule:{rule_id}",
                                    reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                                    reason_text=(
                                        f"GUI promoted shadow asset rule '{rule_id}' into {promo_dest_label}."
                                    ),
                                    evidence=promo_evidence,
                                )
                                ledger_appended = _append_rechained_ledger_events_to_db(db, target_run_id, ctx)
                        except BaseException as orig_exc:
                            rb_errors: List[str] = []
                            if db_snapshot is not None:
                                try:
                                    restore_db_run_snapshot(db, db_snapshot)
                                except Exception as db_rb_exc:
                                    rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                            if yaml_mutated or _parent_identity_matches(write_file_target, orig_parent_identity):
                                try:
                                    rollback_yaml_file_safely(
                                        write_file_target,
                                        existed_before=existed_before,
                                        orig_bytes=orig_bytes,
                                        pfh=assets_pfh,
                                        label="Assets Config",
                                        expected_parent_identity=orig_parent_identity,
                                    )
                                except Exception as yaml_rb_exc:
                                    rb_errors.append(f"{write_file_target.name} rollback failed: {yaml_rb_exc}")
                            rolled_back = True
                            if rb_errors:
                                raise RuntimeError(
                                    f"Rollback error after {type(orig_exc).__name__} ({orig_exc}): {'; '.join(rb_errors)}"
                                ) from orig_exc
                            raise
                except BaseException as close_exc:
                    if not rolled_back and (yaml_mutated or db_snapshot is not None):
                        close_rb_errors: List[str] = []
                        if db_snapshot is not None:
                            try:
                                with self.dispatcher._open_db_rw() as rb_db:
                                    restore_db_run_snapshot(rb_db, db_snapshot)
                            except Exception as db_rb_exc:
                                close_rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                        if write_file_target is not None and (
                            yaml_mutated or _parent_identity_matches(write_file_target, orig_parent_identity)
                        ):
                            try:
                                rollback_yaml_file_safely(
                                    write_file_target,
                                    existed_before=existed_before,
                                    orig_bytes=orig_bytes,
                                    pfh=assets_pfh,
                                    label="Assets Config",
                                    expected_parent_identity=orig_parent_identity,
                                )
                            except Exception as yaml_rb_exc:
                                close_rb_errors.append(f"{write_file_target.name} rollback failed: {yaml_rb_exc}")
                        if close_rb_errors:
                            raise RuntimeError(
                                f"Rollback error after DB close {type(close_exc).__name__} ({close_exc}): "
                                f"{'; '.join(close_rb_errors)}"
                            ) from close_exc
                    raise
            self._invalidate_workflow_caches()

        promo_res: Dict[str, Any] = {
            "rule_id": rule_id,
            "rule": saved_rule,
            "assets_path": str(assets_target),
            "assets_sha256": assets_sha256,
            "run_id": target_run_id,
            "matched_assets_after": assets_matched_count,
            "ledger_event_type": "GUI_ASSET_RULE_PROMOTED",
            "ledger_events_appended": ledger_appended,
        }
        if written_fragment_path is not None:
            promo_res["written_fragment_path"] = str(written_fragment_path)
        return promo_res


class VppGuiHttpServer(BoundedThreadingHTTPServer):
    """Fail-closed ThreadingHTTPServer for the local VulnParse-Pin GUI workbench."""

    def __init__(
        self,
        server_address: Tuple[str, int],
        gui_app: VppGuiApp,
        policy: HttpSecurityPolicy,
        *,
        max_concurrency: int = MAX_HTTP_CONCURRENCY,
        request_timeout: float = HTTP_SOCKET_TIMEOUT,
    ) -> None:
        self.gui_app = gui_app
        self.csrf_token = secrets.token_urlsafe(32)
        super().__init__(
            server_address,
            _VppGuiHttpHandler,
            policy,
            max_concurrency=max_concurrency,
            request_timeout=request_timeout,
        )

    def _format_busy_payload(self) -> Dict[str, Any]:
        return {"ok": False, "error": self.busy_error_message}

    def _busy_extra_headers(self) -> Tuple[Tuple[str, str], ...]:
        return (("Referrer-Policy", "no-referrer"),)


class _VppGuiHttpHandler(HardenedLocalHttpHandlerBase):
    """Hardened HTTP/1.1 handler for the VulnParse-Pin local GUI workbench."""

    require_origin_on_mutating = False
    extra_security_headers = (("Referrer-Policy", "no-referrer"),)
    extra_single_headers = ("X-VPP-CSRF", "Referer", "If-Match", "If-None-Match")

    def _format_error_payload(self, status: int, message: str) -> Dict[str, Any]:
        return {"ok": False, "error": str(message)}

    def _require_mutating_origin(self) -> bool:
        """Require a single allowlisted Origin header on mutating browser requests (REST and /api/rpc)."""
        ok_origin, origin_val = self._check_single_header("Origin")
        if not ok_origin:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Origin header.")
            return False
        if origin_val is None:
            self._send_http_error(
                HTTPStatus.FORBIDDEN,
                "Forbidden: missing Origin header on mutating browser request.",
            )
            return False
        policy: HttpSecurityPolicy = getattr(self.server, "security_policy")
        if not policy.check_origin(origin_val):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: untrusted Origin header.")
            return False
        return True

    def _check_browser_referer_origin(self) -> bool:
        """Fail-closed validation of optional `Referer` header on mutating requests."""
        ok_ref, ref_val = self._check_single_header("Referer")
        if not ok_ref:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Referer header.")
            return False
        if ref_val is None:
            return True
        ref_str = ref_val.strip(" \t")
        if (
            not ref_str
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in ref_str)
        ):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: untrusted Referer header.")
            return False
        try:
            parsed = urlsplit(ref_str)
        except ValueError:
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: untrusted Referer header.")
            return False
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or parsed.netloc.endswith(":")
            or parsed.username is not None
            or parsed.password is not None
            or "\\" in parsed.netloc
            or "@" in parsed.netloc
        ):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: untrusted Referer header.")
            return False
        policy: HttpSecurityPolicy = getattr(self.server, "security_policy")
        if not policy.check_origin(f"{parsed.scheme}://{parsed.netloc}"):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: untrusted Referer header.")
            return False
        return True

    def do_GET(self) -> None:
        if not getattr(self, "_security_checked", False) and not self._enforce_security():
            return
        if not self._reject_body_headers_on_bodyless():
            return

        req_path = self.path.split("?", 1)[0]
        gui_app: VppGuiApp = getattr(self.server, "gui_app")
        csrf_token: str = getattr(self.server, "csrf_token")
        cfg = gui_app.config

        if req_path in ("/", "/index.html"):
            db_display = _safe_display_basename(cfg.db_path)
            config_display = _safe_display_basename(cfg.workspace_config_path)
            doc = render_workbench_html(
                mode="loopback",
                csrf_token=csrf_token,
                allow_write=bool(cfg.allow_write),
                initial_run_id=cfg.run_id,
                db_display=db_display,
                config_display=config_display,
                offline=bool(cfg.offline),
            )
            self._send_bytes(
                int(HTTPStatus.OK),
                "text/html; charset=utf-8",
                doc.encode("utf-8"),
                extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
            )
            return

        if req_path in _LOOPBACK_JS_ASSETS:
            asset_name = _LOOPBACK_JS_ASSETS[req_path]
            try:
                from importlib import resources as _il_resources

                js_bytes = (
                    _il_resources.files("vulnparse_pin.ui.assets")
                    .joinpath(asset_name)
                    .read_bytes()
                )
            except Exception:
                self._send_http_error(HTTPStatus.NOT_FOUND, f"Not Found: {req_path}")
                return
            self._send_bytes(
                int(HTTPStatus.OK),
                "application/javascript; charset=utf-8",
                js_bytes,
                extra_headers={
                    "Content-Security-Policy": _GUI_CSP_HEADER,
                },
            )
            return

        if req_path in ("/api/jira/zombies", "/api/workflows/decisions/export", "/api/workflows/unassigned-assets"):
            ok_sfs, sfs_val = self._check_single_header("Sec-Fetch-Site")
            if not ok_sfs:
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Sec-Fetch-Site header.")
                return
            policy: HttpSecurityPolicy = getattr(self.server, "security_policy")
            if sfs_val is not None and not policy.check_sec_fetch_site(sfs_val, mutating=True):
                self._send_http_error(
                    HTTPStatus.FORBIDDEN,
                    f"Forbidden: cross-site Sec-Fetch-Site rejected on {req_path}.",
                )
                return
            ok_csrf, csrf_val = self._check_single_header("X-VPP-CSRF")
            if not ok_csrf:
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate X-VPP-CSRF header.")
                return
            expected_csrf: str = getattr(self.server, "csrf_token")
            if not csrf_val or not hmac.compare_digest(
                str(csrf_val).strip().encode("utf-8"),
                expected_csrf.encode("utf-8"),
            ):
                self._send_http_error(
                    HTTPStatus.FORBIDDEN,
                    f"Forbidden: {req_path} requires a valid X-VPP-CSRF token.",
                )
                return

            parsed_url = urlsplit(self.path)
            qs = parse_qs(parsed_url.query, keep_blank_values=True)
            allowed_qs = (
                {"run_id", "refresh"}
                if req_path == "/api/jira/zombies"
                else ({"format", "run_id"} if req_path == "/api/workflows/decisions/export" else {"run_id"})
            )
            unknown_qs = set(qs.keys()) - allowed_qs
            if unknown_qs:
                self._send_http_error(
                    HTTPStatus.BAD_REQUEST,
                    f"Bad Request: unsupported query parameter(s): {', '.join(sorted(unknown_qs))}.",
                )
                return
            rpc_params: Dict[str, Any] = {}
            for qk in ("run_id", "format"):
                if qk in qs:
                    if len(qs[qk]) != 1:
                        self._send_http_error(HTTPStatus.BAD_REQUEST, f"Bad Request: duplicate {qk} query parameter.")
                        return
                    qv = str(qs[qk][0]).strip()
                    if not qv or "\x00" in qv or len(qv) > 256:
                        self._send_http_error(HTTPStatus.BAD_REQUEST, f"Bad Request: invalid {qk} query parameter.")
                        return
                    rpc_params[qk] = qv
            if "refresh" in qs:
                if len(qs["refresh"]) != 1:
                    self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate refresh query parameter.")
                    return
                rv = str(qs["refresh"][0]).strip().lower()
                if rv in ("1", "true", "yes"):
                    rpc_params["refresh"] = True
                elif rv in ("0", "false", "no"):
                    rpc_params["refresh"] = False
                else:
                    self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: invalid refresh query parameter.")
                    return

            method_map_get = {
                "/api/jira/zombies": "gui_jira_zombies",
                "/api/workflows/decisions/export": "gui_workflow_decisions_export",
                "/api/workflows/unassigned-assets": "gui_workflow_unassigned_assets",
            }
            try:
                payload = gui_app.dispatch(method_map_get[req_path], rpc_params)
            except FileNotFoundError as exc:
                self._send_json_obj(
                    int(HTTPStatus.NOT_FOUND),
                    {"ok": False, "error": _redact_http_error_message(str(exc), config=cfg, pfh=gui_app.pfh)},
                    extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
                )
                return
            except (PermissionError, FilePermissionError, ToolDisabledError, JiraOfflineError) as exc:
                self._send_json_obj(
                    int(HTTPStatus.FORBIDDEN),
                    {"ok": False, "error": _redact_http_error_message(str(exc), config=cfg, pfh=gui_app.pfh)},
                    extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
                )
                return
            except (ValueError, FilePathError, JiraError, VppError) as exc:
                self._send_json_obj(
                    int(HTTPStatus.BAD_REQUEST),
                    {"ok": False, "error": _redact_http_error_message(str(exc), config=cfg, pfh=gui_app.pfh)},
                    extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
                )
                return
            except Exception as exc:
                _GUI_LOGGER.error("GET %s failed: %s", req_path, type(exc).__name__)
                self._send_json_obj(
                    int(HTTPStatus.INTERNAL_SERVER_ERROR),
                    {"ok": False, "error": f"Failed to execute {req_path}."},
                    extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
                )
                return
            self._send_json_obj(
                int(HTTPStatus.OK),
                {"ok": True, **payload},
                extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
            )
            return

        if req_path == "/api/jira/status":
            parsed_url = urlsplit(self.path)
            qs = parse_qs(parsed_url.query, keep_blank_values=True)
            unknown_qs = set(qs.keys()) - {"run_id", "include_metadata", "refresh"}
            if unknown_qs:
                self._send_http_error(
                    HTTPStatus.BAD_REQUEST,
                    f"Bad Request: unsupported query parameter(s): {', '.join(sorted(unknown_qs))}.",
                )
                return
            rpc_params: Dict[str, Any] = {}
            raw_run_vals = qs.get("run_id")
            if raw_run_vals is not None:
                if len(raw_run_vals) != 1:
                    self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate run_id query parameter.")
                    return
                rid_val = str(raw_run_vals[0]).strip()
                if not rid_val or "\x00" in rid_val or len(rid_val) > 256:
                    self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: invalid run_id query parameter.")
                    return
                rpc_params["run_id"] = rid_val
            for bool_param in ("include_metadata", "refresh"):
                vals = qs.get(bool_param)
                if vals is not None:
                    if len(vals) != 1:
                        self._send_http_error(HTTPStatus.BAD_REQUEST, f"Bad Request: duplicate {bool_param} query parameter.")
                        return
                    norm_bool = str(vals[0]).strip().lower()
                    if norm_bool in ("1", "true", "yes"):
                        rpc_params[bool_param] = True
                    elif norm_bool in ("0", "false", "no"):
                        rpc_params[bool_param] = False
                    else:
                        self._send_http_error(
                            HTTPStatus.BAD_REQUEST,
                            f"Bad Request: invalid boolean value for {bool_param} query parameter.",
                        )
                        return
            if rpc_params.get("refresh"):
                ok_csrf, csrf_val = self._check_single_header("X-VPP-CSRF")
                if not ok_csrf:
                    self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate X-VPP-CSRF header.")
                    return
                expected_csrf: str = getattr(self.server, "csrf_token")
                if not csrf_val or not hmac.compare_digest(
                    str(csrf_val).strip().encode("utf-8"),
                    expected_csrf.encode("utf-8"),
                ):
                    self._send_http_error(
                        HTTPStatus.FORBIDDEN,
                        "Forbidden: refresh=1 requires a valid X-VPP-CSRF token.",
                    )
                    return
            try:
                payload = gui_app.dispatch("gui_jira_status", rpc_params)
            except (PermissionError, FilePermissionError, ToolDisabledError, JiraOfflineError) as exc:
                self._send_json_obj(
                    int(HTTPStatus.FORBIDDEN),
                    {
                        "ok": False,
                        "error": _redact_http_error_message(
                            str(exc), config=cfg, pfh=gui_app.pfh
                        ),
                    },
                    extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
                )
                return
            except (ValueError, FilePathError, FileNotFoundError, VppError) as exc:
                self._send_json_obj(
                    int(HTTPStatus.BAD_REQUEST),
                    {
                        "ok": False,
                        "error": _redact_http_error_message(
                            str(exc), config=cfg, pfh=gui_app.pfh
                        ),
                    },
                    extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
                )
                return
            except Exception as exc:
                _GUI_LOGGER.error("GET /api/jira/status failed: %s", type(exc).__name__)
                self._send_json_obj(
                    int(HTTPStatus.INTERNAL_SERVER_ERROR),
                    {"ok": False, "error": "Failed to load Jira status."},
                    extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
                )
                return
            self._send_json_obj(
                int(HTTPStatus.OK),
                {"ok": True, **payload},
                extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
            )
            return

        if req_path == "/healthz":
            config_display = _safe_display_basename(cfg.workspace_config_path)
            health_payload: Dict[str, Any] = {
                "status": "ok",
                "mode": "gui",
                "version": __version__,
                "allow_write": bool(cfg.allow_write),
            }
            if config_display is not None:
                health_payload["workspace_config"] = config_display
            self._send_json_obj(int(HTTPStatus.OK), health_payload)
            return

        if req_path == "/api/triage-runs":
            parsed_url = urlsplit(self.path)
            qs = parse_qs(parsed_url.query, keep_blank_values=True)
            unknown_qs = set(qs.keys()) - {"run_id", "limit"}
            if unknown_qs:
                self._send_http_error(
                    HTTPStatus.BAD_REQUEST,
                    f"Bad Request: unsupported query parameter(s): {', '.join(sorted(unknown_qs))}.",
                )
                return
            rpc_params: Dict[str, Any] = {}
            raw_run_vals = qs.get("run_id")
            if raw_run_vals is not None:
                if len(raw_run_vals) != 1:
                    self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate run_id query parameter.")
                    return
                rid_val = str(raw_run_vals[0]).strip()
                if not rid_val or "\x00" in rid_val or len(rid_val) > 256:
                    self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: invalid run_id query parameter.")
                    return
                rpc_params["run_id"] = rid_val
            raw_limit_vals = qs.get("limit")
            if raw_limit_vals is not None:
                if len(raw_limit_vals) != 1:
                    self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate limit query parameter.")
                    return
                try:
                    lim_val = int(str(raw_limit_vals[0]).strip())
                except ValueError:
                    self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: limit must be an integer.")
                    return
                if lim_val < 1 or lim_val > 200:
                    self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: limit must be between 1 and 200.")
                    return
                rpc_params["limit"] = lim_val
            try:
                payload = gui_app.dispatch("vpp_list_triage_runs", rpc_params)
            except (PermissionError, FilePermissionError, ToolDisabledError) as exc:
                self._send_json_obj(
                    int(HTTPStatus.FORBIDDEN),
                    {
                        "ok": False,
                        "error": _redact_http_error_message(
                            str(exc), config=cfg, pfh=gui_app.pfh
                        ),
                    },
                    extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
                )
                return
            except (ValueError, FilePathError, FileNotFoundError, VppError) as exc:
                self._send_json_obj(
                    int(HTTPStatus.BAD_REQUEST),
                    {
                        "ok": False,
                        "error": _redact_http_error_message(
                            str(exc), config=cfg, pfh=gui_app.pfh
                        ),
                    },
                    extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
                )
                return
            except Exception as exc:
                _GUI_LOGGER.exception("GET /api/triage-runs failed: %s", exc)
                self._send_json_obj(
                    int(HTTPStatus.INTERNAL_SERVER_ERROR),
                    {"ok": False, "error": "Failed to load forensic triage runs."},
                    extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
                )
                return
            self._send_json_obj(
                int(HTTPStatus.OK),
                {"ok": True, **payload},
                extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
            )
            return

        self._send_http_error(HTTPStatus.NOT_FOUND, f"Not Found: {req_path}")

    def do_POST(self) -> None:
        if not getattr(self, "_security_checked", False) and not self._enforce_security():
            return

        req_path = self.path.split("?", 1)[0]

        # Dedicated bounded streaming multipart route for Overlay #2 ("Drop & Diff")
        # Branched BEFORE JSON/4-MiB body read so MAX_MESSAGE_BYTES stays intact on /api/rpc
        # and unread/rejected uploads force close_connection=True (preventing HTTP/1.1 smuggling).
        if req_path == "/api/workflows/drop-ingest":
            gui_app_drop: VppGuiApp = getattr(self.server, "gui_app")
            cfg_drop = gui_app_drop.config
            prior_close_conn = bool(getattr(self, "close_connection", False))
            # Fail closed on keep-alive: any early exit, error, or BaseException closes the socket.
            self.close_connection = True

            def _reject_drop(status_code: int, message: str) -> None:
                self.close_connection = True
                self._send_json_obj(
                    int(status_code),
                    {
                        "ok": False,
                        "error": _redact_http_error_message(
                            message, config=cfg_drop, pfh=gui_app_drop.pfh
                        ),
                    },
                    extra_headers={
                        "Connection": "close",
                        "Content-Security-Policy": _GUI_CSP_HEADER,
                    },
                )

            if not self._require_mutating_origin():
                return
            if not self._check_browser_referer_origin():
                return

            ok_csrf, csrf_val = self._check_single_header("X-VPP-CSRF")
            if not ok_csrf:
                _reject_drop(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate X-VPP-CSRF header.")
                return
            expected_csrf_drop: str = getattr(self.server, "csrf_token")
            if not csrf_val or not hmac.compare_digest(
                str(csrf_val).strip().encode("utf-8"),
                expected_csrf_drop.encode("utf-8"),
            ):
                _reject_drop(HTTPStatus.FORBIDDEN, "Forbidden: missing or invalid X-VPP-CSRF token.")
                return
            if not cfg_drop.allow_write:
                _reject_drop(
                    HTTPStatus.FORBIDDEN,
                    "Write operation 'gui_workflow_drop_ingest' requires --allow-write.",
                )
                return

            ok_ct, raw_ct = self._check_single_header("Content-Type")
            if not ok_ct:
                _reject_drop(HTTPStatus.BAD_REQUEST, "Duplicate Content-Type header.")
                return
            try:
                parse_multipart_boundary(str(raw_ct or ""))
            except DropUploadError as exc:
                _reject_drop(exc.status_code, str(exc))
                return

            cl_vals = self.headers.get_all("Content-Length") or []
            if not cl_vals:
                _reject_drop(HTTPStatus.LENGTH_REQUIRED, "Content-Length header is required.")
                return
            if len(cl_vals) > 1:
                _reject_drop(HTTPStatus.BAD_REQUEST, "Duplicate Content-Length header.")
                return
            content_length = parse_ascii_uint(cl_vals[0])
            if content_length is None or content_length <= 0:
                _reject_drop(HTTPStatus.BAD_REQUEST, "Invalid or empty Content-Length header.")
                return
            max_drop_wire = MAX_DROP_TOTAL_BYTES + MAX_DROP_MULTIPART_OVERHEAD_BYTES
            if content_length > max_drop_wire:
                _reject_drop(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    f"Drop & Diff upload ({content_length} bytes) exceeds {MAX_DROP_TOTAL_BYTES} byte limit.",
                )
                return

            # Emit 100 Continue strictly AFTER all auth/CSRF/allow_write/boundary/size gates pass
            if getattr(self, "_expect_100_pending", False):
                self._expect_100_pending = False
                self.send_response_only(HTTPStatus.CONTINUE)
                BaseHTTPRequestHandler.end_headers(self)
                self.wfile.flush()

            staging_base = (
                Path(cfg_drop.workspace_root).expanduser()
                if cfg_drop.workspace_root is not None
                else Path(cfg_drop.db_path).expanduser().parent
            )
            staging_dir: Optional[Path] = None
            try:
                staging_dir = create_private_staging_dir(staging_base)
                staged_files, form_fields = parse_multipart_stream_to_staging_dir(
                    self.rfile,
                    content_type=str(raw_ct or ""),
                    content_length=content_length,
                    staging_dir=staging_dir,
                    sock=getattr(self, "connection", None),
                )
                prevalidate_staged_files(staged_files, staging_dir)
                req_profile = str(form_fields.get("profile") or "").strip().lower()
                drop_res = gui_app_drop._handle_workflow_drop_ingest_staged(
                    staged_files=staged_files,
                    staging_dir=staging_dir,
                    profile=req_profile,
                )
            except DropUploadError as exc:
                _reject_drop(exc.status_code, str(exc))
                return
            except (PermissionError, FilePermissionError, ToolDisabledError) as exc:
                _reject_drop(HTTPStatus.FORBIDDEN, str(exc))
                return
            except (ValueError, FilePathError, FileNotFoundError, VppError) as exc:
                _reject_drop(HTTPStatus.BAD_REQUEST, str(exc))
                return
            except Exception as exc:
                _GUI_LOGGER.error("POST /api/workflows/drop-ingest failed: %s", type(exc).__name__)
                _reject_drop(HTTPStatus.INTERNAL_SERVER_ERROR, "Drop & Diff ingestion failed.")
                return
            finally:
                cleanup_staging_dir(staging_dir)

            # Full Content-Length body drained cleanly; restore prior keep-alive state.
            self.close_connection = prior_close_conn
            self._send_json_obj(
                int(HTTPStatus.OK),
                drop_res,
                extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
            )
            return

        rest_route_method_map = {
            "/api/handoff/create": "gui_create_handoff",
            "/api/assets/promote": "gui_promote_shadow_asset",
            "/api/triage/plan": "gui_create_triage_plan",
            "/api/triage/pack": "gui_pack_triage_evidence",
            "/api/triage/verify": "gui_verify_triage_bundle",
            "/api/jira/config": "gui_jira_config",
            "/api/jira/owners/import": "gui_jira_owners_import",
            "/api/jira/preview": "gui_jira_preview",
            "/api/jira/push": "gui_jira_push",
            "/api/jira/reopen": "gui_jira_reopen",
            "/api/workflows/dismiss": "gui_workflow_dismiss",
            "/api/workflows/bulk-assign-owners": "gui_workflow_bulk_assign_owners",
        }
        if req_path != "/api/rpc" and req_path not in rest_route_method_map:
            self._send_http_error(HTTPStatus.NOT_FOUND, f"Unknown endpoint: {req_path}")
            return

        # Dedicated mutating browser REST endpoints require explicit Origin header matching policy
        if req_path in rest_route_method_map:
            if not self._require_mutating_origin():
                return

        if not self._check_browser_referer_origin():
            return

        if not self._require_json_content_type():
            return

        ok_csrf, csrf_val = self._check_single_header("X-VPP-CSRF")
        if not ok_csrf:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate X-VPP-CSRF header.")
            return
        gui_app: VppGuiApp = getattr(self.server, "gui_app")
        expected_csrf: str = getattr(self.server, "csrf_token")
        if not csrf_val or not hmac.compare_digest(
            str(csrf_val).strip().encode("utf-8"),
            expected_csrf.encode("utf-8"),
        ):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: missing or invalid X-VPP-CSRF token.")
            return

        ok_if_match, raw_if_match = self._check_single_header("If-Match")
        if not ok_if_match:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate If-Match header.")
            return
        try:
            if_match_sha = _parse_if_match_header(raw_if_match)
        except ValueError as exc:
            self._send_http_error(HTTPStatus.BAD_REQUEST, str(exc))
            return

        ok_if_none_match, raw_if_none_match = self._check_single_header("If-None-Match")
        if not ok_if_none_match:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate If-None-Match header.")
            return
        try:
            if_none_match_val = _parse_if_none_match_header(raw_if_none_match)
        except ValueError as exc:
            self._send_http_error(HTTPStatus.BAD_REQUEST, str(exc))
            return

        if if_match_sha is not None and if_none_match_val is not None:
            self._send_http_error(
                HTTPStatus.BAD_REQUEST,
                "Cannot combine If-Match and If-None-Match headers on the same request.",
            )
            return

        body = self._read_bounded_body()
        if body is None:
            return

        try:
            raw_text = body.decode("utf-8")
            if exceeds_json_depth(raw_text):
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Invalid JSON: nesting depth exceeded.")
                return
            payload = json.loads(raw_text, parse_constant=_reject_non_finite_json_constant)
        except _NonFiniteJsonError as exc:
            self._send_http_error(HTTPStatus.BAD_REQUEST, str(exc))
            return
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Invalid UTF-8 JSON body.")
            return

        if req_path == "/api/rpc":
            if not isinstance(payload, dict):
                self._send_http_error(
                    HTTPStatus.BAD_REQUEST,
                    "Expected JSON object with 'method' and optional 'params'.",
                )
                return
            method_raw = payload.get("method")
            params_raw = payload.get("params")
            if not isinstance(method_raw, str) or not method_raw.strip():
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Missing or invalid 'method' field.")
                return
            if params_raw is not None and not isinstance(params_raw, dict):
                self._send_http_error(HTTPStatus.BAD_REQUEST, "'params' must be a JSON object.")
                return
            method_name = method_raw.strip()
            params_dict: Dict[str, Any] = dict(params_raw or {})
            if method_name in _MUTATING_RPC_METHODS:
                if not self._require_mutating_origin():
                    return
        else:
            if not isinstance(payload, dict):
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Expected JSON object of parameters.")
                return
            method_name = rest_route_method_map[req_path]
            params_dict = dict(payload)

        if if_match_sha is not None or if_none_match_val is not None:
            if method_name not in ("gui_promote_shadow_asset", "gui_propose_deferral"):
                self._send_http_error(
                    HTTPStatus.BAD_REQUEST,
                    "If-Match and If-None-Match headers are only supported on gui_promote_shadow_asset and gui_propose_deferral.",
                )
                return
            if if_match_sha is not None:
                norm_header_occ = _normalize_sha256_token(if_match_sha)
                if not norm_header_occ or not _OCC_SHA256_HEX_RE.fullmatch(norm_header_occ[7:]):
                    self._send_http_error(
                        HTTPStatus.BAD_REQUEST,
                        "Invalid If-Match header: expected a 64-character hex SHA-256 digest (optional 'sha256:' prefix).",
                    )
                    return
                hdr_label = "If-Match"
            else:
                norm_header_occ = ABSENT_OCC_SENTINEL
                hdr_label = "If-None-Match"
            specific_key = (
                "expected_assets_sha256"
                if method_name == "gui_promote_shadow_asset"
                else "expected_decisions_sha256"
            )
            for body_occ_key in (specific_key, "expected_sha256"):
                raw_body_occ = params_dict.get(body_occ_key)
                if raw_body_occ is None:
                    continue
                try:
                    norm_body_occ = _normalize_occ_expectation(raw_body_occ, field_name=body_occ_key)
                except ValueError as exc:
                    self._send_http_error(HTTPStatus.BAD_REQUEST, f"Invalid {exc}")
                    return
                if not hmac.compare_digest(norm_header_occ, norm_body_occ):
                    self._send_http_error(
                        HTTPStatus.BAD_REQUEST,
                        f"Conflicting {hdr_label} header and body OCC digest '{body_occ_key}'.",
                    )
                    return
            params_dict["expected_sha256"] = norm_header_occ

        try:
            result = gui_app.dispatch(method_name, params_dict)
        except OccConflictError as exc:
            conflict_headers = {"ETag": f'"{exc.current_sha256}"'} if exc.current_sha256 else None
            diag_payload = (
                exc.diagnostic
                if exc.diagnostic is not None
                else diag_occ_conflict(
                    "decisions/assets",
                    expected_sha256=exc.expected_sha256,
                    current_sha256=exc.current_sha256,
                    surface="gui",
                ).to_dict()
            )
            redacted_diag = _redact_http_error_payload(
                diag_payload, config=gui_app.config, pfh=gui_app.pfh
            )
            conflict_body: Dict[str, Any] = {
                "ok": False,
                "error": _redact_http_error_message(
                    str(exc), config=gui_app.config, pfh=gui_app.pfh
                ),
                "expected_sha256": exc.expected_sha256,
                "current_sha256": exc.current_sha256,
                "diagnostic": redacted_diag,
            }
            self._send_json_obj(
                int(HTTPStatus.CONFLICT),
                conflict_body,
                extra_headers=conflict_headers,
            )
            return
        except JiraCircuitBreakerError as exc:
            redacted_diag = _redact_http_error_payload(
                exc.diagnostic.to_dict() if exc.diagnostic is not None else {},
                config=gui_app.config,
                pfh=gui_app.pfh,
            )
            self._send_json_obj(
                int(HTTPStatus.CONFLICT),
                {
                    "ok": False,
                    "error": _redact_http_error_message(
                        str(exc), config=gui_app.config, pfh=gui_app.pfh
                    ),
                    "planned_creates": exc.planned_creates,
                    "max_create": exc.max_create,
                    "diagnostic": redacted_diag,
                },
            )
            return
        except (PermissionError, FilePermissionError, ToolDisabledError, JiraOfflineError) as exc:
            err_body: Dict[str, Any] = {
                "ok": False,
                "error": _redact_http_error_message(
                    str(exc), config=gui_app.config, pfh=gui_app.pfh
                ),
            }
            if isinstance(exc, JiraOfflineError) and exc.diagnostic is not None:
                err_body["diagnostic"] = _redact_http_error_payload(
                    exc.diagnostic.to_dict(), config=gui_app.config, pfh=gui_app.pfh
                )
            self._send_json_obj(int(HTTPStatus.FORBIDDEN), err_body)
            return
        except (
            ValueError,
            FilePathError,
            FileNotFoundError,
            JiraError,
            VppError,
            YAMLError,
        ) as exc:
            err_body = {
                "ok": False,
                "error": _redact_http_error_message(
                    str(exc), config=gui_app.config, pfh=gui_app.pfh
                ),
            }
            diag_obj = getattr(exc, "diagnostic", None)
            if diag_obj is not None and hasattr(diag_obj, "to_dict"):
                err_body["diagnostic"] = _redact_http_error_payload(
                    diag_obj.to_dict(), config=gui_app.config, pfh=gui_app.pfh
                )
            self._send_json_obj(int(HTTPStatus.BAD_REQUEST), err_body)
            return
        except Exception as exc:
            _GUI_LOGGER.exception("Unexpected internal error executing GUI RPC '%s': %s", method_name, exc)
            self._send_json_obj(
                int(HTTPStatus.INTERNAL_SERVER_ERROR),
                {"ok": False, "error": "Internal server error executing RPC."},
            )
            return

        resp_headers: Optional[Dict[str, str]] = None
        if isinstance(result, dict):
            etag_sha = result.get("assets_sha256") or result.get("decisions_sha256")
            if isinstance(etag_sha, str) and etag_sha.strip():
                resp_headers = {"ETag": f'"{etag_sha.strip()}"'}
        self._send_json_obj(int(HTTPStatus.OK), {"ok": True, "result": result}, extra_headers=resp_headers)


def create_gui_http_server(
    config: GuiServerConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    auth_token_env: Optional[str] = None,
    allowed_hosts: Optional[Sequence[str]] = None,
) -> VppGuiHttpServer:
    """Validate HTTP security invariants fail-closed and return a bound VppGuiHttpServer."""
    norm_host, policy = build_http_security_policy(
        host=host,
        port=port,
        auth_token_env=auth_token_env,
        max_body_bytes=MAX_MESSAGE_BYTES,
        allowed_hosts=allowed_hosts,
    )
    gui_app = VppGuiApp(config)
    return VppGuiHttpServer((norm_host, int(port)), gui_app, policy)


def serve_gui(
    config: GuiServerConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    auth_token_env: Optional[str] = None,
    open_browser: bool = True,
    allowed_hosts: Optional[Sequence[str]] = None,
) -> int:
    """Start the local VulnParse-Pin GUI HTTP server and serve until interrupted."""
    server = create_gui_http_server(
        config,
        host=host,
        port=port,
        auth_token_env=auth_token_env,
        allowed_hosts=allowed_hosts,
    )
    bound_host = _normalize_host_literal(host)
    display_host = bound_host
    try:
        is_unspecified = ipaddress.ip_address(bound_host).is_unspecified
    except ValueError:
        is_unspecified = False
    if is_unspecified and allowed_hosts:
        for raw_ah in allowed_hosts:
            cand = _normalize_host_literal(str(raw_ah))
            if cand:
                display_host = cand
                break
    if ":" in display_host:
        url = f"http://[{display_host}]:{server.server_port}/"
    else:
        url = f"http://{display_host}:{server.server_port}/"
    write_label = "enabled" if config.allow_write else "read-only"
    print(f"VulnParse-Pin v{__version__} GUI Workbench running at {url} ({write_label})", flush=True)
    auth_env_clean = str(auth_token_env).strip() if auth_token_env is not None else ""
    if auth_env_clean:
        print(
            f"Bearer authentication (--auth-token-env {auth_env_clean}) is required on all routes; "
            "automatic browser launch is suppressed. Connect via an authenticating reverse proxy "
            "or HTTP client supplying an 'Authorization: Bearer' header (never embed tokens in URLs).",
            flush=True,
        )
    elif open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


__all__ = [
    "GuiServerConfig",
    "OccConflictError",
    "VppGuiApp",
    "VppGuiHttpServer",
    "create_gui_http_server",
    "serve_gui",
]
