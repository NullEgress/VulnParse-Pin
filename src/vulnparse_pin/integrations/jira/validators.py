# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Positive-allowlist validators and structured exceptions for Jira REST API v3 handoff."""

from __future__ import annotations

import re
from typing import Dict, FrozenSet, Optional
from urllib.parse import urlsplit, urlunsplit

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.diagnostics import (
    VppDiagnostic,
    diag_jira_auth_missing,
    diag_jira_circuit_breaker,
    diag_jira_not_configured,
    diag_jira_offline_blocked,
    diag_jira_ssrf_blocked,
)
from vulnparse_pin.utils.http_egress import validate_https_egress_url
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

PROJECT_KEY_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,15}\Z")
ISSUE_KEY_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,15}-[1-9][0-9]{0,9}\Z")
VPP_ID_RE = re.compile(r"\A[0-9a-f]{12}\Z")
PAYLOAD_HASH_RE = re.compile(r"\A[0-9a-f]{16}\Z")
EMAIL_RE = re.compile(
    r"\A[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\Z"
)
JIRA_LABEL_RE = re.compile(r"\A[A-Za-z0-9._:@/-]{1,128}\Z")

ALLOWED_AUTH_MODES: FrozenSet[str] = frozenset({"keyring", "env"})
ALLOWED_ROUTING_SOURCES: FrozenSet[str] = frozenset({"gui_memory", "assets_d", "owners_csv"})
ALLOWED_MATCH_TYPES: FrozenSet[str] = frozenset({"host", "repo", "cidr", "tag", "wildcard"})
ALLOWED_RECEIPT_ACTIONS: FrozenSet[str] = frozenset(
    {"CREATE", "UPDATE", "REOPEN", "CLOSE", "NOOP", "ERROR"}
)

MATCH_TYPE_SPECIFICITY: Dict[str, int] = {
    "host": 300,
    "repo": 300,
    "cidr": 200,
    "tag": 200,
    "wildcard": 100,
}

SOURCE_PRECEDENCE: Dict[str, int] = {
    "gui_memory": 3,
    "assets_d": 2,
    "owners_csv": 1,
}

DEFAULT_MAX_CREATE = 25
MIN_MAX_CREATE = 1
MAX_MAX_CREATE = 500
WILDCARD_MATCH_TOKEN = chr(42)


class JiraError(VppError):
    """Base fail-closed exception for Jira integration operations."""

    def __init__(
        self,
        message: str,
        *,
        exit_code: int = 1,
        diagnostic: Optional[VppDiagnostic] = None,
    ) -> None:
        super().__init__(message, exit_code=exit_code, diagnostic=diagnostic)


class JiraOfflineError(JiraError):
    """Raised when an outbound Jira operation is attempted while --offline is active."""

    def __init__(self, action: str = "Jira sync") -> None:
        diag = diag_jira_offline_blocked(action)
        super().__init__(diag.format_plain(), exit_code=2, diagnostic=diag)


class JiraSsrfError(JiraError):
    """Raised when a Jira base URL or resolved IP fails HTTPS/SSRF egress policy."""

    def __init__(self, reason: str, *, allow_private_hint: bool = True) -> None:
        diag = diag_jira_ssrf_blocked(reason, allow_private_hint=allow_private_hint)
        super().__init__(diag.format_plain(), exit_code=2, diagnostic=diag)


class JiraAuthError(JiraError):
    """Raised when Jira credentials are missing, unreadable, or rejected by Jira."""

    def __init__(
        self,
        message: Optional[str] = None,
        *,
        auth_mode: str = "keyring",
        keyring_available: bool = False,
        diagnostic: Optional[VppDiagnostic] = None,
    ) -> None:
        if diagnostic is not None:
            diag: Optional[VppDiagnostic] = diagnostic
        elif message is None:
            diag = diag_jira_auth_missing(
                auth_mode=auth_mode,
                keyring_available=keyring_available,
            )
        else:
            diag = None
        super().__init__(
            message if message is not None else (diag.format_plain() if diag is not None else "Jira authentication failed."),
            exit_code=2,
            diagnostic=diag,
        )


class JiraNotConfiguredError(JiraError):
    """Raised when Jira commands or GUI sync run before workspace Jira config exists."""

    def __init__(self) -> None:
        diag = diag_jira_not_configured()
        super().__init__(diag.format_plain(), exit_code=2, diagnostic=diag)


class JiraCircuitBreakerError(JiraError):
    """Raised when planned ticket creations exceed max_create (aborts with 0 writes)."""

    def __init__(self, planned_creates: int, max_create: int) -> None:
        self.planned_creates = int(planned_creates)
        self.max_create = int(max_create)
        diag = diag_jira_circuit_breaker(self.planned_creates, self.max_create)
        super().__init__(diag.format_plain(), exit_code=2, diagnostic=diag)


class JiraApiError(JiraError):
    """Raised when Jira REST API v3 returns an error or malformed response."""

    def __init__(self, message: str, *, status_code: Optional[int] = None) -> None:
        self.status_code = status_code
        super().__init__(sanitize_terminal_text(message, max_chars=512, multiline=False), exit_code=1)


def validate_jira_base_url(value: str, *, allow_private_jira: bool = False) -> str:
    """
    Validate and normalize a Jira base URL strictly under HTTPS + SSRF egress policy.

    Note: ``VP_WEBHOOK_ALLOW_PRIVATE`` NEVER relaxes Jira SSRF; only explicit
    ``allow_private_jira=True`` permits RFC 1918 / IPv6 ULA addresses while still
    blocking loopback, link-local/IMDS, multicast, and non-HTTPS URLs unconditionally.
    """
    try:
        clean_url, host, port = validate_https_egress_url(
            value,
            label="Jira base URL",
            allow_private_rfc1918=bool(allow_private_jira),
            allow_any_private_legacy=False,
        )
    except ValueError as exc:
        raise JiraSsrfError(str(exc), allow_private_hint=not allow_private_jira) from exc

    parts = urlsplit(clean_url)
    if parts.query or parts.fragment:
        raise JiraSsrfError(
            "Jira base URL must not include query parameters or URL fragments.",
            allow_private_hint=False,
        )
    norm_path = (parts.path or "").rstrip("/")
    if norm_path:
        if not re.fullmatch(r"(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){1,8}", norm_path):
            raise JiraSsrfError(
                "Jira base URL path must consist only of clean ASCII path segments "
                "(no traversal segments, parameters, double slashes, backslashes, or percent-escapes).",
                allow_private_hint=False,
            )
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port != 443 else host
    return urlunsplit(("https", netloc, norm_path, "", ""))


def validate_project_key(raw: str) -> str:
    """Validate Jira project key against strict JQL-safe positive allowlist."""
    val = str(raw or "").strip().upper()
    if not PROJECT_KEY_RE.match(val):
        raise ValueError(
            f"Invalid Jira project key {raw!r}; expected uppercase alphanumerics/underscore "
            "(1-16 chars starting with A-Z, e.g. 'PAY' or 'SEC_OPS')."
        )
    return val


def validate_issue_key(raw: str) -> str:
    """Validate Jira issue key (e.g. 'PAY-142') against strict positive allowlist."""
    val = str(raw or "").strip().upper()
    if not ISSUE_KEY_RE.match(val):
        raise ValueError(f"Invalid Jira issue key {raw!r}; expected '<PROJECT>-<NUMBER>'.")
    return val


def validate_vpp_id(raw: str) -> str:
    """Validate deterministic 12-char lowercase hex vpp_id."""
    val = str(raw or "").strip().lower()
    if not VPP_ID_RE.match(val):
        raise ValueError(f"Invalid vpp_id {raw!r}; expected 12 lowercase hex characters.")
    return val


def validate_owner_email(raw: Optional[str], *, required: bool = False) -> Optional[str]:
    """Validate an owner/account email address strictly via positive ASCII allowlist."""
    if raw is None or not str(raw).strip():
        if required:
            raise ValueError("Jira email address must be non-empty.")
        return None
    raw_str = str(raw)
    val = raw_str.strip()
    if len(val) > 254 or ".." in val or not EMAIL_RE.match(val):
        raise ValueError(f"Invalid email address {raw!r}.")
    return val


def validate_auth_mode(raw: str) -> str:
    val = str(raw or "").strip().lower()
    if val not in ALLOWED_AUTH_MODES:
        raise ValueError(f"Invalid Jira auth_mode {raw!r}; expected one of: keyring, env.")
    return val


def validate_max_create(raw: object) -> int:
    if isinstance(raw, bool):
        raise ValueError("max_create must be an integer, not boolean.")
    if not isinstance(raw, (int, str)):
        raise ValueError(
            f"Invalid max_create {raw!r}; expected integer {MIN_MAX_CREATE}..{MAX_MAX_CREATE}."
        )
    try:
        val = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid max_create {raw!r}; expected integer {MIN_MAX_CREATE}..{MAX_MAX_CREATE}.") from exc
    if val < MIN_MAX_CREATE or val > MAX_MAX_CREATE:
        raise ValueError(f"max_create must be between {MIN_MAX_CREATE} and {MAX_MAX_CREATE} (got {val}).")
    return val


def validate_short_text_field(raw: str, *, field_name: str, max_chars: int = 64) -> str:
    cleaned = sanitize_terminal_text(str(raw or ""), max_chars=max_chars, multiline=False).strip()
    if not cleaned:
        raise ValueError(f"{field_name} must be a non-empty string.")
    return cleaned


def validate_jira_label(raw: str, *, allow_reserved: bool = False) -> str:
    """Validate a Jira label fail-closed, blocking control/BiDi chars and reserved vpp-* markers."""
    raw_str = str(raw or "")
    stripped = raw_str.strip()
    if not stripped:
        raise ValueError("Jira label must be non-empty.")
    cleaned = sanitize_terminal_text(stripped, max_chars=128, multiline=False).strip()
    if cleaned != stripped or not JIRA_LABEL_RE.match(cleaned):
        raise ValueError(
            f"Invalid Jira label {raw!r}; spaces, control, and BiDi characters are not allowed."
        )
    low = cleaned.lower()
    if not allow_reserved and (low == "vpp-managed" or low.startswith("vpp-id:")):
        raise ValueError(
            f"Jira label {raw!r} uses a reserved VulnParse-Pin idempotency prefix ('vpp-managed' / 'vpp-id:')."
        )
    return cleaned


def build_safe_jira_browse_url(
    base_url: str,
    issue_key: str,
    *,
    allow_private_jira: bool = False,
) -> str:
    """Construct a verified https:// Jira issue deep link safe for CLI and GUI rendering."""
    clean_base = validate_jira_base_url(base_url, allow_private_jira=allow_private_jira)
    clean_key = validate_issue_key(issue_key)
    return f"{clean_base}/browse/{clean_key}"


__all__ = [
    "ALLOWED_AUTH_MODES",
    "ALLOWED_MATCH_TYPES",
    "ALLOWED_RECEIPT_ACTIONS",
    "ALLOWED_ROUTING_SOURCES",
    "DEFAULT_MAX_CREATE",
    "EMAIL_RE",
    "ISSUE_KEY_RE",
    "JIRA_LABEL_RE",
    "JiraApiError",
    "JiraAuthError",
    "JiraCircuitBreakerError",
    "JiraError",
    "JiraNotConfiguredError",
    "JiraOfflineError",
    "JiraSsrfError",
    "MATCH_TYPE_SPECIFICITY",
    "MAX_MAX_CREATE",
    "MIN_MAX_CREATE",
    "PAYLOAD_HASH_RE",
    "PROJECT_KEY_RE",
    "SOURCE_PRECEDENCE",
    "VPP_ID_RE",
    "WILDCARD_MATCH_TOKEN",
    "build_safe_jira_browse_url",
    "validate_auth_mode",
    "validate_issue_key",
    "validate_jira_base_url",
    "validate_jira_label",
    "validate_max_create",
    "validate_owner_email",
    "validate_project_key",
    "validate_short_text_field",
    "validate_vpp_id",
]
