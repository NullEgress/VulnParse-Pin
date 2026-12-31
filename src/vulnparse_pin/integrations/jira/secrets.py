# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""OS keyring (optional extra) & JIRA_API_TOKEN runtime secret resolution + redaction."""

from __future__ import annotations

import base64
import importlib
import os
import re
from typing import Any, Optional, Sequence

from vulnparse_pin.integrations.jira.validators import JiraAuthError, validate_auth_mode
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

KEYRING_SERVICE_NAME = "vulnparse-pin"
JIRA_API_TOKEN_ENV = "JIRA_API_TOKEN"

_AUTH_HEADER_RE = re.compile(r"(?i)\b(Basic|Bearer)\s+[A-Za-z0-9+/=._~-]{6,}")


def _import_keyring() -> Optional[Any]:
    try:
        return importlib.import_module("keyring")
    except Exception:
        return None


def is_keyring_available() -> bool:
    """Return True iff the optional ``keyring`` extra is installed with an active non-fail backend."""
    kr = _import_keyring()
    if kr is None:
        return False
    try:
        backend = kr.get_keyring()
    except Exception:
        return False
    if backend is None:
        return False
    cls_name = type(backend).__name__.lower()
    mod_name = str(getattr(type(backend), "__module__", "")).lower()
    if "fail" in cls_name or "null" in cls_name or ".fail" in mod_name or ".null" in mod_name:
        return False
    return True


def keyring_account_key(base_url: str, user_email: str) -> str:
    """Build deterministic non-secret account identifier for OS keyring lookup."""
    clean_url = str(base_url or "").strip().rstrip("/").lower()
    clean_email = str(user_email or "").strip().lower()
    return f"{clean_url}|{clean_email}"


def _validate_raw_token(token: str) -> str:
    if not isinstance(token, str):
        raise ValueError("Jira API token must be a string.")
    cleaned = token.strip()
    if not cleaned:
        raise ValueError("Jira API token must not be empty.")
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ValueError("Jira API token must not contain control or newline characters.")
    return cleaned


def store_jira_token(base_url: str, user_email: str, token: str) -> str:
    """Persist Jira API token into OS keyring under service='vulnparse-pin'."""
    clean_token = _validate_raw_token(token)
    kr = _import_keyring()
    if kr is None or not is_keyring_available():
        raise JiraAuthError(auth_mode="keyring", keyring_available=False)
    account = keyring_account_key(base_url, user_email)
    try:
        kr.set_password(KEYRING_SERVICE_NAME, account, clean_token)
    except Exception as exc:
        safe_exc = redact_secret_text(str(exc), [clean_token])
        raise JiraAuthError(
            f"Failed to save Jira API token to OS keyring: {safe_exc}. "
            "Use --auth-mode env and set JIRA_API_TOKEN instead.",
            auth_mode="keyring",
            keyring_available=False,
        ) from exc
    return account


def load_jira_token(
    base_url: str,
    user_email: str,
    *,
    auth_mode: str = "keyring",
) -> str:
    """
    Resolve Jira API token at runtime from OS keyring or ``JIRA_API_TOKEN``.

    Never writes tokens to DuckDB, disk files, or logs.
    """
    try:
        mode = validate_auth_mode(auth_mode)
    except ValueError as exc:
        raise JiraAuthError(str(exc), auth_mode="keyring") from exc

    kr_avail = is_keyring_available()
    if mode == "keyring" and kr_avail:
        kr = _import_keyring()
        account = keyring_account_key(base_url, user_email)
        try:
            secret = kr.get_password(KEYRING_SERVICE_NAME, account) if kr is not None else None
        except Exception:
            secret = None
        if isinstance(secret, str) and secret.strip():
            try:
                return _validate_raw_token(secret)
            except ValueError as exc:
                raise JiraAuthError(
                    f"Stored OS keyring Jira API token is invalid: {exc}",
                    auth_mode=mode,
                    keyring_available=kr_avail,
                ) from exc

    env_raw = os.environ.get(JIRA_API_TOKEN_ENV, "")
    env_token = env_raw.strip() if isinstance(env_raw, str) else ""
    if env_token:
        try:
            return _validate_raw_token(env_token)
        except ValueError as exc:
            raise JiraAuthError(
                f"{JIRA_API_TOKEN_ENV} is invalid: {exc}",
                auth_mode=mode,
                keyring_available=kr_avail,
            ) from exc

    raise JiraAuthError(auth_mode=mode, keyring_available=kr_avail)


def delete_jira_token(base_url: str, user_email: str) -> bool:
    """Remove stored Jira token from OS keyring if present."""
    if not is_keyring_available():
        return False
    kr = _import_keyring()
    if kr is None:
        return False
    account = keyring_account_key(base_url, user_email)
    try:
        kr.delete_password(KEYRING_SERVICE_NAME, account)
        return True
    except Exception:
        return False


def build_basic_auth_header(user_email: str, token: str) -> tuple[str, str]:
    """Return ``('Basic <b64>', '<b64>')`` for Authorization header + secret redaction."""
    raw = f"{user_email.strip()}:{_validate_raw_token(token)}".encode("utf-8")
    b64 = base64.b64encode(raw).decode("ascii")
    return f"Basic {b64}", b64


def redact_secret_text(
    text: str,
    secrets_to_mask: Sequence[str] = (),
    *,
    max_chars: int = 512,
) -> str:
    """Scrub raw tokens, Basic/Bearer credentials, and terminal escapes before and after sanitization."""
    def _mask_pass(raw_val: str) -> str:
        masked = raw_val
        for sec in secrets_to_mask:
            if isinstance(sec, str) and len(sec) >= 4:
                masked = masked.replace(sec, "[REDACTED]")
        return _AUTH_HEADER_RE.sub(r"\1 [REDACTED]", masked)

    # Pass 1: redact raw secrets/headers before terminal sanitization
    out = _mask_pass(str(text or ""))
    # Pass 2: strip ANSI escapes, BiDi, zero-width, NUL, and control chars across full text
    out = sanitize_terminal_text(out, max_chars=None, multiline=False)
    # Pass 3: re-redact after stripping invisible splitters so split secrets cannot reassemble
    out = _mask_pass(out)
    if max_chars is not None and max_chars > 0 and len(out) > max_chars:
        return out[:max_chars]
    return out


__all__ = [
    "JIRA_API_TOKEN_ENV",
    "KEYRING_SERVICE_NAME",
    "build_basic_auth_header",
    "delete_jira_token",
    "is_keyring_available",
    "keyring_account_key",
    "load_jira_token",
    "redact_secret_text",
    "store_jira_token",
]
