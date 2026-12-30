# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Interactive TTY and non-interactive Jira workspace initialization flow."""

from __future__ import annotations

import getpass
import os
import sys
from typing import Any, Callable, Dict, List, Optional, TextIO, Tuple

from vulnparse_pin.core.diagnostics import diag_non_tty_interactive_blocked
from vulnparse_pin.integrations.jira.client import JiraClient
from vulnparse_pin.integrations.jira.secrets import (
    JIRA_API_TOKEN_ENV,
    is_keyring_available,
    load_jira_token,
    store_jira_token,
)
from vulnparse_pin.integrations.jira.validators import (
    DEFAULT_MAX_CREATE,
    JiraError,
    JiraOfflineError,
    validate_auth_mode,
    validate_jira_base_url,
    validate_max_create,
    validate_owner_email,
    validate_project_key,
    validate_short_text_field,
)
from vulnparse_pin.storage.jira_repository import upsert_jira_config
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text


def collect_and_verify_jira_init(
    *,
    base_url: Optional[str] = None,
    user_email: Optional[str] = None,
    project: Optional[str] = None,
    issue_type: Optional[str] = None,
    reopen_status: Optional[str] = None,
    close_status: Optional[str] = None,
    auth_mode: Optional[str] = None,
    max_create: Optional[int] = None,
    non_interactive: bool = False,
    offline: bool = False,
    allow_private_jira: bool = False,
    json_output: bool = False,
    input_fn: Callable[[str], str] = input,
    getpass_fn: Callable[[str], str] = getpass.getpass,
    stdout: Optional[TextIO] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Collect Jira workspace settings (TTY or non-interactive), verify live REST API v3 auth,
    and optionally save the secret to the OS keyring — without holding any DuckDB handle open.

    Returns ``(db_config_kwargs, summary_result)``.
    """
    if offline:
        raise JiraOfflineError("vpp jira init")

    out = stdout or sys.stdout
    is_tty = (not non_interactive) and bool(getattr(sys.stdin, "isatty", lambda: False)())
    eff_auth_mode = validate_auth_mode(auth_mode) if auth_mode else "keyring"

    if not is_tty:
        missing: List[str] = []
        if not base_url:
            missing.append("--base-url")
        if not user_email:
            missing.append("--email")
        if not project:
            missing.append("--project")
        if missing:
            example = (
                "vpp jira init --non-interactive "
                "--base-url https://acme.atlassian.net "
                "--email secops@acme.com --project SEC --auth-mode env"
            )
            diag = diag_non_tty_interactive_blocked("vpp jira init", missing, example)
            raise JiraError(diag.format_plain(), exit_code=2, diagnostic=diag)

        norm_url = validate_jira_base_url(str(base_url), allow_private_jira=allow_private_jira)
        norm_email = validate_owner_email(user_email, required=True)
        assert norm_email is not None
        api_token = load_jira_token(norm_url, norm_email, auth_mode=eff_auth_mode)
    else:
        raw_url = base_url or input_fn("Jira Base URL (e.g. https://acme.atlassian.net): ").strip()
        norm_url = validate_jira_base_url(raw_url, allow_private_jira=allow_private_jira)

        raw_email = user_email or input_fn("Jira Account Email: ").strip()
        norm_email = validate_owner_email(raw_email, required=True)
        assert norm_email is not None

        env_token = os.environ.get(JIRA_API_TOKEN_ENV, "").strip()
        if env_token:
            api_token = env_token
        else:
            api_token = getpass_fn("Jira API Token (masked): ").strip()
        if not api_token:
            raise JiraError("Jira API token must be non-empty.", exit_code=2)

    client = JiraClient(
        base_url=norm_url,
        user_email=norm_email,
        api_token=api_token,
        offline=False,
        allow_private_jira=allow_private_jira,
        auth_mode=eff_auth_mode,
    )
    myself = client.get_myself()
    display_name = sanitize_terminal_text(
        str(myself.get("displayName") or norm_email),
        max_chars=128,
        multiline=False,
    )
    projects = client.search_projects()

    if project:
        norm_project = validate_project_key(project)
    else:
        if not json_output:
            out.write("\nAvailable Jira Projects:\n")
            for idx, proj in enumerate(projects, start=1):
                pkey = sanitize_terminal_text(str(proj.get("key") or ""), max_chars=32, multiline=False)
                pname = sanitize_terminal_text(str(proj.get("name") or pkey), max_chars=80, multiline=False)
                out.write(f"  [{idx}] {pkey} - {pname}\n")
        choice = input_fn("Default Jira Project (number or key): ").strip()
        picked = choice
        if choice.isdigit() and projects:
            idx_num = int(choice)
            if 1 <= idx_num <= len(projects):
                picked = str(projects[idx_num - 1]["key"])
        norm_project = validate_project_key(picked)

    if is_tty and not issue_type:
        issue_type = input_fn("Default Issue Type [Task]: ").strip() or "Task"
    norm_issue_type = validate_short_text_field(issue_type or "Task", field_name="issue_type")

    if is_tty and not reopen_status:
        reopen_status = input_fn("Reopen Status [To Do]: ").strip() or "To Do"
    norm_reopen = validate_short_text_field(reopen_status or "To Do", field_name="reopen_status")

    if is_tty and not close_status:
        close_status = input_fn("Close Status [Done]: ").strip() or "Done"
    norm_close = validate_short_text_field(close_status or "Done", field_name="close_status")

    if is_tty and max_create is None:
        raw_mc = input_fn(f"Circuit Breaker Max Creations [{DEFAULT_MAX_CREATE}]: ").strip()
        norm_max_create = validate_max_create(raw_mc or DEFAULT_MAX_CREATE)
    else:
        norm_max_create = validate_max_create(
            DEFAULT_MAX_CREATE if max_create is None else max_create
        )

    keyring_stored = False
    note = ""
    if eff_auth_mode == "keyring":
        if is_keyring_available():
            store_jira_token(norm_url, norm_email, api_token)
            keyring_stored = True
            note = "API token saved securely in OS keyring (service='vulnparse-pin')."
        else:
            eff_auth_mode = "env"
            note = (
                "OS keyring backend unavailable (install optional extra `pip install 'vulnparse-pin[jira]'`). "
                f"Configured auth_mode='env'; export {JIRA_API_TOKEN_ENV} at runtime."
            )
    else:
        note = f"Using runtime environment variable {JIRA_API_TOKEN_ENV} (never persisted to DuckDB)."

    db_kwargs: Dict[str, Any] = {
        "base_url": norm_url,
        "user_email": norm_email,
        "auth_mode": eff_auth_mode,
        "default_project": norm_project,
        "default_issue_type": norm_issue_type,
        "reopen_status": norm_reopen,
        "close_status": norm_close,
        "max_create": norm_max_create,
        "auto_reopen": True,
        "auto_close": True,
    }
    summary: Dict[str, Any] = {
        "configured": True,
        "base_url": norm_url,
        "user_email": norm_email,
        "display_name": display_name,
        "auth_mode": eff_auth_mode,
        "default_project": norm_project,
        "default_issue_type": norm_issue_type,
        "reopen_status": norm_reopen,
        "close_status": norm_close,
        "max_create": norm_max_create,
        "available_projects": len(projects),
        "keyring_stored": keyring_stored,
        "note": note,
    }
    return db_kwargs, summary


def run_jira_init_flow(
    db: Any,
    *,
    base_url: Optional[str] = None,
    user_email: Optional[str] = None,
    project: Optional[str] = None,
    issue_type: Optional[str] = None,
    reopen_status: Optional[str] = None,
    close_status: Optional[str] = None,
    auth_mode: Optional[str] = None,
    max_create: Optional[int] = None,
    non_interactive: bool = False,
    offline: bool = False,
    allow_private_jira: bool = False,
    json_output: bool = False,
    input_fn: Callable[[str], str] = input,
    getpass_fn: Callable[[str], str] = getpass.getpass,
    stdout: Optional[TextIO] = None,
) -> Dict[str, Any]:
    """Configure non-secret Jira workspace settings and validate live REST API v3 auth."""
    db_kwargs, summary = collect_and_verify_jira_init(
        base_url=base_url,
        user_email=user_email,
        project=project,
        issue_type=issue_type,
        reopen_status=reopen_status,
        close_status=close_status,
        auth_mode=auth_mode,
        max_create=max_create,
        non_interactive=non_interactive,
        offline=offline,
        allow_private_jira=allow_private_jira,
        json_output=json_output,
        input_fn=input_fn,
        getpass_fn=getpass_fn,
        stdout=stdout,
    )
    if db is not None:
        upsert_jira_config(db, **db_kwargs)
    return summary


__all__ = ["collect_and_verify_jira_init", "run_jira_init_flow"]
