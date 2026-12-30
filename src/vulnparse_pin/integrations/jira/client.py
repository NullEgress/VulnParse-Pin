# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Stateless, SSRF-hardened Jira REST API v3 HTTPS client with Basic Auth and 429 backoff."""

from __future__ import annotations

import json
import os
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

import requests

from vulnparse_pin import __version__
from vulnparse_pin.integrations.jira.secrets import build_basic_auth_header, redact_secret_text
from vulnparse_pin.integrations.jira.validators import (
    JiraApiError,
    JiraAuthError,
    JiraOfflineError,
    JiraSsrfError,
    validate_issue_key,
    validate_jira_base_url,
    validate_owner_email,
    validate_project_key,
)
from vulnparse_pin.utils.http_egress import (
    DEFAULT_MAX_RESPONSE_BYTES,
    EgressPolicyError,
    EgressRedirectError,
    EgressSizeLimitError,
    assert_no_redirect,
    read_bounded_response_bytes,
    redact_url_for_log,
    request_pinned_https,
    resolve_and_validate_egress_ips,
    validate_ca_bundle_path,
)
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

VPP_JIRA_CA_BUNDLE_ENV = "VPP_JIRA_CA_BUNDLE"
DEFAULT_CONNECT_TIMEOUT = 10.0
DEFAULT_READ_TIMEOUT = 30.0
DEFAULT_MAX_RETRIES = 4
DEFAULT_MAX_RETRY_WAIT = 30.0


def _default_sleep(seconds: float) -> None:
    if seconds > 0:
        threading.Event().wait(seconds)


def _parse_retry_after(raw: Optional[str], *, fallback_wait: float, max_wait: float) -> float:
    if raw is None:
        return min(max_wait, max(0.0, fallback_wait))
    text = str(raw).strip()
    if not text:
        return min(max_wait, max(0.0, fallback_wait))
    try:
        val = float(text)
    except ValueError:
        return min(max_wait, max(0.0, fallback_wait))
    if val < 0 or val != val:  # NaN / negative
        return min(max_wait, max(0.0, fallback_wait))
    return min(max_wait, val)


class JiraClient:
    """Thin stateless Jira REST API v3 client with pinned-IP HTTPS and secret redaction."""

    def __init__(
        self,
        *,
        base_url: str,
        user_email: str,
        api_token: str,
        auth_mode: str = "keyring",
        offline: bool = False,
        allow_private_jira: bool = False,
        ca_bundle: Optional[str] = None,
        timeout: Tuple[float, float] = (DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT),
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_backoff_seconds: float = 1.0,
        max_retry_wait_seconds: float = DEFAULT_MAX_RETRY_WAIT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        sleep_fn: Callable[[float], None] = _default_sleep,
    ) -> None:
        if offline:
            raise JiraOfflineError("Jira API client initialization")
        self.base_url = validate_jira_base_url(base_url, allow_private_jira=allow_private_jira)
        clean_email = validate_owner_email(user_email, required=True)
        assert clean_email is not None
        self.user_email = clean_email
        self._auth_mode = str(auth_mode or "keyring").strip().lower()
        self._allow_private_jira = bool(allow_private_jira)
        self._offline = bool(offline)
        self._timeout = (float(timeout[0]), float(timeout[1]))
        self._max_retries = max(0, int(max_retries))
        self._base_backoff = max(0.0, float(base_backoff_seconds))
        self._max_retry_wait = max(0.0, float(max_retry_wait_seconds))
        self._max_response_bytes = int(max_response_bytes)
        self._sleep_fn = sleep_fn

        auth_header, b64_creds = build_basic_auth_header(self.user_email, api_token)
        self._auth_header = auth_header
        self._redaction_secrets: Tuple[str, ...] = (api_token.strip(), b64_creds, auth_header)

        env_ca = os.environ.get(VPP_JIRA_CA_BUNDLE_ENV, "").strip() or None
        raw_ca = ca_bundle if ca_bundle is not None else env_ca
        try:
            self._verify: Union[bool, str] = validate_ca_bundle_path(raw_ca)
        except ValueError as exc:
            raise JiraSsrfError(str(exc), allow_private_hint=False) from exc

    def _redact(self, text: str) -> str:
        return redact_secret_text(text, self._redaction_secrets)

    def _resolve_pinned_ips(self) -> List[str]:
        from urllib.parse import urlsplit

        parts = urlsplit(self.base_url)
        host = (parts.hostname or "").strip().rstrip(".").lower()
        port = parts.port or 443
        try:
            return resolve_and_validate_egress_ips(
                host,
                port,
                label="Jira endpoint",
                allow_private_rfc1918=self._allow_private_jira,
                allow_any_private_legacy=False,
                fail_on_dns_error=True,
            )
        except ValueError as exc:
            raise JiraSsrfError(
                self._redact(str(exc)),
                allow_private_hint=not self._allow_private_jira,
            ) from exc
        except RuntimeError as exc:
            raise JiraApiError(self._redact(str(exc))) from exc

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        json_body: Optional[Mapping[str, Any]] = None,
        expected_statuses: Tuple[int, ...] = (200, 201, 204),
        idempotent: Optional[bool] = None,
    ) -> Any:
        if self._offline:
            raise JiraOfflineError(f"Jira {method.upper()} {path}")

        is_idempotent = (
            bool(idempotent) if idempotent is not None else (method.upper() in ("GET", "PUT"))
        )

        rel_path = path if path.startswith("/") else f"/{path}"
        url = f"{self.base_url}{rel_path}"
        safe_url = redact_url_for_log(url)
        headers: Dict[str, str] = {
            "Authorization": self._auth_header,
            "Accept": "application/json",
            "User-Agent": f"VulnParse-Pin/{__version__}",
        }
        body_bytes: Optional[bytes] = None
        if json_body is not None:
            headers["Content-Type"] = "application/json"
            body_bytes = json.dumps(json_body, ensure_ascii=True, allow_nan=False).encode("utf-8")

        pinned_ips = self._resolve_pinned_ips()
        last_exc: Optional[Exception] = None

        for attempt in range(self._max_retries + 1):
            try:
                response = request_pinned_https(
                    method,
                    url,
                    pinned_ips=pinned_ips,
                    headers=headers,
                    params=params,
                    data=body_bytes,
                    timeout=self._timeout,
                    allow_private_rfc1918=self._allow_private_jira,
                    allow_any_private_legacy=False,
                    verify=self._verify,
                    stream=True,
                    label="Jira API",
                )
                try:
                    assert_no_redirect(response, requested_url=url, label="Jira API")
                    status = int(getattr(response, "status_code", 0) or 0)
                    raw_bytes = read_bounded_response_bytes(
                        response,
                        max_bytes=self._max_response_bytes,
                        label="Jira API response",
                    )
                finally:
                    try:
                        response.close()
                    except Exception:
                        pass

                # Retry HTTP 429 (pre-execution rate limit) for all methods,
                # but restrict HTTP 503 retries strictly to idempotent requests so non-idempotent POSTs never duplicate tickets!
                if (status == 429 or (status == 503 and is_idempotent)) and attempt < self._max_retries:
                    retry_after = response.headers.get("Retry-After") if getattr(response, "headers", None) else None
                    fallback = self._base_backoff * (2 ** attempt)
                    wait_sec = _parse_retry_after(
                        retry_after,
                        fallback_wait=fallback,
                        max_wait=self._max_retry_wait,
                    )
                    self._sleep_fn(wait_sec)
                    continue

                if status in (401, 403):
                    detail = self._extract_error_detail(raw_bytes)
                    raise JiraAuthError(
                        f"Jira authentication/authorization failed (HTTP {status}) at {safe_url}: {detail}",
                        auth_mode=self._auth_mode,
                    )

                if status not in expected_statuses:
                    detail = self._extract_error_detail(raw_bytes)
                    raise JiraApiError(
                        f"Jira API {method.upper()} {rel_path} failed (HTTP {status}): {detail}",
                        status_code=status,
                    )

                if status == 204 or not raw_bytes.strip():
                    return {}
                try:
                    return json.loads(raw_bytes.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise JiraApiError(
                        f"Jira API {method.upper()} {rel_path} returned malformed JSON: {self._redact(str(exc))}",
                        status_code=status,
                    ) from exc

            except (JiraAuthError, JiraSsrfError, JiraOfflineError, JiraApiError):
                raise
            except EgressPolicyError as exc:
                raise JiraSsrfError(
                    self._redact(str(exc)),
                    allow_private_hint=not self._allow_private_jira,
                ) from exc
            except (EgressRedirectError, EgressSizeLimitError, requests.exceptions.SSLError) as exc:
                raise JiraApiError(
                    f"Jira API {method.upper()} {rel_path} security/TLS error: {self._redact(str(exc))}"
                ) from exc
            except (requests.RequestException, RuntimeError, ValueError, OSError) as exc:
                last_exc = exc
                # Never retry non-idempotent POST on transport/read errors (prevents duplicate ticket creation!)
                if not is_idempotent or attempt >= self._max_retries:
                    raise JiraApiError(
                        f"Jira API {method.upper()} {rel_path} transport error: {self._redact(str(exc))}"
                    ) from exc
                wait_sec = min(self._max_retry_wait, self._base_backoff * (2 ** attempt))
                self._sleep_fn(wait_sec)

        raise JiraApiError(
            f"Jira API {method.upper()} {rel_path} failed after retries: {self._redact(str(last_exc or 'unknown error'))}"
        )

    def _extract_error_detail(self, raw_bytes: bytes) -> str:
        text = raw_bytes.decode("utf-8", errors="replace").strip()
        if not text:
            return "empty response body"
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                parts: List[str] = []
                for msg in obj.get("errorMessages") or []:
                    if isinstance(msg, str) and msg.strip():
                        parts.append(msg.strip())
                errors = obj.get("errors")
                if isinstance(errors, dict):
                    for k, v in errors.items():
                        parts.append(f"{k}: {v}")
                if parts:
                    return redact_secret_text("; ".join(parts), self._redaction_secrets, max_chars=300)
        except Exception:
            pass
        # Always redact full bounded response text BEFORE slicing to max_chars!
        return redact_secret_text(text, self._redaction_secrets, max_chars=300)

    # ------------------------------------------------------------------
    # Jira REST API v3 endpoints
    # ------------------------------------------------------------------

    def get_myself(self) -> Dict[str, Any]:
        res = self._request_json("GET", "/rest/api/3/myself", expected_statuses=(200,))
        if not isinstance(res, dict):
            raise JiraApiError("Unexpected /rest/api/3/myself response type.")
        return res

    def search_projects(self, *, max_pages: int = 20) -> List[Dict[str, Any]]:
        projects: List[Dict[str, Any]] = []
        start_at = 0
        for _ in range(max_pages):
            page = self._request_json(
                "GET",
                "/rest/api/3/project/search",
                params={"startAt": start_at, "maxResults": 50},
                expected_statuses=(200,),
            )
            if not isinstance(page, dict):
                break
            values = page.get("values") or []
            if isinstance(values, list):
                for item in values:
                    if isinstance(item, dict) and item.get("key"):
                        clean_key = sanitize_terminal_text(str(item.get("key")), max_chars=32, multiline=False).strip()
                        clean_name = sanitize_terminal_text(str(item.get("name") or clean_key), max_chars=128, multiline=False).strip()
                        if clean_key:
                            projects.append(
                                {
                                    "key": clean_key,
                                    "name": clean_name or clean_key,
                                    "id": sanitize_terminal_text(str(item.get("id") or ""), max_chars=64, multiline=False).strip(),
                                }
                            )
            is_last = bool(page.get("isLast", True))
            if is_last or not values:
                break
            start_at += len(values)
        return projects

    def search_assignable_users(
        self,
        project_key: str,
        *,
        max_results: int = 200,
    ) -> List[Dict[str, Any]]:
        proj = validate_project_key(project_key)
        res = self._request_json(
            "GET",
            "/rest/api/3/user/assignable/search",
            params={"project": proj, "maxResults": max(1, min(int(max_results), 1000))},
            expected_statuses=(200,),
        )
        if not isinstance(res, list):
            return []
        users: List[Dict[str, Any]] = []
        for item in res:
            if not isinstance(item, dict):
                continue
            account_id = sanitize_terminal_text(str(item.get("accountId") or ""), max_chars=128, multiline=False).strip()
            if not account_id:
                continue
            users.append(
                {
                    "accountId": account_id,
                    "displayName": sanitize_terminal_text(str(item.get("displayName") or ""), max_chars=128, multiline=False).strip(),
                    "emailAddress": sanitize_terminal_text(str(item.get("emailAddress") or ""), max_chars=254, multiline=False).strip().lower(),
                    "active": bool(item.get("active", True)),
                }
            )
        return users

    def search_managed_issues(
        self,
        project_keys: Sequence[str],
        *,
        max_pages: int = 50,
    ) -> List[Dict[str, Any]]:
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages < 1:
            raise ValueError("max_pages must be a positive integer.")
        validated = sorted({validate_project_key(pk) for pk in project_keys})
        if not validated:
            return []
        proj_clause = ", ".join(f'"{pk}"' for pk in validated)
        jql = f'project IN ({proj_clause}) AND labels = "vpp-managed"'
        issues: List[Dict[str, Any]] = []
        next_page_token: Optional[str] = None
        seen_tokens: set[str] = set()
        completed = False
        for _ in range(max_pages):
            payload: Dict[str, Any] = {
                "jql": jql,
                "maxResults": 100,
                "fields": ["summary", "status", "priority", "assignee", "labels", "project", "issuetype"],
                "properties": ["vpp.handoff"],
            }
            if next_page_token:
                payload["nextPageToken"] = next_page_token
            page = self._request_json(
                "POST",
                "/rest/api/3/search/jql",
                json_body=payload,
                expected_statuses=(200,),
                idempotent=True,
            )
            if not isinstance(page, dict):
                raise JiraApiError("Unexpected non-object response from /rest/api/3/search/jql.")
            if "issues" not in page or not isinstance(page.get("issues"), list):
                raise JiraApiError(
                    "Unexpected /rest/api/3/search/jql response missing valid 'issues' list; aborting fail-closed."
                )
            batch = page["issues"]
            if any(not isinstance(item, dict) for item in batch):
                raise JiraApiError(
                    "Unexpected non-object entry in /rest/api/3/search/jql 'issues' list; aborting fail-closed."
                )
            issues.extend(batch)
            raw_next = page.get("nextPageToken")
            if raw_next is not None and not isinstance(raw_next, str):
                raise JiraApiError("Unexpected non-string nextPageToken in /rest/api/3/search/jql response.")
            next_page_token = raw_next.strip() if isinstance(raw_next, str) and raw_next.strip() else None
            raw_is_last = page.get("isLast")
            if raw_is_last is not None and not isinstance(raw_is_last, bool):
                raise JiraApiError(
                    "Unexpected non-boolean 'isLast' in /rest/api/3/search/jql response; aborting fail-closed."
                )
            if raw_is_last is False and not next_page_token:
                raise JiraApiError(
                    "Jira JQL pagination returned isLast=false without nextPageToken; aborting fail-closed."
                )
            is_last = raw_is_last if raw_is_last is not None else (not next_page_token)
            if is_last:
                completed = True
                break
            if not next_page_token:
                raise JiraApiError(
                    "Jira JQL pagination incomplete without nextPageToken; aborting fail-closed."
                )
            if next_page_token in seen_tokens:
                raise JiraApiError("Jira JQL pagination returned a cyclic nextPageToken; aborting fail-closed.")
            seen_tokens.add(next_page_token)
        if not completed:
            raise JiraApiError(
                f"Jira JQL search exceeded max_pages={max_pages} with remaining pages; "
                "aborting fail-closed to prevent duplicate ticket creation."
            )
        return issues

    def create_issue(self, fields: Mapping[str, Any]) -> Dict[str, Any]:
        res = self._request_json(
            "POST",
            "/rest/api/3/issue",
            json_body={"fields": dict(fields)},
            expected_statuses=(200, 201),
            idempotent=False,
        )
        if not isinstance(res, dict) or not res.get("key"):
            raise JiraApiError("Jira create_issue response missing issue key.")
        try:
            validate_issue_key(str(res["key"]))
        except ValueError as exc:
            raise JiraApiError(f"Jira create_issue returned invalid issue key: {self._redact(str(exc))}") from exc
        return res

    def update_issue(self, issue_key: str, fields: Mapping[str, Any]) -> None:
        key = validate_issue_key(issue_key)
        self._request_json(
            "PUT",
            f"/rest/api/3/issue/{key}",
            json_body={"fields": dict(fields)},
            expected_statuses=(200, 204),
        )

    def set_issue_property(
        self,
        issue_key: str,
        property_key: str,
        value: Mapping[str, Any],
    ) -> None:
        key = validate_issue_key(issue_key)
        prop = str(property_key or "").strip()
        if prop != "vpp.handoff":
            raise ValueError(f"Unsupported Jira issue property key: {property_key!r}")
        self._request_json(
            "PUT",
            f"/rest/api/3/issue/{key}/properties/{prop}",
            json_body=dict(value),
            expected_statuses=(200, 201, 204),
        )

    def add_comment(self, issue_key: str, adf_body: Mapping[str, Any]) -> Dict[str, Any]:
        key = validate_issue_key(issue_key)
        res = self._request_json(
            "POST",
            f"/rest/api/3/issue/{key}/comment",
            json_body={"body": dict(adf_body)},
            expected_statuses=(200, 201),
        )
        return res if isinstance(res, dict) else {}

    def get_transitions(self, issue_key: str) -> List[Dict[str, Any]]:
        key = validate_issue_key(issue_key)
        res = self._request_json(
            "GET",
            f"/rest/api/3/issue/{key}/transitions",
            expected_statuses=(200,),
        )
        if not isinstance(res, dict):
            return []
        transitions = res.get("transitions") or []
        return [t for t in transitions if isinstance(t, dict)]

    def transition_issue(self, issue_key: str, transition_id: str) -> None:
        key = validate_issue_key(issue_key)
        tid = str(transition_id or "").strip()
        if not tid:
            raise ValueError("Jira transition_id must be non-empty.")
        self._request_json(
            "POST",
            f"/rest/api/3/issue/{key}/transitions",
            json_body={"transition": {"id": tid}},
            expected_statuses=(200, 204),
        )


__all__ = [
    "DEFAULT_CONNECT_TIMEOUT",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_MAX_RETRY_WAIT",
    "DEFAULT_READ_TIMEOUT",
    "JiraClient",
    "VPP_JIRA_CA_BUNDLE_ENV",
]
