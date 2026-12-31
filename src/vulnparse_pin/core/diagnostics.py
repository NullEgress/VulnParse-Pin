# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Actionable, sanitized fail-closed diagnostics for CLI, GUI, and MCP surfaces."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import shlex
from typing import Any, Dict, Mapping, Optional, Sequence

from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text


def _clean_single(value: Any, *, max_chars: int = 512) -> str:
    return sanitize_terminal_text("" if value is None else str(value), max_chars=max_chars, multiline=False).strip()


def _clean_multi(value: Any, *, max_chars: int = 2048) -> str:
    return sanitize_terminal_text("" if value is None else str(value), max_chars=max_chars, multiline=True).strip()


def _sanitize_detail_value(value: Any, *, _depth: int = 0) -> Any:
    if _depth > 6:
        return "<truncated>"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return _clean_single(value, max_chars=512)
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= 32:
                break
            out[_clean_single(k, max_chars=128)] = _sanitize_detail_value(v, _depth=_depth + 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)[:32]
        return [_sanitize_detail_value(item, _depth=_depth + 1) for item in items]
    return _clean_single(value, max_chars=512)


def _safe_shell_arg(value: str, *, fallback: str = "<path>") -> str:
    cleaned = _clean_single(value, max_chars=256)
    if not cleaned:
        return fallback
    return shlex.quote(cleaned)


@dataclass(frozen=True)
class VppDiagnostic:
    """Structured fail-closed diagnostic with plain-English cause and exact recovery hint."""

    error_code: str
    summary: str
    why_blocked: str
    recovery_cmd: str
    details: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        code = _clean_single(self.error_code, max_chars=96) or "VPP_ERROR"
        summary = _clean_single(self.summary, max_chars=512) or "Operation blocked by fail-closed policy."
        why = _clean_multi(self.why_blocked, max_chars=1024) or "A strict integrity or security invariant failed."
        fix = _clean_multi(self.recovery_cmd, max_chars=1024) or "Inspect the input and retry with valid arguments."
        raw_details = self.details if isinstance(self.details, Mapping) else {}
        clean_details = _sanitize_detail_value(dict(raw_details))
        object.__setattr__(self, "error_code", code)
        object.__setattr__(self, "summary", summary)
        object.__setattr__(self, "why_blocked", why)
        object.__setattr__(self, "recovery_cmd", fix)
        object.__setattr__(self, "details", clean_details)

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "error_code": self.error_code,
            "summary": self.summary,
            "why_blocked": self.why_blocked,
            "recovery_cmd": self.recovery_cmd,
        }
        if self.details:
            payload["details"] = dict(self.details)
        return payload

    def format_plain(self) -> str:
        return (
            f"[{self.error_code}] {self.summary}\n"
            f"  Why blocked: {self.why_blocked}\n"
            f"  Fix: {self.recovery_cmd}"
        )

    def format_compact(self) -> str:
        why_single = _clean_single(self.why_blocked, max_chars=1024)
        fix_single = _clean_single(self.recovery_cmd, max_chars=1024)
        return (
            f"[{self.error_code}] {self.summary} "
            f"(Why blocked: {why_single} | Fix: {fix_single})"
        )


def diag_bomless_utf16(file_path: str = "scan.xml", *, detail: Optional[str] = None) -> VppDiagnostic:
    """Friction point #1: BOM-less UTF-16 or malformed UTF-16/UTF-32 XML encoding rejection."""
    clean_path = _clean_single(file_path, max_chars=256) or "scan.xml"
    quoted = _safe_shell_arg(clean_path, fallback="scan.xml")
    utf8_out = _safe_shell_arg(f"{clean_path}.utf8.xml", fallback="scan.utf8.xml")
    summary = "Unsupported BOM-less UTF-16 XML encoding; provide a UTF-16 BOM or UTF-8."
    if detail:
        clean_detail = _clean_single(detail, max_chars=256)
        if clean_detail:
            summary = clean_detail
    return VppDiagnostic(
        error_code="VPP_ENCODING_BOMLESS_UTF16",
        summary=summary,
        why_blocked=(
            "Windows tools and PowerShell redirection often export UTF-16LE XML without a Byte Order Mark (BOM), "
            "which can cause parser encoding ambiguity or prolog bypasses. VulnParse-Pin fails closed unless "
            "input is UTF-8 or carries an explicit UTF-16/UTF-32 BOM."
        ),
        recovery_cmd=(
            f"Linux/macOS: iconv -f UTF-16LE -t UTF-8 {quoted} -o {utf8_out} | "
            f"PowerShell: Get-Content -Raw {quoted} | Set-Content -Encoding utf8 {utf8_out}"
        ),
        details={"file": clean_path},
    )


def diag_xml_forbidden_construct(reason: str, *, file_path: str = "scan.xml") -> VppDiagnostic:
    """Friction point #2: XML DTD / ENTITY / external reference / prolog rejection."""
    clean_reason = _clean_single(reason, max_chars=300) or "Forbidden XML DOCTYPE/ENTITY construct detected."
    clean_path = _clean_single(file_path, max_chars=256) or "scan.xml"
    return VppDiagnostic(
        error_code="VPP_XML_FORBIDDEN_CONSTRUCT",
        summary=clean_reason,
        why_blocked=(
            "VulnParse-Pin blocks XML <!ENTITY> declarations, internal DTD subsets, external SYSTEM/PUBLIC DTDs, "
            "oversized XML prologs, and disallowed encodings to prevent XXE file disclosure and billion-laughs DoS."
        ),
        recovery_cmd=(
            f"Re-export {clean_path} from your scanner as clean XML/SARIF without DTD/ENTITY declarations "
            "(or strip the <!DOCTYPE ...>/<!ENTITY ...> header before re-running 'vpp scan')."
        ),
        details={"file": clean_path},
    )


def diag_overlay_duplicate_id(
    kind: str,
    item_id: str,
    files: Sequence[str],
    *,
    directory: Optional[str] = None,
) -> VppDiagnostic:
    """Friction point #3a: Duplicate decision_id or rule_id across GitOps overlay fragments."""
    clean_kind = _clean_single(kind, max_chars=64) or "decision_id"
    clean_id = _clean_single(item_id, max_chars=128) or "<id>"
    clean_files = [_clean_single(f, max_chars=256) for f in files if _clean_single(f, max_chars=256)]
    files_display = ", ".join(clean_files) if clean_files else "<fragments>"
    dir_hint = _clean_single(directory, max_chars=256) if directory else ("assets.d/" if "rule" in clean_kind else "decisions.d/")
    return VppDiagnostic(
        error_code="VPP_OVERLAY_DUPLICATE_ID",
        summary=f"Conflicting duplicate {clean_kind} '{clean_id}' found across fragments: {files_display}.",
        why_blocked=(
            "GitOps overlay directories fail closed when two fragment files define conflicting entries with the "
            "same identifier so merge order can never silently drop an asset rule or waiver."
        ),
        recovery_cmd=(
            f"Inspect {files_display} in {dir_hint}, keep one authoritative definition for '{clean_id}' "
            "(or assign distinct IDs), and re-run your command."
        ),
        details={"kind": clean_kind, "id": clean_id, "files": clean_files},
    )


def diag_overlay_symlink_rejected(label: str, path: str) -> VppDiagnostic:
    """Friction point #3b: Symlinked fragment or directory rejected in assets.d/ or decisions.d/."""
    clean_label = _clean_single(label, max_chars=96) or "Overlay Config"
    clean_path = _clean_single(path, max_chars=256) or "<path>"
    quoted = _safe_shell_arg(clean_path, fallback="<path>")
    return VppDiagnostic(
        error_code="VPP_OVERLAY_SYMLINK_REJECTED",
        summary=f"Refusing symlink in {clean_label}: {clean_path}.",
        why_blocked=(
            "Symlinks inside configuration or overlay directories can redirect reads or atomic writes outside "
            "your workspace root. VulnParse-Pin requires regular files and non-symlink directories."
        ),
        recovery_cmd=(
            f"Replace the symlink with a regular file copy: cp --dereference {quoted} {quoted}.tmp "
            f"&& rm {quoted} && mv {quoted}.tmp {quoted}"
        ),
        details={"label": clean_label, "path": clean_path},
    )


def diag_occ_conflict(
    target: str,
    *,
    expected_sha256: Optional[str] = None,
    current_sha256: Optional[str] = None,
    surface: str = "cli",
) -> VppDiagnostic:
    """Friction point #4: Optimistic concurrency (HTTP 409 / --expected-sha256) mismatch."""
    clean_target = _clean_single(target, max_chars=256) or "decisions.yaml"
    clean_expected = _clean_single(expected_sha256, max_chars=96) if expected_sha256 else "unspecified"
    clean_current = _clean_single(current_sha256, max_chars=96) if current_sha256 else "absent"
    if surface == "gui":
        recovery = (
            f"Click 'Reload Latest State' in the workbench to review the updated file ({clean_current}), "
            "then submit again with the refreshed ETag."
        )
    elif surface == "mcp":
        recovery = (
            f"Re-read the latest digest ({clean_current}) via overview/read tool, verify external edits, "
            f"and retry with expected_decisions_sha256='{clean_current}'."
        )
    else:
        if current_sha256:
            recovery = (
                f"Review recent changes to {clean_target}, then re-run 'vpp defer' with "
                f"--expected-sha256 {_safe_shell_arg(clean_current)} (or omit --expected-sha256 after verifying)."
            )
        else:
            recovery = (
                f"Target {clean_target} does not exist yet on disk; re-run 'vpp defer' with "
                "--expected-sha256 absent (or omit --expected-sha256) to create it cleanly."
            )
    return VppDiagnostic(
        error_code="VPP_OCC_CONFLICT",
        summary=(
            f"Optimistic concurrency conflict on '{clean_target}': expected {clean_expected}, "
            f"current on-disk digest is {clean_current}."
        ),
        why_blocked=(
            "Another terminal, editor, Git pull, or GUI session modified this file after your digest was read. "
            "The write was aborted to prevent silently overwriting concurrent triage decisions."
        ),
        recovery_cmd=recovery,
        details={
            "target": clean_target,
            "expected_sha256": clean_expected,
            "current_sha256": clean_current,
        },
    )


def diag_unverified_asset_missing(
    handoff_id: str,
    missing_assets: Sequence[str],
    *,
    db_path: str = ".vpp.db",
) -> VppDiagnostic:
    """Friction point #5: UNVERIFIED_ASSET_MISSING in vpp diff --verify-handoff."""
    clean_hid = _clean_single(handoff_id, max_chars=128) or "<handoff>"
    clean_assets = [_clean_single(a, max_chars=128) for a in missing_assets if _clean_single(a, max_chars=128)]
    shown_assets = ", ".join(clean_assets[:5]) + ("..." if len(clean_assets) > 5 else "")
    clean_db = _safe_shell_arg(db_path, fallback=".vpp.db")
    return VppDiagnostic(
        error_code="VPP_HANDOFF_ASSET_MISSING",
        summary=(
            f"UNVERIFIED_ASSET_MISSING for handoff '{clean_hid}': {len(clean_assets)} expected asset(s) "
            f"disappeared from the follow-up scan ({shown_assets or 'unknown'})."
        ),
        why_blocked=(
            "A host disappearing from a follow-up scan does NOT prove its vulnerabilities were patched "
            "(the host may have been offline, firewalled, or excluded from scanner scope). "
            "Closed-loop verification fails closed rather than falsely marking findings remediated."
        ),
        recovery_cmd=(
            f"Confirm target host reachability and scanner scope, re-scan missing host(s), and inspect "
            f"inventory coverage with: vpp assets audit --db {clean_db}"
        ),
        details={"handoff_id": clean_hid, "missing_assets": clean_assets[:20]},
    )


def diag_vex_conflict_override(
    statement_id: str,
    override_reasons: Sequence[str],
    *,
    runmanifest_hint: str = "runmanifest.json",
) -> VppDiagnostic:
    """Friction point #6: VEX_CONFLICT_OVERRIDE when vendor not_affected conflicts with active evidence."""
    clean_stmt = _clean_single(statement_id, max_chars=128) or "<statement>"
    clean_reasons = [_clean_single(r, max_chars=128) for r in override_reasons if _clean_single(r, max_chars=128)]
    reasons_str = ", ".join(clean_reasons) if clean_reasons else "active exploit/KEV evidence"
    return VppDiagnostic(
        error_code="VPP_VEX_CONFLICT_OVERRIDE",
        summary=(
            f"VEX_CONFLICT_OVERRIDE: Vendor VEX 'not_affected' statement '{clean_stmt}' was overridden "
            f"by active evidence ({reasons_str}); finding remains active."
        ),
        why_blocked=(
            "Vendor VEX 'not_affected' claims cannot automatically suppress findings backed by "
            "CISA KEV, BOD 26-04 P1 statutory overrides, or active DAST / exploit evidence. "
            "An immutable VEX_CONFLICT_OVERRIDE audit event was recorded in the ledger."
        ),
        recovery_cmd=(
            f"Inspect the VEX_CONFLICT_OVERRIDE ledger event in 'vpp gui' (Finding Inspector) or "
            f"'vpp verify {_safe_shell_arg(runmanifest_hint, fallback='runmanifest.json')}', or record an explicit "
            "human-signed deferral with falsifiable assumptions via 'vpp defer'."
        ),
        details={"statement_id": clean_stmt, "override_reasons": clean_reasons},
    )


def diag_offline_intel_cache(
    feed_name: str,
    cache_path: str,
    *,
    stale: bool = False,
    airgap_flag: Optional[str] = None,
) -> VppDiagnostic:
    """Friction point #7: Missing or stale local threat-intel cache under --offline."""
    clean_feed = _clean_single(feed_name, max_chars=64) or "intel"
    clean_path = _clean_single(cache_path, max_chars=256) or "<cache_path>"
    feed_key = clean_feed.lower().replace("-", "_").replace(" ", "_")
    sync_feed = feed_key if feed_key in ("nvd", "epss", "kev", "exploit_db", "ghsa", "osv", "vulncheck", "euvd") else "all"
    default_airgap = {
        "kev": "--kev-feed /path/to/kev.json",
        "epss": "--epss-feed /path/to/epss.csv.gz",
        "nvd": "--nvd /path/to/nvd_feeds/",
        "exploit_db": "--exploit-db /path/to/files_exploit.csv",
        "ghsa": "--ghsa /path/to/ghsa_dir/",
        "osv": "--osv /path/to/osv_bundle.zip",
        "vulncheck": "--vulncheck-kev /path/to/vulncheck_kev.json",
        "euvd": "--euvd /path/to/euvd.json",
    }.get(sync_feed, "--kev-feed <path> --epss-feed <path>")
    offline_hint = _clean_single(airgap_flag, max_chars=256) if airgap_flag else default_airgap
    state_word = "Stale" if stale else "Missing"
    error_code = "VPP_OFFLINE_INTEL_CACHE_STALE" if stale else "VPP_OFFLINE_INTEL_CACHE_MISSING"
    return VppDiagnostic(
        error_code=error_code,
        summary=f"{state_word} offline {clean_feed} cache at {clean_path}.",
        why_blocked=(
            f"Strict --offline mode forbids outbound network requests and cannot proceed without a valid local "
            f"{clean_feed} cache (checked: {clean_path})."
        ),
        recovery_cmd=(
            f"On a connected staging host run 'vpp intel sync --feed {sync_feed}' and transfer the cache, "
            f"or pass a local snapshot directly via '{offline_hint}' (inspect freshness with 'vpp intel status')."
        ),
        details={"feed": clean_feed, "cache_path": clean_path, "stale": bool(stale)},
    )


def diag_workspace_config_privileged_key(key: str, config_path: str) -> VppDiagnostic:
    clean_key = _clean_single(key, max_chars=128) or "<key>"
    clean_path = _clean_single(config_path, max_chars=256) or "vpp.toml"
    return VppDiagnostic(
        error_code="VPP_CONFIG_PRIVILEGED_KEY",
        summary=f"Refusing privileged or safety-relaxing key '{clean_key}' in {clean_path}.",
        why_blocked=(
            "Workspace vpp.toml files live inside project repositories and may come from untrusted checkouts. "
            "Privileged flags (write enablement, MCP scopes, non-loopback binds, secrets, large-file bypasses, "
            "symlink/sanitizer/VEX/parser overrides) MUST be passed explicitly via CLI or environment variables."
        ),
        recovery_cmd=(
            f"Remove '{clean_key}' from {clean_path} and pass it explicitly on the CLI when needed "
            "(or bypass workspace config with '--no-config')."
        ),
        details={"key": clean_key, "config_path": clean_path},
    )


def diag_workspace_config_unknown_key(
    key: str,
    config_path: str,
    allowed_keys: Sequence[str],
) -> VppDiagnostic:
    clean_key = _clean_single(key, max_chars=128) or "<key>"
    clean_path = _clean_single(config_path, max_chars=256) or "vpp.toml"
    allowed_str = ", ".join(sorted(str(k) for k in allowed_keys))
    return VppDiagnostic(
        error_code="VPP_CONFIG_UNKNOWN_KEY",
        summary=f"Unknown key '{clean_key}' in {clean_path}.",
        why_blocked=(
            "vpp.toml enforces a closed positive schema allowlist so typos or unsupported settings never fail silently."
        ),
        recovery_cmd=(
            f"Remove or fix '{clean_key}' in {clean_path}. Allowed keys: {allowed_str}. "
            "Validate with 'vpp init --check'."
        ),
        details={"key": clean_key, "config_path": clean_path, "allowed_keys": sorted(str(k) for k in allowed_keys)},
    )


def diag_workspace_config_invalid(
    summary: str,
    why_blocked: str,
    recovery_cmd: str,
    *,
    error_code: str = "VPP_CONFIG_INVALID",
    details: Optional[Dict[str, Any]] = None,
) -> VppDiagnostic:
    return VppDiagnostic(
        error_code=error_code,
        summary=summary,
        why_blocked=why_blocked,
        recovery_cmd=recovery_cmd,
        details=dict(details or {}),
    )


def diag_non_tty_interactive_blocked(
    command: str,
    missing_flags: Sequence[str],
    example_cmd: str,
) -> VppDiagnostic:
    clean_cmd = _clean_single(command, max_chars=64) or "vpp"
    clean_flags = [_clean_single(f, max_chars=64) for f in missing_flags if _clean_single(f, max_chars=64)]
    flags_str = ", ".join(clean_flags) if clean_flags else "required flags"
    return VppDiagnostic(
        error_code="VPP_NON_TTY_INTERACTIVE_BLOCKED",
        summary=f"Cannot launch interactive '{clean_cmd}' wizard without an interactive TTY; missing: {flags_str}.",
        why_blocked=(
            "Standard input is not a TTY (or --non-interactive was set). VulnParse-Pin fails closed immediately "
            "with exit code 2 instead of blocking CI/CD pipelines on interactive prompts."
        ),
        recovery_cmd=f"Pass all required flags explicitly, e.g.: {_clean_multi(example_cmd, max_chars=512)}",
        details={"command": clean_cmd, "missing_flags": clean_flags},
    )


def diag_jira_offline_blocked(action: str = "Jira sync") -> VppDiagnostic:
    clean_action = _clean_single(action, max_chars=96) or "Jira sync"
    return VppDiagnostic(
        error_code="VPP_JIRA_OFFLINE_BLOCKED",
        summary=f"Outbound {clean_action} blocked because --offline mode is active.",
        why_blocked=(
            "VulnParse-Pin enforces strict zero-egress in --offline mode (from CLI flags or vpp.toml) "
            "so air-gapped workflows never attempt outbound network calls."
        ),
        recovery_cmd="Re-run without --offline (or set offline = false in vpp.toml / pass --no-config) on a networked host.",
        details={"action": clean_action},
    )


def diag_jira_ssrf_blocked(reason: str, *, allow_private_hint: bool = True) -> VppDiagnostic:
    clean_reason = _clean_single(reason, max_chars=300) or "Jira base URL rejected by SSRF egress policy."
    recovery = (
        "Use a public HTTPS Jira URL (https://<org>.atlassian.net). For on-prem RFC 1918 Jira Data Center "
        "(10/8, 172.16/12, 192.168/16), explicitly pass --allow-private-jira (loopback and cloud IMDS remain blocked)."
        if allow_private_hint
        else "Use a valid HTTPS Jira URL pointing to a public host or an RFC 1918 internal host; loopback, link-local/IMDS, and non-HTTPS URLs are always blocked."
    )
    return VppDiagnostic(
        error_code="VPP_JIRA_SSRF_BLOCKED",
        summary=clean_reason,
        why_blocked=(
            "Outbound Jira requests enforce HTTPS-only, DNS-pinned sockets, redirect blocking, and SSRF protection "
            "to prevent cloud metadata (169.254.169.254) or credential-leak attacks."
        ),
        recovery_cmd=recovery,
    )


def diag_jira_auth_missing(auth_mode: str = "keyring", *, keyring_available: bool = False) -> VppDiagnostic:
    clean_mode = _clean_single(auth_mode, max_chars=32) or "keyring"
    if clean_mode == "keyring" and not keyring_available:
        fix = (
            "Install optional keyring support (`pip install 'vulnparse-pin[jira]'`) and run `vpp jira init`, "
            "or set `export JIRA_API_TOKEN=<token>` and use `--auth-mode env`."
        )
    else:
        fix = (
            "Set `export JIRA_API_TOKEN=<token>` in your environment or re-run `vpp jira init` to store the token "
            "in your OS keyring."
        )
    return VppDiagnostic(
        error_code="VPP_JIRA_AUTH_MISSING",
        summary=f"Jira API token not found (configured auth_mode='{clean_mode}').",
        why_blocked=(
            "VulnParse-Pin never stores Jira API tokens in DuckDB, vpp.toml, or sync receipts. Tokens must be "
            "provided via the OS keyring or JIRA_API_TOKEN environment variable at runtime."
        ),
        recovery_cmd=fix,
        details={"auth_mode": clean_mode, "keyring_available": bool(keyring_available)},
    )


def diag_jira_circuit_breaker(planned_creates: int, max_create: int) -> VppDiagnostic:
    return VppDiagnostic(
        error_code="VPP_JIRA_CIRCUIT_BREAKER",
        summary=f"Jira circuit breaker aborted sync: {planned_creates} planned ticket creations exceed limit ({max_create}).",
        why_blocked=(
            "VulnParse-Pin aborts before creating any Jira issues when planned creations exceed max_create "
            "to prevent accidental ticket storms."
        ),
        recovery_cmd=(
            f"Inspect the dry-run plan with `vpp jira push --dry-run`, narrow your handoff scope, "
            f"or raise the limit explicitly with `vpp jira push --max-create {max(planned_creates, max_create)}`."
        ),
        details={"planned_creates": int(planned_creates), "max_create": int(max_create)},
    )


def diag_jira_not_configured() -> VppDiagnostic:
    return VppDiagnostic(
        error_code="VPP_JIRA_NOT_CONFIGURED",
        summary="Jira integration is not configured in this workspace (.vpp.db).",
        why_blocked="No jira_config row exists in the workspace DuckDB database.",
        recovery_cmd="Run `vpp jira init` (or open 'Send to Jira' in `vpp gui --allow-write`) to configure Jira.",
    )


__all__ = [
    "VppDiagnostic",
    "diag_bomless_utf16",
    "diag_jira_auth_missing",
    "diag_jira_circuit_breaker",
    "diag_jira_not_configured",
    "diag_jira_offline_blocked",
    "diag_jira_ssrf_blocked",
    "diag_non_tty_interactive_blocked",
    "diag_occ_conflict",
    "diag_offline_intel_cache",
    "diag_overlay_duplicate_id",
    "diag_overlay_symlink_rejected",
    "diag_unverified_asset_missing",
    "diag_vex_conflict_override",
    "diag_workspace_config_invalid",
    "diag_workspace_config_privileged_key",
    "diag_workspace_config_unknown_key",
    "diag_xml_forbidden_construct",
]
