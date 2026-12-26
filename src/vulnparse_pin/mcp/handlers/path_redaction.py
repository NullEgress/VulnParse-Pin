# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Shared host-path redaction helpers for MCP tool responses."""

from __future__ import annotations

import re
from typing import Any, Dict

from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

_DRIVE_ONLY_RE = re.compile(r"^[A-Za-z]:$")


def redact_mcp_host_path(
    value: Any,
    *,
    default: str = "[redacted-path]",
    max_chars: int = 256,
    fallback_on_empty: bool = False,
) -> Any:
    """Reduce a host filesystem path string to a sanitized basename-only label."""
    if not isinstance(value, str):
        return value
    cleaned = sanitize_terminal_text(value, multiline=False).strip()
    if not cleaned:
        return default if fallback_on_empty else ""
    trimmed = cleaned.rstrip("/\\")
    parts = [seg for seg in re.split(r"[\\/]", trimmed) if seg] if trimmed else []
    base = parts[-1].strip() if parts else ""
    if not base or base in (".", "..") or _DRIVE_ONLY_RE.fullmatch(base):
        return default
    return sanitize_terminal_text(base, max_chars=max_chars, multiline=False).strip() or default


def _redact_path_list(items: Any) -> Any:
    if not isinstance(items, list):
        return sanitize_mcp_intel_metadata(items)
    return [
        redact_mcp_host_path(item) if isinstance(item, str) else sanitize_mcp_intel_metadata(item)
        for item in items
    ]


def sanitize_mcp_intel_metadata(meta: Any) -> Any:
    """Recursively redact host path fields inside intel/ML metadata payloads for MCP responses."""
    if isinstance(meta, dict):
        out: Dict[Any, Any] = {}
        for key, val in meta.items():
            key_s = str(key)
            if key_s == "path" or key_s.endswith("_path"):
                out[key] = (
                    redact_mcp_host_path(val)
                    if isinstance(val, str)
                    else sanitize_mcp_intel_metadata(val)
                )
            elif key_s == "paths" or key_s.endswith("_paths"):
                out[key] = _redact_path_list(val)
            else:
                out[key] = sanitize_mcp_intel_metadata(val)
        return out
    if isinstance(meta, list):
        return [sanitize_mcp_intel_metadata(item) for item in meta]
    return meta


def sanitize_mcp_run_meta(run_meta: Dict[str, Any]) -> Dict[str, Any]:
    """Redact host filesystem paths from a run metadata dict before returning via MCP."""
    out = dict(run_meta)
    if isinstance(out.get("intel_metadata"), dict):
        out["intel_metadata"] = sanitize_mcp_intel_metadata(out["intel_metadata"])
    if isinstance(out.get("input_files"), list):
        out["input_files"] = [
            redact_mcp_host_path(item) if isinstance(item, str) else item
            for item in out["input_files"]
        ]
    return out


def sanitize_mcp_diff_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Redact host filesystem paths inside DiffReport.to_dict() metadata_delta before returning via MCP."""
    out = dict(payload)
    raw_md = out.get("metadata_delta")
    if not isinstance(raw_md, dict):
        return out

    md = dict(raw_md)
    for meta_key in ("base_intel_metadata", "target_intel_metadata"):
        if isinstance(md.get(meta_key), dict):
            md[meta_key] = sanitize_mcp_intel_metadata(md[meta_key])

    raw_ic = md.get("intel_changes")
    if isinstance(raw_ic, dict):
        sanitized_ic: Dict[Any, Any] = {}
        for key, delta in raw_ic.items():
            if not isinstance(delta, dict):
                sanitized_ic[key] = sanitize_mcp_intel_metadata(delta)
                continue
            key_s = str(key)
            if key_s == "path" or key_s.endswith("_path"):
                sanitized_ic[key] = {
                    dk: (
                        redact_mcp_host_path(dv)
                        if isinstance(dv, str)
                        else sanitize_mcp_intel_metadata(dv)
                    )
                    for dk, dv in delta.items()
                }
            elif key_s == "paths" or key_s.endswith("_paths"):
                sanitized_ic[key] = {dk: _redact_path_list(dv) for dk, dv in delta.items()}
            else:
                sanitized_ic[key] = sanitize_mcp_intel_metadata(delta)
        md["intel_changes"] = sanitized_ic

    raw_fc = md.get("field_changes")
    if isinstance(raw_fc, dict):
        fc = dict(raw_fc)
        raw_in = fc.get("input_files")
        if isinstance(raw_in, dict):
            fc["input_files"] = {
                dk: (
                    [redact_mcp_host_path(x) if isinstance(x, str) else x for x in dv]
                    if isinstance(dv, list)
                    else dv
                )
                for dk, dv in raw_in.items()
            }
        md["field_changes"] = fc

    out["metadata_delta"] = md
    return out
