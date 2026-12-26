# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Untrusted scanner text sanitization and prompt-injection boundary framing."""

from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple
import unicodedata


UNTRUSTED_CONTENT_TRUST_TAG = "untrusted_scanner_fields_sanitized"
DEFAULT_MAX_RECURSION_DEPTH = 64

DEFAULT_UNTRUSTED_FIELD_NAMES: FrozenSet[str] = frozenset(
    {
        "title",
        "description",
        "solution",
        "plugin_output",
        "evidence_excerpt",
        "raw_location",
        "rationale_summary",
        "summary",
        "rationale",
        "message",
        "notes",
        "evidence",
        "raw_title",
        "remediation_summary",
        "vex_rationale",
        "impact_statement",
        "action_statement",
        "location_uri",
        "service_name",
        "exploit_evidence",
        "references",
        "tags",
        "target_key",
        "hostname",
        "target_uri",
        "image_or_repo",
        "os",
        "canonical_key",
        "env_tags",
        "package_purl",
        "package_purls",
        "base_purl",
        "package_name",
        "solution_key",
        "rule_key",
        "vex_statement_id",
        "statement_id",
        "justification",
        "document_id",
        "author",
        "ecosystem",
        "cwe",
        "protocol",
        "cves",
        "cwes",
        "ghsa_ids",
        "scanner_severity",
        "scanner_cvss_vector",
        "ip_address",
        "owner",
        "capabilities",
        "chains",
        "ml_capabilities",
        "ml_attributions",
        "matched_tokens",
        "pre_kev_reasons",
        "kev_required_action",
        "override_reasons",
        "source_file",
        "score_trace",
        "assumed_state",
        "asset_aliases",
        "primary_cve",
        "reasons",
        "escalation_reasons",
        "_content_trust",
        "_sanitization_audit",
    }
)

_TRUNCATION_SUFFIX = " ... [truncated]"

_AUDIT_COUNTER_KEYS: Tuple[str, ...] = (
    "stripped_ansi_sequences",
    "stripped_bidi_or_format_chars",
    "stripped_control_chars",
    "escaped_fences",
    "truncated_fields",
    "flagged_injection_markers",
)

# Explicit Unicode Bidirectional override/isolate/mark and zero-width format code points (also Cf)
_BIDI_OVERRIDE_CHARS: FrozenSet[str] = frozenset(
    {
        "\u061c",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
    }
)

_C1_STRING_CONTROL_OPENERS: FrozenSet[str] = frozenset({"\x90", "\x98", "\x9d", "\x9e", "\x9f"})
_ALL_C1_ESCAPE_OPENERS: FrozenSet[str] = frozenset({"\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f"})

# Strictly linear O(N) 7-bit and 8-bit ANSI/VT100 CSI, OSC, DCS/SOS/PM/APC, and ESC matcher.
# Each quantified body excludes its own opener byte and all parameter/intermediate/final classes
# are pairwise disjoint to guarantee zero polynomial backtracking (ReDoS-free).
_ANSI_VT100_RE = re.compile(
    r"\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"
    r"|\x9d[^\x07\x1b\x9c\x9d]*(?:\x07|\x1b\\|\x9c)"
    r"|\x1b[PX^_][^\x1b\x9c]*(?:\x1b\\|\x9c)"
    r"|[\x90\x98\x9e\x9f][^\x1b\x9c\x90\x98\x9e\x9f]*(?:\x1b\\|\x9c)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]+[@-~]"
    r"|\x1b[@-Z\\-_]"
)

_BACKTICK_FENCE_RE = re.compile(r"`{3,}")
_TILDE_FENCE_RE = re.compile(r"~{3,}")

# Strictly linear case-insensitive prompt-injection marker detector (audit-only; non-destructive).
_INJECTION_MARKER_RE = re.compile(
    r"(?:"
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above)(?:\s+instructions?)?\b"
    r"|\bdisregard\s+(?:all\s+)?(?:prior|previous|above)(?:\s+instructions?)?\b"
    r"|\b(?:system|assistant)\s*:"
    r"|<\|(?:im_start|im_end|system|endoftext)\|>"
    r"|</untrusted"
    r"|\byou\s+are\s+now\b"
    r"|\bcall\s+tool\b"
    r"|\bexecute\s+shell\b"
    r")",
    re.IGNORECASE,
)


def _zero_audit_counts() -> Dict[str, int]:
    return {k: 0 for k in _AUDIT_COUNTER_KEYS}


def _merge_audit_counts(target: Dict[str, int], delta: Dict[str, int]) -> None:
    for key in _AUDIT_COUNTER_KEYS:
        target[key] = target.get(key, 0) + int(delta.get(key, 0))


def _escape_backticks(match: re.Match[str]) -> str:
    return "\\`" * len(match.group(0))


def _escape_tildes(match: re.Match[str]) -> str:
    return "\\~" * len(match.group(0))


def sanitize_terminal_text(
    value: Any,
    *,
    max_chars: Optional[int] = None,
    multiline: bool = False,
) -> str:
    """
    Linear-time O(N) closed sanitizer for terminal stdout/stderr and persisted governance metadata.

    Strips:
    - All 7-bit ANSI/VT100 CSI, OSC, DCS, SOS, PM, APC, ESC+intermediate, and 2-byte ESC sequences
      (including BEL, 7-bit ST ``ESC \\``, 8-bit ST ``0x9c``, or EOF-unterminated control strings).
    - All 8-bit C1 escape sequences (``0x9b`` CSI, ``0x9d`` OSC, ``0x90`` DCS, ``0x98`` SOS,
      ``0x9e`` PM, ``0x9f`` APC terminated by ``0x9c``, ``ESC \\``, ``0x07``, another escape opener,
      or end-of-string).
    - All remaining C0/DEL/C1 control characters (``0x00..0x1f``, ``0x7f..0x9f``), while preserving
      ``\\n`` (normalizing ``\\r\\n``/``\\r`` -> ``\\n``) and ``\\t`` when ``multiline=True``, or replacing
      ``\\r\\n``/``\\r``/``\\n``/``\\t`` with single spaces when ``multiline=False``.
    - All Unicode ``Cf`` format / BiDi override & isolate characters (``U+202A..U+202E``,
      ``U+2066..U+2069``, ``U+200B..U+200F``, ``U+061C``, ``U+FEFF``, ``category == "Cf"``) and
      lone UTF-16 surrogates (``category == "Cs"``).
    """
    if max_chars is not None:
        if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
            raise ValueError(f"max_chars must be a positive integer when provided, got {max_chars!r}.")

    if value is None:
        return ""

    text = value if isinstance(value, str) else str(value)
    n = len(text)
    if n == 0:
        return ""

    out: List[str] = []
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)

        # Fast-path printable 7-bit ASCII (excluding ESC 0x1b and DEL 0x7f)
        if 0x20 <= code <= 0x7E:
            out.append(ch)
            i += 1
            continue

        # 7-bit ESC sequences
        if code == 0x1B:
            if i + 1 >= n:
                i += 1
                continue
            nxt = text[i + 1]
            nxt_code = ord(nxt)
            if nxt == "[":
                # 7-bit CSI: ESC [ <params 0x30..0x3f>* <intermediates 0x20..0x2f>* <final 0x40..0x7e>?
                i += 2
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
                continue
            if nxt in ("]", "P", "X", "^", "_"):
                # 7-bit OSC / DCS / SOS / PM / APC string controls
                i += 2
                while i < n:
                    c_str = text[i]
                    if c_str == "\x07" or c_str == "\x9c":
                        i += 1
                        break
                    if c_str == "\x1b":
                        if i + 1 < n and text[i + 1] == "\\":
                            i += 2
                        break
                    if c_str in _ALL_C1_ESCAPE_OPENERS:
                        break
                    i += 1
                continue
            if 0x20 <= nxt_code <= 0x2F:
                # ESC + intermediate byte(s) + optional final byte (e.g. ESC ( B, ESC # 8)
                i += 2
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                    i += 1
                continue
            if 0x30 <= nxt_code <= 0x7E:
                # 2-byte ESC Fe/Fs/Fp sequence (e.g. ESC c, ESC 7, ESC 8, ESC D, ESC M, ESC =, ESC >)
                i += 2
                continue
            i += 1
            continue

        # 8-bit C1 CSI (0x9b)
        if code == 0x9B:
            i += 1
            while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue

        # 8-bit C1 OSC / DCS / SOS / PM / APC (0x9d, 0x90, 0x98, 0x9e, 0x9f)
        if ch in _C1_STRING_CONTROL_OPENERS:
            i += 1
            while i < n:
                c_str = text[i]
                if c_str == "\x07" or c_str == "\x9c":
                    i += 1
                    break
                if c_str == "\x1b":
                    if i + 1 < n and text[i + 1] == "\\":
                        i += 2
                    break
                if c_str in _ALL_C1_ESCAPE_OPENERS:
                    break
                i += 1
            continue

        # Line breaks and horizontal tabs
        if code == 0x0D:  # \r (or \r\n)
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            out.append("\n" if multiline else " ")
            continue
        if code == 0x0A:  # \n
            i += 1
            out.append("\n" if multiline else " ")
            continue
        if code == 0x09:  # \t
            i += 1
            out.append("\t" if multiline else " ")
            continue

        # Remaining C0 (0x00..0x1f) and DEL/C1 (0x7f..0x9f)
        if code < 0x20 or (0x7F <= code <= 0x9F):
            i += 1
            continue

        # Unicode BiDi overrides/isolates/marks, Cf format chars, Zl/Zp line/paragraph separators, and lone surrogates (Cs)
        if (
            ch in _BIDI_OVERRIDE_CHARS
            or code in (0x2028, 0x2029)
            or (0xD800 <= code <= 0xDFFF)
            or unicodedata.category(ch) in ("Cf", "Zl", "Zp")
        ):
            i += 1
            continue

        out.append(ch)
        i += 1

    cleaned = "".join(out)
    if max_chars is not None and len(cleaned) > max_chars:
        return cleaned[:max_chars]
    return cleaned


def sanitize_untrusted_text(
    value: Optional[str],
    *,
    max_chars: int = 8192,
    escape_markdown_fences: bool = False,
) -> Tuple[str, Dict[str, int]]:
    """
    Sanitize untrusted scanner-originated text for safe display, Markdown rendering,
    and AI/MCP boundary framing without dropping legitimate vulnerability prose.

    Returns ``(sanitized_text, audit_counts)``.
    """
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
        raise ValueError(f"max_chars must be a positive integer, got {max_chars!r}.")

    counts = _zero_audit_counts()
    if value is None:
        return "", counts

    text = value if isinstance(value, str) else str(value)
    if not text:
        return "", counts

    # 1. Strip 7-bit & 8-bit ANSI/VT100 escape sequences
    text, ansi_count = _ANSI_VT100_RE.subn("", text)
    counts["stripped_ansi_sequences"] = ansi_count

    # 2. Normalize CRLF and CR line endings to LF before C0 filtering
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")

    # 3. Strip C0/C1 control characters (preserving \n and \t), BiDi overrides, and Unicode Cf chars
    out_chars: List[str] = []
    bidi_count = 0
    ctrl_count = 0
    for ch in text:
        code = ord(ch)
        if code < 0x20:
            if ch == "\n" or ch == "\t":
                out_chars.append(ch)
            else:
                ctrl_count += 1
        elif code == 0x7F or 0x80 <= code <= 0x9F:
            ctrl_count += 1
        elif ch in _BIDI_OVERRIDE_CHARS or unicodedata.category(ch) == "Cf":
            bidi_count += 1
        else:
            out_chars.append(ch)

    text = "".join(out_chars)
    counts["stripped_bidi_or_format_chars"] = bidi_count
    counts["stripped_control_chars"] = ctrl_count

    # 4. Flag prompt-injection markers non-destructively (after de-obfuscating ANSI/BiDi/control chars)
    counts["flagged_injection_markers"] = len(_INJECTION_MARKER_RE.findall(text))

    # 5. Neutralize Markdown code-fence breakouts without inserting Cf characters
    if escape_markdown_fences:
        text, bt_count = _BACKTICK_FENCE_RE.subn(_escape_backticks, text)
        text, tilde_count = _TILDE_FENCE_RE.subn(_escape_tildes, text)
        counts["escaped_fences"] = bt_count + tilde_count

    # 6. Enforce bounded character budget
    if len(text) > max_chars:
        keep = max(0, max_chars - len(_TRUNCATION_SUFFIX))
        text = text[:keep] + _TRUNCATION_SUFFIX
        counts["truncated_fields"] = 1

    return text, counts


def _sanitize_recursive(
    obj: Any,
    *,
    field_names: FrozenSet[str],
    max_chars: int,
    escape_markdown_fences: bool,
    totals: Dict[str, int],
    in_untrusted_field: bool = False,
    sanitize_all_strings: bool = False,
    depth: int = 0,
    max_depth: int = DEFAULT_MAX_RECURSION_DEPTH,
) -> Any:
    if depth > max_depth:
        raise ValueError("Structured payload exceeds maximum nesting depth.")

    if isinstance(obj, dict):
        if depth >= max_depth:
            raise ValueError("Structured payload exceeds maximum nesting depth.")
        reserved_clean_keys: set[Any] = set()
        for raw_k in obj.keys():
            if not ((sanitize_all_strings or in_untrusted_field) and isinstance(raw_k, str)):
                reserved_clean_keys.add(raw_k)
            else:
                probe_k, _ = sanitize_untrusted_text(
                    raw_k,
                    max_chars=max_chars,
                    escape_markdown_fences=escape_markdown_fences,
                )
                if probe_k == raw_k:
                    reserved_clean_keys.add(raw_k)
        cloned: Dict[Any, Any] = {}
        for k, v in obj.items():
            key_untrusted = isinstance(k, str) and k in field_names
            effective_untrusted = sanitize_all_strings or in_untrusted_field or key_untrusted
            if (sanitize_all_strings or in_untrusted_field) and isinstance(k, str):
                out_key, key_delta = sanitize_untrusted_text(
                    k,
                    max_chars=max_chars,
                    escape_markdown_fences=escape_markdown_fences,
                )
                _merge_audit_counts(totals, key_delta)
                if out_key != k and (out_key in reserved_clean_keys or out_key in cloned):
                    col_idx = 1
                    cand_key = f"{out_key}__sanitized_collision_{col_idx}"
                    while cand_key in reserved_clean_keys or cand_key in cloned:
                        col_idx += 1
                        cand_key = f"{out_key}__sanitized_collision_{col_idx}"
                    out_key = cand_key
            else:
                out_key = k

            if effective_untrusted and isinstance(v, str):
                clean_str, delta = sanitize_untrusted_text(
                    v,
                    max_chars=max_chars,
                    escape_markdown_fences=escape_markdown_fences,
                )
                _merge_audit_counts(totals, delta)
                cloned[out_key] = clean_str
            else:
                cloned[out_key] = _sanitize_recursive(
                    v,
                    field_names=field_names,
                    max_chars=max_chars,
                    escape_markdown_fences=escape_markdown_fences,
                    totals=totals,
                    in_untrusted_field=effective_untrusted,
                    sanitize_all_strings=sanitize_all_strings,
                    depth=depth + 1,
                    max_depth=max_depth,
                )
        return cloned

    if isinstance(obj, list):
        if depth >= max_depth:
            raise ValueError("Structured payload exceeds maximum nesting depth.")
        out_list: List[Any] = []
        for item in obj:
            if (sanitize_all_strings or in_untrusted_field) and isinstance(item, str):
                clean_str, delta = sanitize_untrusted_text(
                    item,
                    max_chars=max_chars,
                    escape_markdown_fences=escape_markdown_fences,
                )
                _merge_audit_counts(totals, delta)
                out_list.append(clean_str)
            else:
                out_list.append(
                    _sanitize_recursive(
                        item,
                        field_names=field_names,
                        max_chars=max_chars,
                        escape_markdown_fences=escape_markdown_fences,
                        totals=totals,
                        in_untrusted_field=in_untrusted_field,
                        sanitize_all_strings=sanitize_all_strings,
                        depth=depth + 1,
                        max_depth=max_depth,
                    )
                )
        return out_list

    if isinstance(obj, tuple):
        if depth >= max_depth:
            raise ValueError("Structured payload exceeds maximum nesting depth.")
        out_items: List[Any] = []
        for item in obj:
            if (sanitize_all_strings or in_untrusted_field) and isinstance(item, str):
                clean_str, delta = sanitize_untrusted_text(
                    item,
                    max_chars=max_chars,
                    escape_markdown_fences=escape_markdown_fences,
                )
                _merge_audit_counts(totals, delta)
                out_items.append(clean_str)
            else:
                out_items.append(
                    _sanitize_recursive(
                        item,
                        field_names=field_names,
                        max_chars=max_chars,
                        escape_markdown_fences=escape_markdown_fences,
                        totals=totals,
                        in_untrusted_field=in_untrusted_field,
                        sanitize_all_strings=sanitize_all_strings,
                        depth=depth + 1,
                        max_depth=max_depth,
                    )
                )
        return tuple(out_items)

    if (sanitize_all_strings or in_untrusted_field) and isinstance(obj, str):
        clean_str, delta = sanitize_untrusted_text(
            obj,
            max_chars=max_chars,
            escape_markdown_fences=escape_markdown_fences,
        )
        _merge_audit_counts(totals, delta)
        return clean_str

    return obj


def sanitize_structured_fields(
    obj: Any,
    *,
    field_names: FrozenSet[str] = DEFAULT_UNTRUSTED_FIELD_NAMES,
    max_chars: int = 8192,
    escape_markdown_fences: bool = False,
    max_depth: int = DEFAULT_MAX_RECURSION_DEPTH,
    sanitize_all_strings: bool = False,
) -> Tuple[Any, Dict[str, int]]:
    """
    Recursively clone dicts/lists/tuples, sanitizing string values whose dict key is in
    ``field_names`` (and all nested keys/values inside untrusted subtrees, or every string
    leaf across the payload when ``sanitize_all_strings=True``).

    Returns ``(cloned_sanitized_obj, aggregated_audit_counts)``.
    """
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
        raise ValueError(f"max_chars must be a positive integer, got {max_chars!r}.")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError(f"max_depth must be a positive integer, got {max_depth!r}.")
    effective_fields = field_names if isinstance(field_names, frozenset) else frozenset(field_names)
    totals = _zero_audit_counts()
    cloned = _sanitize_recursive(
        obj,
        field_names=effective_fields,
        max_chars=max_chars,
        escape_markdown_fences=escape_markdown_fences,
        totals=totals,
        sanitize_all_strings=sanitize_all_strings,
        depth=0,
        max_depth=max_depth,
    )
    return cloned, totals


def frame_untrusted_payload(
    payload: Dict[str, Any],
    *,
    max_chars: int = 8192,
    max_depth: int = DEFAULT_MAX_RECURSION_DEPTH,
) -> Dict[str, Any]:
    """
    Sanitize every untrusted string leaf/key across ``payload`` and attach authoritative
    ``_content_trust`` and ``_sanitization_audit`` on a cloned dict.
    """
    if not isinstance(payload, dict):
        raise TypeError(f"Expected dict payload for untrusted framing, got {type(payload).__name__}.")
    sanitized, counts = sanitize_structured_fields(
        payload,
        max_chars=max_chars,
        max_depth=max_depth,
        sanitize_all_strings=True,
    )
    sanitized["_content_trust"] = UNTRUSTED_CONTENT_TRUST_TAG
    sanitized["_sanitization_audit"] = counts
    return sanitized


__all__ = [
    "DEFAULT_MAX_RECURSION_DEPTH",
    "DEFAULT_UNTRUSTED_FIELD_NAMES",
    "UNTRUSTED_CONTENT_TRUST_TAG",
    "frame_untrusted_payload",
    "sanitize_structured_fields",
    "sanitize_terminal_text",
    "sanitize_untrusted_text",
]
