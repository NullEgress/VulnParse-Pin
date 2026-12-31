# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Shared fail-closed local HTTP hardening, concurrency bounding, and numeric sanitization."""

from __future__ import annotations

from dataclasses import dataclass
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
import math
import os
import re
import socket
import tempfile
import threading
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Type, Union
from urllib.parse import urlsplit

MAX_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_HTTP_CONCURRENCY = 32
HTTP_SOCKET_TIMEOUT = 15.0
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
SERVER_BANNER = "VulnParse-Pin"

_MAX_REQUEST_LINE_BYTES = 65536
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_ENV_VAR_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_REDACT_PFH_TRAILER_RE = re.compile(
    r"(?:(?:\r?\n)[ \t]*|(?<![ \t])[ \t]*)(?:Resolved[ \t]+[Pp]ath|Allowed[ \t]+roots|Forbidden[ \t]+component|Component)[ \t]*:[^\r\n]*"
)
_QUOTE_CHAR_RE = re.compile(r"['\"`]")
_SINGLE_QUOTE_OR_NL_RE = re.compile(r"['\r\n]")
_DOUBLE_QUOTE_OR_NL_RE = re.compile(r'["\r\n]')
_BACKTICK_OR_NL_RE = re.compile(r"[`\r\n]")
_POSSESSIVE_TAIL_FORBIDDEN_RE = re.compile(r'[\t"`:;,<>]|[ \t][\\/]')
_FILE_URI_START_RE = re.compile(r"(?<![A-Za-z0-9_])[Ff][Ii][Ll][Ee]://")
_PATH_PROSE_STOP_WORDS = frozenset(
    {
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "has",
        "have",
        "had",
        "does",
        "do",
        "did",
        "cannot",
        "can't",
        "could",
        "should",
        "would",
        "will",
        "must",
        "may",
        "might",
        "exceeds",
        "contains",
        "failed",
        "outside",
        "inside",
        "denied",
        "rejected",
        "forbidden",
        "missing",
        "exists",
        "exist",
        "refused",
        "blocked",
        "invalid",
        "unexpected",
        "permission",
        "error",
        "not",
    }
)
_LEAF_PROSE_STOP_WORDS = _PATH_PROSE_STOP_WORDS | frozenset(
    {
        "for",
        "in",
        "on",
        "at",
        "to",
        "from",
        "of",
        "by",
        "with",
        "without",
        "into",
        "onto",
        "and",
        "or",
        "but",
        "while",
        "when",
        "during",
        "after",
        "before",
        "because",
        "as",
        "than",
        "that",
        "which",
    }
)
_ERR_PAREN_PREFIXES = (
    "(errno",
    "([errno",
    "(outside",
    "(inside",
    "(permission",
    "(symlink",
    "(hardlink",
    "(st_nlink",
    "(nlink",
    "(because",
    "(expected",
    "(current",
    "(missing",
    "(invalid",
    "(forbidden",
    "(denied",
    "(rejected",
    "(failed",
    "(not ",
    "(already",
    "(why blocked",
)
_PATH_HARD_DELIMS = frozenset("\r\n\t'\"`:;,<>")
_MAX_PAREN_DEPTH = 8
_PATH_FILE_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,12}$")
_COLON_LABEL_STOP_WORDS = _LEAF_PROSE_STOP_WORDS | frozenset(
    {
        "reason",
        "cause",
        "detail",
        "details",
        "fix",
        "warning",
        "warn",
        "note",
        "notes",
        "hint",
        "message",
        "msg",
        "status",
        "path",
        "target",
        "code",
        "line",
        "column",
        "col",
        "field",
        "key",
        "value",
        "host",
        "port",
        "user",
        "file",
        "dir",
        "directory",
        "uri",
        "url",
        "label",
        "summary",
        "context",
        "remediation",
        "diagnostic",
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "sftp",
        "mailto",
        "data",
        "urn",
        "tel",
        "ldap",
        "ldaps",
        "ws",
        "wss",
        "tcp",
        "udp",
        "unix",
        "sha256",
        "sha512",
        "sha1",
        "md5",
    }
)
_URL_TAIL_RE = re.compile(r"[^\s'\"`<>(),;]+")
_TOKEN_PLAIN_POSIX_RE = re.compile(r"[^\s'\"`:;,<>()/]+")
_TOKEN_PLAIN_WIN_RE = re.compile(r"[^\s'\"`:;,<>()/\\]+")
_SEG_PLAIN_POSIX_RE = re.compile(r"[^/\r\n\t'\"`:;,<>(). ]+")
_SEG_PLAIN_WIN_RE = re.compile(r"[^/\\\r\n\t'\"`:;,<>(). ]+")
_WIN_FWD_DRIVE_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:/")
_POSIX_KNOWN_ROOTS = frozenset(
    {
        "etc",
        "var",
        "usr",
        "opt",
        "home",
        "root",
        "tmp",
        "private",
        "users",
        "volumes",
        "proc",
        "sys",
        "dev",
        "srv",
        "mnt",
        "media",
        "run",
        "bin",
        "sbin",
        "lib",
        "boot",
        "system",
        "library",
    }
)
_WIN_PATH_START_RE = re.compile(
    r"(?:(?<!\\)\\\\[?.][\\/]"
    r"|(?<![A-Za-z0-9_\\/])//[?.][\\/](?=[^\s'\"`:;,<>()])"
    r"|(?<![A-Za-z0-9_])[A-Za-z]:[\\/]"
    r"|(?<!\\)\\\\[^\s\\/'\"`:;,<>()]+[\\/])"
)
_POSIX_START_RE = re.compile(r"(?<![A-Za-z0-9_./\-])(?:/|~[A-Za-z0-9._\-]*/)")
_WIN_ABS_STR_RE = re.compile(r"^[A-Za-z]:\\")
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")
_MULTI_NL_RE = re.compile(r"\n{2,}")
_HARDENING_LOGGER = logging.getLogger("vulnparse_pin.utils.http_hardening")
_CLIENT_DISCONNECT_ERRORS = (
    socket.timeout,
    TimeoutError,
    ConnectionError,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
)


def safe_finite_nonneg(value: Any, default: float = 0.0) -> float:
    """Return a finite non-negative float, rejecting bool, NaN, Inf, and negative values."""
    if isinstance(default, bool):
        raise ValueError("default must be a finite non-negative number.")
    try:
        fallback = float(default)
    except (TypeError, ValueError) as exc:
        raise ValueError("default must be a finite non-negative number.") from exc
    if not math.isfinite(fallback) or fallback < 0.0:
        raise ValueError("default must be a finite non-negative number.")
    fallback = 0.0 if fallback == 0.0 else fallback

    if value is None or isinstance(value, bool):
        return fallback
    try:
        num = float(value)
    except (TypeError, ValueError):
        return fallback
    if not math.isfinite(num) or num < 0.0:
        return fallback
    return 0.0 if num == 0.0 else num


def normalize_host_literal(host: str) -> str:
    """Normalize a host string, stripping surrounding IPv6 brackets, canonicalizing IPv6, and lowercasing."""
    raw = str(host or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if ":" in raw and "%" not in raw:
        try:
            return str(ipaddress.IPv6Address(raw)).lower()
        except ValueError:
            pass
    return raw.lower()


_normalize_host_literal = normalize_host_literal


def _is_unspecified_bind_host(norm_host: str) -> bool:
    """Return True if host is an unspecified IPv4/IPv6 bind literal (e.g. 0.0.0.0, ::, ::ffff:0.0.0.0)."""
    norm = normalize_host_literal(norm_host)
    if not norm or "%" in norm:
        return False
    try:
        addr = ipaddress.ip_address(norm)
    except ValueError:
        return False
    if addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None and addr.ipv4_mapped.is_unspecified:
        return True
    return False


def _validate_allowed_hosts(allowed_hosts: Sequence[str]) -> Set[str]:
    """Validate and canonicalize an explicit HTTP Host/Origin allowlist."""
    if isinstance(allowed_hosts, (str, bytes)):
        raise ValueError("allowed_hosts must be a sequence of hostnames or IP literals, not a string.")
    validated: Set[str] = set()
    for raw_item in allowed_hosts:
        if not isinstance(raw_item, str):
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: expected a hostname or IP string.")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_item):
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: control characters are not permitted.")
        item = raw_item.strip()
        if not item:
            raise ValueError("Invalid --allowed-host entry: must not be empty.")
        if any(ch.isspace() for ch in item):
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: whitespace is not permitted.")
        if "\x2a" in item:
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: wildcards are not permitted.")
        if any(ch in item for ch in ("/", "\\", "@", "?", "#", "%")):
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: must be a bare hostname or IP literal.")
        if item.startswith("[") or item.endswith("]"):
            if not (item.startswith("[") and item.endswith("]")):
                raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: malformed IPv6 brackets.")
            inner = item[1:-1]
            if not inner or "[" in inner or "]" in inner:
                raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: malformed IPv6 literal.")
            try:
                addr = ipaddress.IPv6Address(inner)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid --allowed-host entry {raw_item!r}: bracketed host must be a valid IPv6 literal."
                ) from exc
            canonical = str(addr).lower()
        elif "[" in item or "]" in item:
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: unexpected bracket character.")
        elif ":" in item:
            try:
                addr = ipaddress.IPv6Address(item)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid --allowed-host entry {raw_item!r}: port suffixes are not allowed and non-IPv6 hosts cannot contain ':'."
                ) from exc
            canonical = str(addr).lower()
        else:
            canonical = item.lower()

        if _is_unspecified_bind_host(canonical):
            raise ValueError(
                f"Invalid --allowed-host entry {raw_item!r}: unspecified wildcard IP is not permitted."
            )
        validated.add(canonical)

    if not validated:
        raise ValueError("Explicit --allowed-host allowlist must contain at least one valid host.")
    return validated


def is_loopback_host(host: str) -> bool:
    """Return True if host is an explicit loopback IP literal or 'localhost'."""
    norm = normalize_host_literal(host)
    if norm in LOOPBACK_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(norm)
        return addr.is_loopback
    except ValueError:
        return False


def validate_http_security(
    *,
    host: str,
    port: int,
    auth_token_env: Optional[str],
) -> Optional[str]:
    """
    Fail-closed validation for local HTTP bind configuration.
    Non-loopback binds require `--auth-token-env` pointing to an env var with >= 16 chars.
    Returns expected Bearer token string if auth is configured/required, else None.
    """
    if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
        raise ValueError(f"Invalid HTTP port {port!r}; expected 0..65535.")

    norm_host = normalize_host_literal(host)
    if not norm_host:
        raise ValueError("HTTP bind host must not be empty.")

    loopback = is_loopback_host(norm_host)
    env_name = ""
    if auth_token_env is not None:
        if not isinstance(auth_token_env, str) or any(
            ord(ch) < 0x20 or ord(ch) == 0x7F for ch in auth_token_env
        ):
            raise ValueError(
                "Invalid --auth-token-env: must be a valid environment variable name "
                "(matching ^[A-Za-z_][A-Za-z0-9_]{0,127}$), not a raw token value."
            )
        env_name = auth_token_env.strip()
        if env_name and not _ENV_VAR_NAME_RE.fullmatch(env_name):
            raise ValueError(
                "Invalid --auth-token-env: must be a valid environment variable name "
                "(matching ^[A-Za-z_][A-Za-z0-9_]{0,127}$), not a raw token value."
            )
        if not env_name and loopback:
            raise ValueError(
                "Invalid --auth-token-env: must be a valid environment variable name "
                "(matching ^[A-Za-z_][A-Za-z0-9_]{0,127}$), not a raw token value."
            )
    token = os.environ.get(env_name, "") if env_name else ""

    if not loopback:
        if not env_name:
            raise ValueError(
                f"Refusing non-loopback HTTP bind '{host}' without --auth-token-env."
            )
        if not token or len(token) < 16:
            raise ValueError(
                f"Refusing non-loopback HTTP bind '{host}': environment variable "
                f"'{env_name}' must be set and at least 16 characters."
            )
        return token

    if env_name:
        if not token:
            raise ValueError(
                f"--auth-token-env '{env_name}' was specified but is unset or empty."
            )
        return token

    return None


def _collect_redaction_prefixes(*, config: Any = None, pfh: Any = None) -> List[str]:
    """Collect absolute host directory prefixes to redact from HTTP/MCP error messages."""
    from pathlib import Path

    raw_paths: List[Path] = []
    extra_str_prefixes: Set[str] = set()

    def _add_path(val: Any, *, use_parent: bool = False) -> None:
        if val is None:
            return
        raw_s = str(val).strip()
        if raw_s and _WIN_ABS_STR_RE.match(raw_s):
            trimmed_win = raw_s.rstrip("\\/")
            if use_parent:
                if "\\" in trimmed_win:
                    parent_win = trimmed_win.rsplit("\\", 1)[0]
                    if len(parent_win) > 2:
                        extra_str_prefixes.add(parent_win)
            elif len(trimmed_win) > 2:
                extra_str_prefixes.add(trimmed_win)
        try:
            p = Path(val).expanduser()
        except (TypeError, ValueError):
            return
        if use_parent:
            raw_paths.append(p.parent)
            try:
                raw_paths.append(p.resolve(strict=False).parent)
            except (OSError, RuntimeError):
                pass
        else:
            raw_paths.append(p)
            try:
                raw_paths.append(p.resolve(strict=False))
            except (OSError, RuntimeError):
                pass

    if config is not None:
        _add_path(getattr(config, "workspace_root", None))
        _add_path(getattr(config, "workspace_config_path", None), use_parent=True)
        _add_path(getattr(config, "workspace_config_path", None))
        _add_path(getattr(config, "db_path", None), use_parent=True)
        _add_path(getattr(config, "db_path", None))
        _add_path(getattr(config, "assets_path", None), use_parent=True)
        _add_path(getattr(config, "assets_path", None))
        _add_path(getattr(config, "decisions_path", None), use_parent=True)
        _add_path(getattr(config, "decisions_path", None))
        _add_path(getattr(config, "template_dir", None))
        cfg_pfh = getattr(config, "pfh", None)
        if cfg_pfh is not None:
            _add_path(getattr(cfg_pfh, "root_dir", None))
            for r in getattr(cfg_pfh, "allowed_roots", None) or ():
                _add_path(r)

    if pfh is not None:
        _add_path(getattr(pfh, "root_dir", None))
        for r in getattr(pfh, "allowed_roots", None) or ():
            _add_path(r)

    try:
        _add_path(Path.home())
    except (OSError, RuntimeError):
        pass
    try:
        _add_path(Path(os.getcwd()))
    except (OSError, RuntimeError):
        pass
    try:
        _add_path(Path(tempfile.gettempdir()))
    except (OSError, RuntimeError):
        pass

    prefixes: Set[str] = set(extra_str_prefixes)
    for p in raw_paths:
        s = str(p).rstrip("/\\")
        if not s or len(s) <= 1 or (len(s) == 2 and s[1] == ":"):
            continue
        prefixes.add(s)
    return sorted(prefixes, key=len, reverse=True)


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _is_intra_word_apostrophe(text: str, idx: int, lower_bound: int) -> bool:
    """Return True when text[idx] is an apostrophe embedded between word characters (e.g. O'Brien)."""
    return (
        idx > lower_bound
        and idx + 1 < len(text)
        and text[idx] == "'"
        and _is_word_char(text[idx - 1])
        and _is_word_char(text[idx + 1])
    )


def _is_pre_sep_possessive_apostrophe(
    text: str, idx: int, lower_bound: int, sep_chars: str
) -> bool:
    """Return True when text[idx] is a possessive apostrophe right before a path separator (e.g. devs'/secret.db)."""
    return (
        idx > lower_bound
        and idx + 1 < len(text)
        and text[idx] == "'"
        and _is_word_char(text[idx - 1])
        and text[idx + 1] in sep_chars
    )


def _scan_path_token_end(text: str, pos: int, sep_chars: str) -> int:
    """Advance linearly across a single non-space path token, allowing bounded balanced parens and path apostrophes."""
    n = len(text)
    i = pos
    fast_re = _TOKEN_PLAIN_POSIX_RE if sep_chars == "/" else _TOKEN_PLAIN_WIN_RE
    hard_delims = _PATH_HARD_DELIMS
    while i < n:
        m = fast_re.match(text, i)
        if m is not None:
            i = m.end()
            if i >= n:
                break
        ch = text[i]
        if ch == "'":
            if _is_intra_word_apostrophe(text, i, pos) or _is_pre_sep_possessive_apostrophe(
                text, i, pos, sep_chars
            ):
                i += 1
                continue
            break
        if ch == " " or ch in hard_delims or ch in sep_chars or ch == ")":
            break
        if ch == "(":
            j = i + 1
            depth = 1
            found = -1
            while j < n:
                cj = text[j]
                if cj == "'":
                    if _is_intra_word_apostrophe(text, j, i + 1) or (
                        j > i + 1
                        and _is_word_char(text[j - 1])
                        and j + 1 < n
                        and text[j + 1] in (" ", ")")
                    ):
                        j += 1
                        continue
                    break
                if cj in hard_delims or cj in sep_chars:
                    break
                if cj == "(":
                    if depth >= _MAX_PAREN_DEPTH:
                        break
                    depth += 1
                elif cj == ")":
                    depth -= 1
                    if depth == 0:
                        found = j
                        break
                j += 1
            if found > i + 1:
                i = found + 1
                continue
            break
        i += 1
    return i


def _segment_has_upcoming_sep(text: str, start_pos: int, sep_chars: str) -> Tuple[bool, int]:
    """
    Linear lookahead from `start_pos` up to the next hard delimiter, error parenthetical,
    sentence-ending period, double space, or space-prefixed separator. Returns `(found_sep, end_pos)`.
    """
    n = len(text)
    k = start_pos
    paren_depth = 0
    fast_re = _SEG_PLAIN_POSIX_RE if sep_chars == "/" else _SEG_PLAIN_WIN_RE
    hard_delims = _PATH_HARD_DELIMS
    while k < n:
        m = fast_re.match(text, k)
        if m is not None:
            k = m.end()
            if k >= n:
                break
        ck = text[k]
        if ck in sep_chars:
            if paren_depth == 0:
                return True, k
            return False, k
        if ck == "'":
            if not _is_intra_word_apostrophe(
                text, k, start_pos
            ) and not _is_pre_sep_possessive_apostrophe(text, k, start_pos, sep_chars):
                return False, k
        elif ck in hard_delims:
            return False, k
        elif ck == "(":
            if paren_depth == 0 and _is_error_paren_at(text, k):
                return False, k
            if paren_depth >= _MAX_PAREN_DEPTH:
                return False, k
            paren_depth += 1
        elif ck == ")":
            if paren_depth == 0:
                return False, k
            paren_depth -= 1
        elif ck == " " and paren_depth == 0:
            if k + 1 < n:
                nxt_ch = text[k + 1]
                if nxt_ch in sep_chars or nxt_ch == " ":
                    return False, k
                if nxt_ch == "(" and _is_error_paren_at(text, k + 1):
                    return False, k
        elif ck == "." and paren_depth == 0 and (k + 1 == n or text[k + 1].isspace()):
            return False, k
        k += 1
    return False, n


def _is_error_paren_at(text: str, pos: int) -> bool:
    if pos >= len(text) or text[pos] != "(":
        return False
    return text[pos : pos + 20].lower().startswith(_ERR_PAREN_PREFIXES)


def _strip_trailing_sentence_period(text: str, start: int, end: int) -> int:
    if end > start and text[end - 1] == ".":
        if end == len(text) or text[end].isspace():
            return end - 1
    return end


def _should_break_before_colon(
    text: str, nxt: int, nxt_end: int, n: int, *, has_prior_ext: bool = False
) -> bool:
    """
    Return True when `text[nxt:nxt_end]` immediately followed by `:` starts a Windows drive,
    URI scheme, `key:value`, or prose diagnostic label rather than a spaced leaf filename.
    """
    if nxt_end + 1 < n and text[nxt_end + 1] in ("\\", "/"):
        return True
    raw_word = text[nxt:nxt_end]
    if not raw_word or raw_word.endswith("."):
        return True
    if _PATH_FILE_EXT_RE.search(raw_word):
        if has_prior_ext and nxt_end + 1 < n and not text[nxt_end + 1].isspace():
            return True
        return False
    if nxt_end + 1 < n and not text[nxt_end + 1].isspace():
        return True
    if raw_word[0].isupper():
        return True
    if raw_word.lower() in _COLON_LABEL_STOP_WORDS:
        return True
    if not any(ch.isalnum() for ch in raw_word):
        return True
    return False


def _has_possessive_leaf_ext_tail(
    text: str, start_pos: int, sep_chars: str
) -> Tuple[bool, int]:
    """
    Linear lookahead after an unquoted possessive `' ` checking whether the remaining
    tokens in the leaf segment form a clean filename ending with a `.ext` extension.
    Returns `(found_ext, checked_end)`.
    """
    n = len(text)
    k = start_pos
    fast_match = (
        _TOKEN_PLAIN_POSIX_RE.match if sep_chars == "/" else _TOKEN_PLAIN_WIN_RE.match
    )
    ext_search = _PATH_FILE_EXT_RE.search
    hard_delims = _PATH_HARD_DELIMS
    while k < n:
        ck = text[k]
        if (
            ck == " "
            or ck in sep_chars
            or ck in hard_delims
            or ck == ")"
            or (ck == "(" and _is_error_paren_at(text, k))
        ):
            return False, k
        m_tok = fast_match(text, k)
        if m_tok is not None:
            m_end = m_tok.end()
            if m_end >= n or (text[m_end] != "'" and text[m_end] != "("):
                tok_end = m_end
            else:
                tok_end = _scan_path_token_end(text, k, sep_chars)
        else:
            tok_end = _scan_path_token_end(text, k, sep_chars)
        if tok_end == k:
            return False, k
        if tok_end < n and text[tok_end] == ":":
            if _should_break_before_colon(text, k, tok_end, n):
                return False, k
        trimmed_end = _strip_trailing_sentence_period(text, k, tok_end)
        raw_tok = text[k:trimmed_end]
        if raw_tok.lower() in _LEAF_PROSE_STOP_WORDS:
            return False, tok_end
        if "." in raw_tok and ext_search(raw_tok):
            return True, tok_end
        if tok_end >= n or text[tok_end] != " ":
            return False, tok_end
        if text[k:tok_end].endswith("."):
            return False, tok_end
        k = tok_end + 1
    return False, n


def _advance_single_quote_state(
    text: str, pos: int, target: int, in_single_quote: bool
) -> Tuple[bool, int]:
    """
    Monotonically advance single-quote nesting state across `text[pos:target]` in O(quotes) time.
    Resets on newlines and ignores intra-word apostrophes (`O'Brien`) and unquoted possessives (`devs' `).
    """
    if pos >= target:
        return in_single_quote, target
    has_nl = (
        text.find("\n", pos, target) != -1 or text.find("\r", pos, target) != -1
    )
    if not has_nl:
        q = text.find("'", pos, target)
        if q == -1:
            return in_single_quote, target
        n = len(text)
        while q != -1:
            prev_is_word = q > 0 and _is_word_char(text[q - 1])
            next_is_word = q + 1 < n and _is_word_char(text[q + 1])
            if not (prev_is_word and next_is_word):
                if not in_single_quote:
                    if not prev_is_word:
                        in_single_quote = True
                else:
                    in_single_quote = False
            q = text.find("'", q + 1, target)
        return in_single_quote, target
    n = len(text)
    cur = pos
    while cur < target:
        m = _SINGLE_QUOTE_OR_NL_RE.search(text, cur, target)
        if m is None:
            break
        q = m.start()
        if text[q] != "'":
            in_single_quote = False
            cur = q + 1
            continue
        prev_is_word = q > 0 and _is_word_char(text[q - 1])
        next_is_word = q + 1 < n and _is_word_char(text[q + 1])
        if prev_is_word and next_is_word:
            cur = q + 1
            continue
        if not in_single_quote:
            if prev_is_word:
                cur = q + 1
                continue
            in_single_quote = True
        else:
            in_single_quote = False
        cur = q + 1
    return in_single_quote, target


class _HttpUrlSpanCursor:
    """Monotonic O(N) cursor over preserved network URL (`http(s)://`, `ftp(s)://`, `ssh://`, etc.) spans."""

    __slots__ = ("_text", "_enabled", "_cur_start", "_cur_end", "_search_from")

    def __init__(self, text: str) -> None:
        self._text = text
        self._enabled = "://" in text
        self._cur_start = -1
        self._cur_end = -1
        self._search_from = 0

    def span_containing(self, pos: int) -> Optional[Tuple[int, int]]:
        if not self._enabled:
            return None
        text = self._text
        while self._cur_end <= pos:
            idx = text.find("://", self._search_from)
            if idx == -1:
                self._enabled = False
                return None
            if not _is_http_scheme_before(text, idx + 1):
                self._search_from = idx + 3
                continue
            scheme_start = idx
            while scheme_start > 0 and text[scheme_start - 1].isalpha():
                scheme_start -= 1
            if scheme_start > 0 and _is_word_char(text[scheme_start - 1]):
                self._search_from = idx + 3
                continue
            m_tail = _URL_TAIL_RE.match(text, idx + 3)
            u_end = m_tail.end() if m_tail is not None else idx + 3
            self._cur_start = scheme_start
            self._cur_end = u_end
            self._search_from = u_end
        if self._cur_start <= pos < self._cur_end:
            return self._cur_start, self._cur_end
        return None


def _scan_unquoted_path_from_sep(
    text: str, sep_pos: int, sep_chars: str, *, in_single_quote: bool = False
) -> Tuple[int, int]:
    """
    Linear O(N) scanner for unquoted filesystem path spans starting at `text[sep_pos]`.
    Handles spaced, parenthesized, possessive-apostrophe, and non-ASCII segments without
    regex backtracking while stopping cleanly before prose predicates or error parentheticals.
    """
    n = len(text)
    if sep_pos >= n or text[sep_pos] not in sep_chars:
        return sep_pos, 0

    cur = sep_pos + 1
    confirmed_seps = 1
    last_sep_end = cur
    fast_match = (
        _TOKEN_PLAIN_POSIX_RE.match if sep_chars == "/" else _TOKEN_PLAIN_WIN_RE.match
    )
    ext_search = _PATH_FILE_EXT_RE.search
    hard_delims = _PATH_HARD_DELIMS

    while True:
        while cur < n and text[cur] in sep_chars:
            cur += 1
            last_sep_end = cur
        m_first = fast_match(text, cur)
        if m_first is not None:
            m_end = m_first.end()
            if m_end >= n or (text[m_end] != "'" and text[m_end] != "("):
                first_tok_end = m_end
            else:
                first_tok_end = _scan_path_token_end(text, cur, sep_chars)
        else:
            first_tok_end = _scan_path_token_end(text, cur, sep_chars)
        if first_tok_end == cur:
            return last_sep_end, confirmed_seps
        if first_tok_end < n and text[first_tok_end] in sep_chars:
            confirmed_seps += 1
            cur = first_tok_end + 1
            last_sep_end = cur
            continue

        seg_first_end = _strip_trailing_sentence_period(text, cur, first_tok_end)
        leaf_still_clean = True
        first_tok_clean = text[cur:seg_first_end]
        leaf_valid_end = seg_first_end
        leaf_ext_end = (
            seg_first_end
            if ("." in first_tok_clean and ext_search(first_tok_clean))
            else -1
        )

        scan = first_tok_end
        advanced_to_next_sep = False
        lookahead_checked_upto = -1
        lookahead_has_sep = False
        lookahead_first_paren = -2
        poss_ext_checked_upto = -1
        poss_ext_found = False
        while scan < n:
            ch = text[scan]
            if ch in sep_chars:
                confirmed_seps += 1
                cur = scan + 1
                last_sep_end = cur
                advanced_to_next_sep = True
                break
            if (
                ch == "'"
                and scan > cur
                and _is_word_char(text[scan - 1])
                and scan + 1 < n
                and text[scan + 1] == " "
            ):
                if in_single_quote:
                    break
                if leaf_still_clean and leaf_ext_end == -1 and scan + 2 < n:
                    if scan + 2 > poss_ext_checked_upto:
                        poss_ext_found, poss_ext_checked_upto = _has_possessive_leaf_ext_tail(
                            text, scan + 2, sep_chars
                        )
                    if poss_ext_found:
                        scan += 1
                        continue
                if scan + 1 > lookahead_checked_upto:
                    lookahead_has_sep, lookahead_checked_upto = _segment_has_upcoming_sep(
                        text, scan + 1, sep_chars
                    )
                    lookahead_first_paren = -2
                if lookahead_has_sep:
                    leaf_still_clean = False
                    scan += 1
                    continue
                break
            if ch != " ":
                break
            nxt = scan + 1
            if (
                nxt >= n
                or text[nxt] == " "
                or text[nxt] in sep_chars
                or text[nxt] in hard_delims
                or text[nxt] == ")"
            ):
                break
            if text[nxt] == "(" and _is_error_paren_at(text, nxt):
                break
            m_nxt = fast_match(text, nxt)
            if m_nxt is not None:
                m_nend = m_nxt.end()
                if m_nend >= n or (text[m_nend] != "'" and text[m_nend] != "("):
                    nxt_end = m_nend
                else:
                    nxt_end = _scan_path_token_end(text, nxt, sep_chars)
            else:
                nxt_end = _scan_path_token_end(text, nxt, sep_chars)
            if nxt_end == nxt:
                break
            if nxt_end < n and text[nxt_end] == ":":
                if _should_break_before_colon(
                    text, nxt, nxt_end, n, has_prior_ext=(leaf_ext_end > last_sep_end)
                ):
                    break
            raw_word = text[nxt:nxt_end]
            word_low = raw_word.rstrip(".").lower()
            if word_low in _PATH_PROSE_STOP_WORDS:
                if nxt_end > lookahead_checked_upto:
                    lookahead_has_sep, lookahead_checked_upto = _segment_has_upcoming_sep(
                        text, nxt_end, sep_chars
                    )
                    lookahead_first_paren = -2
                if not lookahead_has_sep:
                    break
                leaf_still_clean = False
                if lookahead_first_paren == -2 or (
                    lookahead_first_paren != -1 and lookahead_first_paren < nxt_end
                ):
                    lookahead_first_paren = text.find("(", nxt_end, lookahead_checked_upto)
                if lookahead_first_paren == -1:
                    scan = lookahead_checked_upto
                else:
                    scan = nxt_end
                continue
            if word_low in _LEAF_PROSE_STOP_WORDS:
                leaf_still_clean = False
            elif leaf_still_clean:
                trimmed = _strip_trailing_sentence_period(text, nxt, nxt_end)
                leaf_valid_end = trimmed
                trimmed_word = text[nxt:trimmed]
                if "." in trimmed_word and ext_search(trimmed_word):
                    leaf_ext_end = trimmed
            if raw_word.endswith(".") and (nxt_end == n or text[nxt_end].isspace()):
                scan = nxt_end
                break
            scan = nxt_end

        if advanced_to_next_sep:
            continue

        if leaf_ext_end > last_sep_end:
            return leaf_ext_end, confirmed_seps
        return leaf_valid_end, confirmed_seps


def _quoted_path_min_close(text: str, p: int, quote_char: str, n: int) -> int:
    """
    If `text[p:]` starts with a filesystem path or `file://` URI root inside `quote_char`,
    return the earliest index where the closing `quote_char` may appear; otherwise return -1.
    """
    if p >= n:
        return -1
    ch = text[p]
    if ch in (quote_char, "\r", "\n"):
        return -1
    if ch == "/":
        if p + 1 < n and text[p + 1] not in (quote_char, "\r", "\n"):
            return p + 2
        return -1
    if ch == "~":
        if p + 1 < n and text[p + 1] in ("/", "\\"):
            return p + 2
        k = p + 1
        limit = min(n, p + 65)
        while k < limit and (text[k].isalnum() or text[k] in "._-"):
            k += 1
        if k > p + 1 and k < n and text[k] in ("/", "\\"):
            return k + 1
        return -1
    if ch == "\\":
        if (
            p + 2 < n
            and text[p + 1] == "\\"
            and text[p + 2] not in (quote_char, "\r", "\n")
        ):
            return p + 3
        return -1
    if ch.isalpha():
        if p + 2 < n and text[p + 1] == ":" and text[p + 2] in ("\\", "/"):
            return p + 3
        if (
            ch in ("f", "F")
            and p + 7 < n
            and text[p : p + 7].lower() == "file://"
            and text[p + 7] not in (quote_char, "\r", "\n")
        ):
            return p + 8
    return -1


def _single_quote_has_possessive_path_tail(
    text: str, qpos: int, n: int, *, prefix_has_ext: bool = False
) -> int:
    """
    Linear lookahead from an embedded possessive apostrophe `text[qpos]` followed by space
    inside a single-quoted path (e.g. `'/Users/James' Docs/secret.db'` or `'/Users/alice/James' file.db'`).
    Returns the index of the next non-intra-word `'` on the same line if the intervening text
    is a valid path continuation (containing `/` or `\\`, or a clean leaf filename ending with `.ext`), else -1.
    """
    scan = qpos + 1
    while True:
        m_next = _SINGLE_QUOTE_OR_NL_RE.search(text, scan)
        if m_next is None:
            return -1
        nq = m_next.start()
        if text[nq] != "'":
            return -1
        if (
            nq > qpos + 1
            and nq + 1 < n
            and _is_word_char(text[nq - 1])
            and (_is_word_char(text[nq + 1]) or text[nq + 1] in ("/", "\\"))
        ):
            scan = nq + 1
            continue
        break

    if nq <= qpos + 2 or text[nq - 1] in " \t([{:;,":
        return -1

    seg = text[qpos + 1 : nq]
    if _POSSESSIVE_TAIL_FORBIDDEN_RE.search(seg) is not None:
        return -1
    if "/" not in seg and "\\" not in seg:
        if prefix_has_ext or not seg.startswith(" ") or seg.endswith("."):
            return -1
        tokens = seg.split()
        if not tokens or not _PATH_FILE_EXT_RE.search(tokens[-1]):
            return -1
        if any(tok.rstrip(".").lower() in _LEAF_PROSE_STOP_WORDS for tok in tokens):
            return -1
    if "(" in seg:
        p_idx = seg.find("(")
        while p_idx != -1:
            if _is_error_paren_at(text, qpos + 1 + p_idx):
                return -1
            p_idx = seg.find("(", p_idx + 1)
    return nq


def _redact_quoted_paths(text: str) -> str:
    """
    Linear O(N) redaction for single-quoted, double-quoted, and backtick-quoted paths
    (POSIX, tilde, Windows drive, UNC, Win32 extended/device, and `file://` URIs),
    preserving unrelated quoted messages and handling embedded intra-word and possessive
    apostrophes without quadratic backtracking.
    """
    m = _QUOTE_CHAR_RE.search(text, 0)
    if m is None:
        return text

    n = len(text)
    out: List[str] = []
    copy_from = 0
    scan_pos = 0
    single_dead_until = -1
    double_dead_until = -1
    backtick_dead_until = -1

    while scan_pos < n:
        m = _QUOTE_CHAR_RE.search(text, scan_pos)
        if m is None:
            break
        open_q = m.start()
        qch = text[open_q]

        if qch == "'":
            if open_q < single_dead_until:
                scan_pos = open_q + 1
                continue
        elif qch == '"':
            if open_q < double_dead_until:
                scan_pos = open_q + 1
                continue
        elif open_q < backtick_dead_until:
            scan_pos = open_q + 1
            continue

        if open_q > 0 and _is_word_char(text[open_q - 1]):
            scan_pos = open_q + 1
            continue

        min_close = _quoted_path_min_close(text, open_q + 1, qch, n)
        if min_close == -1:
            scan_pos = open_q + 1
            continue

        if qch == '"':
            m_end = _DOUBLE_QUOTE_OR_NL_RE.search(text, min_close)
            if m_end is None or text[m_end.start()] != '"':
                double_dead_until = m_end.start() if m_end is not None else n
                scan_pos = open_q + 1
                continue
            close_q = m_end.start()
            out.append(text[copy_from:open_q])
            out.append('"<redacted>"')
            copy_from = close_q + 1
            scan_pos = close_q + 1
            continue

        if qch == "`":
            m_end = _BACKTICK_OR_NL_RE.search(text, min_close)
            if m_end is None or text[m_end.start()] != "`":
                backtick_dead_until = m_end.start() if m_end is not None else n
                scan_pos = open_q + 1
                continue
            close_q = m_end.start()
            out.append(text[copy_from:open_q])
            out.append("`<redacted>`")
            copy_from = close_q + 1
            scan_pos = close_q + 1
            continue

        j = min_close
        close_q = -1
        stop_pos = n
        while j < n:
            m_q = _SINGLE_QUOTE_OR_NL_RE.search(text, j)
            if m_q is None:
                stop_pos = n
                break
            qpos = m_q.start()
            if text[qpos] != "'":
                stop_pos = qpos
                break
            prev_is_word = qpos > open_q + 1 and _is_word_char(text[qpos - 1])
            if prev_is_word and qpos + 1 < n:
                nxt_ch = text[qpos + 1]
                if _is_word_char(nxt_ch) or nxt_ch in ("/", "\\"):
                    j = qpos + 1
                    continue
                if nxt_ch == " ":
                    prefix_tail = text[max(open_q + 1, qpos - 16) : qpos]
                    next_q = _single_quote_has_possessive_path_tail(
                        text,
                        qpos,
                        n,
                        prefix_has_ext=bool(_PATH_FILE_EXT_RE.search(prefix_tail)),
                    )
                    if next_q != -1:
                        j = next_q
                        continue
            elif qpos + 1 < n and _is_word_char(text[qpos + 1]):
                stop_pos = qpos
                break
            close_q = qpos
            break

        if close_q == -1:
            single_dead_until = stop_pos
            scan_pos = open_q + 1
            continue

        out.append(text[copy_from:open_q])
        out.append("'<redacted>'")
        copy_from = close_q + 1
        scan_pos = close_q + 1

    if copy_from == 0:
        return text
    out.append(text[copy_from:])
    return "".join(out)


def _is_http_scheme_before(text: str, slash_pos: int) -> bool:
    """Return True if `text[:slash_pos]` ends with a preserved network URI scheme (e.g. `http:`, `https:`, `ftp:`, `ssh:`)."""
    if slash_pos < 3 or text[slash_pos - 1] != ":":
        return False
    end = slash_pos - 1
    if end >= 5 and text[end - 5 : end].lower() == "https":
        return end == 5 or not (text[end - 6].isalnum() or text[end - 6] in "+.-_")
    if end >= 4 and text[end - 4 : end].lower() in ("http", "ftps", "sftp"):
        return end == 4 or not (text[end - 5].isalnum() or text[end - 5] in "+.-_")
    if end >= 3 and text[end - 3 : end].lower() in ("ftp", "ssh", "wss"):
        return end == 3 or not (text[end - 4].isalnum() or text[end - 4] in "+.-_")
    if end >= 2 and text[end - 2 : end].lower() == "ws":
        return end == 2 or not (text[end - 3].isalnum() or text[end - 3] in "+.-_")
    return False


def _advance_win32_device_or_drive_sep(
    text: str, sep_pos: int, *, allow_device: bool = True
) -> int:
    """
    Given `sep_pos` at a `/` or `\\` separator, advance past repeated separators,
    optional Win32 device namespace (`?\\`, `.\\`, `?/`, `./`), and an optional
    drive (`C:\\`, `C:/`) or UNC (`UNC\\`, `UNC/`) header so `_scan_unquoted_path_from_sep`
    starts after any embedded drive colon.
    """
    n = len(text)
    while sep_pos + 1 < n and text[sep_pos + 1] in ("/", "\\"):
        sep_pos += 1
    if (
        allow_device
        and sep_pos + 2 < n
        and text[sep_pos + 1] in ("?", ".")
        and text[sep_pos + 2] in ("/", "\\")
    ):
        sep_pos += 2
        while sep_pos + 1 < n and text[sep_pos + 1] in ("/", "\\"):
            sep_pos += 1
    if (
        sep_pos + 3 < n
        and text[sep_pos + 1].isalpha()
        and text[sep_pos + 2] == ":"
        and text[sep_pos + 3] in ("/", "\\")
    ):
        sep_pos += 3
    elif (
        sep_pos + 4 < n
        and text[sep_pos + 1 : sep_pos + 4].lower() == "unc"
        and text[sep_pos + 4] in ("/", "\\")
    ):
        sep_pos += 4
    return sep_pos


def _redact_known_prefixes(text: str, prefixes: Sequence[str]) -> str:
    for pref in prefixes:
        if pref not in text:
            continue
        out: List[str] = []
        i = 0
        plen = len(pref)
        n = len(text)
        has_sq = "'" in text
        sq_pos = 0
        in_sq = False
        while i < n:
            idx = text.find(pref, i)
            if idx == -1:
                out.append(text[i:])
                break
            after = idx + plen
            if after < n and text[after] in ("/", "\\"):
                if has_sq:
                    in_sq, sq_pos = _advance_single_quote_state(text, sq_pos, idx, in_sq)
                end_pos, _ = _scan_unquoted_path_from_sep(
                    text, after, "/\\", in_single_quote=in_sq
                )
                out.append(text[i:idx])
                out.append("<redacted>")
                i = end_pos
                if has_sq:
                    sq_pos = end_pos
            elif (
                after == n
                or text[after] in " \t\r\n'\"`(),;:"
                or (text[after] == "." and (after + 1 == n or text[after + 1].isspace()))
            ):
                if has_sq:
                    in_sq, sq_pos = _advance_single_quote_state(text, sq_pos, idx, in_sq)
                    sq_pos = after
                out.append(text[i:idx])
                out.append("<redacted>")
                i = after
            else:
                out.append(text[i : idx + 1])
                i = idx + 1
        text = "".join(out)
    return text


def _redact_file_uris(text: str) -> str:
    """Linear O(N) redaction for unquoted `file://` URIs (POSIX, localhost, UNC, Win32 extended/device, and Windows drive forms)."""
    if "://" not in text:
        return text
    out: List[str] = []
    i = 0
    n = len(text)
    has_sq = "'" in text
    sq_pos = 0
    in_sq = False
    while i < n:
        m = _FILE_URI_START_RE.search(text, i)
        if m is None:
            out.append(text[i:])
            break
        start = m.start()
        pos = m.end()
        if pos >= n:
            out.append(text[i:])
            break
        sep_pos = -1
        if text[pos] in ("/", "\\"):
            sep_pos = _advance_win32_device_or_drive_sep(text, pos, allow_device=True)
        elif (
            pos + 2 < n
            and text[pos].isalpha()
            and text[pos + 1] == ":"
            and text[pos + 2] in ("/", "\\")
        ):
            sep_pos = pos + 2
        else:
            k = pos
            while (
                k < n
                and text[k] not in ("/", "\\", " ", "(", ")")
                and text[k] not in _PATH_HARD_DELIMS
            ):
                k += 1
            if k < n and text[k] in ("/", "\\"):
                sep_pos = _advance_win32_device_or_drive_sep(text, k, allow_device=True)
            else:
                out.append(text[i:k])
                i = max(pos, k)
                continue
        if (
            sep_pos > pos
            and sep_pos + 2 < n
            and text[sep_pos + 1].isalpha()
            and text[sep_pos + 2] == ":"
            and (sep_pos + 3 == n or text[sep_pos + 3] in " \t\r\n'\"`:;,<>()")
        ):
            if has_sq:
                in_sq, sq_pos = _advance_single_quote_state(text, sq_pos, start, in_sq)
                sq_pos = sep_pos + 3
            out.append(text[i:start])
            out.append("<redacted>")
            i = sep_pos + 3
            continue
        if has_sq:
            in_sq, sq_pos = _advance_single_quote_state(text, sq_pos, start, in_sq)
        end_pos, _ = _scan_unquoted_path_from_sep(
            text, sep_pos, "/\\", in_single_quote=in_sq
        )
        if end_pos > sep_pos + 1 or sep_pos > pos:
            out.append(text[i:start])
            out.append("<redacted>")
            i = end_pos
            if has_sq:
                sq_pos = end_pos
        else:
            out.append(text[i:end_pos])
            i = max(pos, end_pos)
    return "".join(out)


def _redact_unquoted_win_paths(text: str) -> str:
    has_bs = "\\" in text
    has_colon = ":" in text
    has_fwd_dev = "//?" in text or "//." in text
    if not has_bs and not has_colon and not has_fwd_dev:
        return text
    start_re = _WIN_PATH_START_RE if (has_bs or has_fwd_dev) else _WIN_FWD_DRIVE_RE
    out: List[str] = []
    copy_from = 0
    i = 0
    n = len(text)
    has_sq = "'" in text
    sq_pos = 0
    in_sq = False
    url_cursor = _HttpUrlSpanCursor(text)
    while i < n:
        m = start_re.search(text, i)
        if m is None:
            break
        start = m.start()
        end_match = m.end()
        if text[start : start + 2] == "//" and _is_http_scheme_before(text, start):
            i = end_match
            continue
        if (
            end_match - start == 3
            and text[start].isalpha()
            and text[start + 1] == ":"
            and text[start + 2] == "/"
            and start > 0
            and text[start - 1] == "/"
        ):
            url_span = url_cursor.span_containing(start)
            if url_span is not None and start > url_span[0]:
                i = end_match
                continue

        if has_sq:
            in_sq, sq_pos = _advance_single_quote_state(text, sq_pos, start, in_sq)
        out.append(text[copy_from:start])
        sep_pos = end_match - 1
        is_win32_device_prefix = (
            end_match - start == 4
            and text[start : start + 2] in ("\\\\", "//")
            and text[start + 2] in ("?", ".")
            and text[start + 3] in ("\\", "/")
        )
        if is_win32_device_prefix:
            next_sep = _advance_win32_device_or_drive_sep(
                text, sep_pos, allow_device=False
            )
            if (
                next_sep == sep_pos
                and sep_pos + 2 < n
                and text[sep_pos + 1].isalpha()
                and text[sep_pos + 2] == ":"
                and (sep_pos + 3 == n or text[sep_pos + 3] in " \t\r\n'\"`:;,<>()")
            ):
                out.append("<redacted>")
                i = sep_pos + 3
                copy_from = i
                if has_sq:
                    sq_pos = i
                continue
            sep_pos = next_sep
        end_pos, _ = _scan_unquoted_path_from_sep(
            text, sep_pos, "\\/", in_single_quote=in_sq
        )
        out.append("<redacted>")
        i = end_pos
        copy_from = end_pos
        if has_sq:
            sq_pos = end_pos
    if copy_from == 0:
        return text
    out.append(text[copy_from:])
    return "".join(out)


def _redact_unquoted_posix_paths(text: str) -> str:
    if "/" not in text:
        return text
    out: List[str] = []
    copy_from = 0
    i = 0
    n = len(text)
    has_sq = "'" in text
    sq_pos = 0
    in_sq = False
    cur_url_end = -1
    while i < n:
        m = _POSIX_START_RE.search(text, i)
        if m is None:
            break
        start = m.start()
        if start > 2 and text[start - 1] == ":" and _is_http_scheme_before(text, start):
            if text[start : start + 2] == "//":
                m_tail = _URL_TAIL_RE.match(text, start + 2)
                u_end = m_tail.end() if m_tail is not None else start + 2
                cur_url_end = max(cur_url_end, u_end)
                colon_slash = text.find(":/", start + 2, cur_url_end)
                i = colon_slash + 1 if colon_slash != -1 else cur_url_end
            else:
                i = m.end()
            continue

        in_url = start < cur_url_end
        if in_url and (start == 0 or text[start - 1] != ":"):
            colon_slash = text.find(":/", m.end(), cur_url_end)
            i = colon_slash + 1 if colon_slash != -1 else cur_url_end
            continue

        sep_pos = m.end() - 1
        if in_url:
            p = sep_pos + 1
            while p < n and text[p] == "/":
                p += 1
            m_seg = _TOKEN_PLAIN_POSIX_RE.match(text, p)
            if m_seg is not None and (m_seg.end() >= n or text[m_seg.end()] != "("):
                seg_end = _strip_trailing_sentence_period(text, p, m_seg.end())
                first_seg_quick = text[p:seg_end].lower()
            else:
                first_seg_quick = ""
            if first_seg_quick not in _POSIX_KNOWN_ROOTS:
                colon_slash = text.find(":/", m.end(), cur_url_end)
                i = colon_slash + 1 if colon_slash != -1 else cur_url_end
                continue

        if has_sq:
            in_sq, sq_pos = _advance_single_quote_state(text, sq_pos, start, in_sq)
        is_tilde = text[start] == "~"
        end_pos, seps = _scan_unquoted_path_from_sep(
            text, sep_pos, "/", in_single_quote=in_sq
        )
        if in_url:
            accept = True
        else:
            tail = text[sep_pos + 1 : end_pos].lstrip("/")
            if is_tilde and tail:
                accept = True
            elif seps >= 2:
                accept = True
            elif seps == 1 and tail:
                first_seg = tail.split("/", 1)[0].split(" ", 1)[0].lower()
                accept = first_seg in _POSIX_KNOWN_ROOTS
            else:
                accept = False
        if accept:
            out.append(text[copy_from:start])
            out.append("<redacted>")
            i = end_pos
            copy_from = end_pos
            if has_sq:
                sq_pos = end_pos
        else:
            i = m.end()
    if copy_from == 0:
        return text
    out.append(text[copy_from:])
    return "".join(out)


def redact_http_error_message(
    message: str,
    *,
    config: Any = None,
    pfh: Any = None,
) -> str:
    """
    Redact host filesystem paths and PFH diagnostic trailers (`Resolved Path`, `Allowed roots`,
    `Component`, `Forbidden component`) from HTTP/MCP error messages while preserving semantic
    reason phrases (`outside allowed`, `symlink`, `hardlinked`, `ratio`, `member count`, etc.).
    """
    text = str(message or "")
    if not text:
        return ""
    if (
        "Resolved" in text
        or "Allowed" in text
        or "Forbidden" in text
        or "Component" in text
    ):
        text = _REDACT_PFH_TRAILER_RE.sub("", text)
    text = _redact_quoted_paths(text)
    text = _redact_file_uris(text)
    text = _redact_known_prefixes(text, _collect_redaction_prefixes(config=config, pfh=pfh))
    text = _redact_unquoted_win_paths(text)
    text = _redact_unquoted_posix_paths(text)
    if "  " in text or "\t" in text:
        text = _MULTI_SPACE_RE.sub(" ", text)
    if "\n\n" in text:
        text = _MULTI_NL_RE.sub("\n", text)
    return text.strip()


_redact_http_error_message = redact_http_error_message


def redact_http_error_payload(
    payload: Any,
    *,
    config: Any = None,
    pfh: Any = None,
) -> Any:
    """Recursively run `redact_http_error_message` over every string value inside a payload."""
    if isinstance(payload, str):
        return redact_http_error_message(payload, config=config, pfh=pfh)
    if isinstance(payload, dict):
        return {
            key: redact_http_error_payload(val, config=config, pfh=pfh)
            for key, val in payload.items()
        }
    if isinstance(payload, list):
        return [redact_http_error_payload(item, config=config, pfh=pfh) for item in payload]
    if isinstance(payload, tuple):
        return [redact_http_error_payload(item, config=config, pfh=pfh) for item in payload]
    return payload


_redact_http_error_payload = redact_http_error_payload


def parse_ascii_uint(raw: Optional[str]) -> Optional[int]:
    """Parse a strict ASCII base-10 non-negative integer, returning None on invalid input."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or not _ASCII_DIGITS_RE.match(s):
        return None
    return int(s)


_parse_ascii_uint = parse_ascii_uint


def parse_host_header(raw_host: str) -> Tuple[Optional[str], Optional[int]]:
    """Parse an HTTP Host header into (lowercased hostname, optional valid port)."""
    val = str(raw_host or "").strip()
    if not val:
        return None, None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val):
        return None, None
    if val.startswith("["):
        end_idx = val.find("]")
        if end_idx == -1:
            return None, None
        inner = val[1:end_idx]
        if not inner or "%" in inner:
            return None, None
        try:
            addr = ipaddress.IPv6Address(inner)
        except ValueError:
            return None, None
        hostname = str(addr).lower()
        rest = val[end_idx + 1 :]
        if not rest:
            return hostname, None
        if not rest.startswith(":"):
            return None, None
        port_val = parse_ascii_uint(rest[1:])
        if port_val is None or port_val < 1 or port_val > 65535:
            return None, None
        return hostname, port_val
    if "[" in val or "]" in val:
        return None, None
    if val.count(":") > 1:
        # Unbracketed IPv6 literal is invalid in HTTP Host header (RFC 9110)
        return None, None
    if ":" in val:
        host_part, port_str = val.rsplit(":", 1)
        port_val = parse_ascii_uint(port_str)
        if not host_part or port_val is None or port_val < 1 or port_val > 65535:
            return None, None
        return host_part.lower(), port_val
    return val.lower(), None


_parse_host_header = parse_host_header


def exceeds_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Return True if JSON structural nesting exceeds `max_depth` levels."""
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return True
        elif ch in "}]":
            depth = max(0, depth - 1)
    return False


@dataclass(frozen=True)
class HttpSecurityPolicy:
    """Per-request HTTP security checks for DNS rebinding, CSWSH, Bearer auth, and body limits."""

    bind_host: str
    listen_port: int
    allowed_hosts: Set[str]
    expected_token: Optional[str]
    max_body_bytes: int = MAX_MESSAGE_BYTES

    def __post_init__(self) -> None:
        if (
            isinstance(self.listen_port, bool)
            or not isinstance(self.listen_port, int)
            or self.listen_port < 0
            or self.listen_port > 65535
        ):
            raise ValueError(f"Invalid HTTP listen_port {self.listen_port!r}; expected 0..65535.")
        if (
            isinstance(self.max_body_bytes, bool)
            or not isinstance(self.max_body_bytes, int)
            or self.max_body_bytes <= 0
        ):
            raise ValueError(f"Invalid max_body_bytes {self.max_body_bytes!r}; expected integer >= 1.")
        if not self.allowed_hosts or any(_is_unspecified_bind_host(h) for h in self.allowed_hosts):
            raise ValueError(
                "HttpSecurityPolicy.allowed_hosts must be non-empty and must not contain unspecified wildcard IPs."
            )

    def with_listen_port(self, listen_port: int) -> "HttpSecurityPolicy":
        """Return a copy of this policy updated with a resolved ephemeral listen port."""
        if (
            isinstance(listen_port, bool)
            or not isinstance(listen_port, int)
            or listen_port < 0
            or listen_port > 65535
        ):
            raise ValueError(f"Invalid HTTP port {listen_port!r}; expected 0..65535.")
        return HttpSecurityPolicy(
            bind_host=self.bind_host,
            listen_port=listen_port,
            allowed_hosts=self.allowed_hosts,
            expected_token=self.expected_token,
            max_body_bytes=self.max_body_bytes,
        )

    def check_host(self, raw_host: Optional[str]) -> bool:
        if not raw_host:
            return False
        hostname, port = parse_host_header(raw_host)
        if not hostname or hostname not in self.allowed_hosts:
            return False
        if port is None:
            return self.listen_port in (80, 443)
        if port != self.listen_port:
            return False
        return True

    def check_origin(self, raw_origin: Optional[str]) -> bool:
        if raw_origin is None:
            return True
        origin = str(raw_origin).strip()
        if not origin or origin.lower() == "null":
            return False
        try:
            parsed = urlsplit(origin)
        except ValueError:
            return False
        if parsed.scheme not in ("http", "https"):
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        if parsed.path or parsed.query or parsed.fragment:
            return False
        if not parsed.hostname:
            return False
        raw_hostname = parsed.hostname
        if "%" in raw_hostname:
            return False
        if ":" in raw_hostname:
            try:
                origin_host = str(ipaddress.IPv6Address(raw_hostname)).lower()
            except ValueError:
                return False
        else:
            origin_host = raw_hostname.lower()
        if origin_host not in self.allowed_hosts:
            return False
        try:
            parsed_port = parsed.port
        except ValueError:
            return False
        effective_port = parsed_port if parsed_port is not None else (443 if parsed.scheme == "https" else 80)
        if effective_port != self.listen_port:
            return False
        return True

    def check_sec_fetch_site(self, raw_sfs: Optional[str], *, mutating: bool = False) -> bool:
        if raw_sfs is None:
            return True
        if not isinstance(raw_sfs, str):
            raw_text = str(raw_sfs)
        else:
            raw_text = raw_sfs
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_text if ch != "\t"):
            return False
        val = raw_text.strip().lower()
        if not val or val == "cross-site":
            return False
        if mutating:
            return val in ("same-origin", "none")
        return val in ("same-origin", "same-site", "none")

    def check_bearer(self, auth_header: Optional[str]) -> bool:
        if self.expected_token is None:
            return True
        if not auth_header:
            return False
        parts = str(auth_header).split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        provided = parts[1].strip()
        if not provided:
            return False
        return hmac.compare_digest(
            provided.encode("utf-8"),
            self.expected_token.encode("utf-8"),
        )


def build_http_security_policy(
    *,
    host: str,
    port: int,
    auth_token_env: Optional[str],
    max_body_bytes: int = MAX_MESSAGE_BYTES,
    allowed_hosts: Optional[Sequence[str]] = None,
) -> Tuple[str, HttpSecurityPolicy]:
    """Validate bind security fail-closed and build `(normalized_host, HttpSecurityPolicy)`."""
    if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes <= 0:
        raise ValueError(f"Invalid max_body_bytes {max_body_bytes!r}; expected integer >= 1.")
    expected_token = validate_http_security(host=host, port=port, auth_token_env=auth_token_env)
    norm_host = normalize_host_literal(host)
    unspecified_bind = _is_unspecified_bind_host(norm_host)

    if allowed_hosts is not None:
        if isinstance(allowed_hosts, (str, bytes)):
            raise ValueError("allowed_hosts must be a sequence of hostnames or IP literals, not a string.")
        raw_allowed = list(allowed_hosts)
        if not raw_allowed:
            if unspecified_bind:
                raise ValueError(
                    f"Refusing unspecified wildcard HTTP bind '{host}' without explicit --allowed-host allowlist."
                )
            raise ValueError("Explicit --allowed-host allowlist must contain at least one valid host.")
        validated_hosts = _validate_allowed_hosts(raw_allowed)
        if is_loopback_host(norm_host):
            effective_allowed_hosts = set(LOOPBACK_HOSTS) | {norm_host} | validated_hosts
        else:
            effective_allowed_hosts = validated_hosts
    else:
        if unspecified_bind:
            raise ValueError(
                f"Refusing unspecified wildcard HTTP bind '{host}' without explicit --allowed-host allowlist."
            )
        if is_loopback_host(norm_host):
            effective_allowed_hosts = set(LOOPBACK_HOSTS) | {norm_host}
        else:
            effective_allowed_hosts = {norm_host}

    policy = HttpSecurityPolicy(
        bind_host=norm_host,
        listen_port=port,
        allowed_hosts=effective_allowed_hosts,
        expected_token=expected_token,
        max_body_bytes=max_body_bytes,
    )
    return norm_host, policy


class HardenedLocalHttpServerMixin:
    """Mixin enforcing bounded concurrency with immediate hardened 503 JSON rejection."""

    allow_reuse_address = True
    daemon_threads = True
    busy_error_message = "Server busy: concurrency limit reached."

    security_policy: HttpSecurityPolicy
    _conn_sem: threading.BoundedSemaphore
    request_timeout: float

    def _init_hardened_state(
        self,
        server_address: Tuple[str, int],
        policy: HttpSecurityPolicy,
        *,
        max_concurrency: int = MAX_HTTP_CONCURRENCY,
        request_timeout: float = HTTP_SOCKET_TIMEOUT,
    ) -> None:
        if isinstance(max_concurrency, bool) or not isinstance(max_concurrency, int) or max_concurrency < 1:
            raise ValueError(f"Invalid max_concurrency {max_concurrency!r}; expected integer >= 1.")
        if isinstance(request_timeout, bool):
            raise ValueError(f"Invalid request_timeout {request_timeout!r}; expected finite number > 0.")
        try:
            timeout_val = float(request_timeout)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid request_timeout {request_timeout!r}; expected finite number > 0.") from exc
        if not math.isfinite(timeout_val) or timeout_val <= 0.0:
            raise ValueError(f"Invalid request_timeout {request_timeout!r}; expected finite number > 0.")

        self.security_policy = policy
        self._conn_sem = threading.BoundedSemaphore(max_concurrency)
        self.request_timeout = timeout_val
        if ":" in str(server_address[0]):
            self.address_family = socket.AF_INET6

    def _finalize_bound_policy(self) -> None:
        self.security_policy = self.security_policy.with_listen_port(int(getattr(self, "server_port")))

    def _format_busy_payload(self) -> Dict[str, Any]:
        return {"error": self.busy_error_message}

    def _busy_extra_headers(self) -> Sequence[Tuple[str, str]]:
        return ()

    def _build_busy_response(self) -> bytes:
        body = json.dumps(
            self._format_busy_payload(),
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
        lines = [
            "HTTP/1.1 503 Service Unavailable",
            f"Server: {SERVER_BANNER}",
            "Content-Type: application/json; charset=utf-8",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "X-Frame-Options: DENY",
        ]
        for k, v in self._busy_extra_headers():
            lines.append(f"{k}: {v}")
        lines.append("Connection: close")
        lines.append(f"Content-Length: {len(body)}")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            try:
                if hasattr(request, "settimeout"):
                    request.settimeout(min(2.0, max(0.1, float(self.request_timeout))))
                request.sendall(self._build_busy_response())
            except OSError:
                pass
            finally:
                self.shutdown_request(request)  # type: ignore[attr-defined]
            return
        try:
            super().process_request(request, client_address)  # type: ignore[misc]
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        srv: Any = self
        try:
            srv.finish_request(request, client_address)
        except Exception:
            srv.handle_error(request, client_address)
        finally:
            try:
                # Release concurrency permit before shutdown_request sends TCP FIN so
                # sequential clients reconnecting immediately on EOF cannot observe a spurious 503.
                self._conn_sem.release()
            finally:
                srv.shutdown_request(request)


class BoundedThreadingHTTPServer(HardenedLocalHttpServerMixin, ThreadingHTTPServer):
    """ThreadingHTTPServer bound to an `HttpSecurityPolicy` with bounded concurrency."""

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: Type[BaseHTTPRequestHandler],
        policy: HttpSecurityPolicy,
        *,
        max_concurrency: int = MAX_HTTP_CONCURRENCY,
        request_timeout: float = HTTP_SOCKET_TIMEOUT,
    ) -> None:
        self._init_hardened_state(
            server_address,
            policy,
            max_concurrency=max_concurrency,
            request_timeout=request_timeout,
        )
        super().__init__(server_address, handler_cls)
        self._finalize_bound_policy()


class HardenedLocalHttpHandlerBase(BaseHTTPRequestHandler):
    """
    Fail-closed HTTP/1.1 request handler base enforcing:
    - Custom `Server: VulnParse-Pin` banner (no Python/BaseHTTP disclosure)
    - HTTP/0.9 rejection (505 JSON) and oversized request line rejection (414 JSON)
    - Pre-dispatch security checks across ALL HTTP verbs before method routing
    - Strict duplicate header & `Transfer-Encoding` rejection
    - Uniform JSON error responses (with configurable payload envelope) and accurate HEAD framing
    """

    protocol_version = "HTTP/1.1"
    timeout = HTTP_SOCKET_TIMEOUT
    allowed_methods: Tuple[str, ...] = ("GET", "POST")
    extra_security_headers: Tuple[Tuple[str, str], ...] = ()
    extra_single_headers: Tuple[str, ...] = ()
    require_origin_on_mutating: bool = False

    def setup(self) -> None:
        srv_timeout = getattr(self.server, "request_timeout", None)
        if isinstance(srv_timeout, (int, float)) and srv_timeout > 0:
            self.timeout = float(srv_timeout)
        super().setup()

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr HTTP access noise
        return

    def version_string(self) -> str:
        return SERVER_BANNER

    def _format_error_payload(self, status: int, message: str) -> Dict[str, Any]:
        return {"error": str(message)}

    def _send_security_headers(self, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in self.extra_security_headers:
            self.send_header(k, v)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers(extra_headers=extra_headers)
        self.end_headers()
        if body and getattr(self, "command", None) != "HEAD":
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        body: bytes,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self._send_bytes(
            int(status),
            "application/json; charset=utf-8",
            body,
            extra_headers=extra_headers,
        )

    def _send_json_obj(
        self,
        status: int,
        obj: Dict[str, Any],
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        try:
            body = json.dumps(obj, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
        except (ValueError, TypeError) as exc:
            _HARDENING_LOGGER.error("Failed to serialize HTTP JSON response: %s", exc)
            status = int(HTTPStatus.INTERNAL_SERVER_ERROR)
            fallback_obj = self._format_error_payload(status, "Internal serialization error.")
            body = json.dumps(fallback_obj, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
        self._send_json(int(status), body, extra_headers=extra_headers)

    def _send_http_error(
        self,
        status: Union[HTTPStatus, int],
        message: str,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        if getattr(self, "request_version", None) in (None, "", "HTTP/0.9"):
            self.request_version = self.protocol_version
        self.close_connection = True
        headers = dict(extra_headers or {})
        headers.setdefault("Connection", "close")
        status_int = int(status)
        self._send_json_obj(
            status_int,
            self._format_error_payload(status_int, str(message)),
            extra_headers=headers,
        )

    def send_error(
        self,
        code: int,
        message: Optional[str] = None,
        explain: Optional[str] = None,
    ) -> None:
        try:
            status_code = int(code)
        except (TypeError, ValueError):
            status_code = int(HTTPStatus.BAD_REQUEST)
        shortmsg = self.responses.get(status_code, ("Error", "Error"))[0]
        self._send_http_error(status_code, shortmsg)
        try:
            self.wfile.flush()
        except OSError:
            pass

    def _check_single_header(self, name: str) -> Tuple[bool, Optional[str]]:
        vals = self.headers.get_all(name) or []
        if len(vals) > 1:
            return False, None
        return True, (vals[0] if vals else None)

    def _enforce_security(self) -> bool:
        policy: HttpSecurityPolicy = getattr(self.server, "security_policy")

        if self.headers.get_all("Transfer-Encoding"):
            self._send_http_error(HTTPStatus.NOT_IMPLEMENTED, "Transfer-Encoding is not supported.")
            return False

        ok_host, host_val = self._check_single_header("Host")
        if not ok_host:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Host header.")
            return False
        if not policy.check_host(host_val):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: invalid or mismatched Host header.")
            return False

        mutating = str(getattr(self, "command", "") or "").upper() in ("POST", "PUT", "PATCH", "DELETE")

        ok_origin, origin_val = self._check_single_header("Origin")
        if not ok_origin:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Origin header.")
            return False
        if self.require_origin_on_mutating and mutating and origin_val is None:
            self._send_http_error(
                HTTPStatus.FORBIDDEN,
                "Forbidden: missing Origin header on mutating browser request.",
            )
            return False
        if not policy.check_origin(origin_val):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: untrusted Origin header.")
            return False

        ok_sfs, sfs_val = self._check_single_header("Sec-Fetch-Site")
        if not ok_sfs:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Sec-Fetch-Site header.")
            return False
        if not policy.check_sec_fetch_site(sfs_val, mutating=mutating):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: untrusted Sec-Fetch-Site header.")
            return False

        ok_auth, auth_val = self._check_single_header("Authorization")
        if not ok_auth:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Authorization header.")
            return False
        if not policy.check_bearer(auth_val):
            self._send_http_error(
                HTTPStatus.UNAUTHORIZED,
                "Unauthorized: missing or invalid Bearer token.",
                extra_headers={"WWW-Authenticate": "Bearer"},
            )
            return False

        ok_cl, _ = self._check_single_header("Content-Length")
        if not ok_cl:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Content-Length header.")
            return False

        ok_ct, _ = self._check_single_header("Content-Type")
        if not ok_ct:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Content-Type header.")
            return False

        ok_expect, expect_val = self._check_single_header("Expect")
        if not ok_expect:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Expect header.")
            return False
        if expect_val is not None:
            if expect_val.strip().lower() != "100-continue":
                self._send_http_error(
                    HTTPStatus.EXPECTATION_FAILED,
                    "Expectation Failed: unsupported Expect header.",
                )
                return False
            if (
                self.protocol_version >= "HTTP/1.1"
                and str(getattr(self, "request_version", "")) >= "HTTP/1.1"
            ):
                self._expect_100_pending = True

        for hdr_name in self.extra_single_headers:
            ok_extra, _ = self._check_single_header(hdr_name)
            if not ok_extra:
                self._send_http_error(
                    HTTPStatus.BAD_REQUEST,
                    f"Bad Request: duplicate {hdr_name} header.",
                )
                return False

        return True

    def _reject_body_headers_on_bodyless(self) -> bool:
        cl_vals = self.headers.get_all("Content-Length") or []
        if cl_vals:
            if len(cl_vals) > 1:
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Duplicate Content-Length header.")
                return False
            parsed_cl = parse_ascii_uint(cl_vals[0])
            if parsed_cl is None or parsed_cl > 0:
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Request body not permitted on this method.")
                return False
        return True

    def _require_json_content_type(self) -> bool:
        ok_ct, raw_ct = self._check_single_header("Content-Type")
        if not ok_ct:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Duplicate Content-Type header.")
            return False
        media_type = str(raw_ct or "").split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            self._send_http_error(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "Unsupported Media Type: Content-Type must be application/json.",
            )
            return False
        return True

    def _read_bounded_body(self) -> Optional[bytes]:
        cl_vals = self.headers.get_all("Content-Length") or []
        if not cl_vals:
            self._send_http_error(HTTPStatus.LENGTH_REQUIRED, "Content-Length header is required.")
            return None
        if len(cl_vals) > 1:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Duplicate Content-Length header.")
            return None
        content_length = parse_ascii_uint(cl_vals[0])
        if content_length is None:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header.")
            return None

        policy: HttpSecurityPolicy = getattr(self.server, "security_policy")
        if content_length > policy.max_body_bytes:
            self._send_http_error(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Request body exceeds {policy.max_body_bytes} byte limit.",
            )
            return None

        if getattr(self, "_expect_100_pending", False):
            self._expect_100_pending = False
            self.send_response_only(HTTPStatus.CONTINUE)
            BaseHTTPRequestHandler.end_headers(self)
            self.wfile.flush()

        try:
            body = self.rfile.read(content_length)
        except (socket.timeout, TimeoutError, OSError):
            self._send_http_error(HTTPStatus.REQUEST_TIMEOUT, "Timed out reading request body.")
            return None
        if len(body) != content_length:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Incomplete request body.")
            return None
        return body

    def handle_expect_100(self) -> bool:
        self._expect_100_pending = True
        return True

    def end_headers(self) -> None:
        self._response_started = True
        super().end_headers()

    def handle_one_request(self) -> None:
        self._security_checked = False
        self._response_started = False
        self._expect_100_pending = False
        try:
            self.raw_requestline = self.rfile.readline(_MAX_REQUEST_LINE_BYTES + 1)
            if len(self.raw_requestline) > _MAX_REQUEST_LINE_BYTES:
                self.requestline = ""
                self.request_version = self.protocol_version
                self.command = ""
                self.send_error(HTTPStatus.REQUEST_URI_TOO_LONG)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            raw_line = self.raw_requestline.decode("iso-8859-1").rstrip("\r\n")
            pre_words = raw_line.split()
            if len(pre_words) == 2:
                self.requestline = raw_line
                self.command = pre_words[0]
                self.request_version = self.protocol_version
                self._send_http_error(
                    HTTPStatus.HTTP_VERSION_NOT_SUPPORTED,
                    "HTTP/0.9 is not supported.",
                )
                self.wfile.flush()
                return
            if not self.parse_request():
                return
            if self.request_version == "HTTP/0.9":
                self.request_version = self.protocol_version
                self._send_http_error(
                    HTTPStatus.HTTP_VERSION_NOT_SUPPORTED,
                    "HTTP/0.9 is not supported.",
                )
                self.wfile.flush()
                return
            if not self._enforce_security():
                self.wfile.flush()
                return
            self._security_checked = True
            cmd = str(self.command or "")
            handler_fn = getattr(self, f"do_{cmd}", None) if cmd in self.allowed_methods else None
            if callable(handler_fn):
                try:
                    handler_fn()
                except _CLIENT_DISCONNECT_ERRORS:
                    self.close_connection = True
                    return
                except Exception as exc:
                    _HARDENING_LOGGER.exception("Unhandled HTTP handler error for %s: %s", cmd, exc)
                    if not getattr(self, "_response_started", False):
                        if hasattr(self, "_headers_buffer"):
                            self._headers_buffer = []
                        try:
                            self._send_http_error(
                                HTTPStatus.INTERNAL_SERVER_ERROR,
                                "Internal server error.",
                            )
                            self.wfile.flush()
                        except _CLIENT_DISCONNECT_ERRORS:
                            pass
                    self.close_connection = True
                    return
            else:
                if cmd in ("HEAD", "OPTIONS", "DELETE", "TRACE"):
                    if not self._reject_body_headers_on_bodyless():
                        self.wfile.flush()
                        return
                self._send_http_error(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    "Method not allowed",
                    extra_headers={"Allow": ", ".join(self.allowed_methods)},
                )
            self.wfile.flush()
        except _CLIENT_DISCONNECT_ERRORS:
            self.close_connection = True
            return


__all__ = [
    "BoundedThreadingHTTPServer",
    "HTTP_SOCKET_TIMEOUT",
    "HardenedLocalHttpHandlerBase",
    "HardenedLocalHttpServerMixin",
    "HttpSecurityPolicy",
    "LOOPBACK_HOSTS",
    "MAX_HTTP_CONCURRENCY",
    "MAX_JSON_DEPTH",
    "MAX_MESSAGE_BYTES",
    "SERVER_BANNER",
    "build_http_security_policy",
    "exceeds_json_depth",
    "is_loopback_host",
    "normalize_host_literal",
    "parse_ascii_uint",
    "parse_host_header",
    "redact_http_error_message",
    "redact_http_error_payload",
    "safe_finite_nonneg",
    "validate_http_security",
]
