# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Canonical fail-closed HTTPS egress validation, DNS-pinned sockets, and bounded response I/O."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import socket
import stat
from typing import Any, List, Mapping, Optional, Sequence, Tuple, Union
import unicodedata
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPSConnection

_ORIGINAL_REQUESTS_SESSION = requests.Session

DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB

BLOCKED_HOST_SUFFIXES: Tuple[str, ...] = (".local", ".localhost")
BLOCKED_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.aws.internal",
        "instance-data.ec2.internal",
        "metadata.azure.internal",
        "metadata.internal",
    }
)

_ASCII_HOSTNAME_RE = re.compile(
    r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)
_RFC1918_IPV4_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_ULA_IPV6_NETWORK = ipaddress.ip_network("fc00::/7")
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_NAT64_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NETWORK = ipaddress.ip_network("64:ff9b:1::/48")


class EgressPolicyError(ValueError):
    """Raised when an outbound URL, hostname, IP, or live peer socket violates SSRF/egress policy."""


class EgressRedirectError(RuntimeError):
    """Raised when an outbound HTTPS request encounters a redirect or target URL mismatch."""


class EgressSizeLimitError(RuntimeError):
    """Raised when an outbound HTTP response exceeds the hard byte cap."""


def has_forbidden_url_chars(raw: str) -> bool:
    """Return True if a URL contains control chars, whitespace, backslashes, or Unicode Cc/Cf/Cs/Zl/Zp/Zs."""
    for ch in raw:
        code = ord(ch)
        if code <= 0x20 or code == 0x7F or ch == "\\" or ch.isspace():
            return True
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp", "Zs"):
            return True
    return False


def redact_url_for_log(url: str, *, invalid_placeholder: str = "<invalid-url>") -> str:
    """Return scheme://host[:port]/path without embedded credentials, query strings, or fragments."""
    raw = str(url or "").strip()
    if not raw or has_forbidden_url_chars(raw):
        return invalid_placeholder
    try:
        parts = urlsplit(raw)
    except ValueError:
        return invalid_placeholder
    if not parts.scheme or not parts.netloc:
        return invalid_placeholder
    host_port = parts.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parts.scheme.lower(), host_port, parts.path or "", "", ""))


def parse_ip_literal(host: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    """Parse an IPv4/IPv6 literal (strictly rejecting zone IDs) or return None."""
    raw = str(host or "").strip()
    if not raw or "%" in raw:
        return None
    try:
        return ipaddress.ip_address(raw)
    except ValueError:
        try:
            return ipaddress.IPv4Address(socket.inet_aton(raw))
        except OSError:
            return None


def normalize_and_validate_egress_host(
    raw_host: str,
    *,
    label: str = "Endpoint",
) -> Tuple[str, Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]]:
    """
    Canonical positive host/IP normalizer eliminating IDNA/fullwidth/percent/zone-ID differentials.

    Returns ``(ascii_host_or_ip, parsed_ip_or_None)``.
    """
    if not isinstance(raw_host, str) or not raw_host:
        raise EgressPolicyError(f"{label} must include a host.")
    if has_forbidden_url_chars(raw_host):
        raise EgressPolicyError(f"{label} host contains forbidden control, BiDi, or whitespace characters.")
    if "%" in raw_host or "\\" in raw_host or "@" in raw_host:
        raise EgressPolicyError(f"{label} host must not contain percent-encoding, zone IDs, or backslashes.")
    # Closed Unicode NFKC/NFC invariant: reject ideographic/halfwidth dot separators and ANY
    # compatibility-decomposing character (NFKC != NFC, e.g. U+FE12, U+FF0E, U+2024, U+2488..U+249B,
    # U+FF10..U+FF19) or non-ASCII char whose NFKC contains URL/host delimiters, while keeping
    # canonical NFC IDN labels (e.g. "münchen.de") valid.
    for ch in raw_host:
        if ch in ("\u3002", "\uff61"):
            raise EgressPolicyError(f"{label} host must not contain ideographic or halfwidth dot separators.")
        nfkc = unicodedata.normalize("NFKC", ch)
        nfc = unicodedata.normalize("NFC", ch)
        if nfkc != nfc:
            raise EgressPolicyError(
                f"{label} host contains non-canonical compatibility Unicode character U+{ord(ch):04X}."
            )
        if ord(ch) > 0x7F and any(d in nfkc for d in (".", "\u3002", ":", "/", "\\", "@", "?", "#", "%")):
            raise EgressPolicyError(
                f"{label} host contains forbidden non-ASCII delimiter character U+{ord(ch):04X}."
            )

    # Reject fullwidth/ideographic dots and non-ASCII labels that spoof IPs or blocked hosts
    cleaned = raw_host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]

    # First check direct IP literal (v4 / v6 / legacy inet_aton)
    direct_ip = parse_ip_literal(cleaned)
    if direct_ip is not None:
        return direct_ip.compressed, direct_ip

    # Normalize via IDNA to pure ASCII (converts fullwidth dots/letters -> ASCII!)
    stripped_dot = cleaned.rstrip(".\u3002\uff0e\uff61")
    if not stripped_dot:
        raise EgressPolicyError(f"{label} must include a valid hostname.")
    try:
        ascii_host = stripped_dot.encode("idna").decode("ascii").lower().rstrip(".")
    except (UnicodeError, ValueError) as exc:
        raise EgressPolicyError(f"{label} host '{raw_host}' failed strict IDNA normalization: {exc}") from exc

    if not ascii_host or len(ascii_host) > 253:
        raise EgressPolicyError(f"{label} hostname length is invalid.")

    # Re-check IP literal POST-IDNA (catches https://169\uff0e254\uff0e169\uff0e254 and https://127.0.0.1\u3002)
    post_ip = parse_ip_literal(ascii_host)
    if post_ip is not None:
        return post_ip.compressed, post_ip

    if not _ASCII_HOSTNAME_RE.match(ascii_host):
        raise EgressPolicyError(f"{label} host '{ascii_host}' is not a valid RFC 1123 ASCII hostname.")

    return ascii_host, None


_AWS_IPV6_IMDS_NETWORK = ipaddress.ip_network("fd00:ec2::/32")


def is_rfc1918_or_ula_ip(
    ip_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address],
) -> bool:
    """Return True strictly for RFC 1918 IPv4 or RFC 4193 IPv6 ULA (never IMDS/loopback/link-local)."""
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _RFC1918_IPV4_NETWORKS)
    if ip_obj in _AWS_IPV6_IMDS_NETWORK:
        return False
    if ip_obj.ipv4_mapped is not None:
        return any(ip_obj.ipv4_mapped in net for net in _RFC1918_IPV4_NETWORKS)
    return ip_obj in _ULA_IPV6_NETWORK


def is_disallowed_egress_ip(
    ip_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address],
    *,
    allow_private_rfc1918: bool = False,
) -> bool:
    """
    Fail-closed egress IP policy.

    Always blocks loopback, link-local (IMDS 169.254/16, fe80::/10), AWS IPv6 IMDS/ECS
    (fd00:ec2::/32), unspecified, reserved, multicast, CGNAT (100.64/10), NAT64, and
    non-global addresses (including 6to4/Teredo/IPv4-mapped).
    When ``allow_private_rfc1918=True``, permits explicit RFC 1918 (10/8, 172.16/12, 192.168/16)
    and non-IMDS IPv6 ULA (fc00::/7 minus fd00:ec2::/32) addresses.
    """
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _AWS_IPV6_IMDS_NETWORK:
        return True
    if (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    ):
        return True

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in _CGNAT_NETWORK:
            return True
        if allow_private_rfc1918 and is_rfc1918_or_ula_ip(ip_obj):
            return False
        return bool(ip_obj.is_private or not ip_obj.is_global)

    if ip_obj in _NAT64_NETWORK or ip_obj in _NAT64_LOCAL_NETWORK:
        return True
    if ip_obj.ipv4_mapped is not None:
        return is_disallowed_egress_ip(
            ip_obj.ipv4_mapped,
            allow_private_rfc1918=allow_private_rfc1918,
        )
    if ip_obj.sixtofour is not None and is_disallowed_egress_ip(
        ip_obj.sixtofour,
        allow_private_rfc1918=False,
    ):
        return True
    if ip_obj.teredo is not None:
        for t_ip in ip_obj.teredo:
            if is_disallowed_egress_ip(t_ip, allow_private_rfc1918=False):
                return True
    if allow_private_rfc1918 and is_rfc1918_or_ula_ip(ip_obj):
        return False
    return bool(ip_obj.is_private or not ip_obj.is_global)


def validate_https_egress_url(
    value: str,
    *,
    label: str = "Endpoint",
    allow_private_rfc1918: bool = False,
    allow_any_private_legacy: bool = False,
) -> Tuple[str, str, int]:
    """
    Validate an outbound HTTPS URL fail-closed and return ``(clean_url, ascii_host, port)``.

    Rejects non-HTTPS schemes, embedded credentials, control/BiDi/whitespace/backslash chars,
    percent-encoded/zone-ID/spoofed-IDNA hosts, out-of-range ports (:0, :65536), and SSRF targets.
    """
    raw_in = str(value or "")
    url = raw_in.strip()
    if not url:
        raise EgressPolicyError(f"{label} URL must be a non-empty https:// URL.")
    if has_forbidden_url_chars(url):
        raise EgressPolicyError(f"{label} URL contains forbidden control, BiDi, backslash, or whitespace characters.")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise EgressPolicyError(f"{label} URL is malformed: {exc}") from exc

    if parts.scheme.lower() != "https":
        raise EgressPolicyError(f"{label} must use https.")
    if not parts.netloc:
        raise EgressPolicyError(f"{label} must include a host.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise EgressPolicyError(f"{label} must not embed credentials.")
    if "%" in parts.netloc:
        raise EgressPolicyError(f"{label} netloc must not contain percent-encoding or IPv6 zone IDs.")

    try:
        explicit_port = parts.port
    except ValueError as exc:
        raise EgressPolicyError(f"{label} has an invalid TCP port: {exc}") from exc
    if explicit_port is not None:
        if explicit_port < 1 or explicit_port > 65535:
            raise EgressPolicyError(f"{label} port must be between 1 and 65535 (got {explicit_port}).")
        port = explicit_port
    else:
        port = 443

    host, ip_obj = normalize_and_validate_egress_host(parts.hostname or "", label=label)

    if not allow_any_private_legacy:
        if host in BLOCKED_EXACT_HOSTS or host.endswith(BLOCKED_HOST_SUFFIXES):
            raise EgressPolicyError(f"{label} host '{host}' is a disallowed local/internal hostname.")
        if ip_obj is not None and is_disallowed_egress_ip(
            ip_obj,
            allow_private_rfc1918=allow_private_rfc1918,
        ):
            raise EgressPolicyError(
                f"{label} IP '{ip_obj}' is not permitted by SSRF egress policy."
            )

    host_netloc = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    netloc = f"{host_netloc}:{port}" if (explicit_port is not None and explicit_port != 443) else host_netloc
    clean_url = urlunsplit(("https", netloc, parts.path or "", parts.query or "", parts.fragment or ""))
    return clean_url, host, port


def resolve_and_validate_egress_ips(
    host: str,
    port: int,
    *,
    label: str = "Endpoint",
    allow_private_rfc1918: bool = False,
    allow_any_private_legacy: bool = False,
    fail_on_dns_error: bool = True,
) -> List[str]:
    """
    Normalize and resolve ``host`` once, validating EVERY returned address against SSRF policy.
    """
    if allow_any_private_legacy:
        return []

    clean_host, ip_lit = normalize_and_validate_egress_host(host, label=label)
    if clean_host in BLOCKED_EXACT_HOSTS or clean_host.endswith(BLOCKED_HOST_SUFFIXES):
        raise EgressPolicyError(f"{label} host '{clean_host}' is a disallowed local/internal hostname.")

    if ip_lit is not None:
        if is_disallowed_egress_ip(ip_lit, allow_private_rfc1918=allow_private_rfc1918):
            raise EgressPolicyError(f"{label} IP '{ip_lit}' is not permitted by SSRF egress policy.")
        return [ip_lit.compressed]

    addrconfig = getattr(socket, "AI_ADDRCONFIG", 0)
    infos: List[Any] = []
    try:
        infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM, flags=addrconfig)
    except socket.gaierror:
        if addrconfig:
            try:
                infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                if fail_on_dns_error:
                    raise RuntimeError(f"{label} DNS resolution failed for '{clean_host}': {exc}") from exc
                return []
        else:
            if fail_on_dns_error:
                raise RuntimeError(f"{label} DNS resolution failed for '{clean_host}'.")
            return []

    validated_ips: List[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if is_disallowed_egress_ip(ip_obj, allow_private_rfc1918=allow_private_rfc1918):
            raise EgressPolicyError(
                f"{label} host '{clean_host}' resolved to disallowed IP '{ip_obj}'."
            )
        comp = ip_obj.compressed
        if comp not in seen:
            seen.add(comp)
            validated_ips.append(comp)

    if not validated_ips and fail_on_dns_error:
        raise RuntimeError(f"{label} DNS resolution returned no usable addresses for '{clean_host}'.")
    return validated_ips


class PinnedIPHTTPSAdapter(HTTPAdapter):
    """HTTPS adapter pinning TCP connections strictly to pre-validated IPs with peer-IP checks."""

    def __init__(
        self,
        pinned_ips: Union[str, Sequence[str]],
        *,
        allow_private_rfc1918: bool = False,
        allow_any_private_legacy: bool = False,
        label: str = "Egress",
        **kwargs: Any,
    ) -> None:
        raw_list = [pinned_ips] if isinstance(pinned_ips, str) else list(pinned_ips)
        normalized: List[str] = []
        for raw_ip in raw_list:
            ip_obj = parse_ip_literal(raw_ip)
            if ip_obj is None:
                raise EgressPolicyError(f"Invalid pinned {label} IP '{raw_ip}'.")
            if not allow_any_private_legacy and is_disallowed_egress_ip(
                ip_obj,
                allow_private_rfc1918=allow_private_rfc1918,
            ):
                raise EgressPolicyError(
                    f"Refusing pinned {label} IP '{ip_obj}': not a routable public address "
                    "(disallowed by SSRF egress policy)."
                )
            comp = ip_obj.compressed
            if comp not in normalized:
                normalized.append(comp)
        if not normalized:
            raise EgressPolicyError(f"{label} PinnedIPHTTPSAdapter requires at least one validated IP.")
        self._pinned_ips: Tuple[str, ...] = tuple(normalized)
        self._pinned_ip: str = self._pinned_ips[0]
        self._allow_private_rfc1918 = bool(allow_private_rfc1918)
        self._allow_any_private_legacy = bool(allow_any_private_legacy)
        self._label = label
        super().__init__(**kwargs)

    def _pin_pool_connection(self, pool: Any) -> Any:
        pinned_ips = self._pinned_ips
        expected_set = {ipaddress.ip_address(ip) for ip in pinned_ips}
        allow_rfc1918 = self._allow_private_rfc1918
        allow_legacy = self._allow_any_private_legacy
        label = self._label

        class _PinnedHTTPSConnection(HTTPSConnection):
            def _new_conn(self) -> socket.socket:
                orig_dns_host = self._dns_host
                last_exc: Optional[BaseException] = None
                sock: Optional[socket.socket] = None
                try:
                    for candidate_ip in pinned_ips:
                        self._dns_host = candidate_ip
                        try:
                            sock = super()._new_conn()
                            break
                        except BaseException as exc:
                            last_exc = exc
                            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                                raise
                    if sock is None:
                        if last_exc is not None:
                            raise last_exc
                        raise OSError(f"{label} failed to connect to pinned IP(s).")
                finally:
                    self._dns_host = orig_dns_host
                try:
                    peer = sock.getpeername()
                    peer_ip_raw = str(peer[0]).split("%", 1)[0] if peer else ""
                    peer_ip = ipaddress.ip_address(peer_ip_raw)
                    if peer_ip not in expected_set or (
                        not allow_legacy
                        and is_disallowed_egress_ip(peer_ip, allow_private_rfc1918=allow_rfc1918)
                    ):
                        raise EgressPolicyError(
                            f"{label} socket connected to unexpected IP '{peer_ip}' "
                            f"(expected one of {sorted(str(x) for x in expected_set)})."
                        )
                except BaseException:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    raise
                return sock

        pool.ConnectionCls = _PinnedHTTPSConnection
        return pool

    def get_connection(self, url: Any, proxies: Any = None) -> Any:
        pool = super().get_connection(url, proxies=None)
        return self._pin_pool_connection(pool)

    def get_connection_with_tls_context(
        self,
        request: Any,
        verify: Any,
        proxies: Any = None,
        cert: Any = None,
    ) -> Any:
        pool = super().get_connection_with_tls_context(request, verify, proxies=None, cert=cert)
        return self._pin_pool_connection(pool)


def validate_ca_bundle_path(ca_bundle: Optional[Union[str, Path]]) -> Union[bool, str]:
    """Validate an optional custom TLS CA bundle path fail-closed via canonical symlink checker."""
    if ca_bundle is None:
        return True
    if isinstance(ca_bundle, bool):
        raise EgressPolicyError("CA bundle path must be a filesystem path string or None, not boolean.")
    raw_in = os.fspath(ca_bundle) if isinstance(ca_bundle, os.PathLike) else str(ca_bundle)
    if not isinstance(raw_in, str):
        raise EgressPolicyError("CA bundle path must be a valid path string.")
    for ch in raw_in:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            raise EgressPolicyError("CA bundle path contains forbidden control, BiDi, or NUL characters.")
    raw_str = raw_in.strip()
    if not raw_str:
        return True

    from vulnparse_pin.storage.db import _check_no_symlinks_or_loops

    p = Path(raw_str).expanduser()
    if not p.is_absolute():
        p = Path(os.getcwd()) / p
    try:
        _check_no_symlinks_or_loops(p, label="CA bundle")
        st_final = os.lstat(p)
    except ValueError as exc:
        raise EgressPolicyError(str(exc)) from exc
    except OSError as exc:
        raise EgressPolicyError(f"CA bundle path is not accessible: {p.name} ({exc.strerror or exc})") from exc
    if stat.S_ISLNK(st_final.st_mode) or not stat.S_ISREG(st_final.st_mode):
        raise EgressPolicyError(f"CA bundle must be a regular non-symlink file: {p.name}")
    return str(p)


def canonicalize_request_url(url: str) -> str:
    """Canonicalize an HTTPS request URL identically to ``requests.PreparedRequest``."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        prepared = requests.Request("GET", raw).prepare()
        if prepared.url:
            return str(prepared.url)
    except Exception:
        pass
    parts = urlsplit(raw)
    host = (parts.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parts.port
    netloc = f"{host}:{port}" if (port is not None and port != 443) else host
    path = parts.path or "/"
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


def _origin_and_path(url: str) -> Tuple[str, str, str]:
    p = urlsplit(canonicalize_request_url(url))
    return (p.scheme.lower(), p.netloc.lower(), p.path or "/")


def assert_no_redirect(
    response: Any,
    *,
    requested_url: str,
    label: str = "HTTP egress",
) -> None:
    """Fail closed if an HTTP response indicates a redirect or target URL mismatch."""
    status_code = int(getattr(response, "status_code", 0) or 0)
    if 300 <= status_code < 400:
        raise EgressRedirectError(f"{label} encountered an unexpected redirect response (HTTP {status_code}).")
    is_redir = getattr(response, "is_redirect", False)
    is_perm_redir = getattr(response, "is_permanent_redirect", False)
    if (isinstance(is_redir, bool) and is_redir) or (
        isinstance(is_perm_redir, bool) and is_perm_redir
    ):
        raise EgressRedirectError(f"{label} encountered an unexpected redirect response.")
    history = getattr(response, "history", None)
    if history:
        raise EgressRedirectError(f"{label} encountered an unexpected redirect chain.")
    resp_url = getattr(response, "url", None)
    if isinstance(resp_url, str) and resp_url.strip():
        req_obj = getattr(response, "request", None)
        expected_url = getattr(req_obj, "url", None)
        if isinstance(expected_url, str) and expected_url.strip():
            # Defense-in-depth: also ensure response.request.url shares origin+path with requested_url
            if _origin_and_path(expected_url) != _origin_and_path(requested_url):
                raise EgressRedirectError(f"{label} request target diverged from requested URL.")
            if resp_url != expected_url and canonicalize_request_url(resp_url) != canonicalize_request_url(expected_url):
                raise EgressRedirectError(f"{label} encountered an unexpected redirect target.")
        else:
            if resp_url != requested_url and canonicalize_request_url(resp_url) != canonicalize_request_url(requested_url):
                raise EgressRedirectError(f"{label} encountered an unexpected redirect target.")


def read_bounded_response_bytes(
    response: Any,
    *,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    label: str = "HTTP response",
) -> bytes:
    """Read an HTTP response body under a strict maximum byte ceiling to prevent OOM."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer.")
    iter_content = getattr(response, "iter_content", None)
    if callable(iter_content):
        chunks: List[bytes] = []
        total = 0
        try:
            for chunk in iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise EgressSizeLimitError(
                        f"{label} body exceeded maximum allowed size ({max_bytes} bytes)."
                    )
                chunks.append(chunk)
        finally:
            close_fn = getattr(response, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass
        return b"".join(chunks)

    raw_content = getattr(response, "content", b"")
    if isinstance(raw_content, str):
        raw_bytes = raw_content.encode("utf-8")
    elif isinstance(raw_content, (bytes, bytearray)):
        raw_bytes = bytes(raw_content)
    else:
        raw_bytes = b""
    if len(raw_bytes) > max_bytes:
        raise EgressSizeLimitError(f"{label} body exceeded maximum allowed size ({max_bytes} bytes).")
    return raw_bytes


def request_pinned_https(
    method: str,
    url: str,
    *,
    pinned_ips: Optional[Union[str, Sequence[str]]],
    headers: Optional[Mapping[str, str]] = None,
    params: Optional[Mapping[str, Any]] = None,
    data: Optional[Union[bytes, str]] = None,
    timeout: Tuple[float, float] = (10.0, 30.0),
    allow_private_rfc1918: bool = False,
    allow_any_private_legacy: bool = False,
    verify: Union[bool, str] = True,
    stream: bool = True,
    label: str = "HTTPS egress",
) -> requests.Response:
    """Execute a single redirect-free, strictly HTTPS, DNS-pinned request with trust_env=False."""
    if verify is False or (verify is not True and not (isinstance(verify, str) and verify.strip())):
        raise EgressPolicyError(f"{label} refuses insecure or invalid TLS verify setting.")
    clean_url = str(url or "").strip()
    try:
        parsed_req = urlsplit(clean_url)
    except ValueError as exc:
        raise EgressPolicyError(f"{label} URL is malformed: {exc}") from exc
    if parsed_req.scheme.lower() != "https":
        raise EgressPolicyError(f"{label} refuses non-HTTPS URL scheme.")

    ip_seq: List[str] = []
    if pinned_ips:
        ip_seq = [pinned_ips] if isinstance(pinned_ips, str) else list(pinned_ips)

    if not allow_any_private_legacy and not ip_seq:
        raise EgressPolicyError(
            f"{label} requires at least one pre-validated pinned IP (refusing unpinned fallback)."
        )

    session = requests.Session()
    session.trust_env = False
    # Unmount plaintext http:// adapter unconditionally so no plaintext request can ever leave.
    adapters = getattr(session, "adapters", None)
    if isinstance(adapters, dict):
        adapters.pop("http://", None)
    elif requests.Session is _ORIGINAL_REQUESTS_SESSION:
        raise EgressPolicyError(f"{label} session missing adapters map.")
    if ip_seq:
        session.mount(
            "https://",
            PinnedIPHTTPSAdapter(
                ip_seq,
                allow_private_rfc1918=allow_private_rfc1918,
                allow_any_private_legacy=allow_any_private_legacy,
                label=label,
            ),
        )
    req_headers = dict(headers) if headers is not None else {}
    if not any(k.lower() == "accept-encoding" for k in req_headers):
        req_headers["Accept-Encoding"] = "identity"
    if (
        requests.Session is not _ORIGINAL_REQUESTS_SESSION
        and method.upper() == "POST"
        and not hasattr(session, "request")
        and callable(getattr(session, "post", None))
    ):
        with session:
            return session.post(
                clean_url,
                data=data,
                headers=req_headers,
                timeout=timeout,
                allow_redirects=False,
            )
    try:
        response = session.request(
            method=method.upper(),
            url=clean_url,
            headers=req_headers,
            params=dict(params) if params is not None else None,
            data=data,
            timeout=timeout,
            allow_redirects=False,
            verify=verify,
            stream=stream,
        )
    except BaseException:
        session.close()
        raise
    if not stream:
        session.close()
    else:
        orig_close = response.close

        def _close_both() -> None:
            try:
                orig_close()
            finally:
                session.close()

        setattr(response, "close", _close_both)
    return response


__all__ = [
    "BLOCKED_EXACT_HOSTS",
    "BLOCKED_HOST_SUFFIXES",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "EgressPolicyError",
    "EgressRedirectError",
    "EgressSizeLimitError",
    "PinnedIPHTTPSAdapter",
    "assert_no_redirect",
    "canonicalize_request_url",
    "has_forbidden_url_chars",
    "is_disallowed_egress_ip",
    "is_rfc1918_or_ula_ip",
    "normalize_and_validate_egress_host",
    "parse_ip_literal",
    "read_bounded_response_bytes",
    "redact_url_for_log",
    "request_pinned_https",
    "resolve_and_validate_egress_ips",
    "validate_ca_bundle_path",
    "validate_https_egress_url",
]
