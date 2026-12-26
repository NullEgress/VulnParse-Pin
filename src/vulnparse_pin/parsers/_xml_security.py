# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Hardened streaming XML prolog validation and bounded lxml helpers."""

from __future__ import annotations

import io
import re
from typing import BinaryIO, Iterator, Optional, Sequence, Tuple, Union
from lxml import etree

from vulnparse_pin.core.diagnostics import (
    diag_bomless_utf16,
    diag_xml_forbidden_construct,
)
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text


class XmlSecurityError(ValueError):
    """Structured XML security/encoding error carrying typed diagnostic metadata."""

    def __init__(
        self,
        message: str,
        *,
        diagnostic_kind: str,
        reason: str,
    ) -> None:
        clean_kind = str(diagnostic_kind or "").strip()
        if clean_kind not in ("bomless_utf16", "xml_forbidden_construct"):
            clean_kind = "xml_forbidden_construct"
        clean_reason = sanitize_terminal_text(
            "" if reason is None else str(reason),
            max_chars=300,
            multiline=False,
        ).strip()
        super().__init__(message)
        self.diagnostic_kind: str = clean_kind
        self.reason: str = clean_reason


def _xml_forbidden_error(reason: str) -> XmlSecurityError:
    diag = diag_xml_forbidden_construct(reason)
    return XmlSecurityError(
        diag.format_compact(),
        diagnostic_kind="xml_forbidden_construct",
        reason=diag.summary,
    )


def _xml_utf_prolog_error(reason: str) -> XmlSecurityError:
    diag = diag_bomless_utf16(detail=reason)
    return XmlSecurityError(
        diag.format_compact(),
        diagnostic_kind="bomless_utf16",
        reason=diag.summary,
    )


MAX_XML_PROLOG_BYTES = 1024 * 1024  # 1 MiB cap before root element
HEAD_SNIFF_BYTES = 65_536

_ENTITY_DECL_RE = re.compile(rb"<!\s*ENTITY\b", re.IGNORECASE)
_DOCTYPE_START_RE = re.compile(rb"<!\s*DOCTYPE\b", re.IGNORECASE)
_EXTERNAL_DTD_KW_RE = re.compile(rb"\b(?:SYSTEM|PUBLIC)\b", re.IGNORECASE)
_ROOT_START_RE = re.compile(rb"^[A-Za-z_:]")
_XML_DECL_START_RE = re.compile(rb"^<\?xml(?:\s|\?>)", re.IGNORECASE)
_XML_DECL_ENC_PRESENT_RE = re.compile(rb"(?:^|[\s\"'])encoding\s*=", re.IGNORECASE)
_XML_DECL_ENC_ATTR_RE = re.compile(
    rb"(?:^|[\s\"'])encoding\s*=\s*(?:\"([^\"]*)\"|'([^']*)')",
    re.IGNORECASE,
)
_XML_ENC_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]*$")

_ALLOWED_8BIT_DECL_ENCODINGS = frozenset(
    {
        "utf-8",
        "us-ascii",
        "ascii",
        "iso-8859-1",
        "iso8859-1",
        "latin-1",
        "latin1",
        "windows-1252",
        "cp1252",
    }
)
_ALLOWED_UTF8_BOM_DECL_ENCODINGS = frozenset({"utf-8"})
_ALLOWED_UTF16_LE_DECL_ENCODINGS = frozenset({"utf-16", "utf-16le", "utf-16-le"})
_ALLOWED_UTF16_BE_DECL_ENCODINGS = frozenset({"utf-16", "utf-16be", "utf-16-be"})
_ALLOWED_UTF32_LE_DECL_ENCODINGS = frozenset({"utf-32", "utf-32le", "utf-32-le"})
_ALLOWED_UTF32_BE_DECL_ENCODINGS = frozenset({"utf-32", "utf-32be", "utf-32-be"})

_EBCDIC_WS_BYTES = frozenset({0x40, 0x05, 0x0D, 0x15, 0x25})
_EBCDIC_MARKUP_SECOND_BYTES = frozenset(
    {
        0x6F,  # '?'
        0x5A,  # '!' (cp037/cp1047)
        0x4F,  # '!' (cp500)
        *range(0x81, 0x8A),  # a-i
        *range(0x91, 0x9A),  # j-r
        *range(0xA2, 0xAA),  # s-z
        *range(0xC1, 0xCA),  # A-I
        *range(0xD1, 0xDA),  # J-R
        *range(0xE2, 0xEA),  # S-Z
    }
)

_UTF32_BOMLESS_PATTERNS: Tuple[Tuple[str, Tuple[bytes, ...], bytes], ...] = (
    (
        "BOM-less UTF-32BE",
        (b"\x00\x00\x00 ", b"\x00\x00\x00\t", b"\x00\x00\x00\n", b"\x00\x00\x00\r"),
        b"\x00\x00\x00<",
    ),
    (
        "BOM-less UTF-32LE",
        (b" \x00\x00\x00", b"\t\x00\x00\x00", b"\n\x00\x00\x00", b"\r\x00\x00\x00"),
        b"<\x00\x00\x00",
    ),
    (
        "unusual-endian UCS-4 (2143)",
        (b"\x00\x00 \x00", b"\x00\x00\t\x00", b"\x00\x00\n\x00", b"\x00\x00\r\x00"),
        b"\x00\x00<\x00",
    ),
    (
        "unusual-endian UCS-4 (3412)",
        (b"\x00 \x00\x00", b"\x00\t\x00\x00", b"\x00\n\x00\x00", b"\x00\r\x00\x00"),
        b"\x00<\x00\x00",
    ),
)

_INCOMPLETE_SHORT_PROLOG_PREFIXES = frozenset(
    {
        b"",
        b"\x00",
        b"\x00\x00",
        b"\x00\x00\xfe",
        b"\xff",
        b"\xfe",
        b"\xff\xfe",
        b"\xff\xfe\x00",
        b"\xfe\xff",
        b"\xfe\xff\x00",
        b"\xef",
        b"\xef\xbb",
        b"<",
        b"<\x00",
        b"<\x00\x00",
        b"\x00<",
        b"\x00<\x00",
        b" ",
        b"\t",
        b"\n",
        b"\r",
    }
)


def _trim_incomplete_utf16_tail(data: bytes, enc: str, bom_len: int) -> bytes:
    """
    Drop an odd trailing byte and/or a single trailing unpaired UTF-16 high surrogate
    (0xD800..0xDBFF) caused by slicing a UTF-16 stream at a fixed chunk boundary.

    Never drops a lone low surrogate (0xDC00..0xDFFF) so malformed UTF-16 streams
    still fail closed during strict decoding.
    """
    if len(data) <= bom_len:
        return data
    if (len(data) - bom_len) % 2 == 1:
        data = data[:-1]
    if len(data) < bom_len + 2:
        return data

    if enc == "utf-16-le":
        byteorder: str = "little"
    elif enc == "utf-16-be":
        byteorder = "big"
    elif enc == "utf-16":
        if data.startswith(b"\xff\xfe"):
            byteorder = "little"
        elif data.startswith(b"\xfe\xff"):
            byteorder = "big"
        else:
            return data
    else:
        return data

    last_unit = int.from_bytes(data[-2:], byteorder=byteorder)
    if 0xD800 <= last_unit <= 0xDBFF:
        return data[:-2]
    return data


def _detect_xml_encoding(data: bytes) -> Tuple[Optional[str], int]:
    """
    Detect XML byte encoding using a closed positive allowlist (W3C XML 1.0 Appendix F):
    UTF-8 (+/- BOM), UTF-16 (+/- BOM, LE/BE), and UTF-32 (LE/BE BOM).

    Explicitly rejects EBCDIC, GB18030 BOM, UTF-7 BOM, unusual-endian UCS-4 (2143/3412),
    and BOM-less UTF-32 before matching UTF-16 patterns.

    Returns (encoding_name, bom_byte_length).
    """
    # 1. Explicitly reject disallowed 4-byte BOMs BEFORE checking UTF-16 2-byte BOMs
    if data.startswith((b"\xfe\xff\x00\x00", b"\x00\x00\xff\xfe")):
        raise _xml_forbidden_error("Unsupported XML encoding: unusual-endian UCS-4 BOM.")
    if data.startswith(b"\x84\x31\x95\x33"):
        raise _xml_forbidden_error("Unsupported XML encoding: GB18030 BOM.")
    if data.startswith((b"+/v8", b"+/v9", b"+/v+", b"+/v/")):
        raise _xml_forbidden_error("Unsupported XML encoding: UTF-7 BOM.")

    # 2. Closed positive BOM allowlist (UTF-8, UTF-32 LE/BE, UTF-16 LE/BE)
    if data.startswith(b"\xef\xbb\xbf"):
        return "utf-8", 3
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return "utf-32", 4
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16", 2

    n = len(data)

    # 3. Explicitly reject BOM-less UTF-32 and unusual-endian UCS-4 BEFORE UTF-16LE/BE
    for label, ws_units, open_unit in _UTF32_BOMLESS_PATTERNS:
        pos = 0
        while pos + 3 < n and data[pos : pos + 4] in ws_units:
            pos += 4
        if (pos + 3 < n and data[pos : pos + 4] == open_unit) or (pos >= 4 and pos == n):
            raise _xml_forbidden_error(f"Unsupported XML encoding: {label}.")

    # 4. Explicitly reject EBCDIC byte patterns (with or without leading 0x40 spaces)
    eb_pos = 0
    while eb_pos < n and data[eb_pos] in _EBCDIC_WS_BYTES:
        eb_pos += 1
    if eb_pos >= 4 and eb_pos == n and data[0] == 0x40:
        raise _xml_forbidden_error("Unsupported XML encoding: EBCDIC.")
    if eb_pos < n and data[eb_pos] == 0x4C:
        if data.startswith(b"\x4c\x6f\xa7\x94", eb_pos):
            raise _xml_forbidden_error("Unsupported XML encoding: EBCDIC.")
        if eb_pos + 1 < n and data[eb_pos + 1] in _EBCDIC_MARKUP_SECOND_BYTES:
            if eb_pos > 0 and data[0] == 0x40:
                raise _xml_forbidden_error("Unsupported XML encoding: EBCDIC.")
            # Guard against false positives on valid UTF-8 non-XML text (e.g. CSV headers
            # starting with 'L') when invoked by multi-format sniffers.
            sample_slice = _trim_incomplete_utf8_tail(data[eb_pos : eb_pos + 64])
            try:
                sample_slice.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise _xml_forbidden_error("Unsupported XML encoding: EBCDIC.") from exc

    # 5. BOM-less UTF-16LE: optional UTF-16LE whitespace pairs followed by '<\x00'
    pos = 0
    while pos + 1 < n and data[pos : pos + 2] in (b" \x00", b"\t\x00", b"\n\x00", b"\r\x00"):
        pos += 2
    if (pos + 1 < n and data[pos : pos + 2] == b"<\x00") or (pos >= 4 and pos == n):
        return "utf-16-le", 0

    # 6. BOM-less UTF-16BE: optional UTF-16BE whitespace pairs followed by '\x00<'
    pos = 0
    while pos + 1 < n and data[pos : pos + 2] in (b"\x00 ", b"\x00\t", b"\x00\n", b"\x00\r"):
        pos += 2
    if (pos + 1 < n and data[pos : pos + 2] == b"\x00<") or (pos >= 4 and pos == n):
        return "utf-16-be", 0

    return None, 0


def _allowed_decl_encodings_for(
    detected_enc: Optional[str], raw_bytes: bytes
) -> Tuple[str, frozenset[str]]:
    """Return (byte_encoding_label, allowed_declared_encoding_names) for XMLDecl validation."""
    if detected_enc is None:
        return "8-bit", _ALLOWED_8BIT_DECL_ENCODINGS
    if detected_enc == "utf-8":
        return "utf-8-bom", _ALLOWED_UTF8_BOM_DECL_ENCODINGS
    if detected_enc == "utf-16-le" or (
        detected_enc == "utf-16" and raw_bytes.startswith(b"\xff\xfe")
    ):
        return "utf-16le", _ALLOWED_UTF16_LE_DECL_ENCODINGS
    if detected_enc == "utf-16-be" or (
        detected_enc == "utf-16" and raw_bytes.startswith(b"\xfe\xff")
    ):
        return "utf-16be", _ALLOWED_UTF16_BE_DECL_ENCODINGS
    if detected_enc == "utf-32" and raw_bytes.startswith(b"\xff\xfe\x00\x00"):
        return "utf-32le", _ALLOWED_UTF32_LE_DECL_ENCODINGS
    if detected_enc == "utf-32" and raw_bytes.startswith(b"\x00\x00\xfe\xff"):
        return "utf-32be", _ALLOWED_UTF32_BE_DECL_ENCODINGS
    raise _xml_forbidden_error(f"Unsupported XML byte encoding: {detected_enc!r}.")


def _validate_xml_decl_encoding(
    pi_block: bytes,
    *,
    detected_enc: Optional[str],
    raw_bytes: bytes,
    is_complete: bool = True,
) -> None:
    """
    Validate any encoding="..." attribute in an XML declaration against a closed positive
    allowlist compatible with the detected byte encoding (fail closed on EBCDIC, UTF-7,
    unknown encodings, malformed attributes, or byte-encoding/endian mismatches).
    """
    body = pi_block[5:-2] if is_complete and pi_block.endswith(b"?>") else pi_block[5:]
    present_matches = _XML_DECL_ENC_PRESENT_RE.findall(body)
    if not present_matches:
        return

    attr_matches = list(_XML_DECL_ENC_ATTR_RE.finditer(body))
    if not is_complete and not attr_matches:
        return

    if is_complete and len(present_matches) != len(attr_matches):
        raise _xml_forbidden_error("Malformed XML declaration encoding attribute.")
    if len(attr_matches) > 1 or len(present_matches) > 1:
        raise _xml_forbidden_error("Duplicate encoding attribute in XML declaration.")
    if not attr_matches:
        raise _xml_forbidden_error("Malformed XML declaration encoding attribute.")

    raw_val = attr_matches[0].group(1) if attr_matches[0].group(1) is not None else attr_matches[0].group(2)
    try:
        decl_enc_str = raw_val.decode("ascii")
    except UnicodeDecodeError as exc:
        raise _xml_forbidden_error("Invalid non-ASCII encoding name in XML declaration.") from exc

    if not _XML_ENC_NAME_RE.fullmatch(decl_enc_str):
        raise _xml_forbidden_error(f"Invalid encoding name in XML declaration: {decl_enc_str!r}.")

    byte_label, allowed = _allowed_decl_encodings_for(detected_enc, raw_bytes)
    if decl_enc_str.lower() not in allowed:
        raise _xml_forbidden_error(
            f"Unsupported or mismatched XML declared encoding {decl_enc_str!r} "
            f"for detected byte encoding '{byte_label}'."
        )


def _strip_bom_and_ws_for_prolog(data: bytes, *, is_eof: bool = True) -> bytes:
    """Normalize UTF-8 BOM, UTF-16 (with or without BOM), or UTF-32 to UTF-8 bytes for prolog inspection."""
    enc, bom_len = _detect_xml_encoding(data)
    if enc is None:
        return data.lstrip()
    if enc == "utf-8":
        return data[bom_len:].lstrip()

    if enc in ("utf-16", "utf-16-le", "utf-16-be"):
        payload = data
        if not is_eof:
            payload = _trim_incomplete_utf16_tail(payload, enc, bom_len)
        elif (len(payload) - bom_len) % 2 == 1:
            raise _xml_utf_prolog_error("Malformed UTF-16 XML prolog (odd byte length).")
        if len(payload) <= bom_len:
            return b""
        try:
            text = payload.decode(enc, errors="strict")
        except UnicodeDecodeError as exc:
            raise _xml_utf_prolog_error(f"Malformed UTF-16 XML prolog: {exc}") from exc
        return text.encode("utf-8").lstrip()

    if enc == "utf-32":
        payload = data
        rem = len(payload) % 4
        if rem != 0:
            if not is_eof:
                payload = payload[: len(payload) - rem]
            else:
                raise _xml_utf_prolog_error("Malformed UTF-32 XML prolog.")
        if len(payload) <= bom_len:
            return b""
        try:
            text = payload.decode("utf-32", errors="strict")
        except UnicodeDecodeError as exc:
            raise _xml_utf_prolog_error(f"Malformed UTF-32 XML prolog: {exc}") from exc
        return text.encode("utf-8").lstrip()

    raise _xml_forbidden_error(f"Unsupported XML encoding: {enc!r}.")


def _strip_outside_quotes(buf: bytes) -> bytes:
    """Return bytes outside single/double quotes so keyword scans do not hit quoted names."""
    out = bytearray()
    quote: int | None = None
    for b in buf:
        if quote is not None:
            if b == quote:
                quote = None
        else:
            if b in (34, 39):  # " or '
                quote = b
            else:
                out.append(b)
    return bytes(out)


def _find_doctype_end(buf: bytes, start: int) -> int | None:
    """Find closing '>' of a <!DOCTYPE ...> block respecting quotes, comments, and [...] subset."""
    n = len(buf)
    i = start + 2  # skip <!
    quote: int | None = None
    bracket_depth = 0
    while i < n:
        b = buf[i]
        if quote is not None:
            if b == quote:
                quote = None
            i += 1
            continue
        if buf.startswith(b"<!--", i):
            comment_end = buf.find(b"-->", i + 4)
            if comment_end == -1:
                return None
            i = comment_end + 3
            continue
        if b in (34, 39):
            quote = b
        elif b == 91:  # '['
            bracket_depth += 1
        elif b == 93:  # ']'
            if bracket_depth > 0:
                bracket_depth -= 1
        elif b == 62 and bracket_depth == 0:  # '>'
            return i + 1
        i += 1
    return None


def _validate_doctype_block(block: bytes) -> None:
    """Allow harmless <!DOCTYPE root> while rejecting entities and external DTDs."""
    if _ENTITY_DECL_RE.search(block):
        raise _xml_forbidden_error("Forbidden XML <!ENTITY declaration in DOCTYPE.")

    # Inspect internal DTD subset if present
    lbracket = block.find(b"[")
    if lbracket != -1:
        rbracket = block.rfind(b"]")
        subset = block[lbracket + 1 : rbracket] if rbracket > lbracket else block[lbracket + 1 :]
        if subset.strip():
            if b"<!" in subset or b"%" in subset:
                raise _xml_forbidden_error("Forbidden internal DTD subset or parameter entity in DOCTYPE.")

    outside = _strip_outside_quotes(block)
    if _EXTERNAL_DTD_KW_RE.search(outside):
        raise _xml_forbidden_error("Forbidden external DTD reference (SYSTEM/PUBLIC) in DOCTYPE.")
    if b"%" in outside:
        raise _xml_forbidden_error("Forbidden parameter entity reference in DOCTYPE.")


def inspect_xml_prolog(raw_bytes: bytes, *, is_eof: bool = True) -> Tuple[bool, int]:
    """
    Validate XML prolog constructs up to the root element start tag.

    Returns (root_reached, consumed_or_checked_pos).
    Raises ValueError immediately on unsupported encodings, malformed prolog tokens,
    or forbidden ENTITY/external-DTD constructs.
    """
    if not is_eof and len(raw_bytes) < 4 and raw_bytes in _INCOMPLETE_SHORT_PROLOG_PREFIXES:
        return False, 0

    detected_enc, _ = _detect_xml_encoding(raw_bytes)
    buf = _strip_bom_and_ws_for_prolog(raw_bytes, is_eof=is_eof)
    if b"\x00" in buf:
        raise _xml_forbidden_error("Forbidden NUL byte in XML prolog.")
    n = len(buf)
    i = 0

    while i < n:
        while i < n and buf[i] in (32, 9, 10, 13):
            i += 1
        if i >= n:
            return False, i

        if buf[i] != 60:  # '<'
            if _ENTITY_DECL_RE.search(buf[i:]):
                raise _xml_forbidden_error("Forbidden XML <!ENTITY declaration detected.")
            raise ValueError(
                f"Invalid XML prolog: expected '<' before root element, got byte 0x{buf[i]:02x}."
            )

        # Check construct starting at '<'
        if i + 1 >= n:
            if is_eof:
                raise ValueError("Truncated XML prolog: unexpected end of input after '<'.")
            return False, i

        if buf.startswith(b"<?", i):
            end = buf.find(b"?>", i + 2)
            if end == -1:
                partial_pi = buf[i:]
                if _XML_DECL_START_RE.match(partial_pi):
                    _validate_xml_decl_encoding(
                        partial_pi,
                        detected_enc=detected_enc,
                        raw_bytes=raw_bytes,
                        is_complete=False,
                    )
                if is_eof:
                    raise ValueError(
                        "Malformed or unterminated XML declaration or processing instruction."
                    )
                return False, i
            pi_block = buf[i : end + 2]
            if _XML_DECL_START_RE.match(pi_block):
                _validate_xml_decl_encoding(
                    pi_block,
                    detected_enc=detected_enc,
                    raw_bytes=raw_bytes,
                    is_complete=True,
                )
            i = end + 2
            continue

        if buf.startswith(b"<!--", i):
            end = buf.find(b"-->", i + 4)
            if end == -1:
                if is_eof:
                    raise ValueError("Malformed or unterminated XML comment in prolog.")
                return False, i
            i = end + 3
            continue

        if _ENTITY_DECL_RE.match(buf, i):
            raise _xml_forbidden_error("Forbidden XML <!ENTITY declaration detected.")

        if _DOCTYPE_START_RE.match(buf, i):
            end = _find_doctype_end(buf, i)
            if end is None:
                # Even on incomplete DOCTYPE buffer, fail immediately if ENTITY/SYSTEM/PUBLIC already visible
                partial = buf[i:]
                if _ENTITY_DECL_RE.search(partial):
                    raise _xml_forbidden_error("Forbidden XML <!ENTITY declaration in DOCTYPE.")
                if _EXTERNAL_DTD_KW_RE.search(_strip_outside_quotes(partial)):
                    raise _xml_forbidden_error("Forbidden external DTD reference (SYSTEM/PUBLIC) in DOCTYPE.")
                if is_eof:
                    raise ValueError("Malformed or unterminated XML DOCTYPE declaration.")
                return False, i
            _validate_doctype_block(buf[i:end])
            i = end
            continue

        if buf.startswith(b"<!", i):
            # Any other prolog declaration (e.g. ATTLIST/ELEMENT outside DOCTYPE)
            end = buf.find(b">", i + 2)
            decl_slice = buf[i:] if end == -1 else buf[i : end + 1]
            if _ENTITY_DECL_RE.search(decl_slice):
                raise _xml_forbidden_error("Forbidden XML <!ENTITY declaration detected.")
            if end == -1:
                if is_eof:
                    raise ValueError("Malformed or unterminated XML markup declaration in prolog.")
                return False, i
            raise _xml_forbidden_error("Forbidden or unexpected XML markup declaration in prolog.")

        # Root element start tag reached
        if _ROOT_START_RE.match(buf[i + 1 : i + 2]):
            return True, i

        raise ValueError(
            f"Invalid XML root element start tag byte 0x{buf[i + 1]:02x} after '<'."
        )

    return False, i


def validate_xml_prolog(head_bytes: bytes) -> None:
    """Validate bounded XML prolog bytes; raises ValueError on XXE/DTD attacks."""
    inspect_xml_prolog(head_bytes, is_eof=False)


class _PrologGuardedStream:
    """
    Binary stream wrapper that strips UTF-8 BOM + leading whitespace before
    <?xml, validates the entire XML prolog up to the root element (capped at
    MAX_XML_PROLOG_BYTES), and then streams chunks directly to lxml.etree.iterparse.
    """

    def __init__(self, raw_stream: BinaryIO) -> None:
        self._raw = raw_stream
        self._prolog_buf = bytearray()
        self._prolog_done = False
        self._remainder = b""

    def read(self, size: int = -1) -> bytes:
        if not self._prolog_done:
            while not self._prolog_done:
                chunk = self._raw.read(65536)
                if not chunk:
                    inspect_xml_prolog(bytes(self._prolog_buf), is_eof=True)
                    self._remainder = self._normalize_initial_bytes(bytes(self._prolog_buf))
                    self._prolog_buf.clear()
                    self._prolog_done = True
                    break

                self._prolog_buf.extend(chunk)
                root_reached, _ = inspect_xml_prolog(bytes(self._prolog_buf), is_eof=False)
                if root_reached:
                    self._remainder = self._normalize_initial_bytes(bytes(self._prolog_buf))
                    self._prolog_buf.clear()
                    self._prolog_done = True
                    break

                if len(self._prolog_buf) > MAX_XML_PROLOG_BYTES:
                    raise _xml_forbidden_error(
                        "XML prolog exceeds maximum safe size before root element."
                    )

        if self._remainder:
            if size is None or size < 0 or size >= len(self._remainder):
                out = self._remainder
                self._remainder = b""
                return out
            out = self._remainder[:size]
            self._remainder = self._remainder[size:]
            return out

        return self._raw.read(size)

    @staticmethod
    def _normalize_initial_bytes(data: bytes) -> bytes:
        return _strip_leading_ws_preserving_encoding(data)


def _strip_leading_ws_preserving_encoding(data: bytes) -> bytes:
    """Strip BOM (for UTF-8) and leading XML whitespace while keeping UTF-16/UTF-32 encoding intact."""
    enc, bom_len = _detect_xml_encoding(data)
    if enc == "utf-8":
        return data[bom_len:].lstrip()
    if enc in ("utf-16", "utf-16-le", "utf-16-be"):
        ws_units = (
            (b" \x00", b"\t\x00", b"\n\x00", b"\r\x00")
            if (enc == "utf-16-le" or data.startswith(b"\xff\xfe"))
            else (b"\x00 ", b"\x00\t", b"\x00\n", b"\x00\r")
        )
        pos = bom_len
        while pos + 1 < len(data) and data[pos : pos + 2] in ws_units:
            pos += 2
        return data[:bom_len] + data[pos:]
    if enc == "utf-32":
        ws_units = (
            (b" \x00\x00\x00", b"\t\x00\x00\x00", b"\n\x00\x00\x00", b"\r\x00\x00\x00")
            if data.startswith(b"\xff\xfe\x00\x00")
            else (b"\x00\x00\x00 ", b"\x00\x00\x00\t", b"\x00\x00\x00\n", b"\x00\x00\x00\r")
        )
        pos = bom_len
        while pos + 3 < len(data) and data[pos : pos + 4] in ws_units:
            pos += 4
        return data[:bom_len] + data[pos:]
    return data.lstrip()


def assert_no_entity_nodes(elem: etree._Element) -> None:
    """Fail closed if any lxml Entity reference node appears in an element subtree."""
    if isinstance(elem, etree._Entity) or elem.tag is etree.Entity:
        raise _xml_forbidden_error("Forbidden XML entity reference encountered.")
    if next(elem.iter(etree.Entity), None) is not None:
        raise _xml_forbidden_error("Forbidden XML entity reference encountered.")


def prune_element(elem: etree._Element) -> None:
    """Clear element contents and delete preceding siblings for O(1) streaming memory."""
    elem.clear()
    parent = elem.getparent()
    if parent is not None:
        while elem.getprevious() is not None:
            del parent[0]


def safe_iterparse(
    raw_stream: BinaryIO,
    *,
    events: Tuple[str, ...] = ("end",),
    tag: Optional[Union[str, Sequence[str]]] = None,
) -> Iterator[Tuple[str, etree._Element]]:
    """
    Stream XML events using hardened lxml.etree.iterparse with prolog validation
    and entity-node fail-closed enforcement across the entire document.
    """
    guarded = _PrologGuardedStream(raw_stream)
    events_tuple = tuple(events)
    events_set = set(events_tuple)
    tag_filter_set: Optional[set[Any]] = None
    iter_events = events_tuple
    iter_tag = tag
    if tag is not None and tag != "*":
        tag_filter_set = {tag} if isinstance(tag, str) else set(tag)
        # Iterate all elements internally so entity references outside tag= never evade rejection.
        iter_tag = None
        if "end" not in events_set:
            iter_events = tuple(dict.fromkeys((*events_tuple, "end")))

    ctx = etree.iterparse(
        guarded,
        events=iter_events,
        tag=iter_tag,
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        dtd_validation=False,
        huge_tree=False,
    )
    for event, elem in ctx:
        if isinstance(elem, etree._Entity) or elem.tag is etree.Entity:
            raise _xml_forbidden_error("Forbidden XML entity reference encountered.")
        if event == "end":
            if tag_filter_set is None or elem.tag in tag_filter_set:
                assert_no_entity_nodes(elem)
            else:
                for child in elem:
                    if isinstance(child, etree._Entity) or child.tag is etree.Entity:
                        raise _xml_forbidden_error("Forbidden XML entity reference encountered.")
        if event in events_set and (tag_filter_set is None or elem.tag in tag_filter_set):
            yield event, elem


def _trim_incomplete_utf8_tail(data: bytes) -> bytes:
    if not data:
        return data
    n = len(data)
    i = n - 1
    while i >= max(0, n - 4) and (data[i] & 0xC0) == 0x80:
        i -= 1
    if i >= max(0, n - 4) and data[i] >= 0xC0:
        b = data[i]
        expected_len = 2 if (b & 0xE0) == 0xC0 else 3 if (b & 0xF0) == 0xE0 else 4 if (b & 0xF8) == 0xF0 else 1
        if n - i < expected_len:
            return data[:i]
    return data


def sniff_xml_head_events(head_bytes: bytes) -> Tuple[str | None, list[Tuple[str, str, dict[str, str], str | None]]]:
    """
    Parse at most HEAD_SNIFF_BYTES using a hardened non-blocking XMLPullParser.

    Returns (root_tag, [(event, tag, attrib_dict, text), ...]).
    Raises ValueError or etree.XMLSyntaxError on XXE/invalid XML.
    """
    sample = head_bytes[:HEAD_SNIFF_BYTES]
    is_truncated_head = len(head_bytes) >= HEAD_SNIFF_BYTES
    inspect_xml_prolog(sample, is_eof=not is_truncated_head)

    enc, bom_len = _detect_xml_encoding(sample)
    sample = _strip_leading_ws_preserving_encoding(sample)

    if is_truncated_head and enc in (None, "utf-8"):
        sample = _trim_incomplete_utf8_tail(sample)
    elif is_truncated_head and enc in ("utf-16", "utf-16-le", "utf-16-be"):
        sample = _trim_incomplete_utf16_tail(sample, enc, bom_len)
    elif is_truncated_head and enc == "utf-32":
        sample = sample[: len(sample) - (len(sample) % 4)]

    norm_head = _strip_bom_and_ws_for_prolog(sample, is_eof=not is_truncated_head)
    if norm_head and not norm_head.startswith(b"<"):
        raise ValueError("Input does not start with XML markup.")
    if enc is None and not sample.startswith(b"<"):
        raise ValueError("Input does not start with XML markup.")

    pull = etree.XMLPullParser(
        events=("start", "end"),
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        dtd_validation=False,
        huge_tree=False,
    )
    pull.feed(sample)

    root_tag: str | None = None
    collected: list[Tuple[str, str, dict[str, str], str | None]] = []
    for event, elem in pull.read_events():
        if isinstance(elem, etree._Entity) or elem.tag is etree.Entity:
            raise _xml_forbidden_error("Forbidden XML entity reference encountered.")
        if event == "end":
            assert_no_entity_nodes(elem)
        tag = elem.tag if isinstance(elem.tag, str) else ""
        if event == "start" and root_tag is None and tag:
            root_tag = tag
        collected.append((event, tag, dict(elem.attrib), elem.text if event == "end" else None))

    return root_tag, collected
