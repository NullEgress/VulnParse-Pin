# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import csv
import errno
import io
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any, BinaryIO, NoReturn, Optional
import zlib

import ijson
from ijson.common import IncompleteJSONError

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.diagnostics import (
    VppDiagnostic,
    diag_bomless_utf16,
    diag_xml_forbidden_construct,
)
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.parsers._xml_security import (
    MAX_XML_PROLOG_BYTES,
    XmlSecurityError,
    _detect_xml_encoding,
    _strip_bom_and_ws_for_prolog,
    inspect_xml_prolog,
)
from vulnparse_pin.parsers.ocsf_parser import (
    BoundedDecompressStream,
    DEFAULT_MAX_COMPRESSION_RATIO,
    DEFAULT_MAX_DECOMPRESSED_BYTES,
    DEFAULT_RATIO_WARMUP_BYTES,
    GZIP_MAGIC,
    LARGE_MAX_DECOMPRESSED_BYTES,
    decompress_gzip_head_bounded,
)


SUPPORTED_INPUT_EXTENSIONS = (
    ".xml",
    ".nessus",
    ".csv",
    ".json",
    ".sarif",
    ".jsonl",
    ".ndjson",
    ".gz",
)
_HEAD_CHECK_BYTES = 65_536
_LARGE_JSON_PREFIX_BYTES = 262_144
_SMALL_JSON_FULL_STREAM_BYTES = 2 * 1024 * 1024
_MAX_JSONL_LINE_BYTES = 8 * 1024 * 1024
_HEADER_SCAN_MAX_ROWS = 25
_CSV_DELIMITERS = (",", ";", "\t", "|")


def _reject_nan_constant(constant: str) -> Any:
    raise ValueError(f"Non-standard JSON constant is not allowed: {constant!r}")


def max_depth(obj, depth=0):
    """
    Checks depth of json structures. Legacy helper retained for compatibility.
    """
    if isinstance(obj, dict):
        return max([max_depth(v, depth + 1) for v in obj.values()] + [depth])
    elif isinstance(obj, list):
        return max([max_depth(i, depth + 1) for i in obj] + [depth])
    return depth


def is_valid_cve_api_response(data):
    """Check and see if the api response has valid cve data in it."""
    return isinstance(data, dict) and "cve" in data


def _strip_utf8_bom(data: bytes) -> bytes:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:]
    return data


def _trim_incomplete_utf8_tail(data: bytes) -> bytes:
    """Drop trailing truncated UTF-8 multi-byte sequence when slicing a prefix buffer."""
    if not data:
        return data
    # Find last byte that is ASCII (<0x80) or start of multi-byte; check up to 3 trailing bytes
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


class _BomStrippingStream:
    """Binary stream wrapper that strips a leading UTF-8 BOM and leading whitespace."""

    def __init__(self, raw: BinaryIO) -> None:
        self._raw = raw
        self._started = False
        self._buf = b""

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if not self._started:
            self._started = True
            head = bytearray()
            while len(head) < 64:
                chunk = self._raw.read(max(64, size if size and size > 0 else 65536))
                if not chunk:
                    break
                head.extend(chunk)
                if len(head) >= 3 and not head.startswith(b"\xef\xbb\xbf"):
                    if bytes(head).lstrip():
                        break
                elif len(head) > 3 and bytes(head[3:]).lstrip():
                    break
            data = bytes(head)
            if data.startswith(b"\xef\xbb\xbf"):
                data = data[3:]
            self._buf = data.lstrip()

        if self._buf:
            if size is None or size < 0 or size >= len(self._buf):
                out = self._buf
                self._buf = b""
                return out
            out = self._buf[:size]
            self._buf = self._buf[size:]
            return out

        return self._raw.read(size)


class _PrefixedLineStream:
    """Binary stream wrapper prepending a buffered bytes prefix with bounded read() and readline()."""

    def __init__(self, prefix: bytes, raw: BinaryIO) -> None:
        self._buf = bytearray(prefix)
        self._raw = raw

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if size is None or size < 0:
            out = bytes(self._buf) + self._raw.read()
            self._buf.clear()
            return out
        if len(self._buf) >= size:
            out = bytes(self._buf[:size])
            del self._buf[:size]
            return out
        head = bytes(self._buf)
        self._buf.clear()
        return head + self._raw.read(size - len(head))

    def readline(self, limit: int = -1) -> bytes:
        if limit == 0:
            return b""
        max_len = None if (limit is None or limit < 0) else int(limit)
        if self._buf:
            search_end = len(self._buf) if max_len is None else min(len(self._buf), max_len)
            nl_idx = self._buf.find(b"\n", 0, search_end)
            if nl_idx != -1:
                end = nl_idx + 1
                out = bytes(self._buf[:end])
                del self._buf[:end]
                return out
            if max_len is not None and len(self._buf) >= max_len:
                out = bytes(self._buf[:max_len])
                del self._buf[:max_len]
                return out
            prefix_part = bytes(self._buf)
            self._buf.clear()
            remaining = -1 if max_len is None else (max_len - len(prefix_part))
            if remaining == 0:
                return prefix_part
            return prefix_part + self._raw.readline(remaining)
        return self._raw.readline(limit if max_len is not None else -1)


def _make_csv_dialect(delim: str) -> Any:
    if delim == ",":
        return csv.excel

    class _DelimDialect(csv.excel):
        delimiter = delim

    return _DelimDialect


def _sniff_csv_candidate_dialects(text: str, raw_lines: list[str]) -> list[Any]:
    """Return ordered candidate CSV dialects, tolerating single-column preamble banners."""
    candidates: list[Any] = []
    seen_delims: set[str] = set()

    def _add(dialect: Any) -> None:
        delim = getattr(dialect, "delimiter", None)
        if delim in _CSV_DELIMITERS and delim not in seen_delims:
            seen_delims.add(delim)
            if getattr(dialect, "quotechar", '"') == '"':
                candidates.append(dialect)
            else:
                candidates.append(_make_csv_dialect(delim))

    snippet = text[:16_384]
    for sample in (snippet[:4096], snippet):
        try:
            _add(csv.Sniffer().sniff(sample, delimiters=",;\t|"))
        except csv.Error:
            pass

    for start in range(1, min(_HEADER_SCAN_MAX_ROWS, len(raw_lines))):
        tail = "\n".join(raw_lines[start : start + 12])
        try:
            _add(csv.Sniffer().sniff(tail, delimiters=",;\t|"))
            break
        except csv.Error:
            continue

    scan_lines = raw_lines[: _HEADER_SCAN_MAX_ROWS * 4]
    delim_counts = [
        (max((ln.count(d) for ln in scan_lines), default=0), d) for d in _CSV_DELIMITERS
    ]
    delim_counts.sort(key=lambda item: item[0], reverse=True)
    for cnt, d in delim_counts:
        if cnt > 0 and d not in seen_delims:
            _add(_make_csv_dialect(d))

    return candidates


def _looks_like_csv_header_row(non_empty_cols: list[str]) -> bool:
    """Reject prose-like lines (e.g. 'Date: Jan 1, 2026') when no data rows confirm a CSV table."""
    for col in non_empty_cols:
        if ": " in col:
            return False
        stripped = col.lstrip("+-")
        if stripped and stripped.replace(".", "", 1).isdigit():
            return False
    return True


def _validate_csv_head_bytes(head: bytes) -> None:
    """Validate CSV head bytes: reject NUL, empty, XML/JSON openers, and prose-only files.

    Scans up to _HEADER_SCAN_MAX_ROWS (25) non-empty rows to accept Qualys CSV exports
    preceded by up to 24 single-column metadata preamble rows.
    """
    if b"\x00" in head:
        raise ValueError("CSV input contains invalid binary NUL bytes.")
    text = _strip_utf8_bom(head).decode("utf-8", errors="replace")
    raw_lines = [ln for ln in text.splitlines() if ln.strip()]
    if not raw_lines:
        raise ValueError("CSV input is empty.")
    if raw_lines[0].lstrip().startswith(("<", "{", "[")):
        raise ValueError("CSV input starts with XML or JSON markup.")

    dialects = _sniff_csv_candidate_dialects(text, raw_lines)
    if not dialects:
        raise ValueError("CSV input missing valid multi-column header.")

    max_parse_rows = _HEADER_SCAN_MAX_ROWS + 3
    for dialect in dialects:
        rows: list[list[str]] = []
        try:
            for row in csv.reader(io.StringIO(text), dialect):
                if not row or all(not str(c).strip() for c in row):
                    continue
                rows.append(row)
                if len(rows) >= max_parse_rows:
                    break
        except csv.Error:
            pass

        scan_limit = min(len(rows), _HEADER_SCAN_MAX_ROWS)
        for idx in range(scan_limit):
            row = rows[idx]
            non_empty_cols = [str(c).strip() for c in row if str(c).strip()]
            if len(non_empty_cols) < 2:
                continue

            following = rows[idx + 1 : idx + 4]
            if following:
                if len(non_empty_cols) >= 3:
                    if len(following[0]) >= 2 and any(str(c).strip() for c in following[0]):
                        return
                else:
                    if all(len(r) >= 2 and any(str(c).strip() for c in r) for r in following):
                        return
            else:
                if not _looks_like_csv_header_row(non_empty_cols):
                    continue
                if len(non_empty_cols) >= 3:
                    return
                if idx == 0 and not any(":" in c for c in non_empty_cols):
                    return

    raise ValueError("CSV input missing valid multi-column header.")


def _parse_jsonl_line(raw_line: bytes, *, strip_bom: bool = False) -> Optional[dict]:
    if len(raw_line) > _MAX_JSONL_LINE_BYTES:
        raise ValueError("JSONL line exceeds maximum safe line length.")
    if strip_bom:
        raw_line = _strip_utf8_bom(raw_line)
    line = raw_line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line.decode("utf-8"), parse_constant=_reject_nan_constant)
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeds maximum safe limit.") from exc
    if not isinstance(obj, dict):
        raise ValueError("JSONL line must decode to a JSON object.")
    return obj


def _validate_jsonl_binary_stream(
    stream: Any,
    *,
    initial_lines: tuple[bytes, ...] = (),
    strip_first_bom: bool = True,
    max_lines: Optional[int] = None,
    empty_error: str = "JSONL file contains no JSON objects.",
) -> None:
    """Validate all non-empty JSONL lines (or up to max_lines) in a binary stream."""
    checked = 0
    bom_pending = strip_first_bom

    for raw_line in initial_lines:
        obj = _parse_jsonl_line(raw_line, strip_bom=bom_pending)
        bom_pending = False
        if obj is not None:
            checked += 1
            if max_lines is not None and checked >= max_lines:
                return

    while True:
        raw_line = stream.readline(_MAX_JSONL_LINE_BYTES + 1)
        if not raw_line:
            break
        obj = _parse_jsonl_line(raw_line, strip_bom=bom_pending)
        bom_pending = False
        if obj is None:
            continue
        checked += 1
        if max_lines is not None and checked >= max_lines:
            break

    if checked == 0:
        raise ValueError(empty_error)


def _validate_ijson_prefix(clean_prefix: bytes) -> bool:
    """Validate a bounded single JSON document prefix via ijson; return True if root is array."""
    is_root_array = False
    try:
        events = ijson.basic_parse(io.BytesIO(clean_prefix))
        first = next(events, None)
        if first is None:
            raise ValueError("Empty JSON document.")
        if first[0] == "start_array":
            is_root_array = True
            second = next(events, None)
            if second is None or second[0] != "start_map":
                raise ValueError("Top-level JSON structure is not an object.")
        elif first[0] != "start_map":
            raise ValueError("Top-level JSON structure is not an object.")
        count = 1
        for _ in events:
            count += 1
            if count >= 2000:
                break
    except IncompleteJSONError as exc:
        if "premature eof" not in str(exc).lower():
            raise ValueError(f"Invalid JSON format: {exc}") from exc
    return is_root_array


def _read_next_non_empty_line(stream: Any, *, strip_bom: bool = False) -> bytes:
    """Read lines up to _MAX_JSONL_LINE_BYTES + 1 until the next non-empty line or EOF."""
    bom_pending = strip_bom
    while True:
        raw_line = stream.readline(_MAX_JSONL_LINE_BYTES + 1)
        if not raw_line:
            return b""
        if bom_pending:
            raw_line = _strip_utf8_bom(raw_line)
            bom_pending = False
        if raw_line.strip():
            return raw_line


def _open_regular_nofollow_rb(file_path: os.PathLike[str] | str) -> BinaryIO:
    """Open a regular file read-only without following symlinks or blocking on FIFOs."""
    raw_str = os.fspath(file_path)
    if not isinstance(raw_str, str):
        raw_str = os.fsdecode(raw_str)
    if "\x00" in raw_str:
        raise ValueError("Input file path contains forbidden NUL byte.")

    raw_path = Path(raw_str).expanduser()
    if not raw_path.name or raw_path.name in (".", ".."):
        raise ValueError(f"Refusing non-regular file path: {file_path}")
    abs_path = Path(os.path.normpath(os.path.abspath(str(raw_path))))
    if not abs_path.name or abs_path.name in (".", ".."):
        raise ValueError(f"Refusing non-regular file path: {file_path}")

    if os.name == "posix":
        from vulnparse_pin.storage.db import _dir_fd_supported, open_dir_pinned_nofollow

        open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        parent_fd = open_dir_pinned_nofollow(
            raw_path.parent,
            label="File Validator parent",
            error_cls=ValueError,
        )
        try:
            st_parent = os.fstat(parent_fd)
            try:
                if _dir_fd_supported(os.open):
                    fd = os.open(abs_path.name, open_flags, dir_fd=parent_fd)
                else:
                    fd = os.open(str(abs_path), open_flags)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"Refusing symlink or non-regular file: {file_path}") from exc
                raise
        finally:
            os.close(parent_fd)

        try:
            chk_fd = open_dir_pinned_nofollow(
                raw_path.parent,
                label="File Validator parent",
                error_cls=ValueError,
            )
            try:
                st_cur = os.fstat(chk_fd)
            finally:
                os.close(chk_fd)
            if (st_cur.st_dev, st_cur.st_ino) != (st_parent.st_dev, st_parent.st_ino):
                raise ValueError(
                    f"Refusing input file: parent directory changed during open: {file_path}"
                )
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing symlink or non-regular file: {file_path}")
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

        try:
            return os.fdopen(fd, "rb")
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    st_pre = os.lstat(abs_path)
    if stat.S_ISLNK(st_pre.st_mode) or not stat.S_ISREG(st_pre.st_mode):
        raise ValueError(f"Refusing symlink or non-regular file: {file_path}")
    fh = open(abs_path, "rb")
    try:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing symlink or non-regular file: {file_path}")
    except BaseException:
        fh.close()
        raise
    return fh


class FileInputValidator:
    def __init__(
        self,
        ctx,
        file_path,
        max_size_mb: int = 500,
        max_nesting: Optional[int] = None,
        allow_large: bool = False,
    ):
        """Validate a supported scanner input file via bounded streaming checks."""
        self.ctx = ctx
        self.pfh = getattr(ctx, "pfh", None)
        self.file_path = file_path
        self.allow_large = bool(allow_large)
        self.max_size_bytes = int(max_size_mb) * 1024 * 1024
        self.max_large_size_bytes = 50 * 1024 * 1024 * 1024
        self.max_nesting = max_nesting
        self.report_json = None
        self.last_error: Optional[str] = None
        self.last_error_code: Optional[str] = None
        self.last_diagnostic: Optional[VppDiagnostic] = None

    def _file_display_name(self) -> str:
        try:
            name = Path(str(self.file_path)).name
        except Exception:
            name = ""
        return name or "scan.xml"

    def _diagnostic_for_xml_security_error(self, exc: XmlSecurityError) -> VppDiagnostic:
        fname = self._file_display_name()
        if exc.diagnostic_kind == "bomless_utf16":
            return diag_bomless_utf16(fname, detail=exc.reason or None)
        return diag_xml_forbidden_construct(
            exc.reason or "Forbidden XML DOCTYPE/ENTITY construct detected.",
            file_path=fname,
        )

    def _record_error(self, message: str, code: str) -> None:
        self.last_error = str(message)
        self.last_error_code = str(code)

    def _log_success(self, message: str) -> None:
        logger = getattr(self.ctx, "logger", None)
        if logger is not None and hasattr(logger, "print_success"):
            logger.print_success(message)

    def _fail(
        self,
        message: str,
        *,
        code: str,
        raise_error: bool,
        diagnostic: Optional[VppDiagnostic] = None,
    ) -> NoReturn:
        self._record_error(message, code)
        self.last_diagnostic = diagnostic
        logger = getattr(self.ctx, "logger", None)
        if raise_error:
            if logger is not None and hasattr(logger, "print_error"):
                logger.print_error(message)
            raise VppError(message, exit_code=1, diagnostic=self.last_diagnostic)
        if self.last_diagnostic is not None:
            plain_msg = self.last_diagnostic.format_plain()
            if logger is not None and hasattr(logger, "print_error"):
                logger.print_error(plain_msg)
            elif logger is not None and hasattr(logger, "error"):
                logger.error(plain_msg)
            else:
                print(plain_msg, file=sys.stderr)
        elif logger is not None and hasattr(logger, "print_error"):
            logger.print_error(message)
        sys.exit(1)

    @staticmethod
    def _classify_value_error_code(ext: str, message: str) -> str:
        summary_head = str(message or "").split(" (Why blocked:", 1)[0]
        low = summary_head.lower()
        if "extension" in low:
            return "unsupported_extension"
        if ext in (".xml", ".nessus"):
            if any(
                tok in low
                for tok in (
                    "encoding",
                    "utf-16",
                    "utf-32",
                    "ebcdic",
                    "ucs-4",
                    "gb18030",
                    "utf-7",
                )
            ):
                return "invalid_xml_encoding"
            return "invalid_xml_prolog"
        if ext == ".gz":
            return "invalid_gzip"
        if ext in (".json", ".sarif", ".jsonl", ".ndjson"):
            return "invalid_json"
        if ext == ".csv":
            return "invalid_csv"
        return "invalid_structure"

    def _open_rb(self) -> BinaryIO:
        if self.pfh is not None and hasattr(self.pfh, "open_for_read"):
            return self.pfh.open_for_read(
                self.file_path, mode="rb", label="File Validator", log=False
            )
        return _open_regular_nofollow_rb(self.file_path)

    def _read_head(self, limit: int = _HEAD_CHECK_BYTES) -> bytes:
        with self._open_rb() as f:
            return f.read(limit)

    def _record_allow_large_hint(self) -> None:
        if self.pfh is None:
            return
        try:
            allow_map = getattr(self.pfh, "_allow_large_paths", None)
            if allow_map is None:
                allow_map = {}
                setattr(self.pfh, "_allow_large_paths", allow_map)
            allow_map[str(Path(self.file_path).resolve())] = self.allow_large
        except Exception:
            pass

    def _validate_head_structure_from_bytes(self, head: bytes) -> None:
        fstr = str(self.file_path).lower()
        ext = Path(fstr).suffix
        if ext not in SUPPORTED_INPUT_EXTENSIONS:
            raise ValueError(
                f"File extension '{ext or '(none)'}' is not supported. "
                f"Supported extensions: {', '.join(SUPPORTED_INPUT_EXTENSIONS)}."
            )
        if not head:
            raise ValueError("Input file is empty.")

        clean = _strip_utf8_bom(head).lstrip()

        if ext in (".xml", ".nessus"):
            enc, _ = _detect_xml_encoding(head)
            if enc in ("utf-16-le", "utf-16-be"):
                diag = diag_bomless_utf16(self._file_display_name())
                self.last_diagnostic = diag
                raise XmlSecurityError(
                    diag.format_compact(),
                    diagnostic_kind="bomless_utf16",
                    reason=diag.summary,
                )
            if enc is not None:
                norm = _strip_bom_and_ws_for_prolog(
                    head, is_eof=(len(head) < _HEAD_CHECK_BYTES)
                )
                if not norm:
                    raise ValueError("XML input contains only whitespace.")
                if not norm.startswith(b"<"):
                    raise ValueError("XML input does not start with '<' markup.")
                return
            if not clean:
                raise ValueError("XML input contains only whitespace.")
            if not clean.startswith(b"<"):
                raise ValueError("XML input does not start with '<' markup.")
            return

        if not clean:
            raise ValueError("Input file contains only whitespace.")

        if ext == ".gz":
            if not head.startswith(GZIP_MAGIC):
                raise ValueError("Invalid gzip file: missing gzip magic header.")
            decompressed = decompress_gzip_head_bounded(head, limit=_HEAD_CHECK_BYTES)
            if not decompressed:
                raise ValueError("Invalid or empty gzip archive.")
            gz_clean = _strip_utf8_bom(decompressed).lstrip()
            if not gz_clean:
                raise ValueError("Gzip input contains only whitespace.")
            if fstr.endswith((".jsonl.gz", ".ndjson.gz")):
                for line in gz_clean.splitlines():
                    s = line.strip()
                    if s:
                        if not s.startswith(b"{"):
                            raise ValueError("Gzip JSONL line must start with a JSON object ('{').")
                        return
                raise ValueError("Gzip JSONL file contains no JSON objects.")
            if not gz_clean.startswith((b"{", b"[")):
                raise ValueError("Gzip JSON input must start with '{' or '['.")
            return

        if ext in (".json", ".sarif"):
            if not clean.startswith((b"{", b"[")):
                raise ValueError("JSON input must start with '{' or '['.")
            return

        if ext in (".jsonl", ".ndjson"):
            for line in clean.splitlines():
                s = line.strip()
                if s:
                    if not s.startswith(b"{"):
                        raise ValueError("JSONL line must start with a JSON object ('{').")
                    return
            raise ValueError("JSONL file contains no JSON objects.")

        if ext == ".csv":
            _validate_csv_head_bytes(head)
            return

        raise ValueError(f"Unsupported file extension '{ext}'.")

    def is_valid_extension_structure(self, *, _fh: Optional[BinaryIO] = None) -> bool:
        self.last_error = None
        self.last_error_code = None
        self.last_diagnostic = None
        fstr = str(self.file_path).lower()
        ext = Path(fstr).suffix
        if ext not in SUPPORTED_INPUT_EXTENSIONS:
            self._record_error(
                f"File extension '{ext or '(none)'}' is not supported. "
                f"Supported extensions: {', '.join(SUPPORTED_INPUT_EXTENSIONS)}.",
                "unsupported_extension",
            )
            return False
        try:
            if _fh is not None:
                head = _fh.read(_HEAD_CHECK_BYTES)
            else:
                head = self._read_head(_HEAD_CHECK_BYTES)
        except Exception as exc:
            self._record_error(f"Error reading file: {exc}", "read_error")
            return False

        try:
            self._validate_head_structure_from_bytes(head)
        except XmlSecurityError as exc:
            msg = str(exc)
            if self.last_diagnostic is None:
                self.last_diagnostic = self._diagnostic_for_xml_security_error(exc)
            self._record_error(msg, self._classify_value_error_code(ext, msg))
            return False
        except ValueError as exc:
            msg = str(exc)
            self.last_diagnostic = None
            self._record_error(msg, self._classify_value_error_code(ext, msg))
            return False
        except Exception as exc:
            self.last_diagnostic = None
            self._record_error(f"Invalid initial file structure: {exc}", "invalid_structure")
            return False
        return True

    def _validate_jsonl_stream(
        self, max_lines: Optional[int] = None, *, fh: Optional[BinaryIO] = None
    ) -> None:
        if fh is None:
            with self._open_rb() as owned_fh:
                _validate_jsonl_binary_stream(
                    owned_fh,
                    strip_first_bom=True,
                    max_lines=max_lines,
                    empty_error="JSONL file contains no JSON objects.",
                )
            return
        _validate_jsonl_binary_stream(
            fh,
            strip_first_bom=True,
            max_lines=max_lines,
            empty_error="JSONL file contains no JSON objects.",
        )

    def _validate_gzip_stream(self, *, fh: Optional[BinaryIO] = None) -> None:
        if fh is None:
            with self._open_rb() as owned_fh:
                self._validate_gzip_stream_handle(owned_fh)
            return
        self._validate_gzip_stream_handle(fh)

    def _validate_gzip_stream_handle(self, raw_fh: BinaryIO) -> None:
        max_decomp = LARGE_MAX_DECOMPRESSED_BYTES if self.allow_large else DEFAULT_MAX_DECOMPRESSED_BYTES
        fstr = str(self.file_path).lower()
        is_jsonl_gz = fstr.endswith((".jsonl.gz", ".ndjson.gz"))
        with BoundedDecompressStream(
            raw_fh,
            max_decompressed_bytes=max_decomp,
            max_ratio=DEFAULT_MAX_COMPRESSION_RATIO,
            ratio_warmup_bytes=DEFAULT_RATIO_WARMUP_BYTES,
        ) as gz_stream:
            if is_jsonl_gz:
                _validate_jsonl_binary_stream(
                    gz_stream,
                    strip_first_bom=True,
                    max_lines=None,
                    empty_error="Gzip JSONL file contains no JSON objects.",
                )
                return

            probe = bytearray()
            clean_probe = b""
            bom_pending = True
            while len(probe) < _LARGE_JSON_PREFIX_BYTES:
                chunk = gz_stream.read(4096)
                if not chunk:
                    break
                if bom_pending:
                    chunk = _strip_utf8_bom(chunk)
                    bom_pending = False
                probe.extend(chunk)
                clean_probe = bytes(probe).lstrip()
                if clean_probe:
                    break

            if not clean_probe:
                raise ValueError("Empty gzip JSON file.")

            if clean_probe.startswith(b"["):
                if len(clean_probe) < _LARGE_JSON_PREFIX_BYTES:
                    clean_probe += gz_stream.read(_LARGE_JSON_PREFIX_BYTES - len(clean_probe))
                _validate_ijson_prefix(_trim_incomplete_utf8_tail(clean_probe))
                return

            if not clean_probe.startswith(b"{"):
                raise ValueError("Top-level JSON structure is not an object.")

            prefixed = _PrefixedLineStream(clean_probe, gz_stream)
            first_raw = prefixed.readline(_MAX_JSONL_LINE_BYTES + 1)
            first_clean = first_raw.strip()

            first_is_complete_obj = False
            first_decode_err: Optional[json.JSONDecodeError] = None
            if len(first_raw) <= _MAX_JSONL_LINE_BYTES and first_clean.endswith(b"}"):
                try:
                    first_obj = json.loads(
                        first_clean.decode("utf-8"), parse_constant=_reject_nan_constant
                    )
                except json.JSONDecodeError as exc:
                    first_is_complete_obj = False
                    first_decode_err = exc
                except RecursionError as exc:
                    raise ValueError("JSON nesting depth exceeds maximum safe limit.") from exc
                else:
                    if not isinstance(first_obj, dict):
                        raise ValueError("Top-level JSON structure is not an object.")
                    first_is_complete_obj = True

            if first_is_complete_obj:
                second_raw = _read_next_non_empty_line(prefixed, strip_bom=False)
                if not second_raw:
                    return
                _validate_jsonl_binary_stream(
                    prefixed,
                    initial_lines=(second_raw,),
                    strip_first_bom=False,
                    max_lines=None,
                    empty_error="Gzip JSONL file contains no JSON objects.",
                )
                return

            if (
                first_decode_err is None
                and len(first_raw) <= _MAX_JSONL_LINE_BYTES
                and not first_raw.endswith(b"\n")
                and not first_clean.endswith(b"}")
            ):
                raise ValueError("Invalid JSON format: truncated single-line JSON document.")

            extra_prefix = b""
            if first_decode_err is not None:
                second_raw = _read_next_non_empty_line(prefixed, strip_bom=False)
                if not second_raw:
                    raise first_decode_err
                extra_prefix = second_raw

            prefix_bytes = first_raw + extra_prefix
            if len(prefix_bytes) < _LARGE_JSON_PREFIX_BYTES:
                prefix_bytes += prefixed.read(_LARGE_JSON_PREFIX_BYTES - len(prefix_bytes))
            else:
                prefix_bytes = prefix_bytes[:_LARGE_JSON_PREFIX_BYTES]
            clean_prefix = _trim_incomplete_utf8_tail(prefix_bytes.lstrip())
            if not clean_prefix:
                raise ValueError("Empty gzip JSON file.")
            _validate_ijson_prefix(clean_prefix)

    def _validate_json_stream(self, size_bytes: int, *, fh: Optional[BinaryIO] = None) -> None:
        if fh is None:
            with self._open_rb() as owned_fh:
                self._validate_json_stream_handle(owned_fh, size_bytes)
            return
        self._validate_json_stream_handle(fh, size_bytes)

    def _validate_json_stream_handle(self, fh: BinaryIO, size_bytes: int) -> None:
        first_raw = _read_next_non_empty_line(fh, strip_bom=True)
        if not first_raw:
            raise ValueError("Empty JSON file.")
        first_clean = first_raw.strip()
        if not first_clean.startswith((b"{", b"[")):
            raise ValueError("Top-level JSON structure is not an object.")

        # Support multi-object JSONL / NDJSON stored with a .json suffix even when line 1 > 64 KiB
        if (
            first_clean.startswith(b"{")
            and len(first_raw) <= _MAX_JSONL_LINE_BYTES
            and first_clean.endswith(b"}")
        ):
            first_decode_err: Optional[json.JSONDecodeError] = None
            try:
                first_obj = json.loads(
                    first_clean.decode("utf-8"), parse_constant=_reject_nan_constant
                )
            except json.JSONDecodeError as exc:
                first_obj = None
                first_decode_err = exc
            except RecursionError as exc:
                raise ValueError("JSON nesting depth exceeds maximum safe limit.") from exc
            else:
                if not isinstance(first_obj, dict):
                    raise ValueError("Top-level JSON structure is not an object.")

            if first_obj is not None:
                second_raw = _read_next_non_empty_line(fh, strip_bom=False)
                if not second_raw:
                    return
                _validate_jsonl_binary_stream(
                    fh,
                    initial_lines=(second_raw,),
                    strip_first_bom=False,
                    max_lines=None,
                    empty_error="JSONL file contains no JSON objects.",
                )
                return

            if first_decode_err is not None:
                second_raw = _read_next_non_empty_line(fh, strip_bom=False)
                if not second_raw:
                    raise first_decode_err

        fh.seek(0)
        if size_bytes <= _SMALL_JSON_FULL_STREAM_BYTES:
            events = ijson.basic_parse(_BomStrippingStream(fh))
            first = next(events, None)
            if first is None:
                raise ValueError("Empty JSON document.")
            if first[0] == "start_array":
                second = next(events, None)
                if second is None or second[0] != "start_map":
                    raise ValueError("Top-level JSON structure is not an object.")
            elif first[0] != "start_map":
                raise ValueError("Top-level JSON structure is not an object.")
            for _ in events:
                pass
            return

        # Bounded streaming prefix check for large JSON/SARIF/OCSF (> 2 MB) without loading into RAM
        prefix = fh.read(_LARGE_JSON_PREFIX_BYTES)
        clean_prefix = _trim_incomplete_utf8_tail(_strip_utf8_bom(prefix).lstrip())
        if not clean_prefix:
            raise ValueError("Empty JSON file.")

        is_root_array = _validate_ijson_prefix(clean_prefix)

        # Tail sanity check for truncated large JSON object or array on the same opened handle
        expected_tail = b"]" if is_root_array else b"}"
        try:
            if fh.seekable():
                fh.seek(max(0, size_bytes - 4096))
                tail = fh.read(4096).rstrip()
                if tail and not tail.endswith(expected_tail):
                    raise ValueError(
                        f"Large JSON file appears truncated (missing closing '{expected_tail.decode('ascii')}')."
                    )
        except ValueError:
            raise
        except Exception:
            pass

    def _validate_csv_stream(self, *, fh: Optional[BinaryIO] = None) -> None:
        if fh is None:
            with self._open_rb() as owned_fh:
                self._validate_csv_stream_handle(owned_fh)
            return
        self._validate_csv_stream_handle(fh)

    def _validate_csv_stream_handle(self, fh: BinaryIO) -> None:
        head_buf = bytearray()
        while len(head_buf) < _HEAD_CHECK_BYTES:
            chunk = fh.read(_HEAD_CHECK_BYTES - len(head_buf))
            if not chunk:
                break
            head_buf.extend(chunk)
        head = bytes(head_buf)
        _validate_csv_head_bytes(head)

        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            if b"\x00" in chunk:
                raise ValueError("CSV input contains invalid binary NUL bytes.")

    def _validate_xml_stream(self, *, fh: Optional[BinaryIO] = None) -> None:
        if fh is None:
            with self._open_rb() as owned_fh:
                self._validate_xml_stream_handle(owned_fh)
            return
        self._validate_xml_stream_handle(fh)

    def _validate_xml_stream_handle(self, fh: BinaryIO) -> None:
        buf = bytearray()
        enc_checked = False
        while True:
            chunk = fh.read(_HEAD_CHECK_BYTES)
            if not chunk:
                if not buf:
                    raise ValueError("XML input is empty.")
                root_reached, _ = inspect_xml_prolog(bytes(buf), is_eof=True)
                if not root_reached:
                    raise ValueError("XML input ended before root element.")
                return
            buf.extend(chunk)
            is_eof = False
            if len(chunk) < _HEAD_CHECK_BYTES:
                nxt = fh.read(1)
                if not nxt:
                    is_eof = True
                else:
                    buf.extend(nxt)
            if not enc_checked and len(buf) >= 2:
                enc, _ = _detect_xml_encoding(bytes(buf))
                if enc in ("utf-16-le", "utf-16-be"):
                    diag = diag_bomless_utf16(self._file_display_name())
                    self.last_diagnostic = diag
                    raise XmlSecurityError(
                        diag.format_compact(),
                        diagnostic_kind="bomless_utf16",
                        reason=diag.summary,
                    )
                if len(buf) >= 4 or enc is not None:
                    enc_checked = True
            root_reached, _ = inspect_xml_prolog(bytes(buf), is_eof=is_eof)
            if root_reached:
                return
            if is_eof:
                raise ValueError("XML input ended before root element.")
            if len(buf) > MAX_XML_PROLOG_BYTES:
                reason = "XML prolog exceeds maximum safe size before root element."
                diag = diag_xml_forbidden_construct(
                    reason,
                    file_path=self._file_display_name(),
                )
                self.last_diagnostic = diag
                raise XmlSecurityError(
                    diag.format_compact(),
                    diagnostic_kind="xml_forbidden_construct",
                    reason=diag.summary,
                )

    def _fstat_regular_size(self, fh: BinaryIO, *, raise_error: bool) -> int:
        fileno_fn = getattr(fh, "fileno", None)
        if callable(fileno_fn):
            try:
                fd = fileno_fn()
            except (AttributeError, OSError, io.UnsupportedOperation, ValueError):
                fd = None
            if isinstance(fd, int) and fd >= 0:
                try:
                    st = os.fstat(fd)
                except OSError as exc:
                    self._fail(
                        f"File is not accessible: {exc}",
                        code="file_unreadable",
                        raise_error=raise_error,
                    )
                if not stat.S_ISREG(st.st_mode):
                    self._fail(
                        f"Refusing symlink or non-regular file: {self.file_path}",
                        code="file_security_error",
                        raise_error=raise_error,
                    )
                return int(st.st_size)

        # In-memory stream fallback (e.g. io.BytesIO from custom test open_for_read mocks)
        if hasattr(fh, "seek") and hasattr(fh, "tell"):
            try:
                cur_pos = fh.tell()
                fh.seek(0, io.SEEK_END)
                size_bytes = int(fh.tell())
                fh.seek(cur_pos)
                return size_bytes
            except (OSError, io.UnsupportedOperation, ValueError):
                return 0
        return 0

    def validate(self, *, raise_error: bool = False):
        self.last_error = None
        self.last_error_code = None
        self.last_diagnostic = None

        try:
            fh = self._open_rb()
        except FileNotFoundError:
            self._fail(
                f"File does not exist: {self.file_path}",
                code="file_not_found",
                raise_error=raise_error,
            )
        except PermissionError as exc:
            self._fail(
                f"File is not readable: {self.file_path} ({exc})",
                code="file_unreadable",
                raise_error=raise_error,
            )
        except (FilePathError, FilePermissionError) as exc:
            self._fail(
                f"File failed security validation: {exc}",
                code="file_security_error",
                raise_error=raise_error,
            )
        except ValueError as exc:
            self._fail(
                str(exc),
                code="file_security_error",
                raise_error=raise_error,
            )
        except OSError as exc:
            self._fail(
                f"File is not accessible: {exc}",
                code="file_unreadable",
                raise_error=raise_error,
            )

        with fh:
            size_bytes = self._fstat_regular_size(fh, raise_error=raise_error)
            limit = self.max_large_size_bytes if self.allow_large else self.max_size_bytes

            if size_bytes > limit:
                self._fail(
                    f"File exceeds size limit. Size: {size_bytes/1024/1024:.2f} MB exceeds limit"
                    f"({limit/1024/1024:.0f} MB). Use --allow-large for enterprise-size reports.",
                    code="file_too_large",
                    raise_error=raise_error,
                )

            if not self.is_valid_extension_structure(_fh=fh):
                err_msg = self.last_error or "File extension or initial structure invalid."
                err_code = self.last_error_code or "invalid_structure"
                self._fail(
                    err_msg,
                    code=err_code,
                    raise_error=raise_error,
                    diagnostic=self.last_diagnostic,
                )

            if self.allow_large and size_bytes > self.max_size_bytes:
                logger = getattr(self.ctx, "logger", None)
                if logger is not None and hasattr(logger, "print_warning"):
                    logger.print_warning(
                        f"⚠️ Large file mode enabled. File size = {size_bytes/1024/1024:.2f} MB. "
                        f"Parsing may be slow or memory intensive."
                    )

            self._record_allow_large_hint()

            fh.seek(0)
            ext = Path(str(self.file_path).lower()).suffix
            try:
                if ext == ".gz":
                    self._validate_gzip_stream(fh=fh)
                    self._log_success(f"File validated: {self.file_path}")
                elif ext in (".jsonl", ".ndjson"):
                    self._validate_jsonl_stream(fh=fh)
                    self._log_success(f"File validated: {self.file_path}")
                elif ext in (".json", ".sarif"):
                    self._validate_json_stream(size_bytes, fh=fh)
                    self._log_success(f"File loaded: {self.file_path}")
                elif ext == ".csv":
                    self._validate_csv_stream(fh=fh)
                    self._log_success(f"File validated: {self.file_path}")
                else:
                    self._validate_xml_stream(fh=fh)
                    self._log_success(f"File validated: {self.file_path}")
            except XmlSecurityError as e:
                msg = str(e)
                diag = self.last_diagnostic or self._diagnostic_for_xml_security_error(e)
                self._fail(
                    f"Invalid input structure: {msg}",
                    code=self._classify_value_error_code(ext, msg),
                    raise_error=raise_error,
                    diagnostic=diag,
                )
            except (IncompleteJSONError, json.JSONDecodeError, zlib.error) as e:
                err_code = "invalid_gzip" if isinstance(e, zlib.error) else "invalid_json"
                self._fail(f"Invalid JSON format: {e}", code=err_code, raise_error=raise_error)
            except ValueError as e:
                msg = str(e)
                if "not an object" in msg:
                    self._fail(
                        "Top-level JSON structure is not an object.",
                        code="invalid_json",
                        raise_error=raise_error,
                    )
                self._fail(
                    f"Invalid input structure: {msg}",
                    code=self._classify_value_error_code(ext, msg),
                    raise_error=raise_error,
                )
            except Exception as e:
                self._fail(f"Error reading file: {e}", code="read_error", raise_error=raise_error)

        return self.file_path
