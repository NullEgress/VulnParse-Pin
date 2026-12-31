# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Bounded streaming multipart parser and offline Drop & Diff ingestion engine for `vpp gui`."""

from __future__ import annotations

from dataclasses import dataclass, replace as dc_replace
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import time
from types import SimpleNamespace
from typing import Any, BinaryIO, Callable, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

from vulnparse_pin import __version__
from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
from vulnparse_pin.cli.subcommands.shared import (
    _apply_ml_mode_override,
    _apply_ml_mode_to_ctx,
    _build_v2_ctx,
    _call_v2_duckdb_pipeline,
    _flush_ledger_to_db,
    _stream_file_sha256,
    _stream_files_to_db,
)
from vulnparse_pin.cli.subcommands.intel_sqlite_verify import _verify_sqlite_caches_fail_closed
from vulnparse_pin.cli.subcommands.source_loader import (
    _collect_run_cves_and_purls,
    _load_duckdb_sources,
)
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.classes.dataclass import RunContext
from vulnparse_pin.core.diff_engine import DiffEngine, NoBaselineRunError
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler, _UMASK_LOCK
from vulnparse_pin.mcp.handlers.common import _SilentFeedLogger
from vulnparse_pin.storage.db import (
    VppDatabase,
    _check_no_symlinks_or_loops,
    _dir_fd_supported,
    ensure_safe_dir_non_pfh,
    open_dir_pinned_nofollow,
)
from vulnparse_pin.storage.repositories import delete_run, ensure_run, list_runs
from vulnparse_pin.storage.workflow_repository import (
    build_merged_vex_registry_with_gui,
    load_gui_decisions_as_registry,
)
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text
from vulnparse_pin.utils.validations import FileInputValidator

MAX_DROP_FILE_BYTES: int = 50 * 1024 * 1024            # 50 MiB per file
MAX_DROP_TOTAL_BYTES: int = 100 * 1024 * 1024          # 100 MiB total payload
MAX_DROP_MULTIPART_OVERHEAD_BYTES: int = 256 * 1024    # 256 KiB multipart framing & field budget
MAX_DROP_FILES: int = 10
MAX_DROP_META_PARTS: int = 16
MAX_PART_HEADER_BYTES: int = 8 * 1024                  # 8 KiB per part header block
MAX_PART_HEADERS: int = 16
MAX_EPILOGUE_BYTES: int = 1024
STREAM_CHUNK_BYTES: int = 64 * 1024                    # 64 KiB max streaming RAM window
DEFAULT_UPLOAD_DEADLINE_SECONDS: float = 60.0

ALLOWED_DROP_EXTENSIONS = frozenset({".nessus", ".sarif", ".xml", ".jsonl", ".json", ".csv"})
ALLOWED_DROP_FORM_FIELDS = frozenset({"files", "file", "profile"})
ALLOWED_CD_PARAMS = frozenset({"name", "filename"})

_BOUNDARY_RE = re.compile(r"\A[A-Za-z0-9'()+_,\-./:=?]{1,70}\Z")
_SAFE_DROP_BASENAME_RE = re.compile(
    r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(?:nessus|sarif|xml|jsonl|json|csv)\Z",
    re.IGNORECASE,
)


class DropUploadError(ValueError):
    """Fail-closed upload parsing/validation error carrying an explicit HTTP status code."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = int(status_code)


@dataclass(frozen=True)
class StagedUploadFile:
    """Validated file staged safely on disk under an isolated 0o700 directory."""

    original_name: str
    safe_name: str
    staged_path: Path
    size_bytes: int


def _write_all_fd(fd: int, data: bytes) -> None:
    """Write 100% of ``data`` to file descriptor ``fd`` handling short writes fail-closed."""
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("Short write (0 bytes) while staging uploaded scan file.")
        written += n


def parse_multipart_boundary(content_type: str) -> bytes:
    """Strictly parse and validate an RFC 2046 ``multipart/form-data; boundary=...`` header."""
    raw = str(content_type or "").strip()
    if not raw or "\r" in raw or "\n" in raw or "\x00" in raw:
        raise DropUploadError("Missing or malformed Content-Type header.", status_code=415)
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    if not parts or parts[0].lower() != "multipart/form-data":
        raise DropUploadError(
            "Content-Type must be 'multipart/form-data; boundary=...'.",
            status_code=415,
        )
    boundaries: List[str] = []
    for param in parts[1:]:
        if "=" not in param:
            continue
        k, v = param.split("=", 1)
        if k.strip().lower() == "boundary":
            val = v.strip()
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1]
            boundaries.append(val)
    if len(boundaries) != 1:
        raise DropUploadError(
            "Content-Type must specify exactly one multipart boundary parameter.",
            status_code=400,
        )
    b_str = boundaries[0]
    if not _BOUNDARY_RE.match(b_str):
        raise DropUploadError("Invalid multipart boundary token.", status_code=400)
    return b_str.encode("ascii")


def _parse_content_disposition(value: str) -> Tuple[str, Optional[str]]:
    """
    Parse a single ``Content-Disposition: form-data`` header strictly against a closed
    parameter allowlist ``{"name", "filename"}`` (rejecting ``filename*``, RFC 2231
    continuations like ``filename*0``, and unknown or duplicate parameters).
    """
    raw = str(value or "").strip()
    if not raw or "\r" in raw or "\n" in raw or "\x00" in raw:
        raise DropUploadError("Malformed Content-Disposition header.", status_code=400)
    segments = [s.strip() for s in raw.split(";") if s.strip()]
    if not segments or segments[0].lower() != "form-data":
        raise DropUploadError("Multipart Content-Disposition must be 'form-data'.", status_code=400)
    name: Optional[str] = None
    filename: Optional[str] = None
    seen_keys: set[str] = set()
    for seg in segments[1:]:
        if "=" not in seg:
            raise DropUploadError("Malformed Content-Disposition parameter.", status_code=400)
        k, v = seg.split("=", 1)
        k_low = k.strip().lower()
        if k_low in seen_keys:
            raise DropUploadError(f"Duplicate Content-Disposition parameter '{k_low}'.", status_code=400)
        if k_low == "filename*" or k_low.startswith("filename*"):
            raise DropUploadError(
                "RFC 5987/2231 'filename*' parameter is disallowed; send plain ASCII filename.",
                status_code=400,
            )
        if k_low not in ALLOWED_CD_PARAMS:
            raise DropUploadError(
                f"Unsupported Content-Disposition parameter '{k_low}'.",
                status_code=400,
            )
        seen_keys.add(k_low)
        val = v.strip()
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]
        if k_low == "name":
            name = val
        elif k_low == "filename":
            filename = val
    if not name:
        raise DropUploadError("Multipart Content-Disposition missing required 'name'.", status_code=400)
    if name not in ALLOWED_DROP_FORM_FIELDS:
        raise DropUploadError(
            f"Unsupported multipart form field '{name}'. Allowed: {', '.join(sorted(ALLOWED_DROP_FORM_FIELDS))}.",
            status_code=400,
        )
    return name, filename


def validate_drop_filename(raw_filename: str) -> str:
    """Strictly validate an uploaded scan filename against closed basename & extension allowlists."""
    if not isinstance(raw_filename, str) or not raw_filename:
        raise DropUploadError("Uploaded file is missing a filename.", status_code=400)
    if "/" in raw_filename or "\\" in raw_filename or "\x00" in raw_filename or ".." in raw_filename:
        raise DropUploadError(
            "Uploaded filename contains forbidden path separators or traversal sequences.",
            status_code=400,
        )
    cleaned = sanitize_terminal_text(raw_filename, max_chars=256, multiline=False)
    if cleaned != raw_filename or cleaned.strip() != raw_filename:
        raise DropUploadError(
            "Uploaded filename contains forbidden control, BiDi, or leading/trailing whitespace characters.",
            status_code=400,
        )
    if not _SAFE_DROP_BASENAME_RE.match(raw_filename):
        ext = Path(raw_filename).suffix.lower()
        if ext and ext not in ALLOWED_DROP_EXTENSIONS:
            raise DropUploadError(
                f"Unsupported scan file extension '{ext}'. Allowed: {', '.join(sorted(ALLOWED_DROP_EXTENSIONS))}.",
                status_code=415,
            )
        raise DropUploadError(
            f"Invalid scan filename '{raw_filename}'. Must be plain ASCII ending in one of: "
            f"{', '.join(sorted(ALLOWED_DROP_EXTENSIONS))}.",
            status_code=400,
        )
    return raw_filename


def create_private_staging_dir(base_parent: Path) -> Path:
    """
    Create a private ``0o700`` staging directory inside ``base_parent`` using canonical
    symlink-rejecting ``storage.db`` primitives and ``dir_fd``-pinned ``os.mkdir``.
    """
    parent = Path(base_parent).expanduser()
    _check_no_symlinks_or_loops(parent, label="Drop & Diff staging parent")
    if not os.path.lexists(str(parent)):
        ensure_safe_dir_non_pfh(parent, dir_mode=0o700, label="Drop & Diff staging parent")
    else:
        st_parent = os.lstat(str(parent))
        if stat.S_ISLNK(st_parent.st_mode) or not stat.S_ISDIR(st_parent.st_mode):
            raise FilePathError(
                f"Drop & Diff staging parent is a symlink or non-directory: {parent}"
            )

    parent_fd = open_dir_pinned_nofollow(parent, label="Drop & Diff staging parent")
    try:
        use_dir_fd = _dir_fd_supported(os.mkdir)
        for _ in range(16):
            sub_name = f".vpp-drop-{uuid4().hex[:12]}"
            cand = parent / sub_name
            try:
                with _UMASK_LOCK:
                    old_umask = os.umask(0o077)
                    try:
                        if use_dir_fd:
                            os.mkdir(sub_name, 0o700, dir_fd=parent_fd)
                        else:
                            os.mkdir(str(cand), 0o700)
                    finally:
                        os.umask(old_umask)
                # Pin newly created directory with O_NOFOLLOW to verify regular 0o700 directory
                stage_fd = open_dir_pinned_nofollow(cand, label="Drop & Diff staging dir")
                try:
                    st_sub = os.fstat(stage_fd)
                    if not stat.S_ISDIR(st_sub.st_mode):
                        raise DropUploadError("Staging directory verification failed.", status_code=500)
                    if hasattr(os, "fchmod"):
                        try:
                            os.fchmod(stage_fd, 0o700)
                        except OSError:
                            pass
                finally:
                    os.close(stage_fd)
                return cand
            except FileExistsError:
                continue
    finally:
        os.close(parent_fd)
    raise DropUploadError("Could not allocate isolated Drop & Diff staging directory.", status_code=500)


def _open_staged_file_exclusive(staging_dir: Path, safe_name: str) -> Tuple[Path, int]:
    """
    Open a new regular file inside ``staging_dir`` via ``dir_fd``-pinned
    ``O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`` with ``0o600`` permissions (zero TOCTOU).
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    stage_fd = open_dir_pinned_nofollow(staging_dir, label="Drop & Diff staging dir")
    try:
        use_dir_fd = _dir_fd_supported(os.open)
        stem = Path(safe_name).stem
        ext = Path(safe_name).suffix.lower()
        for attempt in range(16):
            cand_name = safe_name if attempt == 0 else f"{stem}_{uuid4().hex[:6]}{ext}"
            target = staging_dir / cand_name
            try:
                with _UMASK_LOCK:
                    old_umask = os.umask(0o177)
                    try:
                        if use_dir_fd:
                            fd = os.open(cand_name, flags, 0o600, dir_fd=stage_fd)
                        else:
                            fd = os.open(str(target), flags, 0o600)
                    finally:
                        os.umask(old_umask)
                if hasattr(os, "fchmod"):
                    try:
                        os.fchmod(fd, 0o600)
                    except OSError:
                        pass
                return target, fd
            except FileExistsError:
                continue
    finally:
        os.close(stage_fd)
    raise DropUploadError(f"Could not allocate unique staged filename for '{safe_name}'.", status_code=400)


def parse_multipart_stream_to_staging_dir(
    rfile: BinaryIO,
    *,
    content_type: str,
    content_length: int,
    staging_dir: Path,
    max_file_bytes: int = MAX_DROP_FILE_BYTES,
    max_total_bytes: int = MAX_DROP_TOTAL_BYTES,
    max_files: int = MAX_DROP_FILES,
    deadline_seconds: float = DEFAULT_UPLOAD_DEADLINE_SECONDS,
    sock: Optional[Any] = None,
) -> Tuple[List[StagedUploadFile], Dict[str, str]]:
    """
    Stream a ``multipart/form-data`` request body directly to ``staging_dir`` under strict
    bounded RAM (<= 64 KiB buffer), per-file/total/count/overhead caps, mandatory terminal
    ``--boundary--``, exact ``Content-Length`` exhaustion, and Slowloris-proof monotonic deadline.
    """
    boundary = parse_multipart_boundary(content_type)
    if content_length <= 0:
        raise DropUploadError("Empty multipart upload body.", status_code=400)
    max_wire_bytes = max_total_bytes + MAX_DROP_MULTIPART_OVERHEAD_BYTES
    if content_length > max_wire_bytes:
        raise DropUploadError(
            f"Upload body ({content_length} bytes) exceeds maximum allowed limit ({max_total_bytes} bytes).",
            status_code=413,
        )

    deadline = time.monotonic() + float(deadline_seconds)
    remaining = int(content_length)
    buf = bytearray()
    eof = False

    orig_sock_timeout: Any = None
    has_sock_timeout = sock is not None and hasattr(sock, "gettimeout") and hasattr(sock, "settimeout")
    if has_sock_timeout:
        try:
            orig_sock_timeout = sock.gettimeout()
        except OSError:
            has_sock_timeout = False

    read_fn = getattr(rfile, "read1", None)
    if not callable(read_fn):
        read_fn = rfile.read

    def _read_some(max_bytes: int) -> bytes:
        rem_time = deadline - time.monotonic()
        if rem_time <= 0.0:
            raise DropUploadError(
                "Multipart upload exceeded maximum stream deadline.",
                status_code=408,
            )
        if has_sock_timeout:
            clamp = max(0.05, rem_time)
            if isinstance(orig_sock_timeout, (int, float)) and orig_sock_timeout > 0:
                clamp = min(float(orig_sock_timeout), clamp)
            try:
                sock.settimeout(clamp)
            except OSError:
                pass
        try:
            chunk = read_fn(max_bytes)
        except (socket.timeout, TimeoutError) as exc:
            raise DropUploadError(
                "Multipart upload timed out while reading request stream.",
                status_code=408,
            ) from exc
        except OSError as exc:
            raise DropUploadError(
                "Network error while reading multipart upload stream.",
                status_code=400,
            ) from exc
        if time.monotonic() > deadline:
            raise DropUploadError(
                "Multipart upload exceeded maximum stream deadline.",
                status_code=408,
            )
        return bytes(chunk) if chunk else b""

    def _fill(min_bytes: int = 1) -> None:
        nonlocal remaining, eof
        while len(buf) < min_bytes and remaining > 0:
            to_read = min(STREAM_CHUNK_BYTES, remaining)
            chunk = _read_some(to_read)
            if not chunk:
                eof = True
                break
            buf.extend(chunk)
            remaining -= len(chunk)
        if remaining == 0:
            eof = True

    staged_files: List[StagedUploadFile] = []
    created_paths: List[Path] = []
    form_fields: Dict[str, str] = {}
    total_file_bytes = 0
    overhead_bytes = 0
    meta_parts_count = 0
    total_parts_count = 0
    max_total_parts = max_files + MAX_DROP_META_PARTS
    saw_closing_boundary = False

    def _charge_overhead(n_bytes: int) -> None:
        nonlocal overhead_bytes
        overhead_bytes += max(0, int(n_bytes))
        if overhead_bytes > MAX_DROP_MULTIPART_OVERHEAD_BYTES:
            raise DropUploadError(
                "Multipart framing and metadata overhead exceeded maximum allowed budget.",
                status_code=400,
            )

    def _cleanup_created() -> None:
        for cp in created_paths:
            try:
                cp.unlink(missing_ok=True)
            except OSError:
                pass

    try:
        first_delim = b"--" + boundary
        mid_delim = b"\r\n--" + boundary

        _fill(len(first_delim) + 2)
        if not buf.startswith(first_delim):
            raise DropUploadError("Malformed multipart preamble: missing opening boundary.", status_code=400)
        del buf[: len(first_delim)]
        _charge_overhead(len(first_delim))

        _fill(2)
        if buf.startswith(b"--"):
            raise DropUploadError("Multipart upload contained zero file parts.", status_code=400)
        if not buf.startswith(b"\r\n"):
            raise DropUploadError("Malformed multipart opening boundary terminator.", status_code=400)
        del buf[:2]
        _charge_overhead(2)

        while True:
            total_parts_count += 1
            if total_parts_count > max_total_parts:
                raise DropUploadError(
                    f"Multipart upload exceeded maximum part count ({max_total_parts}).",
                    status_code=400,
                )

            # 1. Read bounded part header block up to \r\n\r\n
            header_end = -1
            while header_end < 0:
                header_end = buf.find(b"\r\n\r\n")
                if header_end >= 0:
                    break
                if len(buf) > MAX_PART_HEADER_BYTES:
                    raise DropUploadError("Multipart part headers exceeded 8 KiB cap.", status_code=400)
                if eof:
                    raise DropUploadError("Truncated multipart part headers.", status_code=400)
                _fill(len(buf) + 1)

            if header_end > MAX_PART_HEADER_BYTES:
                raise DropUploadError("Multipart part headers exceeded 8 KiB cap.", status_code=400)

            raw_hdr_block = bytes(buf[:header_end])
            del buf[: header_end + 4]
            _charge_overhead(len(raw_hdr_block) + 4)

            hdr_lines = raw_hdr_block.split(b"\r\n")
            if len(hdr_lines) > MAX_PART_HEADERS:
                raise DropUploadError(
                    f"Multipart part exceeded maximum header count ({MAX_PART_HEADERS}).",
                    status_code=400,
                )
            cd_values: List[str] = []
            for raw_line in hdr_lines:
                if not raw_line:
                    continue
                if b":" not in raw_line:
                    raise DropUploadError("Malformed multipart part header line.", status_code=400)
                k_b, v_b = raw_line.split(b":", 1)
                k_str = k_b.decode("latin-1").strip().lower()
                v_str = v_b.decode("latin-1").strip()
                if k_str == "content-disposition":
                    cd_values.append(v_str)
            if len(cd_values) != 1:
                raise DropUploadError(
                    "Each multipart part must contain exactly one Content-Disposition header.",
                    status_code=400,
                )
            part_name, raw_filename = _parse_content_disposition(cd_values[0])

            is_file_part = raw_filename is not None
            fd: Optional[int] = None
            staged_path: Optional[Path] = None
            safe_name = ""
            field_buf = bytearray()
            part_written = 0

            if is_file_part:
                if part_name not in ("files", "file"):
                    raise DropUploadError(
                        f"File uploads must use field name 'files' or 'file', not '{part_name}'.",
                        status_code=400,
                    )
                if len(staged_files) >= max_files:
                    raise DropUploadError(
                        f"Too many uploaded files (maximum {max_files} files per drop).",
                        status_code=413,
                    )
                safe_name = validate_drop_filename(raw_filename or "")
                staged_path, fd = _open_staged_file_exclusive(staging_dir, safe_name)
                created_paths.append(staged_path)
            else:
                if part_name != "profile":
                    raise DropUploadError(
                        f"Non-file form field '{part_name}' is not supported.",
                        status_code=400,
                    )
                meta_parts_count += 1
                if meta_parts_count > MAX_DROP_META_PARTS:
                    raise DropUploadError("Too many multipart metadata fields.", status_code=400)
                if part_name in form_fields:
                    raise DropUploadError(
                        f"Duplicate multipart metadata field '{part_name}'.",
                        status_code=400,
                    )

            # 2. Stream part body until \r\n--boundary
            keep_tail = len(mid_delim)
            try:
                while True:
                    idx = buf.find(mid_delim)
                    if idx >= 0:
                        chunk_out = bytes(buf[:idx])
                        del buf[: idx + len(mid_delim)]
                        _charge_overhead(len(mid_delim))
                        if chunk_out:
                            part_written += len(chunk_out)
                            if is_file_part:
                                total_file_bytes += len(chunk_out)
                                if part_written > max_file_bytes:
                                    raise DropUploadError(
                                        f"File '{safe_name}' exceeds maximum per-file limit ({max_file_bytes} bytes).",
                                        status_code=413,
                                    )
                                if total_file_bytes > max_total_bytes:
                                    raise DropUploadError(
                                        f"Total upload exceeds maximum limit ({max_total_bytes} bytes).",
                                        status_code=413,
                                    )
                                assert fd is not None
                                _write_all_fd(fd, chunk_out)
                            else:
                                _charge_overhead(len(chunk_out))
                                if part_written > 4096:
                                    raise DropUploadError("Form field exceeds 4 KiB limit.", status_code=400)
                                field_buf.extend(chunk_out)
                        break

                    # Flush safe prefix leaving enough tail bytes to match boundary spanning chunks
                    if len(buf) > keep_tail:
                        flush_n = len(buf) - keep_tail
                        chunk_out = bytes(buf[:flush_n])
                        del buf[:flush_n]
                        part_written += len(chunk_out)
                        if is_file_part:
                            total_file_bytes += len(chunk_out)
                            if part_written > max_file_bytes:
                                raise DropUploadError(
                                    f"File '{safe_name}' exceeds maximum per-file limit ({max_file_bytes} bytes).",
                                    status_code=413,
                                )
                            if total_file_bytes > max_total_bytes:
                                raise DropUploadError(
                                    f"Total upload exceeds maximum limit ({max_total_bytes} bytes).",
                                    status_code=413,
                                )
                            assert fd is not None
                            _write_all_fd(fd, chunk_out)
                        else:
                            _charge_overhead(len(chunk_out))
                            if part_written > 4096:
                                raise DropUploadError("Form field exceeds 4 KiB limit.", status_code=400)
                            field_buf.extend(chunk_out)

                    if eof:
                        raise DropUploadError(
                            "Truncated multipart upload: missing closing boundary.",
                            status_code=400,
                        )
                    _fill(len(buf) + 1)
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

            if is_file_part:
                if part_written <= 0:
                    raise DropUploadError(f"Uploaded file '{safe_name}' is empty.", status_code=400)
                assert staged_path is not None
                staged_files.append(
                    StagedUploadFile(
                        original_name=safe_name,
                        safe_name=staged_path.name,
                        staged_path=staged_path,
                        size_bytes=part_written,
                    )
                )
            else:
                form_fields[part_name] = field_buf.decode("utf-8", errors="replace").strip()

            # 3. Inspect boundary suffix: '--' ends upload, '\r\n' starts next part
            _fill(2)
            if buf.startswith(b"--"):
                del buf[:2]
                _charge_overhead(2)
                saw_closing_boundary = True
                # Drain any remaining Content-Length bytes strictly; reject truncated EOF or oversized/non-ws epilogue
                while remaining > 0:
                    extra = _read_some(min(STREAM_CHUNK_BYTES, remaining))
                    if not extra:
                        raise DropUploadError(
                            "Truncated multipart upload: stream ended before Content-Length was satisfied.",
                            status_code=400,
                        )
                    remaining -= len(extra)
                    buf.extend(extra)
                    if len(buf) > MAX_EPILOGUE_BYTES:
                        raise DropUploadError("Oversized multipart epilogue.", status_code=400)
                if len(buf) > MAX_EPILOGUE_BYTES:
                    raise DropUploadError("Oversized multipart epilogue.", status_code=400)
                if buf.strip(b"\r\n \t"):
                    raise DropUploadError(
                        "Unexpected trailing data after closing multipart boundary.",
                        status_code=400,
                    )
                break
            if buf.startswith(b"\r\n"):
                del buf[:2]
                _charge_overhead(2)
                continue
            raise DropUploadError("Malformed multipart boundary suffix.", status_code=400)

        if not saw_closing_boundary:
            raise DropUploadError("Multipart stream missing mandatory terminal '--boundary--'.", status_code=400)
        if remaining != 0:
            raise DropUploadError(
                "Incomplete multipart upload: unread Content-Length bytes remain.",
                status_code=400,
            )
        if not staged_files:
            raise DropUploadError("No scan files were uploaded in multipart form-data.", status_code=400)

        return staged_files, form_fields
    except BaseException:
        _cleanup_created()
        raise
    finally:
        if has_sock_timeout:
            try:
                sock.settimeout(orig_sock_timeout)
            except OSError:
                pass


def prevalidate_staged_files(
    staged_files: Sequence[StagedUploadFile],
    staging_dir: Path,
) -> None:
    """
    Validate all staged scan files outside ``_exec_lock`` via canonical ``FileInputValidator``
    with explicit ``max_size_mb=50``, ``allow_large=False``, and ``raise_error=True`` (never sys.exit).
    """
    silent_logger = _SilentFeedLogger()
    staging_pfh = PermFileHandler(
        silent_logger,
        allowed_roots=[staging_dir],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
    )
    stub_ctx = SimpleNamespace(
        pfh=staging_pfh,
        logger=silent_logger,
    )
    for sf in staged_files:
        if sf.size_bytes > MAX_DROP_FILE_BYTES:
            raise DropUploadError(
                f"Staged file '{sf.original_name}' exceeds 50 MiB limit.",
                status_code=413,
            )
        validator = FileInputValidator(
            stub_ctx,
            sf.staged_path,
            max_size_mb=50,
            allow_large=False,
        )
        try:
            validator.validate(raise_error=True)
        except Exception as exc:
            diag = getattr(validator, "last_diagnostic", None)
            msg = diag.format_plain() if diag is not None else str(exc)
            raise DropUploadError(
                f"Scan file '{sf.original_name}' failed security validation: {msg}",
                status_code=400,
            ) from exc


def _norm_sha256_prefixed(raw: Any) -> Optional[str]:
    val = str(raw or "").strip().lower()
    if not val:
        return None
    return val if val.startswith("sha256:") else f"sha256:{val}"


def execute_drop_and_diff_ingest(
    *,
    db_path: Path,
    staged_files: Sequence[StagedUploadFile],
    staging_dir: Path,
    profile: str = "",
    default_profile: Optional[str] = None,
    ml_mode: Optional[str] = None,
    asset_matcher: Any = None,
    assets_sha256: Optional[str] = None,
    base_decisions_registry: Any = None,
    decisions_sha256: Optional[str] = None,
    base_vex_registry: Any = None,
    app_paths: Optional[AppPaths] = None,
    db_path_hint: Optional[str] = None,
    db_opener: Optional[Callable[[], Any]] = None,
) -> Dict[str, Any]:
    """
    Ingest pre-validated staged scan files into DuckDB using strictly local-cache offline
    enrichment (zero external HTTP; tampered/symlinked caches fail closed), merge workspace
    ``gui_decisions`` and vendor VEX statements, run the full v2 pipeline, and persist a
    scan-over-scan diff against the prior run.

    Rolls back ``delete_run(db, new_run_id)`` on ANY ``BaseException`` (retrying via a fresh
    DB handle if in-context rollback or DB close fails, without ever downgrading
    ``KeyboardInterrupt``/``SystemExit`` to ``RuntimeError``).
    """
    raw_profile = str(profile or "").strip().lower()
    if raw_profile and raw_profile not in ("default", "bod-26-04"):
        raise DropUploadError(
            f"Unsupported profile '{raw_profile}'. Allowed: 'default', 'bod-26-04'.",
            status_code=400,
        )
    explicit_ws_profile = str(default_profile or "").strip().lower()
    if explicit_ws_profile not in ("default", "bod-26-04"):
        explicit_ws_profile = ""
    clean_profile = raw_profile or explicit_ws_profile or "default"

    active_paths = app_paths or AppPaths.resolve()
    # Pre-flight fail-closed SQLite cache signature verification BEFORE initialize_runtime()
    # so NVDFeedCache._init_sqlite_index() can never silently quarantine/reset tampered caches!
    _verify_sqlite_caches_fail_closed(active_paths, skip_dbs=set(), allow_stale_sig=False)

    # Strictly confine staging_pfh to staging_dir + explicit cache/config subdirectories
    # (NEVER adding base_dir or data_dir, which equal CWD in --portable mode!).
    allowed_roots: List[Path] = [staging_dir]
    for p_cand in (
        getattr(active_paths, "cache_dir", None),
        getattr(active_paths, "nvd_dir", None),
        getattr(active_paths, "nvd_feeds_dir", None),
        getattr(active_paths, "kev_dir", None),
        getattr(active_paths, "epss_dir", None),
        getattr(active_paths, "exploitdb_dir", None),
        getattr(active_paths, "config_dir", None),
    ):
        if p_cand is not None:
            allowed_roots.append(Path(p_cand).expanduser())

    # Strictly offline synthetic args: zero external NVD/KEV/EPSS/GHSA/webhook egress!
    # All path-override flags MUST be None (never False) so _prevalidate_duckdb_source_args
    # does not treat "False" as a file path and real local caches + tamper checks run.
    drop_args = SimpleNamespace(
        input_files=[sf.staged_path for sf in staged_files],
        profile=clean_profile,
        offline=True,
        kev_source="offline",
        epss_source="offline",
        exploit_source="offline",
        no_exploit=True,
        exploit_db=None,
        nvd_source=None,
        kev_feed=None,
        epss_feed=None,
        ghsa=None,
        ghsa_token_env=None,
        osv=None,
        vulncheck_kev=None,
        euvd=None,
        allow_large=False,
        allow_degraded_input=True,
        strict_ingestion=False,
        strict_schema=False,
        min_ingestion_confidence=0.0,
        show_ingestion_summary=False,
        ml_mode=ml_mode,
        nmap_ctx=None,
        webhook_endpoint=None,
        _read_only_bootstrap=True,
        _quiet_banner=True,
        workspace_root=None,
        enforce_root_read=True,
    )

    runtime = initialize_runtime(drop_args, quiet_banner=True, paths_override=active_paths)
    # Confine staging_pfh strictly to staging_dir + cache/config dirs (never touching gui_app.pfh)
    drop_silent_logger = _SilentFeedLogger()
    staging_pfh = PermFileHandler(
        drop_silent_logger,
        allowed_roots=allowed_roots,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
    )
    # Rebind confined staging_pfh onto runtime feed/NVD helpers so no unconfined reads occur
    if getattr(runtime, "feed_cache", None) is not None and hasattr(runtime.feed_cache, "pfh"):
        runtime.feed_cache.pfh = staging_pfh
    if getattr(runtime, "nvd_cache", None) is not None:
        nvd_ctx = getattr(runtime.nvd_cache, "ctx", None)
        if nvd_ctx is not None and hasattr(nvd_ctx, "pfh"):
            runtime.nvd_cache.ctx = dc_replace(nvd_ctx, pfh=staging_pfh)

    ctx = RunContext(
        paths=active_paths,
        pfh=staging_pfh,
        logger=drop_silent_logger,
        services=runtime.ctx.services,
    )

    new_run_id = f"drop_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid4().hex[:8]}"
    safe_input_names = [sf.original_name for sf in staged_files]
    cfg_sha: Optional[str] = None
    cfg_yaml_path = getattr(runtime, "cfg_yaml_path", None)
    if cfg_yaml_path is not None:
        try:
            cfg_p = Path(cfg_yaml_path)
            if os.path.lexists(str(cfg_p)):
                auth_cfg = staging_pfh.ensure_readable_file(cfg_p, label="Config YAML", log=False)
                cfg_sha = _stream_file_sha256(auth_cfg)
        except FileNotFoundError:
            cfg_sha = None

    def _open_rw() -> Any:
        if db_opener is not None:
            return db_opener()
        return VppDatabase(db_path, read_only=False)

    diff_report = None
    baseline_id: Optional[str] = None
    total_new_findings = 0
    total_act = 0
    run_created = False
    rolled_back = False

    try:
        with _open_rw() as db:
            prior_runs = list_runs(db)
            baseline_id = str(prior_runs[0]["run_id"]) if prior_runs else None
            if prior_runs and not raw_profile and not explicit_ws_profile:
                prior_prof = str(prior_runs[0].get("profile") or "default").strip().lower()
                if prior_prof in ("default", "bod-26-04"):
                    clean_profile = prior_prof
                    drop_args.profile = clean_profile

            eff_decisions = load_gui_decisions_as_registry(db, base_decisions_registry)
            # Carry forward baseline non-GUI vendor VEX statements when base_vex_registry is absent
            eff_vex = build_merged_vex_registry_with_gui(db, baseline_id, base_vex_registry)
            eff_vex_sha = _norm_sha256_prefixed(
                getattr(eff_vex, "aggregate_sha256", None) if eff_vex is not None else None
            )
            eff_assets_sha = _norm_sha256_prefixed(assets_sha256)
            eff_dec_sha = _norm_sha256_prefixed(decisions_sha256)

            try:
                ensure_run(
                    db,
                    new_run_id,
                    vpp_version=__version__,
                    profile=clean_profile,
                    config_sha256=cfg_sha,
                    assets_sha256=eff_assets_sha,
                    decisions_sha256=eff_dec_sha,
                    vex_sha256=eff_vex_sha,
                    input_files=safe_input_names,
                    baseline_run_id=baseline_id,
                    overwrite=False,
                )
                run_created = True

                _stream_files_to_db(
                    ctx,
                    runtime.detector,
                    db,
                    new_run_id,
                    [sf.staged_path for sf in staged_files],
                    asset_matcher=asset_matcher,
                    allow_large=False,
                    allow_degraded_input=True,
                    strict_ingestion=False,
                    min_ingestion_confidence=0.0,
                    show_ingestion_summary=False,
                )

                eff_bundle, eff_ml_mode = _apply_ml_mode_override(runtime.config_bundle, drop_args)
                ctx = _apply_ml_mode_to_ctx(ctx, eff_bundle)
                # Run canonical offline source loader with ZERO blanket exception swallowing:
                # missing default caches degrade cleanly per-feed inside _load_duckdb_sources,
                # while tampered/symlinked/policy-violating caches fail closed immediately!
                sources = _load_duckdb_sources(ctx, db, new_run_id, drop_args, runtime)
                target_cves, target_purls = _collect_run_cves_and_purls(db, new_run_id)
                populate_enrichment_snapshots(
                    db,
                    new_run_id,
                    ctx,
                    sources,
                    target_cves=target_cves,
                    target_purls=target_purls,
                )

                v2_ctx = _build_v2_ctx(
                    ctx,
                    db=db,
                    run_id=new_run_id,
                    asset_matcher=asset_matcher,
                    decisions_registry=eff_decisions,
                    vex_registry=eff_vex,
                )
                _call_v2_duckdb_pipeline(
                    v2_ctx,
                    bundle=eff_bundle,
                    profile=clean_profile,
                    nmap_path=None,
                    decisions_registry=eff_decisions,
                    vex_registry=eff_vex,
                    ml_mode=eff_ml_mode,
                )
                _flush_ledger_to_db(db, new_run_id, v2_ctx)

                if baseline_id:
                    try:
                        diff_report = DiffEngine(db, decisions_registry=eff_decisions).compare(
                            baseline_id,
                            new_run_id,
                            persist=True,
                            db_path_hint=db_path_hint or db_path.name,
                        )
                    except NoBaselineRunError:
                        diff_report = None

                row_cnts = db.execute(
                    """
                    SELECT
                        COUNT(*),
                        SUM(CASE WHEN UPPER(COALESCE(ssvc_action, '')) = 'ACT'
                                   OR UPPER(COALESCE(priority_tier, '')) IN ('P1', 'P1B') THEN 1 ELSE 0 END)
                    FROM triage_decisions
                    WHERE run_id = ?
                    """,
                    [new_run_id],
                ).fetchone()
                total_new_findings = int(row_cnts[0] or 0) if row_cnts else 0
                total_act = int(row_cnts[1] or 0) if row_cnts else 0
            except BaseException:
                if run_created:
                    try:
                        delete_run(db, new_run_id)
                        rolled_back = True
                    except Exception:
                        # Defer to outer fresh-handle rollback without downgrading BaseException
                        rolled_back = False
                raise
    except BaseException as outer_exc:
        if run_created and not rolled_back:
            try:
                with _open_rw() as rb_db:
                    delete_run(rb_db, new_run_id)
                    rolled_back = True
            except Exception as close_rb_exc:
                if isinstance(outer_exc, Exception):
                    raise RuntimeError(
                        f"Drop & Diff ingestion failed ({outer_exc}) and rollback failed: {close_rb_exc}"
                    ) from outer_exc
        raise

    diff_dict = diff_report.to_dict() if diff_report is not None and hasattr(diff_report, "to_dict") else {}
    summary = diff_dict.get("summary") if isinstance(diff_dict.get("summary"), dict) else {}
    new_high_list = diff_dict.get("newly_introduced_high_risk") or []
    esc_list = diff_dict.get("threat_intel_escalated") or []
    rem_list = diff_dict.get("verified_remediated") or diff_dict.get("remediated") or []
    inv_list = diff_dict.get("invalidated_assumptions") or []
    pre_kev_list = diff_dict.get("pre_kev_breakouts") or []

    new_act_cnt = sum(
        1
        for x in new_high_list
        if isinstance(x, dict)
        and (
            str(x.get("ssvc_action") or "").upper() == "ACT"
            or str(x.get("priority_tier") or "").upper() in ("P1", "P1B")
        )
    )

    what_changed = {
        "has_baseline": bool(baseline_id and diff_report is not None),
        "new_act": int(new_act_cnt),
        "new_high_risk": int(summary.get("newly_introduced_high_risk", len(new_high_list))),
        "fixed": int(summary.get("verified_remediated", summary.get("remediated", len(rem_list)))),
        "regressions": int(summary.get("threat_intel_escalated", len(esc_list))),
        "invalidated_waivers": int(summary.get("invalidated_assumptions", len(inv_list))),
        "pre_kev_breakouts": int(summary.get("new_pre_kev_count", summary.get("pre_kev_breakouts", len(pre_kev_list)))),
        "total_findings": total_new_findings,
        "total_act_or_p1": total_act,
    }

    return {
        "ok": True,
        "new_run_id": new_run_id,
        "base_run_id": baseline_id,
        "profile": clean_profile,
        "files_ingested": safe_input_names,
        "what_changed": what_changed,
    }


def cleanup_staging_dir(staging_dir: Optional[Path]) -> None:
    """Best-effort recursive cleanup of a private Drop & Diff staging directory."""
    if staging_dir is None:
        return
    try:
        shutil.rmtree(staging_dir, ignore_errors=True)
    except Exception:
        pass


__all__ = [
    "ALLOWED_DROP_EXTENSIONS",
    "DEFAULT_UPLOAD_DEADLINE_SECONDS",
    "DropUploadError",
    "MAX_DROP_FILES",
    "MAX_DROP_FILE_BYTES",
    "MAX_DROP_MULTIPART_OVERHEAD_BYTES",
    "MAX_DROP_TOTAL_BYTES",
    "StagedUploadFile",
    "cleanup_staging_dir",
    "create_private_staging_dir",
    "execute_drop_and_diff_ingest",
    "parse_multipart_boundary",
    "parse_multipart_stream_to_staging_dir",
    "prevalidate_staged_files",
    "validate_drop_filename",
]
