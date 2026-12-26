# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

import errno
import json
import logging
import os
from pathlib import Path
import re
import stat
from typing import Any, Optional, Union

from colorama import Fore, Style, init

from vulnparse_pin.io.pfhandler import _UMASK_LOCK
from vulnparse_pin.storage.db import (
    _check_no_symlinks_or_loops,
    _dir_fd_supported,
    mkdir_parents_pinned,
    open_dir_pinned_nofollow,
    open_for_write_non_pfh,
)

fcntl: Any
try:
    import fcntl as _fcntl

    fcntl = _fcntl
except ImportError:
    fcntl = None

init(autoreset=True)
SEVERITY_COLOR = {
    "Critical+": "light_red",
    "Critical": "light_red",
    "High": "red",
    "Medium": "yellow",
    "Low": "blue",
    "Informational": "cyan"
}
COLOR_MAP = {
    "red": Fore.RED,
    "yellow": Fore.YELLOW,
    "green": Fore.GREEN,
    "blue": Fore.BLUE,
    "cyan": Fore.CYAN,
    "magenta": Fore.MAGENTA,
    "white": Fore.WHITE,
    "light_red": Fore.LIGHTRED_EX,
    "light_green": Fore.LIGHTGREEN_EX,
    "light_yellow": Fore.LIGHTYELLOW_EX,
}
def _sanitize_log_text(
    value: Any,
    *,
    max_chars: Optional[int] = None,
    multiline: bool = True,
) -> str:
    if value is None:
        return ""
    from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

    return sanitize_terminal_text(value, max_chars=max_chars, multiline=multiline)


def colorize(text: str, color: str) -> str:
    clean = _sanitize_log_text(text, multiline=False)
    code = COLOR_MAP.get(color.lower())
    if not code:
        return clean
    return f"{code}[{clean}]{Style.RESET_ALL}"

ANSI_RE = re.compile(r"\x1B\[[0-?]*[ -/]*[@-~]")

# -------------------------------------
#       Custom Log Level: Success
# -------------------------------------

SUCCESS_LEVEL = 25
logging.addLevelName(SUCCESS_LEVEL, "SUCCESS")

def success(self, msg, *args, **kwargs) -> None:
    if self.isEnabledFor(SUCCESS_LEVEL):
        self._log(SUCCESS_LEVEL, msg, args, **kwargs)

logging.Logger.success = success

# -------------------------------------
#               Formatters
# -------------------------------------
class ConsoleFormatter(logging.Formatter):
    """
    Console formatter with colors and custom bracket style.
    [INFO] [*] "[Label]" message
    [SUCCESS] [+] ...
    [WARNING] [!]
    [ERROR] [-]
    """

    LEVEL_STYLE = {
        "INFO": (Fore.LIGHTCYAN_EX, "[INFO]", "[*]"),
        "SUCCESS": (Fore.LIGHTGREEN_EX, "[SUCCESS]", "[+]"),
        "WARNING": (Fore.YELLOW, "[WARNING]", "[!]"),
        "ERROR": (Fore.RED, "[ERROR]", "[-]"),
        "CRITICAL": (Fore.LIGHTRED_EX, "[CRITICAL]", "[!!!]"),
        "DEBUG": (Fore.LIGHTMAGENTA_EX, "[DEBUG]", "[~]"),
    }

    LABEL_COLOR = Fore.CYAN

    def format(self, record: logging.LogRecord) -> str:
        levelname = _sanitize_log_text(record.levelname, multiline=False).upper()
        color, level_tag, icon = self.LEVEL_STYLE.get(
            levelname, (Style.RESET_ALL, f"[{levelname}]", "[?]")
        )

        raw_label = getattr(record, "label", None) or getattr(record, "vp_label", None)
        clean_label = (
            _sanitize_log_text(raw_label, multiline=True).replace("\n", " ").replace("\t", " ").strip()
            if raw_label
            else ""
        )
        label_str = ""
        if clean_label:
            label_str = f"{self.LABEL_COLOR}[{clean_label}]{Style.RESET_ALL} "

        msg = _sanitize_log_text(record.getMessage(), multiline=True)
        return f"{color}{level_tag} {icon}{Style.RESET_ALL} {label_str}{msg}".strip()

class FileFormatter(logging.Formatter):
    """
    Plain file formatter (no ANSI):
        2025-12-11T12:00:00Z - INFO - [INFO] "[Label]" message
    """

    def format(self, record: logging.LogRecord) -> str:
        raw_label = getattr(record, "label", None) or getattr(record, "vp_label", None)
        clean_label = (
            _sanitize_log_text(raw_label, multiline=True).replace("\n", " ").replace("\t", " ").strip()
            if raw_label
            else ""
        )
        label_str = f"[{clean_label}] " if clean_label else ""

        msg = _sanitize_log_text(record.getMessage(), multiline=True)
        msg = ANSI_RE.sub("", msg)
        if record.exc_info and not record.exc_text:
            record.exc_text = self.formatException(record.exc_info)
        if record.exc_text:
            clean_exc = _sanitize_log_text(record.exc_text, multiline=True)
            msg = f"{msg}\n{clean_exc}" if msg else clean_exc

        created = self.formatTime(record, datefmt="%Y-%m-%d %H:%M:%S")
        clean_level = _sanitize_log_text(record.levelname, multiline=False)
        return f"{created} - {clean_level} - {label_str}{msg}".strip()

# -------------------------------------
#               Filter
# -------------------------------------
class VulnParseRecordFilter(logging.Filter):
    """
    - Ensure record has req'd fields.
    - Allow call sites to pass vp_label.
    - Maps vp_label to label if label isn't set.
    """
    def __init__(self, default_label: str = ""):
        super().__init__()
        self.default_label = default_label

    def filter(self, record: logging.LogRecord) -> bool:
        if not hasattr(record, "label"):
            record.label = self.default_label

        vp_label = getattr(record, "vp_label", None)
        if vp_label:
            clean_vp = _sanitize_log_text(vp_label, multiline=True).replace("\n", " ").replace("\t", " ").strip()
            record.vp_label = clean_vp
            # Override only if it's empty/default
            if not record.label:
                record.label = clean_vp
        elif getattr(record, "label", None):
            record.label = (
                _sanitize_log_text(record.label, multiline=True).replace("\n", " ").replace("\t", " ").strip()
            )

        return True


def _validate_and_normalize_log_path(raw_path: Union[str, Path], *, label: str) -> Path:
    """Validate raw log path segments against symlinks/traversals before normalizing."""
    if not isinstance(raw_path, (str, os.PathLike)):
        raise ValueError(f"{label} path must be a string or PathLike.")
    raw_str = os.fspath(raw_path)
    if not isinstance(raw_str, str) or "\x00" in raw_str or not raw_str.strip():
        raise ValueError(f"{label} path must be non-empty and must not contain NUL bytes.")
    exp_str = os.path.expanduser(raw_str)
    if "\x00" in exp_str or not exp_str.strip():
        raise ValueError(f"{label} path must be non-empty and must not contain NUL bytes.")
    expanded = Path(raw_str).expanduser()
    _check_no_symlinks_or_loops(expanded, label=label)
    raw_leaf = os.path.basename(exp_str)
    if raw_leaf in ("", ".", ".."):
        raise ValueError(f"Invalid {label.lower()} target name: {raw_path}")
    norm = Path(os.path.normpath(os.path.abspath(str(expanded))))
    if norm.name in ("", ".", "..") or norm == norm.parent:
        raise ValueError(f"Invalid {label.lower()} target name: {norm}")
    return norm


class _PinnedNoFollowFileHandler(logging.FileHandler):
    """
    POSIX-hardened FileHandler that pins the parent directory via O_DIRECTORY | O_NOFOLLOW
    and opens the log file with O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK (0o600),
    rejecting symlinks, FIFOs/non-regular files, hardlinks (st_nlink > 1), parent swaps,
    world-writable, and foreign-owned pre-existing log files fail-closed while letting
    genuine OS read-only/permission errors (EACCES, EROFS, EPERM) propagate unchanged.
    """

    def __init__(
        self,
        filename: Any,
        mode: str = "a",
        encoding: Optional[str] = None,
        delay: bool = False,
        errors: Optional[str] = None,
    ) -> None:
        norm = _validate_and_normalize_log_path(filename, label="Log File")
        super().__init__(str(norm), mode=mode, encoding=encoding, delay=delay, errors=errors)

    def _open(self) -> Any:
        target = _validate_and_normalize_log_path(self.baseFilename, label="Log File")
        name = target.name

        if os.name != "posix" or not _dir_fd_supported(os.open):
            return super()._open()

        parent_fd = open_dir_pinned_nofollow(
            target.parent,
            label="Log Directory",
            error_cls=ValueError,
        )
        try:
            st_parent = os.fstat(parent_fd)
            open_flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_APPEND
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            emlink_no = getattr(errno, "EMLINK", errno.ELOOP)
            try:
                with _UMASK_LOCK:
                    old_umask = os.umask(0o177)
                    try:
                        fd = os.open(name, open_flags, 0o600, dir_fd=parent_fd)
                    finally:
                        os.umask(old_umask)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, emlink_no):
                    raise ValueError(f"Refusing symlink log file: {target}") from exc
                if exc.errno in (errno.EISDIR, errno.ENXIO):
                    try:
                        st_leaf = os.lstat(name, dir_fd=parent_fd)
                    except OSError:
                        st_leaf = None
                    if st_leaf is not None and stat.S_ISLNK(st_leaf.st_mode):
                        raise ValueError(f"Refusing symlink log file: {target}") from exc
                    raise ValueError(f"Refusing non-regular log file: {target}") from exc
                raise
        finally:
            os.close(parent_fd)

        fd_owned = False
        try:
            chk_parent_fd = open_dir_pinned_nofollow(
                target.parent,
                label="Log Directory",
                error_cls=ValueError,
            )
            try:
                st_parent_after = os.fstat(chk_parent_fd)
            finally:
                os.close(chk_parent_fd)
            if (st_parent_after.st_dev, st_parent_after.st_ino) != (
                st_parent.st_dev,
                st_parent.st_ino,
            ):
                raise ValueError(
                    f"Refusing log file: parent directory changed during open: {target}"
                )
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular log file: {target}")
            if int(getattr(st, "st_nlink", 1)) != 1:
                raise ValueError(
                    f"Refusing hardlinked log file (st_nlink={st.st_nlink}): {target}"
                )
            if os.name == "posix":
                if bool(st.st_mode & stat.S_IWOTH):
                    raise PermissionError(
                        f"Refusing world-writable log file (mode={oct(stat.S_IMODE(st.st_mode))}): {target}"
                    )
                if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                    raise PermissionError(
                        f"Refusing foreign-owned log file (uid={st.st_uid}, expected={os.geteuid()}): {target}"
                    )
            os.fchmod(fd, 0o600)
            if fcntl is not None and getattr(os, "O_NONBLOCK", 0):
                fl = fcntl.fcntl(fd, fcntl.F_GETFL)
                if fl & os.O_NONBLOCK:
                    fcntl.fcntl(fd, fcntl.F_SETFL, fl & ~os.O_NONBLOCK)
            stream = os.fdopen(
                fd,
                "a",
                encoding=self.encoding or "utf-8",
                errors=self.errors,
            )
            fd_owned = True
            return stream
        except BaseException:
            if not fd_owned:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise

# -------------------------------------
#               LoggerWrapper
# -------------------------------------

class LoggerWrapper:
    """
    Provides robust logging for Vulnparse-Pin.
        Includes:
        - Console Handler
        - File Handler
        - Convenience methods
    """
    def __init__(self, log_file: str, log_level: str = "INFO"):
        log_path = _validate_and_normalize_log_path(log_file, label="Log File")

        self.logall = logging.getLogger("vulnparse")
        self.log_file = logging.getLogger("vulnparse.fileonly")
        self.logall.handlers.clear()
        self.log_file.handlers.clear()

        level = getattr(logging, log_level.upper(), logging.INFO)
        self.logall.setLevel(level)
        self.logall.propagate = False  # don't bubble to root logger
        self.log_file.setLevel(logging.DEBUG)
        self.log_file.propagate = False

        mkdir_parents_pinned(
            log_path.parent,
            mode=0o700,
            label="Log Directory",
            error_cls=ValueError,
        )

        # ------ File Handler ------
        file_handler = _PinnedNoFollowFileHandler(str(log_path), encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(FileFormatter())

        self.log_file.addHandler(file_handler)

        # ------ Console Handler ------
        console_handler = logging.StreamHandler()
        console_handler.setLevel(level)
        console_handler.setFormatter(ConsoleFormatter())
        self.logall.addHandler(file_handler)
        self.logall.addHandler(console_handler)

        # ------ Filter -------
        filt = VulnParseRecordFilter(default_label="")
        file_handler.addFilter(filt)
        console_handler.addFilter(filt)


    # ------------- File Only methods -------------

    def debug(self, msg: str, *args, **kwargs) -> None:
        self.log_file.debug(msg, *args, **kwargs)

    def info(self, msg: str, *args, **kwargs) -> None:
        self.log_file.info(msg, *args, **kwargs)

    def warning(self, msg: str, *args, **kwargs) -> None:
        self.log_file.warning(msg, *args, **kwargs)

    def error(self, msg: str, *args, **kwargs) -> None:
        self.log_file.error(msg, *args, **kwargs)

    def exception(self, msg: str, *args, **kwargs) -> None:
        self.log_file.exception(msg, *args, **kwargs)

    def success(self, msg: str, *args, **kwargs) -> None:
        self.log_file.success(msg, *args, **kwargs)

    def phase(self, phase: str) -> None:
        pstr = f'======= {phase.upper()} ======='
        self.logall.info(pstr, extra={"label": "PHASE"})
        self.log_file.debug(pstr, extra=None)

    # ------------- Public log methods (console + file) -------------

    def print_info(self, msg: str, label: Optional[str] = None) -> None:
        self.logall.info(msg, extra={"label": label} if label else {})

    def print_success(self, msg: str, label: Optional[str] = None) -> None:
        self.logall.success(msg, extra={"label": label} if label else {})

    def print_warning(self, msg: str, label: Optional[str] = None) -> None:
        self.logall.warning(msg, extra={"label": label} if label else {})

    def print_error(self, msg: str, label: Optional[str] = None) -> None:
        self.logall.error(msg, extra={"label": label} if label else {})

    def print_debug(self, msg: str, label: Optional[str] = None) -> None:
        self.logall.debug(msg, extra={"label": label} if label else {})

class EnrichmentMissLogger:
    """
    Track CVEs that were attempted during enrichment but had no data.
    """

    def __init__(self, ctx=None, log_file: str | None = None):
        # default destination lives under the runtime log directory if we have
        # a context, otherwise fall back to a relative path.
        if log_file is None:
            if ctx is not None:
                try:
                    resolved_raw: Union[str, Path] = ctx.paths.log_dir / "missed_enrichments.json"
                except Exception:
                    resolved_raw = "logs/missed_enrichments.json"
            else:
                resolved_raw = "logs/missed_enrichments.json"
        else:
            resolved_raw = log_file

        miss_path = _validate_and_normalize_log_path(resolved_raw, label="Missed Enrichments")
        self.log_file = str(miss_path)
        self.misses = {}
        self.pfh = getattr(ctx, "pfh", None) if ctx is not None else None

        # Create parent directory; PFH will handle this if available.
        if self.pfh:
            # ensure the directory exists via PFH helpers
            self.pfh.ensure_writable_file(self.log_file, create_parents=True, overwrite=True, label="Missed Enrichments")
        else:
            mkdir_parents_pinned(
                miss_path.parent,
                mode=0o700,
                label="Missed Enrichments Directory",
                error_cls=ValueError,
            )

    def log_miss(self, cve_id, cisa_kev=False, epss_score=None):
        if cve_id not in self.misses:
            self.misses[cve_id] = {
                "cisa_kev": cisa_kev,
                "epss_score": epss_score
            }

    def write_log(self):
        if self.pfh:
            with self.pfh.open_for_write(self.log_file, mode="w", encoding="utf-8", label="Missed Enrichments") as f:
                json.dump(self.misses, f, indent=4)
        else:
            with open_for_write_non_pfh(self.log_file, label="Missed Enrichments", encoding="utf-8") as f:
                json.dump(self.misses, f, indent=4)
