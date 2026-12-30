# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Zero-dependency fail-closed `vpp.toml` workspace configuration loader (Python 3.11+ stdlib `tomllib`)."""

from __future__ import annotations

from dataclasses import dataclass
import errno
import os
from pathlib import Path
import stat
import sys
import tomllib
from typing import AbstractSet, Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple
import unicodedata

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.diagnostics import (
    VppDiagnostic,
    diag_workspace_config_invalid,
    diag_workspace_config_privileged_key,
    diag_workspace_config_unknown_key,
)
from vulnparse_pin.io.pfhandler import _is_trusted_darwin_root_symlink
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text


def _sanitize_exc(exc: BaseException) -> str:
    return sanitize_terminal_text(str(exc), max_chars=256, multiline=False)


def _path_identity_key(path: Path) -> str:
    raw = str(path)
    if os.name == "nt" or sys.platform == "darwin":
        return os.path.normcase(raw).lower()
    return raw


def _path_collision_relation(path_a: Path, path_b: Path) -> Optional[str]:
    """Return 'equal' or 'nested' if two normalized workspace paths collide or one contains the other, else None."""
    norm_a = Path(_path_identity_key(Path(os.path.normpath(str(path_a)))))
    norm_b = Path(_path_identity_key(Path(os.path.normpath(str(path_b)))))
    if norm_a == norm_b:
        return "equal"
    if norm_a.is_relative_to(norm_b) or norm_b.is_relative_to(norm_a):
        return "nested"
    return None


def _find_first_path_collision(
    targets: Sequence[Tuple[str, Path]],
) -> Optional[Tuple[str, str, str]]:
    """Return (first_name, second_name, relation) for the first exact or ancestor/descendant collision."""
    for idx, (name_a, path_a) in enumerate(targets):
        for name_b, path_b in targets[idx + 1 :]:
            relation = _path_collision_relation(path_a, path_b)
            if relation is not None:
                return (name_a, name_b, relation)
    return None


def _is_posix_platform() -> bool:
    return os.name == "posix"


def _dir_fd_supported_stdlib(fn: Any = os.open) -> bool:
    return fn in getattr(os, "supports_dir_fd", set())


def _check_no_symlinks_stdlib(path: Path, *, label: str = "Workspace Config") -> None:
    """Walk every ancestor and target component via os.lstat, failing closed on symlinks (Darwin SSV root exempted)."""
    raw_str = str(path)
    if "\x00" in raw_str or _has_forbidden_control_chars(raw_str) or not raw_str.strip():
        raise ValueError(f"{label} path must be non-empty without control, BiDi, or NUL characters.")
    raw = path.expanduser()
    if not raw.is_absolute():
        raw = Path(os.getcwd()) / raw
    anchor = Path(raw.anchor) if raw.anchor else Path("/")
    parts = raw.parts[1:] if raw.anchor else raw.parts
    cur = anchor
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            try:
                st_prev = os.lstat(cur)
            except FileNotFoundError:
                st_prev = None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                    raise ValueError(f"Refusing symlink loop in {label}: {cur}") from exc
                raise ValueError(f"Could not inspect {label}: {cur} ({_sanitize_exc(exc)})") from exc
            if st_prev is not None:
                if stat.S_ISLNK(st_prev.st_mode):
                    raise ValueError(f"Refusing symlink in {label}: {cur}")
                if not stat.S_ISDIR(st_prev.st_mode):
                    raise ValueError(f"Refusing non-directory before '..' in {label}: {cur}")
            cur = cur.parent
            continue
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"Refusing non-directory intermediate component in {label}: {cur}") from exc
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                raise ValueError(f"Refusing symlink loop in {label}: {cur}") from exc
            raise ValueError(f"Could not inspect {label}: {cur} ({_sanitize_exc(exc)})") from exc
        if stat.S_ISLNK(st.st_mode):
            darwin_t = _is_trusted_darwin_root_symlink(cur, st)
            if darwin_t is not None:
                cur = darwin_t
                continue
            raise ValueError(f"Refusing symlink in {label}: {cur}")


def _open_darwin_trusted_root_fd_stdlib(
    darwin_t: Path,
    dir_flags: int,
    *,
    use_dir_fd: bool,
) -> int:
    """Open a trusted macOS root symlink target (e.g. /private/var) segment-by-segment from '/'."""
    norm_t = Path(os.path.normpath(str(darwin_t)))
    anchor_t = norm_t.anchor or "/"
    t_parts = [p for p in (norm_t.parts[1:] if norm_t.anchor else norm_t.parts) if p not in ("", ".", "..")]
    sub_fd = os.open(anchor_t, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    cur_t = Path(anchor_t)
    try:
        for dseg in t_parts:
            next_t = cur_t / dseg
            n_fd = os.open(dseg, dir_flags, dir_fd=sub_fd) if use_dir_fd else os.open(str(next_t), dir_flags)
            old_sub_fd = sub_fd
            sub_fd = n_fd
            os.close(old_sub_fd)
            cur_t = next_t
        return sub_fd
    except BaseException:
        if sub_fd >= 0:
            try:
                os.close(sub_fd)
            except OSError:
                pass
            sub_fd = -1
        raise


def _open_dir_pinned_nofollow_stdlib(path: Path, *, label: str = "Workspace Config parent") -> int:
    """Open an existing directory segment-by-segment with O_RDONLY | O_DIRECTORY | O_NOFOLLOW."""
    raw = path.expanduser()
    if not raw.is_absolute():
        raw = Path(os.getcwd()) / raw
    norm = Path(os.path.normpath(str(raw)))
    anchor = norm.anchor or "/"
    parts = [p for p in (norm.parts[1:] if norm.anchor else norm.parts) if p not in ("", ".")]
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    use_dir_fd = _dir_fd_supported_stdlib(os.open)
    fd = os.open(anchor, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    cur = Path(anchor)
    try:
        for seg in parts:
            next_cur = cur / seg
            try:
                nxt_fd = os.open(seg, dir_flags, dir_fd=fd) if use_dir_fd else os.open(str(next_cur), dir_flags)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                    st_l = os.lstat(next_cur)
                    darwin_t = _is_trusted_darwin_root_symlink(next_cur, st_l)
                    if darwin_t is not None:
                        nxt_fd = _open_darwin_trusted_root_fd_stdlib(
                            darwin_t,
                            dir_flags,
                            use_dir_fd=use_dir_fd,
                        )
                        old_fd = fd
                        fd = nxt_fd
                        os.close(old_fd)
                        cur = darwin_t
                        continue
                    raise ValueError(f"Refusing symlink in {label}: {next_cur}") from exc
                if exc.errno == errno.ENOTDIR:
                    raise ValueError(f"Expected directory for {label}: {next_cur}") from exc
                raise
            old_fd = fd
            fd = nxt_fd
            os.close(old_fd)
            cur = next_cur
        return fd
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
            fd = -1
        raise

WORKSPACE_CONFIG_FILENAME = "vpp.toml"
MAX_WORKSPACE_CONFIG_BYTES = 1024 * 1024  # 1 MiB hard cap
MAX_DISCOVERY_DEPTH = 64
MAX_VEX_ENTRIES = 64
MAX_TOML_SCAN_DEPTH = 64
SUPPORTED_WORKSPACE_CONFIG_VERSION = 1
_FORBIDDEN_VCS_SEGMENTS: FrozenSet[str] = frozenset({".git", ".hg", ".svn"})

ALLOWED_WORKSPACE_CONFIG_KEYS: FrozenSet[str] = frozenset(
    {
        "version",
        "db",
        "assets",
        "decisions",
        "vex",
        "profile",
        "ml_mode",
        "offline",
        "intel_cache_dir",
        "output_dir",
        "default_export_format",
        "gui_port",
    }
)

FORBIDDEN_PRIVILEGED_KEYS: FrozenSet[str] = frozenset(
    {
        "allow_write",
        "mcp_scopes",
        "allow_large",
        "trusted_proxy_cidrs",
        "host",
        "gui_host",
        "mcp_host",
        "bind_host",
        "allowed_hosts",
        "allowed_host",
        "auth_token",
        "auth_token_env",
        "vulncheck_token_env",
        "bearer_token",
        "api_key",
        "webhook_url",
        "webhook_endpoint",
        "webhook_secret",
        "webhook_signing_key",
        "webhook_hmac_key",
        "handoff_hmac_env",
        "triage_hmac_env",
        "require_hmac",
        "no_csv_sanitize",
        "confirm_unsafe_csv",
        "allow_symlinks_read",
        "forbid_symlinks_read",
        "forbid_symlinks_write",
        "enforce_root_read",
        "enforce_root_write",
        "file_mode",
        "dir_mode",
        "portable",
        "allow_degraded_input",
        "allow_regen",
        "vex_override",
        "skip_vex_conflict",
        "disable_vex_override",
        "parser_override",
        "disable_xxe",
        "allow_dtd",
        "allow_entities",
        "jira_url",
        "jira_base_url",
        "jira_endpoint",
        "jira_email",
        "jira_email_env",
        "jira_token",
        "jira_token_env",
        "jira_api_token",
        "jira_api_token_env",
        "jira_pat",
        "jira_pat_env",
        "jira_password",
        "jira_secret",
        "jira_auth_mode",
        "jira_allow_private",
        "allow_private_jira",
        "jira_max_create",
        "jira_ca_bundle",
        "webhook_allow_private",
        "allow_private",
    }
)

ALLOWED_PROFILES: FrozenSet[str] = frozenset({"default", "bod-26-04"})
ALLOWED_ML_MODES: FrozenSet[str] = frozenset({"off", "shadow", "active"})
ALLOWED_EXPORT_FORMATS: FrozenSet[str] = frozenset(
    {
        "dossier-md",
        "dossier-html",
        "roadmap-md",
        "roadmap-html",
        "remediation-json",
        "remediation-md",
        "simulator-html",
        "handoff-json",
        "agent-pr-bundle",
        "audit-packet",
        "csv",
        "json",
    }
)


class WorkspaceConfigError(VppError):
    """Fail-closed error raised when `vpp.toml` discovery, reading, or schema validation fails."""

    def __init__(self, diagnostic: VppDiagnostic, *, exit_code: int = 2) -> None:
        super().__init__(diagnostic.format_plain(), exit_code=exit_code, diagnostic=diagnostic)


@dataclass(frozen=True)
class WorkspaceConfig:
    """Validated, workspace-contained operational defaults loaded from `vpp.toml`."""

    config_path: Path
    workspace_root: Path
    version: int = SUPPORTED_WORKSPACE_CONFIG_VERSION
    db: Optional[Path] = None
    assets: Optional[Path] = None
    decisions: Optional[Path] = None
    vex: Tuple[Path, ...] = ()
    profile: Optional[str] = None
    ml_mode: Optional[str] = None
    offline: Optional[bool] = None
    intel_cache_dir: Optional[Path] = None
    output_dir: Optional[Path] = None
    default_export_format: Optional[str] = None
    gui_port: Optional[int] = None
    configured_keys: FrozenSet[str] = frozenset()

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "config_path": str(self.config_path),
            "workspace_root": str(self.workspace_root),
            "version": self.version,
            "db": str(self.db) if self.db is not None else None,
            "assets": str(self.assets) if self.assets is not None else None,
            "decisions": str(self.decisions) if self.decisions is not None else None,
            "vex": [str(p) for p in self.vex],
            "profile": self.profile,
            "ml_mode": self.ml_mode,
            "offline": self.offline,
            "intel_cache_dir": str(self.intel_cache_dir) if self.intel_cache_dir is not None else None,
            "output_dir": str(self.output_dir) if self.output_dir is not None else None,
            "default_export_format": self.default_export_format,
            "gui_port": self.gui_port,
        }


def _normalize_key_for_forbidden_check(key: str) -> str:
    return str(key).strip().lower().replace("-", "_")


def _scan_forbidden_value_recursive(
    value: Any,
    *,
    config_display: str,
    prefix: str,
    depth: int,
) -> None:
    if depth > MAX_TOML_SCAN_DEPTH:
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Workspace config {config_display} exceeds maximum nesting depth ({MAX_TOML_SCAN_DEPTH}) at '{prefix}'.",
                "Excessively nested TOML structures are rejected fail-closed.",
                f"Flatten the TOML structure in {config_display} to valid top-level vpp.toml keys.",
                error_code="VPP_CONFIG_NESTING_TOO_DEEP",
                details={"field": prefix, "config_path": config_display, "max_depth": MAX_TOML_SCAN_DEPTH},
            )
        )
    if isinstance(value, Mapping):
        _scan_forbidden_keys_recursive(
            value,
            config_display=config_display,
            prefix=prefix,
            _depth=depth + 1,
        )
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _scan_forbidden_value_recursive(
                item,
                config_display=config_display,
                prefix=f"{prefix}[{idx}]",
                depth=depth + 1,
            )


def _scan_forbidden_keys_recursive(
    mapping: Mapping[str, Any],
    *,
    config_display: str,
    prefix: str = "",
    _depth: int = 0,
) -> None:
    """Recursively reject privileged or safety-relaxing keys anywhere in a TOML document."""
    if _depth > MAX_TOML_SCAN_DEPTH:
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Workspace config {config_display} exceeds maximum nesting depth ({MAX_TOML_SCAN_DEPTH}).",
                "Excessively nested TOML structures are rejected fail-closed.",
                f"Flatten the TOML structure in {config_display} to valid top-level vpp.toml keys.",
                error_code="VPP_CONFIG_NESTING_TOO_DEEP",
                details={"field": prefix, "config_path": config_display, "max_depth": MAX_TOML_SCAN_DEPTH},
            )
        )
    for raw_key, val in mapping.items():
        key_str = str(raw_key)
        dotted = f"{prefix}.{key_str}" if prefix else key_str
        norm = _normalize_key_for_forbidden_check(key_str)
        if (
            norm in FORBIDDEN_PRIVILEGED_KEYS
            or norm == "jira"
            or norm.startswith("jira_")
            or norm.startswith("allow_private")
        ):
            raise WorkspaceConfigError(diag_workspace_config_privileged_key(dotted, config_display))
        if isinstance(val, (Mapping, list, tuple)):
            _scan_forbidden_value_recursive(
                val,
                config_display=config_display,
                prefix=dotted,
                depth=_depth + 1,
            )


def _has_forbidden_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or 0x7F <= ord(ch) <= 0x9F
        or unicodedata.category(ch) in ("Cf", "Zl", "Zp", "Cs")
        for ch in value
    )


def _validate_contained_workspace_path(
    raw_value: Any,
    *,
    field_name: str,
    workspace_root: Path,
    config_display: str,
    target_kind: str,  # "file" | "dir" | "file_or_dir"
) -> Path:
    """Resolve a `vpp.toml` path deterministically relative to `workspace_root` with strict containment and symlink rejection."""
    if not isinstance(raw_value, str):
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Invalid '{field_name}' in {config_display}: expected a relative path string.",
                f"Workspace config path fields must be non-empty relative path strings (got {type(raw_value).__name__}).",
                f"Set {field_name} = \"<relative/path>\" in {config_display}.",
                error_code="VPP_CONFIG_INVALID_TYPE",
                details={"field": field_name, "config_path": config_display},
            )
        )
    if "\x00" in raw_value or _has_forbidden_control_chars(raw_value) or not raw_value.strip():
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Invalid '{field_name}' in {config_display}: path must be non-empty without control or NUL characters.",
                "Control, BiDi, or NUL characters in workspace paths are rejected fail-closed.",
                f"Use a clean relative path string for '{field_name}' in {config_display}.",
                error_code="VPP_CONFIG_INVALID_PATH",
                details={"field": field_name, "config_path": config_display},
            )
        )
    raw_str = raw_value.strip()
    if raw_str.startswith("~") or raw_str.startswith(("/", "\\")) or Path(raw_str).is_absolute():
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Refusing non-relative path for '{field_name}' in {config_display}: '{raw_str}'.",
                "Workspace vpp.toml paths must remain contained inside the workspace directory so untrusted "
                "repositories cannot redirect reads or writes to external host paths.",
                f"Use a relative path inside {workspace_root.name}/ for '{field_name}', or pass an explicit CLI flag.",
                error_code="VPP_CONFIG_PATH_ESCAPE",
                details={"field": field_name, "config_path": config_display},
            )
        )
    # Also block Windows drive-relative paths like "C:foo" on all platforms
    if len(raw_str) >= 2 and raw_str[1] == ":" and raw_str[0].isalpha():
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Refusing drive-qualified path for '{field_name}' in {config_display}: '{raw_str}'.",
                "Drive-qualified paths bypass workspace containment.",
                f"Use a clean relative path inside the workspace for '{field_name}'.",
                error_code="VPP_CONFIG_PATH_ESCAPE",
                details={"field": field_name, "config_path": config_display},
            )
        )

    raw_segments = [seg for seg in raw_str.replace("\\", "/").split("/") if seg]
    rel_parts = Path(raw_str.replace("\\", "/")).parts
    if any(part == ".." for part in raw_segments) or any(part == ".." for part in rel_parts):
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Refusing parent-traversal segment '..' for '{field_name}' in {config_display}: '{raw_str}'.",
                "Relative paths in vpp.toml must not contain '..' parent-traversal segments.",
                f"Use a direct canonical relative path inside the workspace for '{field_name}', or pass an explicit CLI flag.",
                error_code="VPP_CONFIG_PATH_ESCAPE",
                details={"field": field_name, "config_path": config_display},
            )
        )

    walk_parts = tuple(p for p in raw_segments if p not in ("", "."))
    if not walk_parts:
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Refusing workspace root target '.' for '{field_name}' in {config_display}: '{raw_str}'.",
                "Workspace vpp.toml path fields must name a specific file or subdirectory inside the workspace, never the workspace root itself.",
                f"Set '{field_name}' to a named subdirectory or file inside {workspace_root.name}/.",
                error_code="VPP_CONFIG_INVALID_PATH",
                details={"field": field_name, "config_path": config_display},
            )
        )
    if any(part.lower() in _FORBIDDEN_VCS_SEGMENTS for part in walk_parts):
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Refusing VCS metadata path for '{field_name}' in {config_display}: '{raw_str}'.",
                "Workspace vpp.toml paths must not target version-control metadata directories (.git, .hg, .svn).",
                f"Choose a project path outside VCS metadata for '{field_name}'.",
                error_code="VPP_CONFIG_PATH_ESCAPE",
                details={"field": field_name, "config_path": config_display},
            )
        )
    if any(
        part.lower() == WORKSPACE_CONFIG_FILENAME or part.lower().endswith(".toml")
        for part in walk_parts
    ):
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Refusing TOML config path segment for '{field_name}' in {config_display}: '{raw_str}'.",
                "Workspace config path fields must not target or nest inside vpp.toml or any .toml configuration file.",
                f"Choose a distinct non-.toml relative path inside {workspace_root.name}/ for '{field_name}'.",
                error_code="VPP_CONFIG_PATH_COLLISION",
                details={"field": field_name, "config_path": config_display},
            )
        )

    # Walk component-by-component under workspace_root rejecting any symlink segment via lstat
    cur = workspace_root
    last_idx = len(walk_parts) - 1
    for idx, part in enumerate(walk_parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Invalid non-directory parent in '{field_name}' path '{raw_str}' in {config_display}.",
                    "An intermediate path component exists as a non-directory file.",
                    f"Update '{field_name}' in {config_display} to use valid directory components.",
                    error_code="VPP_CONFIG_INVALID_PATH",
                    details={"field": field_name, "config_path": config_display},
                )
            ) from exc
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Refusing symlink loop for '{field_name}' in {config_display}: '{raw_str}'.",
                        "Symlink loops inside workspace config paths are rejected fail-closed.",
                        f"Replace the symlink loop at '{raw_str}' with a regular path.",
                        error_code="VPP_CONFIG_SYMLINK_PATH",
                        details={"field": field_name, "config_path": config_display},
                    )
                ) from exc
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Unable to inspect '{field_name}' path '{raw_str}' in {config_display}: {_sanitize_exc(exc)}",
                    "Workspace config paths must be inspectable without OS errors.",
                    f"Verify permissions on '{raw_str}' or override via explicit CLI flag.",
                    error_code="VPP_CONFIG_INVALID_PATH",
                    details={"field": field_name, "config_path": config_display},
                )
            ) from exc
        if stat.S_ISLNK(st.st_mode):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Refusing symlink in '{field_name}' path from {config_display}: '{raw_str}'.",
                    "Symlinks in vpp.toml paths could escape workspace containment or hijack file writes.",
                    f"Replace '{raw_str}' with a regular file/directory inside the workspace, or override via CLI.",
                    error_code="VPP_CONFIG_SYMLINK_PATH",
                    details={"field": field_name, "config_path": config_display},
                )
            )
        if idx < last_idx and not stat.S_ISDIR(st.st_mode):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Invalid non-directory intermediate component in '{field_name}' path '{raw_str}' in {config_display}.",
                    "Intermediate path components must be regular directories.",
                    f"Update '{field_name}' in {config_display} to point through directory components.",
                    error_code="VPP_CONFIG_INVALID_PATH",
                    details={"field": field_name, "config_path": config_display},
                )
            )

    resolved_target = Path(os.path.normpath(str(cur)))
    if not resolved_target.is_relative_to(workspace_root) or resolved_target == workspace_root:
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Refusing '{field_name}' resolving outside workspace root in {config_display}: '{raw_str}'.",
                "Resolved workspace config paths must stay strictly inside the directory containing vpp.toml.",
                f"Update '{field_name}' in {config_display} to stay inside the workspace.",
                error_code="VPP_CONFIG_PATH_ESCAPE",
                details={"field": field_name, "config_path": config_display},
            )
        )

    # Validate existing leaf file type fail-closed (never accept FIFOs/sockets/devices)
    try:
        st_leaf = os.lstat(cur)
    except FileNotFoundError:
        st_leaf = None
    except OSError as exc:
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Unable to inspect '{field_name}' target '{raw_str}': {_sanitize_exc(exc)}",
                "Workspace config path target could not be inspected safely.",
                f"Verify '{raw_str}' in {config_display} and retry.",
                error_code="VPP_CONFIG_INVALID_PATH",
                details={"field": field_name, "config_path": config_display},
            )
        ) from exc

    if st_leaf is not None:
        if stat.S_ISLNK(st_leaf.st_mode):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Refusing symlink target for '{field_name}' in {config_display}: '{raw_str}'.",
                    "Symlink targets are forbidden in vpp.toml.",
                    f"Replace '{raw_str}' with a regular file or directory.",
                    error_code="VPP_CONFIG_SYMLINK_PATH",
                    details={"field": field_name, "config_path": config_display},
                )
            )
        if target_kind == "file" and not stat.S_ISREG(st_leaf.st_mode):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Invalid '{field_name}' target in {config_display}: '{raw_str}' is not a regular file.",
                    "Expected a regular file (directories, FIFOs, and special devices are rejected).",
                    f"Point '{field_name}' in {config_display} to a regular file path.",
                    error_code="VPP_CONFIG_INVALID_PATH",
                    details={"field": field_name, "config_path": config_display},
                )
            )
        if target_kind == "dir" and not stat.S_ISDIR(st_leaf.st_mode):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Invalid '{field_name}' target in {config_display}: '{raw_str}' is not a directory.",
                    "Expected a directory path (files, FIFOs, and special devices are rejected).",
                    f"Point '{field_name}' in {config_display} to a directory path.",
                    error_code="VPP_CONFIG_INVALID_PATH",
                    details={"field": field_name, "config_path": config_display},
                )
            )
        if target_kind == "file_or_dir" and not (stat.S_ISREG(st_leaf.st_mode) or stat.S_ISDIR(st_leaf.st_mode)):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Invalid '{field_name}' target in {config_display}: '{raw_str}' is not a regular file or directory.",
                    "FIFOs, sockets, and special device files are rejected fail-closed.",
                    f"Point '{field_name}' in {config_display} to a regular YAML file or overlay directory.",
                    error_code="VPP_CONFIG_INVALID_PATH",
                    details={"field": field_name, "config_path": config_display},
                )
            )

    return resolved_target


def _read_workspace_config_bytes_safe(config_path: Path) -> Tuple[Path, bytes]:
    """
    Open `vpp.toml` fail-closed via pinned `O_DIRECTORY | O_NOFOLLOW` parent + `O_RDONLY | O_NONBLOCK | O_NOFOLLOW`,
    verifying regular file, non-world-writable POSIX mode, and `<= 1 MiB` bounded read.
    """
    raw_str = str(config_path)
    if "\x00" in raw_str or _has_forbidden_control_chars(raw_str) or not raw_str.strip():
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                "Workspace config path must be non-empty without control, BiDi, or NUL characters.",
                "Malformed --config path cannot be opened safely.",
                "Pass a valid regular file path to --config, or use --no-config.",
                error_code="VPP_CONFIG_INVALID_PATH",
            )
        )

    expanded = config_path.expanduser()
    unresolved_abs = expanded if expanded.is_absolute() else (Path(os.getcwd()) / expanded)
    display = sanitize_terminal_text(str(unresolved_abs), max_chars=256, multiline=False)

    # Check every ancestor and leaf component for symlinks (Darwin SSV root symlinks exempted)
    try:
        _check_no_symlinks_stdlib(unresolved_abs, label="Workspace Config")
    except ValueError as exc:
        err_msg = _sanitize_exc(exc)
        is_symlink_err = "symlink" in err_msg.lower()
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                (
                    f"Refusing symlink in workspace config path: {display}."
                    if is_symlink_err
                    else f"Invalid workspace config path: {display}."
                ),
                (
                    f"vpp.toml discovery and loading strictly reject symlinks ({err_msg})."
                    if is_symlink_err
                    else f"Workspace config path failed component validation ({err_msg})."
                ),
                f"Replace {display} with a regular file (mode 0644 or 0600), or pass --no-config.",
                error_code="VPP_CONFIG_SYMLINK_PATH" if is_symlink_err else "VPP_CONFIG_INVALID_PATH",
                details={"config_path": display},
            )
        ) from exc

    # Normalize trusted Darwin SSV prefix if present so parent pinning succeeds on macOS
    norm_path = Path(os.path.normpath(str(unresolved_abs)))
    if sys.platform == "darwin":
        anchor = Path(norm_path.anchor) if norm_path.anchor else Path("/")
        parts = norm_path.parts[1:] if norm_path.anchor else norm_path.parts
        cur = anchor
        for idx, part in enumerate(parts):
            if part in ("", "."):
                continue
            cur = cur / part
            try:
                st_c = os.lstat(cur)
            except OSError:
                break
            if stat.S_ISLNK(st_c.st_mode):
                darwin_t = _is_trusted_darwin_root_symlink(cur, st_c)
                if darwin_t is not None:
                    cur = darwin_t
                    norm_path = cur.joinpath(*parts[idx + 1 :])
                    break
        norm_path = Path(os.path.normpath(str(norm_path)))

    display = sanitize_terminal_text(str(norm_path), max_chars=256, multiline=False)
    if norm_path.name in ("", ".", ".."):
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Invalid workspace config path: {display}.",
                "vpp.toml path must reference a regular file, not a directory or root path.",
                "Pass a valid regular file path to --config, or use --no-config.",
                error_code="VPP_CONFIG_INVALID_PATH",
                details={"config_path": display},
            )
        )

    if _is_posix_platform():
        try:
            parent_fd = _open_dir_pinned_nofollow_stdlib(
                norm_path.parent,
                label="Workspace Config parent",
            )
        except FileNotFoundError as exc:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Workspace config file not found: {display}.",
                    "The directory containing the specified vpp.toml does not exist.",
                    "Run 'vpp init' to create vpp.toml or pass an existing file to --config.",
                    error_code="VPP_CONFIG_NOT_FOUND",
                    details={"config_path": display},
                )
            ) from exc
        except ValueError as exc:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Refusing unsafe workspace config parent directory: {display}.",
                    _sanitize_exc(exc),
                    "Store vpp.toml inside a regular, non-symlink directory, or pass --no-config.",
                    error_code="VPP_CONFIG_SYMLINK_PATH",
                    details={"config_path": display},
                )
            ) from exc
        except OSError as exc:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Unable to open workspace config parent directory: {display} ({_sanitize_exc(exc)}).",
                    "Parent directory permissions or OS error blocked safe opening.",
                    "Check directory permissions or bypass with --no-config.",
                    error_code="VPP_CONFIG_UNREADABLE",
                    details={"config_path": display},
                )
            ) from exc

        fd: Optional[int] = None
        try:
            st_parent = os.fstat(parent_fd)
            if not stat.S_ISDIR(st_parent.st_mode):
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Workspace config parent is not a directory: {display}.",
                        "vpp.toml must reside inside a regular directory.",
                        "Store vpp.toml inside a regular directory, or pass --no-config.",
                        error_code="VPP_CONFIG_INVALID_PATH",
                        details={"config_path": display},
                    )
                )
            if bool(st_parent.st_mode & stat.S_IWOTH):
                parent_display = sanitize_terminal_text(str(norm_path.parent), max_chars=256, multiline=False)
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Refusing workspace config in world-writable parent directory: {display}.",
                        "World-writable parent directories (including sticky directories such as /tmp) allow other local users to plant or swap vpp.toml.",
                        f"Move vpp.toml into a private project directory or tighten permissions (e.g. chmod o-w {parent_display}), or pass --no-config.",
                        error_code="VPP_CONFIG_UNSAFE_PARENT_DIR",
                        details={"config_path": display, "parent_dir": parent_display},
                    )
                )

            open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
            try:
                if _dir_fd_supported_stdlib(os.open):
                    fd = os.open(norm_path.name, open_flags, dir_fd=parent_fd)
                else:
                    fd = os.open(str(norm_path), open_flags)
            except FileNotFoundError as exc:
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Workspace config file not found: {display}.",
                        "The requested vpp.toml file does not exist.",
                        "Run 'vpp init' to create vpp.toml or omit --config / pass --no-config.",
                        error_code="VPP_CONFIG_NOT_FOUND",
                        details={"config_path": display},
                    )
                ) from exc
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                    raise WorkspaceConfigError(
                        diag_workspace_config_invalid(
                            f"Refusing symlink workspace config: {display}.",
                            "vpp.toml must be a regular file, never a symbolic link.",
                            f"Replace {display} with a regular file or pass --no-config.",
                            error_code="VPP_CONFIG_SYMLINK_PATH",
                            details={"config_path": display},
                        )
                    ) from exc
                if exc.errno == errno.EISDIR:
                    raise WorkspaceConfigError(
                        diag_workspace_config_invalid(
                            f"Workspace config target is a directory, not a regular file: {display}.",
                            "vpp.toml must be a regular TOML file.",
                            "Point --config to a vpp.toml file instead of a directory.",
                            error_code="VPP_CONFIG_INVALID_PATH",
                            details={"config_path": display},
                        )
                    ) from exc
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Failed to open workspace config {display}: {_sanitize_exc(exc)}",
                        "vpp.toml could not be opened safely for reading.",
                        f"Verify read permissions on {display} or pass --no-config.",
                        error_code="VPP_CONFIG_UNREADABLE",
                        details={"config_path": display},
                    )
                ) from exc
        finally:
            os.close(parent_fd)

        assert fd is not None
        try:
            st_file = os.fstat(fd)
            if not stat.S_ISREG(st_file.st_mode):
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Refusing non-regular workspace config file: {display}.",
                        "vpp.toml must be a regular file (directories, FIFOs, sockets, and devices are rejected).",
                        f"Replace {display} with a regular TOML file or pass --no-config.",
                        error_code="VPP_CONFIG_NOT_REGULAR",
                        details={"config_path": display},
                    )
                )
            if int(getattr(st_file, "st_nlink", 1)) > 1:
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Refusing hardlinked workspace config file (st_nlink={st_file.st_nlink}): {display}.",
                        "Hardlinked vpp.toml files can be silently modified through another path outside the workspace.",
                        f"Replace {display} with a standalone regular file (st_nlink == 1), or pass --no-config.",
                        error_code="VPP_CONFIG_HARDLINK_REJECTED",
                        details={"config_path": display, "st_nlink": int(st_file.st_nlink)},
                    )
                )
            if bool(st_file.st_mode & stat.S_IWOTH):
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Refusing world-writable workspace config file: {display}.",
                        "World-writable vpp.toml files allow other local users to hijack workspace paths.",
                        f"Tighten permissions with: chmod 0644 {display}",
                        error_code="VPP_CONFIG_WORLD_WRITABLE",
                        details={"config_path": display},
                    )
                )

            chunks: List[bytes] = []
            total = 0
            cap_plus_one = MAX_WORKSPACE_CONFIG_BYTES + 1
            while total < cap_plus_one:
                chunk = os.read(fd, min(65536, cap_plus_one - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > MAX_WORKSPACE_CONFIG_BYTES:
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Workspace config {display} exceeds maximum size of {MAX_WORKSPACE_CONFIG_BYTES:,} bytes (1 MiB).",
                        "Bounded config reads protect against memory exhaustion and binary-file misconfiguration.",
                        f"Keep {display} concise (< 1 MiB) or bypass with --no-config.",
                        error_code="VPP_CONFIG_TOO_LARGE",
                        details={"config_path": display, "max_bytes": MAX_WORKSPACE_CONFIG_BYTES},
                    )
                )
            raw_bytes = b"".join(chunks)

            # Re-verify parent and target identity while fd is still open (no post-close resolve)
            chk_fd = _open_dir_pinned_nofollow_stdlib(
                norm_path.parent,
                label="Workspace Config parent",
            )
            try:
                st_cur_parent = os.fstat(chk_fd)
            finally:
                os.close(chk_fd)
            if (
                bool(st_cur_parent.st_mode & stat.S_IWOTH)
                or (st_cur_parent.st_dev, st_cur_parent.st_ino) != (st_parent.st_dev, st_parent.st_ino)
            ):
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Workspace config parent directory changed during read: {display}.",
                        "Concurrent directory swap or permission change detected while reading vpp.toml (TOCTOU protection).",
                        "Retry after filesystem modifications settle.",
                        error_code="VPP_CONFIG_TOCTOU",
                        details={"config_path": display},
                    )
                )

            try:
                st_parent_lstat = os.lstat(norm_path.parent)
                st_check = os.lstat(norm_path)
            except OSError as exc:
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Workspace config path changed during read: {display} ({_sanitize_exc(exc)}).",
                        "Concurrent filesystem modification detected while reading vpp.toml (TOCTOU protection).",
                        "Retry after filesystem modifications settle.",
                        error_code="VPP_CONFIG_TOCTOU",
                        details={"config_path": display},
                    )
                ) from exc

            if (
                stat.S_ISLNK(st_parent_lstat.st_mode)
                or not stat.S_ISDIR(st_parent_lstat.st_mode)
                or bool(st_parent_lstat.st_mode & stat.S_IWOTH)
                or (st_parent_lstat.st_dev, st_parent_lstat.st_ino) != (st_parent.st_dev, st_parent.st_ino)
            ):
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Workspace config parent directory changed during read: {display}.",
                        "Concurrent directory swap detected while reading vpp.toml (TOCTOU protection).",
                        "Retry after filesystem modifications settle.",
                        error_code="VPP_CONFIG_TOCTOU",
                        details={"config_path": display},
                    )
                )
            if (
                stat.S_ISLNK(st_check.st_mode)
                or not stat.S_ISREG(st_check.st_mode)
                or int(getattr(st_check, "st_nlink", 1)) > 1
                or (st_check.st_dev, st_check.st_ino) != (st_file.st_dev, st_file.st_ino)
            ):
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Workspace config file changed during read: {display}.",
                        "Concurrent file swap or hardlink modification detected while reading vpp.toml (TOCTOU protection).",
                        "Retry after filesystem modifications settle.",
                        error_code="VPP_CONFIG_TOCTOU",
                        details={"config_path": display},
                    )
                )
        except WorkspaceConfigError:
            raise
        except Exception as exc:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Failed reading workspace config {display}: {_sanitize_exc(exc)}",
                    "Unexpected I/O failure while reading vpp.toml.",
                    f"Verify {display} is a readable regular file or pass --no-config.",
                    error_code="VPP_CONFIG_UNREADABLE",
                    details={"config_path": display},
                )
            ) from exc
        finally:
            os.close(fd)
    else:
        try:
            st_win = os.lstat(norm_path)
        except FileNotFoundError as exc:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Workspace config file not found: {display}.",
                    "The requested vpp.toml file does not exist.",
                    "Run 'vpp init' to create vpp.toml or pass --no-config.",
                    error_code="VPP_CONFIG_NOT_FOUND",
                    details={"config_path": display},
                )
            ) from exc
        except OSError as exc:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Unable to inspect workspace config {display}: {_sanitize_exc(exc)}",
                    "Workspace config file could not be inspected safely.",
                    f"Verify permissions on {display} or pass --no-config.",
                    error_code="VPP_CONFIG_UNREADABLE",
                    details={"config_path": display},
                )
            ) from exc
        if stat.S_ISLNK(st_win.st_mode):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Refusing symlink workspace config: {display}.",
                    "vpp.toml must be a regular file, never a symbolic link.",
                    f"Replace {display} with a regular TOML file or pass --no-config.",
                    error_code="VPP_CONFIG_SYMLINK_PATH",
                    details={"config_path": display},
                )
            )
        if not stat.S_ISREG(st_win.st_mode):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Refusing non-regular workspace config: {display}.",
                    "vpp.toml must be a regular file.",
                    f"Replace {display} with a regular TOML file or pass --no-config.",
                    error_code="VPP_CONFIG_NOT_REGULAR",
                    details={"config_path": display},
                )
            )
        try:
            with norm_path.open("rb") as fh:
                raw_bytes = fh.read(MAX_WORKSPACE_CONFIG_BYTES + 1)
                st_win_after = os.lstat(norm_path)
                if stat.S_ISLNK(st_win_after.st_mode) or not stat.S_ISREG(st_win_after.st_mode):
                    raise WorkspaceConfigError(
                        diag_workspace_config_invalid(
                            f"Workspace config file changed during read: {display}.",
                            "Concurrent file swap detected while reading vpp.toml (TOCTOU protection).",
                            "Retry after filesystem modifications settle.",
                            error_code="VPP_CONFIG_TOCTOU",
                            details={"config_path": display},
                        )
                    )
        except WorkspaceConfigError:
            raise
        except OSError as exc:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Failed reading workspace config {display}: {_sanitize_exc(exc)}",
                    "vpp.toml could not be read safely.",
                    f"Verify read permissions on {display} or pass --no-config.",
                    error_code="VPP_CONFIG_UNREADABLE",
                    details={"config_path": display},
                )
            ) from exc
        if len(raw_bytes) > MAX_WORKSPACE_CONFIG_BYTES:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Workspace config {display} exceeds maximum size of {MAX_WORKSPACE_CONFIG_BYTES:,} bytes (1 MiB).",
                    "Bounded config reads prevent memory exhaustion.",
                    f"Keep {display} under 1 MiB or pass --no-config.",
                    error_code="VPP_CONFIG_TOO_LARGE",
                    details={"config_path": display, "max_bytes": MAX_WORKSPACE_CONFIG_BYTES},
                )
            )

    return norm_path, raw_bytes


def discover_workspace_config(
    start_dir: Optional[Path] = None,
    *,
    explicit_path: Optional[str | Path] = None,
    no_config: bool = False,
) -> Optional[Path]:
    """
    Discover `vpp.toml` deterministically:
    1. If `--no-config` and `--config` are both given -> fail closed (exit 2).
    2. If `--no-config` -> return None.
    3. If `--config PATH` -> return explicit path (strictly validated on load).
    4. Walk upward from `start_dir` (default CWD) checking `<dir>/vpp.toml` via `os.lstat`,
       stopping after checking any directory containing `.git` or reaching filesystem root.
    """
    if no_config and explicit_path is not None:
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                "--config and --no-config are mutually exclusive.",
                "Cannot both load an explicit workspace config and disable workspace config loading.",
                "Pass either '--config <path>' OR '--no-config', not both.",
                error_code="VPP_CONFIG_CONFLICT",
            )
        )
    if no_config:
        return None
    if explicit_path is not None:
        raw_exp = os.fspath(explicit_path) if isinstance(explicit_path, os.PathLike) else str(explicit_path)
        if "\x00" in raw_exp or _has_forbidden_control_chars(raw_exp) or not raw_exp.strip():
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    "--config must not be empty or contain control, BiDi, or NUL characters.",
                    "An empty, NUL-containing, or control-character config path cannot be resolved safely.",
                    "Pass a valid path to '--config <path/to/vpp.toml>' or omit it.",
                    error_code="VPP_CONFIG_INVALID_PATH",
                )
            )
        return Path(raw_exp.strip()).expanduser()

    cur = Path(os.path.abspath(str(start_dir if start_dir is not None else Path.cwd())))
    for _ in range(MAX_DISCOVERY_DEPTH):
        candidate = cur / WORKSPACE_CONFIG_FILENAME
        try:
            os.lstat(candidate)
            # Return immediately even if symlink/FIFO/dir so load_workspace_config fails closed
            # rather than silently skipping a hostile config in the current directory.
            return candidate
        except FileNotFoundError:
            pass
        except OSError:
            return candidate

        git_marker = cur / ".git"
        try:
            os.lstat(git_marker)
            # Reached repository boundary; do not traverse into parent directories above .git
            return None
        except FileNotFoundError:
            pass
        except OSError:
            return None

        parent = cur.parent
        if parent == cur:
            return None
        cur = parent

    return None


def load_workspace_config(config_path: Path | str) -> WorkspaceConfig:
    """Strictly load and validate a `vpp.toml` file using stdlib `tomllib`."""
    resolved_cfg, raw_bytes = _read_workspace_config_bytes_safe(Path(config_path))
    display = sanitize_terminal_text(str(resolved_cfg), max_chars=256, multiline=False)
    workspace_root = resolved_cfg.parent

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Workspace config {display} is not valid UTF-8: {_sanitize_exc(exc)}",
                "vpp.toml must be strictly UTF-8 encoded.",
                f"Convert {display} to UTF-8 and re-run 'vpp init --check'.",
                error_code="VPP_CONFIG_INVALID_ENCODING",
                details={"config_path": display},
            )
        ) from exc

    try:
        parsed = tomllib.loads(text)
    except RecursionError as exc:
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Workspace config {display} exceeds parser nesting depth.",
                "Excessively nested TOML structures are rejected fail-closed.",
                f"Flatten the TOML structure in {display} to valid top-level vpp.toml keys.",
                error_code="VPP_CONFIG_NESTING_TOO_DEEP",
                details={"config_path": display, "max_depth": MAX_TOML_SCAN_DEPTH},
            )
        ) from exc
    except tomllib.TOMLDecodeError as exc:
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Malformed TOML in {display}: {_sanitize_exc(exc)}",
                "vpp.toml failed strict TOML syntax parsing.",
                f"Fix the TOML syntax error in {display} and verify with 'vpp init --check'.",
                error_code="VPP_CONFIG_SYNTAX_ERROR",
                details={"config_path": display},
            )
        ) from exc

    if not isinstance(parsed, dict):
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Invalid TOML root in {display}: expected key/value table.",
                "vpp.toml top-level structure must be a mapping.",
                f"Run 'vpp init --check' or recreate {display} with 'vpp init --force'.",
                error_code="VPP_CONFIG_INVALID_TYPE",
                details={"config_path": display},
            )
        )

    # 1. Explicitly reject privileged/safety-relaxing keys anywhere (top-level or nested tables)
    _scan_forbidden_keys_recursive(parsed, config_display=display)

    # 2. Enforce closed positive top-level allowlist (reject unknown keys and unknown tables)
    for key in parsed.keys():
        if key not in ALLOWED_WORKSPACE_CONFIG_KEYS:
            raise WorkspaceConfigError(
                diag_workspace_config_unknown_key(key, display, sorted(ALLOWED_WORKSPACE_CONFIG_KEYS))
            )

    configured_keys: set[str] = set(parsed.keys())

    # 3. Validate scalar & path fields
    version = SUPPORTED_WORKSPACE_CONFIG_VERSION
    if "version" in parsed:
        raw_ver = parsed["version"]
        if isinstance(raw_ver, bool) or not isinstance(raw_ver, int) or raw_ver != SUPPORTED_WORKSPACE_CONFIG_VERSION:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Unsupported 'version' in {display}: expected integer {SUPPORTED_WORKSPACE_CONFIG_VERSION}.",
                    f"vpp.toml currently supports only schema version = {SUPPORTED_WORKSPACE_CONFIG_VERSION}.",
                    f"Set 'version = {SUPPORTED_WORKSPACE_CONFIG_VERSION}' in {display}.",
                    error_code="VPP_CONFIG_INVALID_VALUE",
                    details={"field": "version", "config_path": display},
                )
            )
        version = raw_ver

    profile: Optional[str] = None
    if "profile" in parsed:
        raw_prof = parsed["profile"]
        if (
            not isinstance(raw_prof, str)
            or "\x00" in raw_prof
            or _has_forbidden_control_chars(raw_prof)
            or raw_prof.strip() not in ALLOWED_PROFILES
        ):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Invalid 'profile' in {display}: expected one of {', '.join(sorted(ALLOWED_PROFILES))}.",
                    "Unknown triage profiles or values containing control characters are rejected fail-closed.",
                    f"Set profile = \"default\" or profile = \"bod-26-04\" in {display}.",
                    error_code="VPP_CONFIG_INVALID_VALUE",
                    details={"field": "profile", "config_path": display},
                )
            )
        profile = raw_prof.strip()

    ml_mode: Optional[str] = None
    if "ml_mode" in parsed:
        raw_ml = parsed["ml_mode"]
        if (
            not isinstance(raw_ml, str)
            or "\x00" in raw_ml
            or _has_forbidden_control_chars(raw_ml)
            or raw_ml.strip() not in ALLOWED_ML_MODES
        ):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Invalid 'ml_mode' in {display}: expected one of {', '.join(sorted(ALLOWED_ML_MODES))}.",
                    "Only 'off', 'shadow', or 'active' ML modes without control characters are supported.",
                    f"Set ml_mode = \"shadow\" (or \"off\" / \"active\") in {display}.",
                    error_code="VPP_CONFIG_INVALID_VALUE",
                    details={"field": "ml_mode", "config_path": display},
                )
            )
        ml_mode = raw_ml.strip()

    offline: Optional[bool] = None
    if "offline" in parsed:
        raw_off = parsed["offline"]
        if not isinstance(raw_off, bool):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Invalid 'offline' in {display}: expected boolean true or false.",
                    f"TOML field 'offline' must be a strict boolean (got {type(raw_off).__name__}).",
                    f"Set offline = true or offline = false in {display}.",
                    error_code="VPP_CONFIG_INVALID_TYPE",
                    details={"field": "offline", "config_path": display},
                )
            )
        offline = raw_off

    default_export_format: Optional[str] = None
    if "default_export_format" in parsed:
        raw_fmt = parsed["default_export_format"]
        if (
            not isinstance(raw_fmt, str)
            or "\x00" in raw_fmt
            or _has_forbidden_control_chars(raw_fmt)
            or raw_fmt.strip() not in ALLOWED_EXPORT_FORMATS
        ):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Invalid 'default_export_format' in {display}: expected one of {', '.join(sorted(ALLOWED_EXPORT_FORMATS))}.",
                    "Export format must match a supported 'vpp export --format' value without control characters.",
                    f"Set default_export_format = \"dossier-html\" (or another valid format) in {display}.",
                    error_code="VPP_CONFIG_INVALID_VALUE",
                    details={"field": "default_export_format", "config_path": display},
                )
            )
        default_export_format = raw_fmt.strip()

    gui_port: Optional[int] = None
    if "gui_port" in parsed:
        raw_port = parsed["gui_port"]
        if isinstance(raw_port, bool) or not isinstance(raw_port, int) or not (0 <= raw_port <= 65535):
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Invalid 'gui_port' in {display}: expected integer port 0..65535 (loopback-only).",
                    "gui_port must be an integer TCP port (booleans and out-of-range values are rejected).",
                    f"Set gui_port = 8787 (or 0..65535) in {display}.",
                    error_code="VPP_CONFIG_INVALID_VALUE",
                    details={"field": "gui_port", "config_path": display},
                )
            )
        gui_port = raw_port

    db: Optional[Path] = None
    if "db" in parsed:
        db = _validate_contained_workspace_path(
            parsed["db"],
            field_name="db",
            workspace_root=workspace_root,
            config_display=display,
            target_kind="file",
        )

    assets: Optional[Path] = None
    if "assets" in parsed:
        assets = _validate_contained_workspace_path(
            parsed["assets"],
            field_name="assets",
            workspace_root=workspace_root,
            config_display=display,
            target_kind="file_or_dir",
        )

    decisions: Optional[Path] = None
    if "decisions" in parsed:
        decisions = _validate_contained_workspace_path(
            parsed["decisions"],
            field_name="decisions",
            workspace_root=workspace_root,
            config_display=display,
            target_kind="file_or_dir",
        )

    intel_cache_dir: Optional[Path] = None
    if "intel_cache_dir" in parsed:
        intel_cache_dir = _validate_contained_workspace_path(
            parsed["intel_cache_dir"],
            field_name="intel_cache_dir",
            workspace_root=workspace_root,
            config_display=display,
            target_kind="dir",
        )

    output_dir: Optional[Path] = None
    if "output_dir" in parsed:
        output_dir = _validate_contained_workspace_path(
            parsed["output_dir"],
            field_name="output_dir",
            workspace_root=workspace_root,
            config_display=display,
            target_kind="dir",
        )

    vex_paths: List[Path] = []
    if "vex" in parsed:
        raw_vex = parsed["vex"]
        if isinstance(raw_vex, str):
            vex_items: List[Any] = [raw_vex]
        elif isinstance(raw_vex, list):
            if len(raw_vex) > MAX_VEX_ENTRIES:
                raise WorkspaceConfigError(
                    diag_workspace_config_invalid(
                        f"Too many 'vex' entries in {display} (max {MAX_VEX_ENTRIES}).",
                        "Bounded VEX file lists prevent resource amplification.",
                        f"Reduce 'vex' in {display} to at most {MAX_VEX_ENTRIES} files.",
                        error_code="VPP_CONFIG_INVALID_VALUE",
                        details={"field": "vex", "config_path": display},
                    )
                )
            vex_items = raw_vex
        else:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Invalid 'vex' in {display}: expected a relative path string or list of path strings.",
                    f"TOML field 'vex' got unsupported type {type(raw_vex).__name__}.",
                    f"Set vex = [\"vex/vendor.openvex.json\"] in {display}.",
                    error_code="VPP_CONFIG_INVALID_TYPE",
                    details={"field": "vex", "config_path": display},
                )
            )
        for idx, v_item in enumerate(vex_items):
            vex_paths.append(
                _validate_contained_workspace_path(
                    v_item,
                    field_name=f"vex[{idx}]",
                    workspace_root=workspace_root,
                    config_display=display,
                    target_kind="file",
                )
            )

    # 4. Reject vpp.toml self-collisions, DuckDB sidecar (.wal/.tmp) collisions,
    #    and pairwise exact/ancestor-descendant containment collisions across all workspace targets
    collision_targets: List[Tuple[str, Path]] = [(WORKSPACE_CONFIG_FILENAME, resolved_cfg)]
    default_vpp_toml = workspace_root / WORKSPACE_CONFIG_FILENAME
    if _path_identity_key(default_vpp_toml) != _path_identity_key(resolved_cfg):
        collision_targets.append((WORKSPACE_CONFIG_FILENAME, default_vpp_toml))
    if db is not None:
        collision_targets.append(("db", db))
        collision_targets.append(("db.wal", Path(f"{db}.wal")))
        collision_targets.append(("db.tmp", Path(f"{db}.tmp")))
    for fname, fpath in (
        ("assets", assets),
        ("decisions", decisions),
        ("output_dir", output_dir),
        ("intel_cache_dir", intel_cache_dir),
    ):
        if fpath is not None:
            collision_targets.append((fname, fpath))
    for idx, vpath in enumerate(vex_paths):
        collision_targets.append((f"vex[{idx}]", vpath))

    collision = _find_first_path_collision(collision_targets)
    if collision is not None:
        first_field, second_field, relation = collision
        if first_field == WORKSPACE_CONFIG_FILENAME:
            raise WorkspaceConfigError(
                diag_workspace_config_invalid(
                    f"Refusing '{second_field}' colliding with {WORKSPACE_CONFIG_FILENAME} in {display}.",
                    "Workspace config path fields must not collide with or nest inside vpp.toml.",
                    f"Choose a distinct non-overlapping relative path for '{second_field}' inside {workspace_root.name}/.",
                    error_code="VPP_CONFIG_PATH_COLLISION",
                    details={
                        "field": second_field,
                        "collides_with": first_field,
                        "relation": relation,
                        "config_path": display,
                    },
                )
            )
        rel_desc = (
            "must not nest inside each other"
            if relation == "nested"
            else "must not point to the same path"
        )
        raise WorkspaceConfigError(
            diag_workspace_config_invalid(
                f"Path collision ({relation}) between '{first_field}' and '{second_field}' in {display}.",
                f"Distinct workspace targets (db, db.wal, db.tmp, assets, decisions, output_dir, intel_cache_dir, vex, {WORKSPACE_CONFIG_FILENAME}) {rel_desc}.",
                f"Assign distinct non-overlapping paths to '{first_field}' and '{second_field}' in {display}.",
                error_code="VPP_CONFIG_PATH_COLLISION",
                details={
                    "field": second_field,
                    "collides_with": first_field,
                    "relation": relation,
                    "config_path": display,
                },
            )
        )

    return WorkspaceConfig(
        config_path=resolved_cfg,
        workspace_root=workspace_root,
        version=version,
        db=db,
        assets=assets,
        decisions=decisions,
        vex=tuple(vex_paths),
        profile=profile,
        ml_mode=ml_mode,
        offline=offline,
        intel_cache_dir=intel_cache_dir,
        output_dir=output_dir,
        default_export_format=default_export_format,
        gui_port=gui_port,
        configured_keys=frozenset(configured_keys),
    )


def discover_and_load_workspace_config(
    start_dir: Optional[Path] = None,
    *,
    explicit_path: Optional[str | Path] = None,
    no_config: bool = False,
) -> Optional[WorkspaceConfig]:
    """Discover and load `vpp.toml` if present (or explicit), returning None when absent or `--no-config`."""
    found = discover_workspace_config(
        start_dir=start_dir,
        explicit_path=explicit_path,
        no_config=no_config,
    )
    if found is None:
        return None
    return load_workspace_config(found)


def build_effective_config_provenance(
    *,
    workspace_cfg: Optional[WorkspaceConfig],
    cli_explicit_dests: FrozenSet[str] = frozenset(),
    effective_values: Optional[Mapping[str, Any]] = None,
    applied_toml_keys: Optional[AbstractSet[str]] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Build per-setting provenance map (`cli` | `vpp.toml` | `default`) for debugging and `vpp config show`.
    """
    defaults: Dict[str, Any] = {
        "db": ".vpp.db",
        "assets": None,
        "decisions": None,
        "vex": [],
        "profile": "default",
        "ml_mode": None,
        "offline": False,
        "intel_cache_dir": None,
        "output_dir": None,
        "default_export_format": None,
        "gui_port": 8787,
    }
    dest_map: Dict[str, Tuple[str, ...]] = {
        "db": ("db",),
        "assets": ("assets",),
        "decisions": ("decisions",),
        "vex": ("vex",),
        "profile": ("profile",),
        "ml_mode": ("ml_mode",),
        "offline": ("offline",),
        "intel_cache_dir": ("intel_cache_dir",),
        "output_dir": ("output_dir",),
        "default_export_format": ("format", "default_export_format"),
        "gui_port": ("port", "gui_port"),
    }
    eff = dict(effective_values or {})
    effective_toml_keys: FrozenSet[str] = (
        frozenset(applied_toml_keys)
        if applied_toml_keys is not None
        else (workspace_cfg.configured_keys if workspace_cfg is not None else frozenset())
    )
    provenance: Dict[str, Dict[str, Any]] = {}
    for key, built_in in defaults.items():
        if any(d in cli_explicit_dests for d in dest_map[key]):
            src = "cli"
            val = eff.get(key, built_in)
        elif (
            workspace_cfg is not None
            and key in effective_toml_keys
            and key in workspace_cfg.configured_keys
        ):
            src = "vpp.toml"
            if key in eff:
                val = eff[key]
            else:
                raw_val = getattr(workspace_cfg, key)
                if isinstance(raw_val, Path):
                    val = str(raw_val)
                elif isinstance(raw_val, tuple):
                    val = [str(p) for p in raw_val]
                else:
                    val = raw_val
        else:
            src = "default"
            val = eff.get(key, built_in)
        if isinstance(val, Path):
            val = str(val)
        elif isinstance(val, tuple):
            val = [str(p) for p in val]
        provenance[key] = {"value": val, "source": src}
    return provenance


__all__ = [
    "ALLOWED_EXPORT_FORMATS",
    "ALLOWED_ML_MODES",
    "ALLOWED_PROFILES",
    "ALLOWED_WORKSPACE_CONFIG_KEYS",
    "FORBIDDEN_PRIVILEGED_KEYS",
    "MAX_DISCOVERY_DEPTH",
    "MAX_VEX_ENTRIES",
    "MAX_WORKSPACE_CONFIG_BYTES",
    "SUPPORTED_WORKSPACE_CONFIG_VERSION",
    "WORKSPACE_CONFIG_FILENAME",
    "WorkspaceConfig",
    "WorkspaceConfigError",
    "build_effective_config_provenance",
    "discover_and_load_workspace_config",
    "discover_workspace_config",
    "load_workspace_config",
]
