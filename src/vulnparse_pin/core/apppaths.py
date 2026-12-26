# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations
import errno
import os
import stat
import sys
from typing import TYPE_CHECKING, Tuple
from dataclasses import dataclass
from pathlib import Path
from vulnparse_pin import __version__
from vulnparse_pin.core.config_source import ConfigSource
from vulnparse_pin.core.config_validator import ConfigValidator
from vulnparse_pin.core.config_projector import ConfigProjector
from vulnparse_pin.io.pfhandler import _is_trusted_darwin_root_symlink
from vulnparse_pin.storage.db import mkdir_parents_pinned, open_dir_pinned_nofollow

if TYPE_CHECKING:
    from vulnparse_pin.core.classes.dataclass import RunContext


try:
    from platformdirs import user_data_dir
except ImportError as e:
    raise RuntimeError(
        "Missing dependency: platformdirs. Install with pip install platformdirs"
    ) from e

APP_NAME = "VulnParse-Pin"
APP_AUTHOR = False

def _truthy_env(name: str) -> bool:
    v = os.getenv(name, "").strip().lower()
    return v in {"1", "true", "yes", "y", "on"}

def _portable_base() -> Path:
    """
    Decide where portable 'data/' lives.
    - If frozen (Pyinstaller), use directory of executable.
    - Else use current working directory or script dir.
    """
    # PyInstaller
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent

    # Run from source/venv/etc
    return Path.cwd().resolve()

@dataclass
class AppPaths:
    portable: bool
    base_dir: Path          # OS-native base or portable base
    config_dir: Path
    data_dir: Path
    cache_dir: Path
    log_dir: Path
    output_dir: Path
    nvd_dir: Path
    nvd_feeds_dir: Path
    kev_dir: Path
    epss_dir: Path
    exploitdb_dir: Path

    @classmethod
    def resolve(
        cls,
        *,
        portable: bool | None = None,
        version: str | None = None,
        cache_dir_override: Path | str | None = None,
    ) -> "AppPaths":
        if version is None:
            version = __version__

        if portable is None:
            portable = _truthy_env("VULNPARSE_PIN_PORTABLE")

        if portable:
            base = _portable_base()
            data_root = base / "data"
            version_root = data_root / "versions" / version
            config_dir = version_root / "config"
            data_dir = data_root
            cache_dir = data_root / "cache"
            log_dir = data_root / "logs"
            output_dir = version_root / "outputs"
        else:
            data_dir = Path(user_data_dir(APP_NAME, APP_AUTHOR))
            version_root = data_dir / "versions" / version
            config_dir = version_root / "config"
            cache_dir = data_dir / "cache"
            log_dir = data_dir / "logs"
            output_dir = version_root / "outputs"
            base = data_dir

        if cache_dir_override is not None:
            override_path = (
                cache_dir_override
                if isinstance(cache_dir_override, Path)
                else Path(str(cache_dir_override))
            )
            safe_cache = _assert_no_symlink_components(
                override_path,
                label="Intel Cache Directory",
            )
            if safe_cache == safe_cache.parent:
                raise ValueError(
                    f"Refusing filesystem root as Intel Cache Directory: {safe_cache}"
                )
            try:
                st_cache = os.lstat(safe_cache)
            except FileNotFoundError:
                st_cache = None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                    raise ValueError(
                        f"Refusing symlink loop in Intel Cache Directory: {safe_cache}"
                    ) from exc
                raise ValueError(
                    f"Could not inspect Intel Cache Directory: {safe_cache} ({exc})"
                ) from exc
            if st_cache is not None:
                if stat.S_ISLNK(st_cache.st_mode):
                    raise ValueError(f"Refusing symlink in Intel Cache Directory: {safe_cache}")
                if not stat.S_ISDIR(st_cache.st_mode):
                    raise ValueError(
                        f"Expected directory for Intel Cache Directory, found non-directory: {safe_cache}"
                    )
                if os.name == "posix" and bool(st_cache.st_mode & stat.S_IWOTH):
                    raise ValueError(
                        f"Refusing world-writable Intel Cache Directory: {safe_cache}"
                    )
            elif os.name == "posix":
                probe = safe_cache.parent
                while True:
                    try:
                        st_anc = os.lstat(probe)
                    except FileNotFoundError:
                        if probe == probe.parent:
                            break
                        probe = probe.parent
                        continue
                    except OSError as exc:
                        raise ValueError(
                            f"Could not inspect parent of Intel Cache Directory: {probe} ({exc})"
                        ) from exc
                    if stat.S_ISLNK(st_anc.st_mode):
                        raise ValueError(
                            f"Refusing symlink parent for Intel Cache Directory: {probe}"
                        )
                    if not stat.S_ISDIR(st_anc.st_mode):
                        raise ValueError(
                            f"Expected directory parent for Intel Cache Directory, found non-directory: {probe}"
                        )
                    if bool(st_anc.st_mode & stat.S_IWOTH) and not bool(st_anc.st_mode & stat.S_ISVTX):
                        raise ValueError(
                            f"Refusing world-writable non-sticky parent for Intel Cache Directory: {probe}"
                        )
                    break
            cache_dir = safe_cache

        nvd_dir = cache_dir / "nvd"
        nvd_feeds_dir = nvd_dir / "feeds"
        kev_dir = cache_dir / "kev"
        epss_dir = cache_dir / "epss"
        exploitdb_dir = cache_dir / "exploit_db"

        return cls(
            portable = portable,
            base_dir = base,
            config_dir = config_dir,
            data_dir = data_dir,
            cache_dir = cache_dir,
            log_dir = log_dir,
            output_dir = output_dir,
            nvd_dir = nvd_dir,
            nvd_feeds_dir = nvd_feeds_dir,
            kev_dir = kev_dir,
            epss_dir = epss_dir,
            exploitdb_dir = exploitdb_dir,
        )

    def ensure_dirs(self) -> None:
        """
        Create req'd application directories and apply best-effort permission hardening.
        """
        dirs = {
            self.config_dir: 0o700,     # Sensitive - Keep this to power users.
            self.cache_dir: 0o700,      # Sensitive - No one really needs to dig in here other than the owner(power user).
            self.log_dir: 0o700,        # Senstive, but Users of same group can read(e.g., Sysadmins).
            self.output_dir: 0o750,     # Self explainable
            self.nvd_dir: 0o700,
            self.nvd_feeds_dir: 0o700,
            self.kev_dir: 0o700,
            self.epss_dir: 0o700,
            self.exploitdb_dir: 0o700,
        }

        for path, mode in dirs.items():
            safe_path = _assert_no_symlink_components(path, label="Application directory")
            try:
                st_existing = os.lstat(safe_path)
            except FileNotFoundError:
                st_existing = None
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"Refusing symlink loop in Application directory: {safe_path}") from exc
                raise ValueError(f"Could not inspect Application directory: {safe_path} ({exc})") from exc
            if st_existing is not None:
                if stat.S_ISLNK(st_existing.st_mode):
                    raise ValueError(f"Refusing symlink in Application directory: {safe_path}")
                if not stat.S_ISDIR(st_existing.st_mode):
                    raise ValueError(f"Expected directory for Application directory, found non-directory: {safe_path}")

            mkdir_parents_pinned(
                safe_path,
                mode=mode,
                label="Application directory",
                error_cls=ValueError,
            )
            _harden_dir(safe_path, mode)

    def config_path_yaml(self) -> Path:
        return self.config_dir / "config.yaml"

    def config_path_scoring(self) -> Path:
        return self.config_dir / "scoring.json"

    def config_path_topn(self) -> Path:
        return self.config_dir / "tn_triage.json"


def ensure_user_configs(paths: AppPaths) -> Tuple[Path, Path, Path]:
    """
    Backward-compatible wrapper: ensure config files exist.
    Delegates to ConfigSource for file provisioning.
    """
    file_set = ConfigSource.ensure_files(paths)
    return file_set.global_yaml, file_set.scoring_json, file_set.topn_json

def load_config(ctx: "RunContext") -> Tuple[dict, dict, dict]:
    """
    Loads config files for VulnParse-Pin.
    - Global Config: config.yaml
    - Scoring Config: scoring.json
    - TopN Config: tn_triage.json

    :param ctx: RunContext with paths and PFH handler.
    :type ctx: RunContext
    :return: Returns tuple of (global_config, scoring_config, topn_config) dicts.
    :rtype: Tuple[dict, dict, dict]
    """
    files = ConfigSource.ensure_files(ctx.paths)
    payloads = ConfigSource.read_payloads(ctx, files)
    validation = ConfigValidator.validate(ctx, payloads)
    bundle = ConfigProjector.project(validation)
    return bundle.global_config, bundle.scoring_config, bundle.topn_config

def _assert_no_symlink_components(path: Path, *, label: str = "Application directory") -> Path:
    """
    Walk every ancestor and target component with os.lstat and fail closed on symlinks,
    exempting ONLY root-owned Darwin Signed System Volume root symlinks
    (`/var -> private/var`, `/tmp -> private/tmp`, `/etc -> private/etc`).
    """
    raw_str = str(path)
    if "\x00" in raw_str or not raw_str.strip():
        raise ValueError(f"{label} path must be non-empty and must not contain NUL bytes.")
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
                raise ValueError(f"Could not inspect {label} for symlinks: {cur} ({exc})") from exc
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
            raise ValueError(f"Could not inspect {label} for symlinks: {cur} ({exc})") from exc
        if stat.S_ISLNK(st.st_mode):
            darwin_target = _is_trusted_darwin_root_symlink(cur, st)
            if darwin_target is not None:
                cur = darwin_target
                continue
            raise ValueError(f"Refusing symlink in {label}: {cur}")
    return cur


def _harden_dir(path: Path, mode: int) -> None:
    """
    Fail-closed POSIX permission hardening via pinned O_DIRECTORY | O_NOFOLLOW traversal + os.fchmod.
    Still validates symlink components on all platforms; chmod is a no-op on Windows.
    """
    safe_path = _assert_no_symlink_components(path, label="Application directory")
    if os.name == "nt":
        return

    try:
        fd = open_dir_pinned_nofollow(
            safe_path,
            label="Application directory",
            error_cls=ValueError,
        )
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f"Refusing symlink or non-directory in Application directory: {safe_path}") from exc
        if exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS):
            raise PermissionError(
                exc.errno,
                "Invalid permissions. Unable to set permission mode on path.",
                str(safe_path),
            ) from exc
        raise

    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Refusing non-directory in Application directory: {safe_path}")
        current = stat.S_IMODE(st.st_mode)
        if current != mode:
            try:
                os.fchmod(fd, mode)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS):
                    raise PermissionError(
                        exc.errno,
                        "Invalid permissions. Unable to set permission mode on path.",
                        str(safe_path),
                    ) from exc
                raise
    finally:
        os.close(fd)
