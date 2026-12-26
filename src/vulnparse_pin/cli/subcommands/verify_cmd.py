# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Dict, Optional

from vulnparse_pin.app.bootstrap import build_pfh
from vulnparse_pin.app.runtime_helpers import build_run_log
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.triage import (
    TRIAGE_HMAC_ENV, is_triage_evidence_manifest_dict, verify_triage_evidence_bundle,
)
from vulnparse_pin.triage.packager import MAX_MANIFEST_BYTES
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

_VERIFY_ENV_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")


def _st(value: Any, *, multiline: bool = False) -> str:
    return sanitize_terminal_text(value, multiline=multiline)


def _validate_cli_path(raw: Any, flag_name: str, *, required: bool = True) -> Optional[str]:
    """Validate a raw CLI path value before Path(...) conversion; reject None/empty/whitespace/NUL."""
    if raw is None:
        if required:
            raise VppError(f"{flag_name} must be a non-empty path without NUL bytes.", exit_code=2)
        return None
    raw_str = os.fspath(raw) if isinstance(raw, os.PathLike) else str(raw)
    if not isinstance(raw_str, str) or not raw_str.strip() or "\x00" in raw_str:
        raise VppError(f"{flag_name} must be a non-empty path without NUL bytes.", exit_code=2)
    return raw_str.strip()


def _build_verify_pfh(args: Any) -> PermFileHandler:
    import logging

    build_pfh_fn = _cmd_attr("build_pfh", build_pfh)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    build_run_log_fn = _cmd_attr("build_run_log", build_run_log)
    logger_cls = _cmd_attr("LoggerWrapper", LoggerWrapper)
    paths = app_paths_cls.resolve(portable=getattr(args, "portable", None))
    log_level = str(getattr(args, "log_level", "INFO") or "INFO").upper()
    silent_logger = logging.getLogger("vulnparse_pin.verify")
    if not silent_logger.handlers:
        silent_logger.addHandler(logging.NullHandler())
    silent_logger.propagate = False
    silent_logger.setLevel(getattr(logging, log_level, logging.INFO))

    pfh = build_pfh_fn(paths, silent_logger, args)

    if bool(getattr(args, "debug_path_policy", False)):
        print(f"\n[Path Policy]\n{_st(pfh.describe_policy(), multiline=True)}", file=sys.stderr)
        return pfh

    raw_log_file = getattr(args, "log_file", None)
    custom_log_requested = bool(
        raw_log_file
        and str(raw_log_file).strip()
        and str(raw_log_file).strip() != "vulnparse_pin.log"
    )
    if custom_log_requested:
        paths.ensure_dirs()
        run_log_name = build_run_log_fn(str(raw_log_file).strip())
        run_log_path = pfh.ensure_writable_file(
            paths.log_dir / Path(run_log_name).name,
            label="Verify Log File",
            create_parents=True,
            overwrite=True,
        )
        pfh.logger = logger_cls(str(run_log_path), log_level=log_level)

    return pfh


def _resolve_manifest_output_path(
    raw_path: Any,
    *,
    key: str,
    manifest_dir: Optional[Path],
    check_symlinks: bool,
    pfh: Optional[PermFileHandler],
    rel_path: Optional[str] = None,
) -> Path:
    from vulnparse_pin.utils.runmanifest import _resolve_output_artifact_path

    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    candidate = _resolve_output_artifact_path(
        str(raw_path),
        rel_path=rel_path,
        base_dir=manifest_dir,
        allow_relocated=True,
        allow_external=False,
    )

    if check_symlinks:
        check_sym_fn(candidate, label=f"output artifact '{key}'")
    if pfh is not None:
        candidate = Path(pfh.ensure_readable_file(candidate, label=f"output artifact '{key}'"))
    if not candidate.is_file():
        raise ValueError(f"Listed output artifact '{key}' is missing: {candidate}")
    return candidate


def _verify_listed_manifest_outputs(
    manifest: Dict[str, Any],
    rm_module: Any,
    *,
    pfh: Optional[PermFileHandler] = None,
    manifest_dir: Optional[Path] = None,
) -> None:
    """Verify non-null manifest output files exist on disk and match recorded SHA-256 hashes."""
    resolve_out_fn = _cmd_attr("_resolve_manifest_output_path", _resolve_manifest_output_path)
    verify_outputs_fn = getattr(rm_module, "verify_runmanifest_outputs", None)
    if callable(verify_outputs_fn):
        verify_outputs_fn(manifest, base_dir=manifest_dir, pfh=pfh)
        return

    outputs = manifest.get("outputs") or {}
    outputs_rel = manifest.get("outputs_rel") or {}
    output_hashes = manifest.get("output_hashes") or manifest.get("outputs_sha256") or {}
    if not isinstance(outputs, dict):
        return
    if not isinstance(outputs_rel, dict):
        raise ValueError("RunManifest validation failed: outputs_rel must be an object.")

    check_symlinks = True if pfh is None else bool(getattr(pfh, "forbid_symlinks_read", True))
    file_sha_fn = getattr(rm_module, "_file_sha256", None)
    checked_paths: Dict[str, Path] = {}
    for key, raw_path in outputs.items():
        if not raw_path:
            continue
        checked_paths[str(key)] = resolve_out_fn(
            raw_path,
            key=str(key),
            manifest_dir=manifest_dir,
            check_symlinks=check_symlinks,
            pfh=pfh,
            rel_path=str(outputs_rel[key]) if outputs_rel.get(key) else None,
        )

    if isinstance(output_hashes, dict):
        for key, expected_hash in output_hashes.items():
            if not expected_hash:
                continue
            out_path = checked_paths.get(str(key))
            if out_path is None:
                raw_path = outputs.get(key)
                if not raw_path:
                    raise ValueError(f"Output hash recorded for missing output key '{key}'.")
                out_path = resolve_out_fn(
                    raw_path,
                    key=str(key),
                    manifest_dir=manifest_dir,
                    check_symlinks=check_symlinks,
                    pfh=pfh,
                    rel_path=str(outputs_rel[key]) if outputs_rel.get(key) else None,
                )
            actual_hash = file_sha_fn(out_path) if callable(file_sha_fn) else None
            if not actual_hash or not hmac.compare_digest(str(expected_hash), str(actual_hash)):
                raise ValueError(
                    f"Output artifact '{key}' digest mismatch: expected {expected_hash}, got {actual_hash}"
                )


def _looks_like_triage_archive(path: Path) -> bool:
    low = path.name.lower()
    return low.endswith((".tar.gz", ".tgz", ".tar", ".zip"))


def _peek_is_triage_manifest_json(path: Path, pfh: PermFileHandler) -> bool:
    try:
        with pfh.open_for_read(path, mode="rb", label="Manifest file") as fh:
            raw = fh.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) > MAX_MANIFEST_BYTES:
            return False
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        return False
    return isinstance(parsed, dict) and is_triage_evidence_manifest_dict(parsed)


def run_verify_command(args: Any) -> int:
    import vulnparse_pin.utils.runmanifest as _rm

    build_verify_fn = _cmd_attr("_build_verify_pfh", _build_verify_pfh)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    verify_outputs_fn = _cmd_attr("_verify_listed_manifest_outputs", _verify_listed_manifest_outputs)
    verify_triage_fn = _cmd_attr("verify_triage_evidence_bundle", verify_triage_evidence_bundle)

    if bool(getattr(args, "debug_path_policy", False)):
        build_verify_fn(args)
        return 0

    raw_rm = _validate_cli_path(getattr(args, "runmanifest", None), "runmanifest", required=True)
    assert raw_rm is not None
    verify_path = Path(raw_rm)
    verify_fn = getattr(_rm, "verify_runmanifest", None) or getattr(_rm, "verify_runmanifest_file")
    try:
        pfh = build_verify_fn(args)
        forbid_sym_read = bool(getattr(pfh, "forbid_symlinks_read", True))
        if forbid_sym_read:
            check_sym_fn(verify_path, label="RunManifest file")

        delegate_triage = False
        readable_verify_path = verify_path
        if os.path.lexists(str(verify_path)):
            st_target = os.lstat(verify_path) if forbid_sym_read else os.stat(verify_path)
            if stat.S_ISDIR(st_target.st_mode):
                checked_dir = (
                    verify_path
                    if forbid_sym_read
                    else Path(pfh.ensure_readable_dir(verify_path, label="RunManifest directory"))
                )
                if forbid_sym_read:
                    pfh.ensure_readable_dir(verify_path, label="RunManifest directory")
                if os.path.lexists(str(checked_dir / "triage_evidence_manifest.json")):
                    delegate_triage = True
                    readable_verify_path = checked_dir
                else:
                    raise ValueError(
                        f"Directory does not contain triage_evidence_manifest.json: {verify_path}"
                    )
            elif stat.S_ISREG(st_target.st_mode):
                if forbid_sym_read:
                    if _looks_like_triage_archive(verify_path):
                        pfh.ensure_readable_file(verify_path, label="RunManifest file")
                        delegate_triage = True
                        readable_verify_path = verify_path
                else:
                    resolved_file = Path(pfh.ensure_readable_file(verify_path, label="RunManifest file"))
                    if _looks_like_triage_archive(verify_path) or _looks_like_triage_archive(resolved_file):
                        delegate_triage = True
                        readable_verify_path = resolved_file

        if not delegate_triage:
            readable_verify_path = Path(pfh.ensure_readable_file(verify_path, label="RunManifest file"))
            if _peek_is_triage_manifest_json(readable_verify_path, pfh):
                delegate_triage = True

        require_hmac = bool(getattr(args, "require_hmac", False))
        triage_hmac_env = getattr(args, "triage_hmac_env", None)

        if delegate_triage:
            mac_bytes: Optional[bytes] = None
            if triage_hmac_env is not None:
                mac_env_name = str(triage_hmac_env).strip()
                if not mac_env_name or not _VERIFY_ENV_NAME_RE.fullmatch(mac_env_name):
                    raise VppError(
                        "--triage-hmac-env must be a valid environment variable name.",
                        exit_code=2,
                    )
                raw_mac = os.environ.get(mac_env_name)
                if not raw_mac or not raw_mac.strip():
                    raise VppError(
                        f"Environment variable '{mac_env_name}' referenced by --triage-hmac-env is unset or empty.",
                        exit_code=2,
                    )
                mac_bytes = raw_mac.encode("utf-8")
            else:
                raw_mac = os.environ.get(TRIAGE_HMAC_ENV)
                if raw_mac and raw_mac.strip():
                    mac_bytes = raw_mac.encode("utf-8")
            res = verify_triage_fn(
                readable_verify_path,
                pfh=pfh,
                hmac_key=mac_bytes,
                require_hmac=require_hmac,
                fail_on="tamper",
            )
            if bool(res.get("verified")) and bool(res.get("integrity_ok")):
                print(
                    f"[OK] TriageEvidenceManifest verified: {_st(verify_path)} "
                    f"(triage_id={_st(res.get('triage_id'))}, verdict={_st(res.get('verdict'))}, "
                    f"files={_st(res.get('files_verified'))}, hmac={_st(res.get('hmac_verified'))})"
                )
                return 0
            err_msg = "; ".join(str(e) for e in (res.get("errors") or [])) or str(
                res.get("failure_reason") or "verification failed"
            )
            print(
                f"[FAIL] TriageEvidenceManifest verification failed: {_st(verify_path)}: {_st(err_msg)}",
                file=sys.stderr,
            )
            return 1

        if require_hmac or triage_hmac_env is not None:
            raise VppError(
                "Refusing --require-hmac / --triage-hmac-env on a RunManifest target: "
                "HMAC signature verification applies only to TriageEvidenceManifest@1.0 bundles.",
                exit_code=2,
            )

        try:
            manifest = verify_fn(readable_verify_path, pfh=pfh)
        except TypeError:
            try:
                manifest = verify_fn(readable_verify_path)
            except TypeError:
                manifest = _rm.verify_runmanifest_file(readable_verify_path, pfh=pfh)
        verify_outputs_fn(
            manifest, _rm, pfh=pfh, manifest_dir=readable_verify_path.parent
        )
        entry_count = manifest.get("decision_ledger", {}).get("entry_count", 0)
        print(f"[OK] RunManifest verified: {_st(verify_path)} (entries={_st(entry_count)})")
        return 0
    except (ValueError, OSError, FilePathError, FilePermissionError) as exc:
        print(
            f"[FAIL] RunManifest verification failed: {_st(verify_path)}: {_st(exc, multiline=True)}",
            file=sys.stderr,
        )
        return 1
