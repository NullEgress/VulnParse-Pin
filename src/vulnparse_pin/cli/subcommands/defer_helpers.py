# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Validation, scope-checking, and triage-manifest helpers for ``vpp defer``."""

from __future__ import annotations

from datetime import datetime, timezone
import inspect
import os
from pathlib import Path
import re
import shlex
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

from vulnparse_pin.app.runtime_helpers import validate_uncreated_ancestor
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import _authorize_existing_db_path
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.deferral_tx import ABSENT_OCC_SENTINEL, _normalize_occ_sha256_hex
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import _table_exists
from vulnparse_pin.triage import TRIAGE_HMAC_ENV, VERDICT_CLEAN
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text


_DEFER_CVE_RE = re.compile(r"\ACVE-\d{4}-\d{4,}\Z", re.IGNORECASE)
_DEFER_ENV_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_DEFER_VALID_STATUSES = ("deferred", "accepted", "mitigated")
_REQUIRED_DEFER_FLAGS: Tuple[Tuple[str, str], ...] = (
    ("asset_pattern", "--asset"),
    ("cve_or_rule_id", "--id"),
    ("status", "--status"),
    ("owner", "--owner"),
    ("rationale", "--rationale"),
)
_DEFER_NON_TTY_EXAMPLE = (
    'vpp defer --asset "web-01" --id CVE-2024-0001 --status deferred '
    "--owner secops@example.com --expires 2027-01-01 --in-kev false "
    '--rationale "Compensating WAF control"'
)
_SUPPRESSED_DECISION_STATUSES = (
    "deferred_valid",
    "accepted_valid",
    "mitigated",
    "deferred",
    "accepted",
    "vex_not_affected",
)


def _resolve_defer_app_paths(app_paths_cls: Any, args: Any) -> AppPaths:
    portable = getattr(args, "portable", None)
    cache_override = getattr(args, "intel_cache_dir", None)
    resolve_fn = app_paths_cls.resolve
    if cache_override is not None:
        try:
            sig = inspect.signature(resolve_fn)
            accepts_override = any(
                p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "cache_dir_override"
                for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            accepts_override = False
        if accepts_override:
            return resolve_fn(portable=portable, cache_dir_override=cache_override)
    return resolve_fn(portable=portable)


def _build_reproducible_defer_command(
    args: Any,
    saved: Dict[str, Any],
    *,
    output_fragment: Optional[str],
    fragment_dir: Optional[str],
    dec_str: Optional[str],
    db_arg: Optional[str],
    requested_run_id: Optional[str],
    triage_manifest_arg: Optional[str],
    triage_hmac_env: Optional[str],
    require_hmac: bool,
) -> str:
    """Construct an exact, shell-quoted (`shlex.quote`) non-interactive CLI command reproducing the decision."""
    tokens: List[str] = ["vpp", "defer", "--non-interactive"]
    if bool(getattr(args, "portable", False)):
        tokens.append("--portable")
    if bool(getattr(args, "no_config", False)):
        tokens.append("--no-config")
    elif getattr(args, "config", None) is not None:
        cfg_raw = getattr(args, "config", None)
        cfg_clean = sanitize_terminal_text(
            os.fspath(cfg_raw) if isinstance(cfg_raw, os.PathLike) else cfg_raw,
            multiline=False,
        ).strip()
        if cfg_clean:
            tokens.extend(["--config", cfg_clean])
    if bool(getattr(args, "enforce_root_read", False)):
        tokens.append("--enforce-root-read")

    explicit_cli_dests = getattr(args, "_explicit_cli_dests", ()) or ()
    log_level_raw = getattr(args, "log_level", None)
    if "log_level" in explicit_cli_dests and log_level_raw is not None:
        log_level_clean = sanitize_terminal_text(log_level_raw, multiline=False).strip()
        if log_level_clean:
            tokens.extend(["--log-level", log_level_clean])
    log_file_raw = getattr(args, "log_file", None)
    if "log_file" in explicit_cli_dests and log_file_raw is not None:
        log_file_clean = sanitize_terminal_text(
            os.fspath(log_file_raw) if isinstance(log_file_raw, os.PathLike) else log_file_raw,
            multiline=False,
        ).strip()
        if log_file_clean:
            tokens.extend(["--log-file", log_file_clean])
    if "no_nvd" in explicit_cli_dests and bool(getattr(args, "no_nvd", False)):
        tokens.append("--no-nvd")
    if (
        (
            "forbid_symlinks_read" in explicit_cli_dests
            and not bool(getattr(args, "forbid_symlinks_read", True))
        )
        or (
            "allow_symlinks_read" in explicit_cli_dests
            and (
                bool(getattr(args, "allow_symlinks_read", False))
                or not bool(getattr(args, "forbid_symlinks_read", True))
            )
        )
    ):
        tokens.append("--allow-symlinks-read")
    fm_raw = getattr(args, "file_mode", None)
    if "file_mode" in explicit_cli_dests and fm_raw is not None:
        fm_clean = (
            f"0o{fm_raw:03o}"
            if isinstance(fm_raw, int) and not isinstance(fm_raw, bool)
            else sanitize_terminal_text(fm_raw, multiline=False).strip()
        )
        if fm_clean:
            tokens.extend(["--file-mode", fm_clean])
    dm_raw = getattr(args, "dir_mode", None)
    if "dir_mode" in explicit_cli_dests and dm_raw is not None:
        dm_clean = (
            f"0o{dm_raw:03o}"
            if isinstance(dm_raw, int) and not isinstance(dm_raw, bool)
            else sanitize_terminal_text(dm_raw, multiline=False).strip()
        )
        if dm_clean:
            tokens.extend(["--dir-mode", dm_clean])

    tokens.extend(["--asset", sanitize_terminal_text(saved.get("asset_pattern", ""), multiline=False).strip()])
    if saved.get("asset_id"):
        tokens.extend(["--asset-id", sanitize_terminal_text(saved["asset_id"], multiline=False).strip()])
    tokens.extend(["--id", sanitize_terminal_text(saved.get("cve_or_rule_id", ""), multiline=False).strip()])
    tokens.extend(["--status", sanitize_terminal_text(saved.get("status", "deferred"), multiline=False).strip()])
    tokens.extend(["--owner", sanitize_terminal_text(saved.get("owner", ""), multiline=False).strip()])

    if getattr(args, "decision_id", None) is not None:
        tokens.extend(["--decision-id", sanitize_terminal_text(saved.get("id", ""), multiline=False).strip()])
    if saved.get("expires_at"):
        tokens.extend(["--expires", sanitize_terminal_text(saved["expires_at"], multiline=False).strip()])

    assumptions = saved.get("assumptions")
    if isinstance(assumptions, dict):
        if "in_kev" in assumptions and assumptions["in_kev"] is not None:
            tokens.extend(["--in-kev", "true" if bool(assumptions["in_kev"]) else "false"])
        if "max_epss" in assumptions and assumptions["max_epss"] is not None:
            tokens.extend(["--max-epss", str(float(assumptions["max_epss"]))])
        if "max_epss_percentile" in assumptions and assumptions["max_epss_percentile"] is not None:
            tokens.extend(["--max-epss-percentile", str(float(assumptions["max_epss_percentile"]))])
        if "internet_facing" in assumptions and assumptions["internet_facing"] is not None:
            tokens.extend(["--internet-facing", "true" if bool(assumptions["internet_facing"]) else "false"])
        if "max_cvss" in assumptions and assumptions["max_cvss"] is not None:
            tokens.extend(["--max-cvss", str(float(assumptions["max_cvss"]))])

    if output_fragment is not None:
        tokens.extend(["--output-fragment", sanitize_terminal_text(output_fragment, multiline=False).strip()])
    elif fragment_dir is not None:
        tokens.extend(["--fragment-dir", sanitize_terminal_text(fragment_dir, multiline=False).strip()])
    elif dec_str is not None:
        tokens.extend(["--decisions", sanitize_terminal_text(dec_str, multiline=False).strip()])
        if db_arg is not None:
            tokens.extend(["--db", sanitize_terminal_text(db_arg, multiline=False).strip()])
        if requested_run_id:
            tokens.extend(["--run-id", sanitize_terminal_text(requested_run_id, multiline=False).strip()])

    if triage_manifest_arg is not None:
        tokens.extend(["--triage-manifest", sanitize_terminal_text(triage_manifest_arg, multiline=False).strip()])
    if triage_hmac_env is not None:
        tokens.extend(["--triage-hmac-env", sanitize_terminal_text(triage_hmac_env, multiline=False).strip()])
    if require_hmac:
        tokens.append("--require-hmac")

    tokens.extend(["--rationale", sanitize_terminal_text(saved.get("rationale", ""), multiline=True).strip()])
    return " ".join(shlex.quote(tok) for tok in tokens)


def _st(value: Any, *, multiline: bool = False) -> str:
    return sanitize_terminal_text(value, multiline=multiline)


def _collect_db_scope_identifiers(
    *,
    db_arg: Any,
    manifest_run_id: str,
    scope_asset_ids: List[str],
    scope_finding_ids: List[str],
    pfh: Any,
    requested_run_id: Any = None,
) -> tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:
    """Collect per-asset identifiers (lowercased) and per-finding non-CVE rule IDs from optional DB."""
    db_assets_by_aid: Dict[str, Set[str]] = {}
    db_rules_by_fid: Dict[str, Set[str]] = {}
    if db_arg is None or not manifest_run_id:
        return db_assets_by_aid, db_rules_by_fid
    raw_db = _validate_cli_path(db_arg, "--db", required=False)
    if raw_db is None:
        return db_assets_by_aid, db_rules_by_fid
    cand_db = Path(raw_db).expanduser()
    if not os.path.lexists(str(cand_db)):
        if bool(str(requested_run_id or "").strip()) or raw_db != ".vpp.db":
            raise VppError(
                f"DuckDB workspace '{cand_db}' specified for triage scope attestation does not exist.",
                exit_code=2,
            )
        return db_assets_by_aid, db_rules_by_fid
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    try:
        ro_db_path = auth_db_fn(pfh, cand_db, read_only=True)
        with db_cls(ro_db_path, read_only=True) as ro_db:
            if scope_asset_ids and _table_exists(ro_db.conn, "assets"):
                for off in range(0, len(scope_asset_ids), 500):
                    chunk = scope_asset_ids[off : off + 500]
                    ph = ", ".join("?" for _ in chunk)
                    for row in ro_db.execute(
                        f"SELECT asset_id, hostname, ip_address, canonical_key FROM assets WHERE run_id = ? AND asset_id IN ({ph})",
                        [manifest_run_id, *chunk],
                    ).fetchall():
                        aid_s = str(row[0] or "").strip()
                        if not aid_s:
                            continue
                        bucket = db_assets_by_aid.setdefault(aid_s, set())
                        for val in row:
                            s = str(val or "").strip()
                            if s:
                                bucket.add(s.lower())
            if scope_finding_ids and _table_exists(ro_db.conn, "findings"):
                for off in range(0, len(scope_finding_ids), 500):
                    chunk = scope_finding_ids[off : off + 500]
                    ph = ", ".join("?" for _ in chunk)
                    for fid_v, pcve_v in ro_db.execute(
                        f"SELECT finding_id, primary_cve FROM findings WHERE run_id = ? AND finding_id IN ({ph})",
                        [manifest_run_id, *chunk],
                    ).fetchall():
                        fid_s = str(fid_v or "").strip()
                        if not fid_s:
                            continue
                        bucket = db_rules_by_fid.setdefault(fid_s, {fid_s})
                        pcve_s = str(pcve_v or "").strip()
                        if pcve_s:
                            bucket.add(pcve_s)
            if scope_finding_ids and _table_exists(ro_db.conn, "finding_evidence"):
                for off in range(0, len(scope_finding_ids), 500):
                    chunk = scope_finding_ids[off : off + 500]
                    ph = ", ".join("?" for _ in chunk)
                    for fid_v, sig_v in ro_db.execute(
                        f"SELECT DISTINCT finding_id, scanner_sig FROM finding_evidence WHERE run_id = ? AND finding_id IN ({ph}) AND scanner_sig IS NOT NULL",
                        [manifest_run_id, *chunk],
                    ).fetchall():
                        fid_s = str(fid_v or "").strip()
                        sig_s = str(sig_v or "").strip()
                        if fid_s and sig_s:
                            db_rules_by_fid.setdefault(fid_s, {fid_s}).add(sig_s)
    except VppError:
        raise
    except Exception as exc:
        raise VppError(
            f"Failed to query DuckDB '{cand_db}' for triage scope attestation: {exc}",
            exit_code=2,
        ) from exc
    return db_assets_by_aid, db_rules_by_fid


def _validate_cli_path(raw: Any, flag_name: str, *, required: bool = True) -> Optional[str]:
    """Validate a raw CLI path string before Path(...) conversion; reject None/empty/whitespace/NUL."""
    if raw is None:
        if required:
            raise VppError(f"{flag_name} must be a non-empty path without NUL bytes.", exit_code=2)
        return None
    raw_str = os.fspath(raw) if isinstance(raw, os.PathLike) else str(raw)
    if not isinstance(raw_str, str) or not raw_str.strip() or "\x00" in raw_str:
        raise VppError(f"{flag_name} must be a non-empty path without NUL bytes.", exit_code=2)
    return raw_str.strip()


def _validate_uncreated_target_before_occ(
    pfh: Any,
    raw_path: Path,
    *,
    label: str,
    is_dir: bool,
) -> None:
    """Validate symlinks and writable nearest existing ancestor without creating directories."""
    unresolved = (
        pfh._to_unresolved_abs_path(raw_path)
        if hasattr(pfh, "_to_unresolved_abs_path")
        else (raw_path if raw_path.is_absolute() else Path(os.getcwd()) / raw_path)
    )
    if getattr(pfh, "forbid_symlinks_write", True) and hasattr(pfh, "_inspect_raw_symlinks"):
        pfh._inspect_raw_symlinks(unresolved, label=label, op="write", raise_on_error=True)
    try:
        validate_uncreated_ancestor(
            unresolved,
            label=label,
            require_write=True,
            forbid_symlinks=getattr(pfh, "forbid_symlinks_write", True),
            is_dir_target=is_dir,
        )
    except Exception as exc:
        raise ValueError(str(exc)) from exc


def _stdin_is_interactive_tty() -> bool:
    """Return True only when sys.stdin is an open interactive TTY; fail closed on closed/broken streams."""
    stream = sys.stdin
    if stream is None:
        return False
    try:
        if bool(getattr(stream, "closed", False)):
            return False
        isatty_fn = getattr(stream, "isatty", None)
        if not callable(isatty_fn):
            return False
        return bool(isatty_fn())
    except (AttributeError, ValueError, OSError):
        return False


def _normalize_defer_decision_args(
    args: Any,
    make_dec_id_fn: Any,
) -> Tuple[
    Optional[str],
    Optional[str],
    Optional[str],
    Optional[str],
    Optional[str],
    bool,
    str,
    str,
    Dict[str, Any],
    Optional[str],
    bool,
    Optional[str],
]:
    output_fragment = _validate_cli_path(
        getattr(args, "output_fragment", None), "--output-fragment", required=False
    )
    fragment_dir = _validate_cli_path(
        getattr(args, "fragment_dir", None), "--fragment-dir", required=False
    )
    db_arg = _validate_cli_path(getattr(args, "db", None), "--db", required=False)
    triage_manifest_arg = _validate_cli_path(
        getattr(args, "triage_manifest", None), "--triage-manifest", required=False
    )

    if output_fragment is not None and fragment_dir is not None:
        raise VppError("--output-fragment and --fragment-dir are mutually exclusive.", exit_code=2)

    expected_sha256 = getattr(args, "expected_sha256", None)
    norm_expected_sha256: Optional[str] = None
    if expected_sha256 is not None:
        if (
            isinstance(expected_sha256, str)
            and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in expected_sha256)
            and expected_sha256.strip().lower() == ABSENT_OCC_SENTINEL
        ):
            norm_expected_sha256 = ABSENT_OCC_SENTINEL
        else:
            try:
                exp_hex = _normalize_occ_sha256_hex(
                    expected_sha256,
                    field_name="--expected-sha256",
                )
            except ValueError as exc:
                raise VppError(str(exc), exit_code=2) from exc
            norm_expected_sha256 = f"sha256:{exp_hex}"

    is_fragment_export = output_fragment is not None or fragment_dir is not None
    if is_fragment_export:
        if db_arg is not None:
            raise VppError(
                "--output-fragment/--fragment-dir is a zero-DB-write GitOps export and cannot be combined "
                "with --db; pass --decisions <decisions.d/> --db <workspace.db> to update both.",
                exit_code=2,
            )
        if norm_expected_sha256 is not None:
            raise VppError(
                "--expected-sha256 cannot be combined with --output-fragment/--fragment-dir because "
                "fragment export does not mutate --decisions.",
                exit_code=2,
            )

    status_clean = sanitize_terminal_text(getattr(args, "status", ""), multiline=False).strip().lower()
    if status_clean not in _DEFER_VALID_STATUSES:
        raise VppError(
            f"--status must be one of: {', '.join(_DEFER_VALID_STATUSES)}.",
            exit_code=2,
        )

    asset_pattern_clean = sanitize_terminal_text(args.asset_pattern, multiline=False).strip()
    cve_or_rule_clean = sanitize_terminal_text(args.cve_or_rule_id, multiline=False).strip()
    rationale_clean = sanitize_terminal_text(args.rationale, multiline=True).strip()
    owner_clean = sanitize_terminal_text(args.owner, multiline=False).strip()
    for req_label, req_val in (
        ("--asset", asset_pattern_clean),
        ("--id", cve_or_rule_clean),
        ("--rationale", rationale_clean),
        ("--owner", owner_clean),
    ):
        if not req_val:
            raise VppError(
                f"{req_label} must be a non-empty value after terminal/control character sanitization.",
                exit_code=2,
            )

    raw_dec_id = getattr(args, "decision_id", None)
    if raw_dec_id is not None:
        dec_id = sanitize_terminal_text(raw_dec_id, multiline=False).strip()
        if not dec_id:
            raise VppError(
                "--decision-id must be a non-empty identifier after terminal/control character sanitization.",
                exit_code=2,
            )
    else:
        dec_id = make_dec_id_fn(cve_or_rule_clean, asset_pattern_clean)

    entry: Dict[str, Any] = {
        "id": dec_id,
        "asset_pattern": asset_pattern_clean,
        "cve_or_rule_id": cve_or_rule_clean,
        "status": status_clean,
        "rationale": rationale_clean,
        "owner": owner_clean,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    }
    raw_asset_id = getattr(args, "asset_id", None)
    pinned_asset_id: Optional[str] = None
    if raw_asset_id is not None:
        pinned_asset_id = sanitize_terminal_text(raw_asset_id, multiline=False).strip()
        if not pinned_asset_id:
            raise VppError(
                "--asset-id must be a non-empty asset identifier after terminal/control character sanitization.",
                exit_code=2,
            )
        entry["asset_id"] = pinned_asset_id
    if getattr(args, "expires_at", None):
        entry["expires_at"] = str(args.expires_at)

    assumptions: Dict[str, Any] = {}
    if getattr(args, "in_kev", None) is not None:
        assumptions["in_kev"] = bool(args.in_kev)
    if getattr(args, "max_epss", None) is not None:
        assumptions["max_epss"] = float(args.max_epss)
    if getattr(args, "max_epss_percentile", None) is not None:
        assumptions["max_epss_percentile"] = float(args.max_epss_percentile)
    if getattr(args, "internet_facing", None) is not None:
        assumptions["internet_facing"] = bool(args.internet_facing)
    if getattr(args, "max_cvss", None) is not None:
        assumptions["max_cvss"] = float(args.max_cvss)
    if assumptions:
        entry["assumptions"] = assumptions

    require_hmac = bool(getattr(args, "require_hmac", False))
    triage_hmac_env = getattr(args, "triage_hmac_env", None)
    if triage_manifest_arg is None and (require_hmac or triage_hmac_env is not None):
        raise VppError(
            "--require-hmac and --triage-hmac-env on 'vpp defer' require --triage-manifest.",
            exit_code=2,
        )

    return (
        output_fragment,
        fragment_dir,
        db_arg,
        triage_manifest_arg,
        norm_expected_sha256,
        is_fragment_export,
        asset_pattern_clean,
        cve_or_rule_clean,
        entry,
        pinned_asset_id,
        require_hmac,
        triage_hmac_env,
    )


def _verify_defer_triage_manifest(
    args: Any,
    *,
    triage_manifest_arg: str,
    triage_hmac_env: Optional[str],
    require_hmac: bool,
    pfh: Any,
    verify_triage_fn: Any,
    asset_pattern_clean: str,
    cve_or_rule_clean: str,
    pinned_asset_id: Optional[str],
    entry: Dict[str, Any],
) -> None:
    tm_path = Path(triage_manifest_arg).expanduser()
    mac_bytes: Optional[bytes] = None
    if triage_hmac_env is not None:
        mac_env_name = str(triage_hmac_env).strip()
        if not mac_env_name or not _DEFER_ENV_NAME_RE.fullmatch(mac_env_name):
            raise VppError("--triage-hmac-env must be a valid environment variable name.", exit_code=2)
        raw_mac = os.environ.get(mac_env_name)
        if not raw_mac or not raw_mac.strip():
            raise VppError(
                f"Environment variable '{mac_env_name}' referenced by --triage-hmac-env is unset or empty.",
                exit_code=2,
            )
        mac_bytes = raw_mac.encode("utf-8")
    else:
        env_mac_val = os.environ.get(TRIAGE_HMAC_ENV)
        if env_mac_val and env_mac_val.strip():
            mac_bytes = env_mac_val.encode("utf-8")
    try:
        vres = verify_triage_fn(
            tm_path,
            pfh=pfh,
            hmac_key=mac_bytes,
            require_hmac=require_hmac,
            fail_on="suspicious",
        )
    except Exception as exc:
        raise VppError(
            f"--triage-manifest verification failed for '{tm_path}': {exc}",
            exit_code=2,
        ) from exc
    if not bool(vres.get("integrity_ok")):
        err_detail = "; ".join(str(e) for e in (vres.get("errors") or [])) or "integrity check failed"
        raise VppError(
            f"Refusing tampered or invalid --triage-manifest '{tm_path}': {err_detail}",
            exit_code=2,
        )
    verdict_val = str(vres.get("verdict") or "").strip()
    if verdict_val != VERDICT_CLEAN:
        raise VppError(
            f"Refusing --triage-manifest '{tm_path}': verdict is '{verdict_val or 'UNKNOWN'}' "
            f"(must be {VERDICT_CLEAN} to authorize BOD 26-04 deferral/waiver).",
            exit_code=2,
        )
    manifest_obj = vres.get("manifest") if isinstance(vres.get("manifest"), dict) else {}
    scope_obj = manifest_obj.get("scope") if isinstance(manifest_obj.get("scope"), dict) else {}
    scope_asset_ids = [
        str(a).strip() for a in (scope_obj.get("asset_ids") or []) if str(a or "").strip()
    ]
    scope_finding_ids = [
        str(f).strip() for f in (scope_obj.get("finding_ids") or []) if str(f or "").strip()
    ]
    if not scope_asset_ids:
        raise VppError(
            f"Refusing --triage-manifest '{tm_path}': manifest scope.asset_ids is empty.",
            exit_code=2,
        )
    plan_obj = vres.get("plan")
    if not isinstance(plan_obj, dict):
        raise VppError(
            f"Refusing --triage-manifest '{tm_path}': verified bundle is missing a sealed triage_plan.json.",
            exit_code=2,
        )
    manifest_run_id = str(vres.get("run_id") or manifest_obj.get("run_id") or "").strip()
    db_assets_by_aid, db_rules_by_fid = _collect_db_scope_identifiers(
        db_arg=getattr(args, "db", None),
        manifest_run_id=manifest_run_id,
        scope_asset_ids=scope_asset_ids,
        scope_finding_ids=scope_finding_ids,
        pfh=pfh,
        requested_run_id=getattr(args, "run_id", None),
    )
    raw_asset_pat = asset_pattern_clean
    if pinned_asset_id is not None and pinned_asset_id not in scope_asset_ids:
        raise VppError(
            f"Refusing --triage-manifest '{tm_path}': --asset-id '{pinned_asset_id}' "
            "is not covered by manifest scope.asset_ids.",
            exit_code=2,
        )
    if pinned_asset_id is None and any(ch in raw_asset_pat for ch in "*?["):
        raise VppError(
            f"Refusing wildcard --asset '{raw_asset_pat}' with --triage-manifest '{tm_path}': "
            "pass --asset-id explicitly to pin a verified manifest asset.",
            exit_code=2,
        )

    cve_target = cve_or_rule_clean
    is_cve_target = bool(_DEFER_CVE_RE.fullmatch(cve_target))
    scope_cves_upper = {str(c).strip().upper() for c in (scope_obj.get("cves") or ()) if str(c or "").strip()}
    scope_fids_set = set(scope_finding_ids)
    plan_targets = [t for t in (plan_obj.get("targets") or ()) if isinstance(t, dict)]
    if not plan_targets:
        raise VppError(
            f"Refusing --triage-manifest '{tm_path}': sealed triage_plan.json contains no verified targets.",
            exit_code=2,
        )

    matched_asset_any = False
    matched_pair = False
    for tgt in plan_targets:
        t_aid = str(tgt.get("asset_id") or "").strip()
        if not t_aid or t_aid not in scope_asset_ids:
            continue
        if pinned_asset_id is not None:
            asset_ok = t_aid == pinned_asset_id
        else:
            t_idents: Set[str] = {t_aid.lower()} | db_assets_by_aid.get(t_aid, set())
            for k in ("asset_id", "hostname", "ip_address", "safe_asset_slug"):
                v = str(tgt.get(k) or "").strip()
                if v:
                    t_idents.add(v.lower())
            asset_ok = bool(raw_asset_pat) and raw_asset_pat.lower() in t_idents
        if not asset_ok:
            continue
        matched_asset_any = True
        if is_cve_target:
            t_cves = {str(c).strip().upper() for c in (tgt.get("cves") or ()) if str(c or "").strip()}
            id_ok = cve_target.upper() in t_cves and cve_target.upper() in scope_cves_upper
        else:
            t_fids = {
                f for f in (str(x).strip() for x in (tgt.get("finding_ids") or ()))
                if f and f in scope_fids_set
            }
            t_rules: Set[str] = set(t_fids)
            for fid_k in t_fids:
                t_rules.update(db_rules_by_fid.get(fid_k, ()))
            id_ok = bool(cve_target) and cve_target in t_rules
        if id_ok:
            matched_pair = True
            break
    if not matched_asset_any:
        raise VppError(
            f"Refusing --triage-manifest '{tm_path}': asset '{pinned_asset_id or raw_asset_pat}' "
            "does not match any verified target in the sealed triage plan.",
            exit_code=2,
        )
    if not matched_pair:
        raise VppError(
            f"Refusing --triage-manifest '{tm_path}': identifier '{cve_target}' "
            f"is not paired with asset '{pinned_asset_id or raw_asset_pat}' in the sealed triage plan.",
            exit_code=2,
        )

    integrity_obj = manifest_obj.get("integrity") if isinstance(manifest_obj.get("integrity"), dict) else {}
    payload_sha = str(integrity_obj.get("payload_sha256") or "").strip()
    triage_id_val = str(vres.get("triage_id") or manifest_obj.get("triage_id") or "").strip()
    if not triage_id_val or not payload_sha:
        raise VppError(
            f"Refusing --triage-manifest '{tm_path}': missing triage_id or integrity.payload_sha256.",
            exit_code=2,
        )
    entry["forensic_evidence"] = {
        "triage_id": triage_id_val,
        "manifest_sha256": payload_sha,
        "verdict": verdict_val,
        "verified_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "bundle_ref": str(tm_path)[:512],
    }

