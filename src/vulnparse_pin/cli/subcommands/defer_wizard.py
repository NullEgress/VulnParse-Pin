# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Interactive TTY wizard and DuckDB hint queries for ``vpp defer``."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
import math
import os
from pathlib import Path
import stat
import sys
from typing import Any, List, Optional, Sequence, Set, Tuple

import duckdb
from vulnparse_pin.cli.args import valid_iso_date
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import _authorize_existing_db_path
from vulnparse_pin.core.assets_context import compute_yaml_target_sha256, make_deterministic_decision_id
from vulnparse_pin.core.deferral_tx import ABSENT_OCC_SENTINEL
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import _table_exists, list_runs
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text
from vulnparse_pin.cli.subcommands.defer_helpers import (
    _DEFER_CVE_RE,
    _DEFER_VALID_STATUSES,
    _SUPPRESSED_DECISION_STATUSES,
    _st,
    _validate_cli_path,
)


@dataclass(frozen=True)
class _WizardAssetHint:
    selector: str
    display: str
    asset_id: str
    identifiers_lower: frozenset[str]


@dataclass(frozen=True)
class _WizardFindingHint:
    identifier: str
    display: str


def _prompt_wizard_line(prompt_text: str) -> str:
    """Read one line via stdlib input(), converting EOF/Ctrl+C cleanly to exit code 2 without tracebacks."""
    try:
        return input(prompt_text)
    except (EOFError, KeyboardInterrupt) as exc:
        print("", file=sys.stderr)
        raise VppError(
            "Interactive 'vpp defer' wizard aborted before writing any changes.",
            exit_code=2,
        ) from exc


def _resolve_wizard_hint_db_path(args: Any, pfh: Any) -> Optional[Path]:
    """Best-effort read-only discovery of an existing workspace DuckDB for wizard hints."""
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    candidates: List[Any] = [
        getattr(args, "db", None),
        getattr(args, "_workspace_db_hint", None),
        ".vpp.db",
    ]
    seen: Set[str] = set()
    for raw in candidates:
        if raw is None:
            continue
        s = os.fspath(raw) if isinstance(raw, os.PathLike) else str(raw)
        s = s.strip()
        if not s or "\x00" in s or s in seen:
            continue
        seen.add(s)
        cand = Path(s).expanduser()
        if not os.path.lexists(str(cand)):
            continue
        try:
            check_sym_fn(cand, label="Workspace DuckDB")
            st = os.lstat(cand)
            if not stat.S_ISREG(st.st_mode):
                continue
            return auth_db_fn(pfh, cand, read_only=True)
        except (OSError, ValueError, VppError):
            continue
    return None


def _query_wizard_asset_hints(
    ro_db_path: Optional[Path],
    *,
    requested_run_id: Optional[str] = None,
    limit: int = 10,
) -> Tuple[Optional[str], List[_WizardAssetHint]]:
    """Read-only query of up to `limit` sanitized recent assets from the workspace DuckDB."""
    if ro_db_path is None:
        return None, []
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    list_runs_fn = _cmd_attr("list_runs", list_runs)
    try:
        with db_cls(ro_db_path, read_only=True) as ro_db:
            if not _table_exists(ro_db.conn, "assets"):
                return None, []
            target_run_id: Optional[str] = None
            req_clean = (requested_run_id or "").strip()
            if req_clean:
                target_run_id = req_clean
            elif _table_exists(ro_db.conn, "runs"):
                runs = list_runs_fn(ro_db)
                if runs:
                    target_run_id = str(runs[0].get("run_id") or "").strip() or None
            if not target_run_id:
                row_any = ro_db.execute("SELECT run_id FROM assets LIMIT 1").fetchone()
                if row_any and row_any[0]:
                    target_run_id = str(row_any[0]).strip()
            if not target_run_id:
                return None, []

            rows = ro_db.execute(
                """
                SELECT asset_id, hostname, ip_address, canonical_key
                FROM assets
                WHERE run_id = ?
                ORDER BY COALESCE(NULLIF(hostname, ''), NULLIF(ip_address, ''), asset_id) ASC
                LIMIT ?
                """,
                [target_run_id, int(limit)],
            ).fetchall()
    except (duckdb.Error, OSError, ValueError, RuntimeError, VppError):
        return None, []

    hints: List[_WizardAssetHint] = []
    for aid_r, host_r, ip_r, ckey_r in rows:
        aid = sanitize_terminal_text(aid_r or "", max_chars=128, multiline=False).strip()
        host = sanitize_terminal_text(host_r or "", max_chars=128, multiline=False).strip()
        ip = sanitize_terminal_text(ip_r or "", max_chars=64, multiline=False).strip()
        ckey = sanitize_terminal_text(ckey_r or "", max_chars=128, multiline=False).strip()
        selector = host or ip or ckey or aid
        if not selector:
            continue
        if host and ip:
            display = f"{host} ({ip})"
        elif host and aid:
            display = f"{host} [{aid}]"
        elif ip and aid:
            display = f"{ip} [{aid}]"
        else:
            display = selector
        idents = frozenset(v.lower() for v in (aid, host, ip, ckey) if v)
        hints.append(
            _WizardAssetHint(
                selector=selector,
                display=display,
                asset_id=aid,
                identifiers_lower=idents,
            )
        )
    return target_run_id, hints


def _match_wizard_asset_ids(
    ro_db_path: Optional[Path],
    run_id: Optional[str],
    asset_pattern: str,
) -> List[str]:
    """Match an operator-selected asset hostname/IP/ID/glob to asset_ids in `run_id` read-only."""
    if ro_db_path is None or not run_id or not asset_pattern:
        return []
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    pat_low = asset_pattern.strip().lower()
    has_glob = any(ch in pat_low for ch in "*?[")
    matched: List[str] = []
    try:
        with db_cls(ro_db_path, read_only=True) as ro_db:
            if not _table_exists(ro_db.conn, "assets"):
                return []
            rows = ro_db.execute(
                "SELECT asset_id, hostname, ip_address, canonical_key FROM assets WHERE run_id = ? LIMIT 500",
                [run_id],
            ).fetchall()
    except (duckdb.Error, OSError, ValueError, RuntimeError, VppError):
        return []

    for aid_r, host_r, ip_r, ckey_r in rows:
        aid = sanitize_terminal_text(aid_r or "", max_chars=128, multiline=False).strip()
        if not aid:
            continue
        cands = [
            sanitize_terminal_text(v or "", max_chars=128, multiline=False).strip().lower()
            for v in (aid_r, host_r, ip_r, ckey_r)
        ]
        cands = [c for c in cands if c]
        if has_glob:
            if any(fnmatchcase(c, pat_low) for c in cands):
                matched.append(aid)
        else:
            if pat_low in cands:
                matched.append(aid)
    return matched[:25]


def _query_wizard_finding_hints(
    ro_db_path: Optional[Path],
    run_id: Optional[str],
    asset_ids: Sequence[str],
    *,
    limit: int = 10,
) -> List[_WizardFindingHint]:
    """Read-only query of up to `limit` sanitized active findings/CVEs for matched asset(s)."""
    if ro_db_path is None or not run_id or not asset_ids:
        return []
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    clean_aids = [a for a in asset_ids if a][:25]
    if not clean_aids:
        return []
    try:
        with db_cls(ro_db_path, read_only=True) as ro_db:
            if not _table_exists(ro_db.conn, "findings"):
                return []
            has_td = _table_exists(ro_db.conn, "triage_decisions")
            has_sc = _table_exists(ro_db.conn, "scores")
            has_fe = _table_exists(ro_db.conn, "finding_evidence")

            aid_ph = ", ".join("?" for _ in clean_aids)
            sig_expr = (
                "(SELECT fe.scanner_sig FROM finding_evidence fe "
                "WHERE fe.run_id = f.run_id AND fe.finding_id = f.finding_id AND fe.scanner_sig IS NOT NULL "
                "ORDER BY fe.evidence_idx ASC LIMIT 1)"
                if has_fe
                else "NULL"
            )
            td_join = (
                "LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id"
                if has_td
                else ""
            )
            sc_join = (
                "LEFT JOIN scores sc ON sc.run_id = f.run_id AND sc.finding_id = f.finding_id"
                if has_sc
                else ""
            )
            sup_ph = ", ".join("?" for _ in _SUPPRESSED_DECISION_STATUSES)
            active_filter = (
                f"AND (td.decision_status IS NULL OR td.decision_status NOT IN ({sup_ph}))"
                if has_td
                else ""
            )
            order_expr = (
                "COALESCE(sc.operational_score, sc.raw_risk_score, 0.0) DESC, f.finding_id ASC"
                if has_sc
                else "f.finding_id ASC"
            )
            params: List[Any] = [run_id, *clean_aids]
            if has_td:
                params.extend(_SUPPRESSED_DECISION_STATUSES)
            params.append(int(limit) * 3)
            rows = ro_db.execute(
                f"""
                SELECT f.finding_id, f.primary_cve, f.title, f.scanner_severity, {sig_expr} AS scanner_sig
                FROM findings f
                {td_join}
                {sc_join}
                WHERE f.run_id = ?
                  AND f.asset_id IN ({aid_ph})
                  {active_filter}
                ORDER BY {order_expr}
                LIMIT ?
                """,
                params,
            ).fetchall()
    except (duckdb.Error, OSError, ValueError, RuntimeError, VppError):
        return []

    hints: List[_WizardFindingHint] = []
    seen_ids: Set[str] = set()
    for fid_r, cve_r, title_r, sev_r, sig_r in rows:
        cve = sanitize_terminal_text(cve_r or "", max_chars=64, multiline=False).strip()
        sig = sanitize_terminal_text(sig_r or "", max_chars=96, multiline=False).strip()
        fid = sanitize_terminal_text(fid_r or "", max_chars=96, multiline=False).strip()
        ident = cve or sig or fid
        if not ident or ident.lower() in seen_ids:
            continue
        seen_ids.add(ident.lower())
        sev = sanitize_terminal_text(sev_r or "", max_chars=24, multiline=False).strip()
        title = sanitize_terminal_text(title_r or "", max_chars=72, multiline=False).strip()
        parts = [ident]
        if sev:
            parts.append(f"[{sev}]")
        if title:
            parts.append(f"- {title}")
        hints.append(_WizardFindingHint(identifier=ident, display=" ".join(parts)))
        if len(hints) >= limit:
            break
    return hints


def _run_interactive_defer_wizard(args: Any, pfh: Any) -> bool:
    """
    Guided stdlib TTY wizard for `vpp defer`.
    Populates missing fields on `args`, enforces automatic OCC digest protection on upsert targets,
    and returns True when confirmed ('y'/'yes') or False when declined ('n').
    """
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    make_dec_id_fn = _cmd_attr("make_deterministic_decision_id", make_deterministic_decision_id)

    print("\n=== VulnParse-Pin Interactive Deferral Wizard ===")
    ro_db_path = _resolve_wizard_hint_db_path(args, pfh)
    req_run = str(getattr(args, "run_id", None) or "").strip() or None
    hint_run_id, asset_hints = _query_wizard_asset_hints(ro_db_path, requested_run_id=req_run, limit=10)

    # 1. Target Asset
    matched_asset_ids: List[str] = []
    if getattr(args, "asset_pattern", None) is None:
        if asset_hints:
            print("\nRecent workspace assets:")
            for idx, ah in enumerate(asset_hints, 1):
                print(f"  {idx}) {ah.display}")
        while True:
            raw_asset = _prompt_wizard_line(
                "Target asset (number, hostname, IP, or glob): "
                if asset_hints
                else "Target asset (hostname, IP, or glob): "
            ).strip()
            if asset_hints and raw_asset.isdigit():
                pick_idx = int(raw_asset)
                if 1 <= pick_idx <= len(asset_hints):
                    chosen_asset = asset_hints[pick_idx - 1]
                    args.asset_pattern = chosen_asset.selector
                    if chosen_asset.asset_id:
                        matched_asset_ids = [chosen_asset.asset_id]
                    break
                print(f"  [!] Please enter a number between 1 and {len(asset_hints)}, or type an asset selector.")
                continue
            cleaned_asset = sanitize_terminal_text(raw_asset, multiline=False).strip()
            if not cleaned_asset:
                print("  [!] Target asset must be non-empty.")
                continue
            args.asset_pattern = cleaned_asset
            break

    current_asset_clean = sanitize_terminal_text(args.asset_pattern, multiline=False).strip()
    if not matched_asset_ids and current_asset_clean:
        for ah in asset_hints:
            if current_asset_clean.lower() in ah.identifiers_lower and ah.asset_id:
                matched_asset_ids.append(ah.asset_id)
        if not matched_asset_ids:
            matched_asset_ids = _match_wizard_asset_ids(ro_db_path, hint_run_id, current_asset_clean)

    # 2. Finding / CVE ID
    if getattr(args, "cve_or_rule_id", None) is None:
        finding_hints = _query_wizard_finding_hints(
            ro_db_path, hint_run_id, matched_asset_ids, limit=10
        )
        if finding_hints:
            print(f"\nActive findings on '{current_asset_clean}':")
            for idx, fh in enumerate(finding_hints, 1):
                print(f"  {idx}) {fh.display}")
        while True:
            raw_id = _prompt_wizard_line(
                "Finding / CVE ID (number or CVE/rule ID): "
                if finding_hints
                else "Finding / CVE ID (e.g. CVE-2024-0001 or scanner rule ID): "
            ).strip()
            if finding_hints and raw_id.isdigit():
                pick_idx = int(raw_id)
                if 1 <= pick_idx <= len(finding_hints):
                    args.cve_or_rule_id = finding_hints[pick_idx - 1].identifier
                    break
                print(f"  [!] Please enter a number between 1 and {len(finding_hints)}, or type a CVE/rule ID.")
                continue
            cleaned_id = sanitize_terminal_text(raw_id, multiline=False).strip()
            if not cleaned_id:
                print("  [!] Finding / CVE ID must be non-empty.")
                continue
            args.cve_or_rule_id = cleaned_id
            break

    # 3. Decision Status & Owner
    if getattr(args, "status", None) is None:
        print("\nDecision status:")
        print("  1) deferred  - postpone remediation until expiry date [default]")
        print("  2) accepted  - formally accept residual risk under falsifiable assumptions")
        print("  3) mitigated - compensating control actively mitigates exposure")
        status_map = {
            "": "deferred",
            "1": "deferred",
            "deferred": "deferred",
            "2": "accepted",
            "accepted": "accepted",
            "3": "mitigated",
            "mitigated": "mitigated",
        }
        while True:
            raw_status = _prompt_wizard_line("Select status [deferred]: ").strip().lower()
            chosen_status = status_map.get(raw_status)
            if chosen_status is not None:
                args.status = chosen_status
                break
            print("  [!] Invalid status. Choose 1/deferred, 2/accepted, or 3/mitigated.")

    if getattr(args, "owner", None) is None:
        while True:
            raw_owner = _prompt_wizard_line("Responsible owner (e.g. secops@org.example): ")
            cleaned_owner = sanitize_terminal_text(raw_owner, multiline=False).strip()
            if cleaned_owner:
                args.owner = cleaned_owner
                break
            print("  [!] Responsible owner must be non-empty.")

    # 4. Expiration Date
    if getattr(args, "expires_at", None) is None:
        now_utc = datetime.now(timezone.utc)
        plus_30 = (now_utc + timedelta(days=30)).strftime("%Y-%m-%d")
        plus_90 = (now_utc + timedelta(days=90)).strftime("%Y-%m-%d")
        while True:
            raw_exp = _prompt_wizard_line(
                f"Expiration date (YYYY-MM-DD, +30d={plus_30}, +90d={plus_90}, or none) [{plus_30}]: "
            ).strip()
            low_exp = raw_exp.lower()
            if low_exp in ("", "+30d", "30d"):
                args.expires_at = plus_30
                break
            if low_exp in ("+90d", "90d"):
                args.expires_at = plus_90
                break
            if low_exp in ("none", "skip", "-"):
                args.expires_at = None
                break
            try:
                args.expires_at = valid_iso_date(raw_exp)
                break
            except (argparse.ArgumentTypeError, ValueError):
                print("  [!] Invalid date format. Enter YYYY-MM-DD (e.g. 2027-01-01), +30d, +90d, or none.")

    # 5. Falsifiable Assumptions
    if getattr(args, "in_kev", None) is None:
        while True:
            raw_kev = _prompt_wizard_line(
                "Assumption in_kev (false = invalidate if added to CISA KEV; true/false/skip) [false]: "
            ).strip().lower()
            if raw_kev in ("", "false", "f", "0", "no", "n"):
                args.in_kev = False
                break
            if raw_kev in ("true", "t", "1", "yes", "y"):
                args.in_kev = True
                break
            if raw_kev in ("skip", "none", "-"):
                args.in_kev = None
                break
            print("  [!] Invalid value for in_kev. Enter false, true, or skip.")

    if getattr(args, "max_epss", None) is None:
        while True:
            raw_epss = _prompt_wizard_line(
                "Assumption max_epss (0.0-1.0, e.g. 0.25; blank to skip): "
            ).strip()
            if raw_epss.lower() in ("", "skip", "none", "-"):
                args.max_epss = None
                break
            try:
                val_epss = float(raw_epss)
            except ValueError:
                print("  [!] Invalid float for max_epss. Enter a number between 0.0 and 1.0, or press Enter to skip.")
                continue
            if not math.isfinite(val_epss) or not (0.0 <= val_epss <= 1.0):
                print("  [!] max_epss must be between 0.0 and 1.0.")
                continue
            args.max_epss = val_epss
            break

    if getattr(args, "internet_facing", None) is None:
        while True:
            raw_inet = _prompt_wizard_line(
                "Assumption internet_facing (true/false; blank to skip): "
            ).strip().lower()
            if raw_inet in ("", "skip", "none", "-"):
                args.internet_facing = None
                break
            if raw_inet in ("true", "t", "1", "yes", "y"):
                args.internet_facing = True
                break
            if raw_inet in ("false", "f", "0", "no", "n"):
                args.internet_facing = False
                break
            print("  [!] Invalid value for internet_facing. Enter true, false, or press Enter to skip.")

    if getattr(args, "max_cvss", None) is None:
        while True:
            raw_cvss = _prompt_wizard_line(
                "Assumption max_cvss (0.0-10.0; blank to skip): "
            ).strip()
            if raw_cvss.lower() in ("", "skip", "none", "-"):
                args.max_cvss = None
                break
            try:
                val_cvss = float(raw_cvss)
            except ValueError:
                print("  [!] Invalid float for max_cvss. Enter a number between 0.0 and 10.0, or press Enter to skip.")
                continue
            if not math.isfinite(val_cvss) or not (0.0 <= val_cvss <= 10.0):
                print("  [!] max_cvss must be between 0.0 and 10.0.")
                continue
            args.max_cvss = val_cvss
            break

    # 6. Plain-English Rationale
    if getattr(args, "rationale", None) is None:
        while True:
            raw_rat = _prompt_wizard_line("Audit-defensible rationale: ")
            cleaned_rat = sanitize_terminal_text(raw_rat, multiline=True).strip()
            if cleaned_rat:
                args.rationale = cleaned_rat
                break
            print("  [!] Rationale must be non-empty.")

    # 7. Output Target & Automatic OCC Protection
    has_explicit_frag = (
        getattr(args, "output_fragment", None) is not None
        or getattr(args, "fragment_dir", None) is not None
    )
    explicit_cli = getattr(args, "_explicit_cli_dests", None)
    has_explicit_cli_db = (
        (explicit_cli is not None and "db" in explicit_cli)
        or (explicit_cli is None and getattr(args, "db", None) is not None)
    )
    has_upsert_only_flag = (
        has_explicit_cli_db
        or getattr(args, "expected_sha256", None) is not None
    )
    if not has_explicit_frag:
        dec_cfg_display = sanitize_terminal_text(
            getattr(args, "decisions", None) or "decisions.yaml", multiline=False
        ).strip() or "decisions.yaml"
        default_opt = "2" if has_upsert_only_flag else "1"
        print("\nOutput target:")
        print(
            "  1) GitOps fragment (decisions.d/<id>.yaml - zero DB write, ideal for PR/MR review)"
            + (" [default]" if default_opt == "1" else "")
        )
        print(
            f"  2) Upsert into configured --decisions target ({dec_cfg_display}) with automatic OCC safety"
            + (" [default]" if default_opt == "2" else "")
        )
        while True:
            raw_tgt = _prompt_wizard_line(f"Select output target [{default_opt}]: ").strip().lower()
            choice_tgt = default_opt if raw_tgt == "" else raw_tgt
            if choice_tgt in ("1", "fragment", "gitops"):
                if has_upsert_only_flag:
                    print(
                        "  [!] --db / --expected-sha256 was passed on CLI and requires Option 2 (upsert)."
                    )
                    continue
                args.fragment_dir = "decisions.d"
                args.db = None
                break
            if choice_tgt in ("2", "upsert", "decisions"):
                if not getattr(args, "decisions", None):
                    args.decisions = "decisions.yaml"
                break
            print("  [!] Invalid choice. Enter 1 (GitOps fragment) or 2 (Upsert into --decisions).")
    elif not has_explicit_cli_db:
        args.db = None

    is_frag_mode = (
        getattr(args, "output_fragment", None) is not None
        or getattr(args, "fragment_dir", None) is not None
    )
    occ_preview_display = "n/a (GitOps fragment export)"
    if not is_frag_mode:
        dec_target_raw = _validate_cli_path(
            getattr(args, "decisions", None) or "decisions.yaml",
            "--decisions",
            required=True,
        )
        assert dec_target_raw is not None
        dec_cand = Path(dec_target_raw).expanduser()
        if getattr(args, "expected_sha256", None) is None:
            try:
                check_sym_fn(dec_cand, label="Decisions Config")
                if os.path.lexists(str(dec_cand)):
                    args.expected_sha256 = compute_yaml_target_sha256(
                        dec_cand,
                        label="Decisions Config",
                        pfh=pfh,
                        prefixed=True,
                    )
                else:
                    args.expected_sha256 = ABSENT_OCC_SENTINEL
            except VppError:
                raise
            except Exception as exc:
                raise VppError(
                    f"Invalid decisions config '{dec_target_raw}': {exc}",
                    exit_code=1,
                ) from exc
        occ_preview_display = sanitize_terminal_text(
            str(args.expected_sha256), multiline=False
        ).strip()

    # 8. Confirmation Preview
    preview_asset = sanitize_terminal_text(args.asset_pattern, multiline=False).strip()
    preview_cve = sanitize_terminal_text(args.cve_or_rule_id, multiline=False).strip()
    preview_status = sanitize_terminal_text(args.status, multiline=False).strip()
    preview_owner = sanitize_terminal_text(args.owner, multiline=False).strip()
    preview_rat = sanitize_terminal_text(args.rationale, multiline=True).strip()
    raw_dec_id = getattr(args, "decision_id", None)
    preview_id = (
        sanitize_terminal_text(raw_dec_id, multiline=False).strip()
        if raw_dec_id is not None
        else make_dec_id_fn(preview_cve, preview_asset)
    )
    if getattr(args, "output_fragment", None) is not None:
        dest_preview = f"GitOps fragment -> {_st(args.output_fragment)}"
    elif getattr(args, "fragment_dir", None) is not None:
        dest_preview = f"GitOps fragment -> {_st(Path(str(args.fragment_dir)) / f'{preview_id}.yaml')}"
    else:
        dest_preview = f"Upsert -> {_st(getattr(args, 'decisions', 'decisions.yaml'))}"

    assump_parts: List[str] = []
    for k_name in ("in_kev", "max_epss", "max_epss_percentile", "internet_facing", "max_cvss"):
        v_val = getattr(args, k_name, None)
        if v_val is not None:
            assump_parts.append(f"{k_name}={_st(v_val)}")

    print("\n--- Decision Preview ---")
    print(f"  ID          : {_st(preview_id)}")
    print(f"  Asset       : {preview_asset}")
    print(f"  Finding/CVE : {preview_cve}")
    print(f"  Status      : {preview_status}")
    print(f"  Owner       : {preview_owner}")
    print(f"  Expires     : {_st(getattr(args, 'expires_at', None) or 'none')}")
    print(f"  Assumptions : {', '.join(assump_parts) if assump_parts else 'none'}")
    print(f"  Rationale   : {preview_rat}")
    print(f"  Destination : {dest_preview}")
    print(f"  OCC Digest  : {occ_preview_display}")
    print("------------------------")

    confirm_raw = _prompt_wizard_line("Write decision? [y/N]: ").strip().lower()
    return confirm_raw in ("y", "yes")
