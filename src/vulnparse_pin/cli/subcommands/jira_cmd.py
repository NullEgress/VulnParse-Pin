# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""CLI subcommand handlers for `vpp jira` (init, owners import/export, push)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
from typing import Any, Dict, List, Mapping, Optional

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.output import write_text_via_pfh
from vulnparse_pin.app.runtime_helpers import (
    authorize_output_path,
    authorize_uncreated_output_path,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands.jira_init_wizard import collect_and_verify_jira_init
from vulnparse_pin.cli.subcommands.shared import (
    _authorize_existing_db_path,
    _load_assets_target,
)
from vulnparse_pin.core.assets_context import assert_workspace_output_target_not_protected
from vulnparse_pin.core.diagnostics import diag_non_tty_interactive_blocked
from vulnparse_pin.core.handoff import load_handoff_file
from vulnparse_pin.integrations.jira.client import JiraClient
from vulnparse_pin.integrations.jira.owners_csv import (
    export_owners_csv_text,
    export_owners_yaml_text,
    import_owners_csv_file,
)
from vulnparse_pin.integrations.jira.routing import (
    load_effective_routing_rules,
    overlay_in_memory_assets_rules,
    sync_assets_d_rules_to_db,
)
from vulnparse_pin.integrations.jira.secrets import load_jira_token
from vulnparse_pin.integrations.jira.sync import (
    JiraSyncEngine,
    JiraSyncPlan,
    prepare_sync_snapshot,
)
from vulnparse_pin.integrations.jira.validators import (
    JiraCircuitBreakerError,
    JiraError,
    JiraOfflineError,
    validate_jira_base_url,
    validate_max_create,
)
from vulnparse_pin.storage.db import (
    VppDatabase,
    _check_no_symlinks_or_loops,
    _dir_fd_supported,
    _validate_duckdb_paths,
    open_dir_pinned_nofollow,
)
from vulnparse_pin.storage.jira_repository import list_owner_routing_rules, upsert_jira_config
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

MAX_VERIFY_DIFF_BYTES = 32 * 1024 * 1024


def _init_jira_runtime(args: Any) -> Any:
    """Initialize canonical PFH runtime and handle --debug-path-policy consistently."""
    args._quiet_banner = True
    args._read_only_bootstrap = True
    args.no_nvd = True
    args._suppress_nvd_warning = True
    return initialize_runtime(args, quiet_banner=True)


def _authorize_writable_db_path(pfh: Any, raw_db: Any) -> Path:
    raw_path = Path(str(raw_db or ".vpp.db")).expanduser()
    try:
        _validate_duckdb_paths(raw_path)
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc
    return authorize_output_path(pfh, raw_path, label="DuckDB Workspace")


def _load_verify_diff_file(pfh: Any, path_raw: str) -> Dict[str, Any]:
    p = Path(path_raw).expanduser()
    _check_no_symlinks_or_loops(p, label="--verify-diff file")
    checked = pfh.ensure_readable_file(p, label="--verify-diff file")
    _check_no_symlinks_or_loops(checked, label="--verify-diff file")
    dir_fd: Optional[int] = None
    fd: Optional[int] = None
    try:
        if os.name == "posix" and _dir_fd_supported(os.open):
            dir_fd = open_dir_pinned_nofollow(
                checked.parent,
                label="--verify-diff parent directory",
                error_cls=ValueError,
            )
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(checked.name, flags, dir_fd=dir_fd)
        else:
            st_pre = os.lstat(checked)
            if stat.S_ISLNK(st_pre.st_mode):
                raise JiraError(f"--verify-diff must not be a symlink: {checked.name}", exit_code=2)
            fd = os.open(str(checked), os.O_RDONLY)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise JiraError(f"--verify-diff must be a regular non-symlink file: {checked.name}", exit_code=2)
        if st.st_size > MAX_VERIFY_DIFF_BYTES:
            raise JiraError(
                f"--verify-diff file exceeds maximum allowed size ({MAX_VERIFY_DIFF_BYTES} bytes).",
                exit_code=2,
            )
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = None
            raw = fh.read(MAX_VERIFY_DIFF_BYTES + 1)
        if len(raw) > MAX_VERIFY_DIFF_BYTES:
            raise JiraError(
                f"--verify-diff file exceeds maximum allowed size ({MAX_VERIFY_DIFF_BYTES} bytes).",
                exit_code=2,
            )
        data = json.loads(raw.decode("utf-8"))
    except JiraError:
        raise
    except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JiraError(f"Failed to read/parse --verify-diff JSON: {exc}", exit_code=2) from exc
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass
    if not isinstance(data, dict):
        raise JiraError("--verify-diff JSON root must be an object.", exit_code=2)
    return data


def _write_pfh_protected_output(
    pfh: Any,
    args: Any,
    runtime: Any,
    *,
    out_raw: str,
    content: str,
    db_path: Path,
    label: str,
    restrictive_mode: Optional[int] = None,
) -> Path:
    target = Path(out_raw).expanduser()
    assert_workspace_output_target_not_protected(
        target,
        label=label,
        workspace_config=getattr(args, "_workspace_config", None),
        workspace_config_path=getattr(args, "_workspace_config_path", None),
        db_path=db_path,
        assets_path=getattr(args, "assets", None),
        cfg_yaml=getattr(runtime, "cfg_yaml", None),
    )
    written = write_text_via_pfh(pfh, target, content, label=label)
    if restrictive_mode is not None and os.name == "posix":
        try:
            os.chmod(written, restrictive_mode)
        except OSError:
            pass
    return written


def _format_plan_table(plan: JiraSyncPlan) -> str:
    counts = plan.counts
    lines: List[str] = [
        f"Jira Sync Plan (run={plan.run_id or 'standalone'}, handoff={plan.handoff_id or 'auto'})",
        (
            f"  Summary: CREATE={counts['CREATE']} | UPDATE={counts['UPDATE']} | "
            f"REOPEN={counts['REOPEN']} | CLOSE={counts['CLOSE']} | NO-OP={counts['NOOP']} "
            f"(max_create={plan.max_create})"
        ),
        "  ACTION  | PROJECT | KEY        | SSVC   | ASSETS | CVES | OWNER / TITLE",
        "  --------+---------+------------+--------+--------+------+------------------------------",
    ]
    for item in plan.items:
        key_col = item.jira_key or "(new)"
        owner_tag = f" ({item.owner_email})" if item.owner_email else ""
        title_clean = sanitize_terminal_text(item.action_title, max_chars=52, multiline=False)
        lines.append(
            f"  {item.action:<7} | {item.jira_project:<7} | {key_col:<10} | "
            f"{item.ssvc_decision:<6} | {len(item.assets):>6} | {len(item.cves):>4} | "
            f"{title_clean}{owner_tag}"
        )
    return "\n".join(lines)


def _load_optional_assets_matcher(pfh: Any, args: Any) -> Optional[Any]:
    """
    Load --assets strictly via canonical `_load_assets_target` (PFH + symlink + schema validation).

    Tolerates a missing file ONLY when `assets` was inherited from `vpp.toml` (not explicitly
    passed on CLI) and fails strictly with `FileNotFoundError` after symlink/loop validation.
    Symlinks, symlink loops, permission errors, malformed YAML, and missing explicit `--assets`
    ALWAYS fail closed.
    """
    assets_arg = getattr(args, "assets", None)
    if not assets_arg:
        return None
    raw_path = Path(str(assets_arg)).expanduser()
    explicit_dests = getattr(args, "_explicit_cli_dests", frozenset()) or frozenset()
    prov = getattr(args, "_config_provenance", None)
    prov_entry = prov.get("assets") if isinstance(prov, Mapping) else None
    from_workspace_cfg = (
        "assets" not in explicit_dests
        and isinstance(prov_entry, Mapping)
        and prov_entry.get("source") == "vpp.toml"
    )
    if from_workspace_cfg:
        try:
            _check_no_symlinks_or_loops(raw_path, label="Assets Config")
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc
        try:
            os.lstat(str(raw_path))
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise VppError(f"Could not inspect Assets Config '{raw_path.name}': {exc}", exit_code=1) from exc
    matcher, _digest = _load_assets_target(pfh, assets_arg, read_only=True)
    return matcher


def _run_jira_init(args: Any) -> int:
    runtime = _init_jira_runtime(args)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    offline = bool(getattr(args, "offline", False))
    allow_private = bool(getattr(args, "allow_private_jira", False))
    json_out = bool(getattr(args, "json_output", False))

    if offline:
        raise JiraOfflineError("vpp jira init")

    db_path = _authorize_writable_db_path(pfh, getattr(args, "db", ".vpp.db"))

    # Perform all TTY prompts, live Jira HTTP auth, and keyring storage with ZERO DB lock held
    try:
        db_kwargs, result = collect_and_verify_jira_init(
            base_url=getattr(args, "base_url", None),
            user_email=getattr(args, "email", None),
            project=getattr(args, "project", None),
            issue_type=getattr(args, "issue_type", None),
            reopen_status=getattr(args, "reopen_status", None),
            close_status=getattr(args, "close_status", None),
            auth_mode=getattr(args, "auth_mode", None),
            max_create=getattr(args, "max_create", None),
            non_interactive=bool(getattr(args, "non_interactive", False)),
            offline=offline,
            allow_private_jira=allow_private,
            json_output=json_out,
        )
    except ValueError as exc:
        raise JiraError(str(exc), exit_code=2) from exc

    with VppDatabase(db_path, read_only=False) as db:
        upsert_jira_config(db, **db_kwargs)

    if json_out:
        print(json.dumps(result, indent=2, ensure_ascii=True))
    else:
        print(f"Configured Jira workspace: {result['base_url']} (default project: {result['default_project']})")
        print(f"  Account    : {result['user_email']} ({result.get('display_name') or 'verified'})")
        print(f"  Auth Mode  : {result['auth_mode']} (keyring_stored={result['keyring_stored']})")
        if result.get("note"):
            print(f"  Note       : {sanitize_terminal_text(result['note'], multiline=False)}")
    return 0


def _run_jira_owners(args: Any) -> int:
    runtime = _init_jira_runtime(args)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    action = str(getattr(args, "owners_action", "") or "").strip().lower()
    json_out = bool(getattr(args, "json_output", False))

    if action == "import":
        csv_path = getattr(args, "csv_path", None)
        if not csv_path:
            raise JiraError(
                "Missing required CSV path for `vpp jira owners import <csv>`.",
                exit_code=2,
            )
        raw_csv = Path(str(csv_path)).expanduser()
        try:
            _check_no_symlinks_or_loops(raw_csv, label="owners.csv")
        except ValueError as exc:
            raise JiraError(str(exc), exit_code=2) from exc
        checked_csv = pfh.ensure_readable_file(raw_csv, label="owners.csv")
        db_path = _authorize_writable_db_path(pfh, getattr(args, "db", ".vpp.db"))
        with VppDatabase(db_path, read_only=False) as db:
            try:
                summary = import_owners_csv_file(db, checked_csv, strict=True)
            except ValueError as exc:
                raise JiraError(str(exc), exit_code=2) from exc
        if json_out:
            print(json.dumps(summary, indent=2, ensure_ascii=True))
        else:
            breakdown = ", ".join(f"{k}={v}" for k, v in sorted(summary["by_match_type"].items()))
            print(f"Imported {summary['imported']} owner routing rule(s) into {db_path} ({breakdown or 'none'}).")
        return 0

    if action == "export":
        fmt = str(getattr(args, "format", "csv") or "csv").strip().lower()
        out_path = getattr(args, "output", None)
        db_path = _authorize_existing_db_path(pfh, getattr(args, "db", ".vpp.db"), read_only=True)
        with VppDatabase(db_path, read_only=True) as db:
            rules = list_owner_routing_rules(db)
        text = export_owners_yaml_text(rules) if fmt == "yaml" else export_owners_csv_text(rules)
        if out_path and str(out_path) != "-":
            written = _write_pfh_protected_output(
                pfh,
                args,
                runtime,
                out_raw=str(out_path),
                content=text,
                db_path=db_path,
                label="Jira owners export",
            )
            if json_out:
                print(json.dumps({"exported": len(rules), "format": fmt, "output": str(written)}, indent=2))
            else:
                print(f"Exported {len(rules)} owner routing rule(s) ({fmt}) to {written}.")
        else:
            sys.stdout.write(text)
            if text and not text.endswith("\n"):
                sys.stdout.write("\n")
        return 0

    raise JiraError(f"Unsupported `vpp jira owners` action: {action!r}", exit_code=2)


def _run_jira_push(args: Any) -> int:
    runtime = _init_jira_runtime(args)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    offline = bool(getattr(args, "offline", False))
    allow_private = bool(getattr(args, "allow_private_jira", False))
    dry_run = bool(getattr(args, "dry_run", False))
    assume_yes = bool(getattr(args, "yes", False))
    json_out = bool(getattr(args, "json_output", False))
    receipt_out = getattr(args, "receipt_out", None)

    if offline:
        raise JiraOfflineError("vpp jira push")

    db_path = _authorize_existing_db_path(pfh, getattr(args, "db", ".vpp.db"), read_only=dry_run)

    # Pre-validate and pre-authorize --receipt-out BEFORE any Jira network mutations
    if receipt_out:
        receipt_target = Path(str(receipt_out)).expanduser()
        assert_workspace_output_target_not_protected(
            receipt_target,
            label="Jira sync receipt",
            workspace_config=getattr(args, "_workspace_config", None),
            workspace_config_path=getattr(args, "_workspace_config_path", None),
            db_path=db_path,
            assets_path=getattr(args, "assets", None),
            cfg_yaml=getattr(runtime, "cfg_yaml", None),
        )
        try:
            _check_no_symlinks_or_loops(receipt_target, label="Jira sync receipt")
            try:
                st_rec = os.lstat(str(receipt_target))
            except FileNotFoundError:
                st_rec = None
            if st_rec is not None:
                if stat.S_ISLNK(st_rec.st_mode) or not stat.S_ISREG(st_rec.st_mode):
                    raise JiraError(
                        f"--receipt-out must be a regular non-symlink file path: {receipt_target.name}",
                        exit_code=2,
                    )
                if os.name == "posix" and getattr(st_rec, "st_nlink", 1) > 1:
                    raise JiraError(
                        f"--receipt-out refuses hardlinked target: {receipt_target.name}",
                        exit_code=2,
                    )
            authorize_uncreated_output_path(pfh, receipt_target, label="Jira sync receipt")
        except JiraError:
            raise
        except Exception as exc:
            raise JiraError(f"Invalid --receipt-out path: {exc}", exit_code=2) from exc

    handoff_override: Optional[Mapping[str, Any]] = None
    handoff_path = getattr(args, "handoff", None)
    if handoff_path:
        raw_hof = Path(str(handoff_path)).expanduser()
        try:
            _check_no_symlinks_or_loops(raw_hof, label="--handoff file")
        except ValueError as exc:
            raise JiraError(str(exc), exit_code=2) from exc
        checked_hof = pfh.ensure_readable_file(raw_hof, label="--handoff file")
        try:
            handoff_override = load_handoff_file(checked_hof, pfh=pfh)
        except Exception as exc:
            raise JiraError(f"Failed to load --handoff file: {exc}", exit_code=2) from exc

    verify_diff: Optional[Dict[str, Any]] = None
    verify_diff_path = getattr(args, "verify_diff", None)
    if verify_diff_path:
        verify_diff = _load_verify_diff_file(pfh, str(verify_diff_path))

    assets_matcher = _load_optional_assets_matcher(pfh, args)

    # Phase 1: Strictly read-only DB snapshot (assets_d overlaid in memory; 0 DB writes before circuit-breaker & confirm!)
    with VppDatabase(db_path, read_only=True) as db:
        routing_rules_override: Optional[List[Dict[str, Any]]] = None
        if assets_matcher is not None:
            db_rules = load_effective_routing_rules(db)
            routing_rules_override = overlay_in_memory_assets_rules(db_rules, assets_matcher)
        try:
            snapshot = prepare_sync_snapshot(
                db,
                run_id=getattr(args, "run_id", None),
                handoff_override=handoff_override,
                verify_diff=verify_diff,
                routing_rules=routing_rules_override,
            )
        except ValueError as exc:
            raise JiraError(str(exc), exit_code=2) from exc

    # DuckDB handle is CLOSED before Jira auth/HTTP planning, TTY prompt, and HTTP mutations!
    cfg = snapshot.jira_config
    auth_mode = str(cfg.get("auth_mode") or "keyring")
    norm_url = validate_jira_base_url(
        str(cfg["base_url"]),
        allow_private_jira=allow_private,
    )
    token = load_jira_token(
        norm_url,
        str(cfg["user_email"]),
        auth_mode=auth_mode,
    )
    max_create_arg = getattr(args, "max_create", None)
    eff_max_create = (
        validate_max_create(max_create_arg)
        if max_create_arg is not None
        else int(cfg.get("max_create") or 25)
    )
    auto_reopen = False if bool(getattr(args, "no_reopen", False)) else bool(cfg.get("auto_reopen", True))
    auto_close = False if bool(getattr(args, "no_auto_close", False)) else bool(cfg.get("auto_close", True))

    client = JiraClient(
        base_url=norm_url,
        user_email=str(cfg["user_email"]),
        api_token=token,
        offline=False,
        allow_private_jira=allow_private,
        auth_mode=auth_mode,
    )
    engine = JiraSyncEngine(
        client=client,
        jira_config=cfg,
        allow_private_jira=allow_private,
    )
    try:
        plan = engine.plan_from_snapshot(
            snapshot,
            max_create=eff_max_create,
            auto_reopen=auto_reopen,
            auto_close=auto_close,
        )
    except ValueError as exc:
        raise JiraError(str(exc), exit_code=2) from exc

    preview_payload = plan.to_preview_dict(
        base_url=norm_url,
        allow_private_jira=allow_private,
    )

    if plan.circuit_breaker_tripped:
        if not json_out:
            print(_format_plan_table(plan), file=sys.stderr)
        raise JiraCircuitBreakerError(plan.planned_creates, plan.max_create)

    if dry_run:
        if json_out:
            print(json.dumps({"dry_run": True, **preview_payload}, indent=2, ensure_ascii=True))
        else:
            print(_format_plan_table(plan))
            print("\nDry run complete (0 Jira writes performed).")
        return 0

    mutating_count = sum(1 for item in plan.items if item.action != "NOOP")
    if mutating_count > 0 and not assume_yes:
        is_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())
        if not is_tty:
            diag = diag_non_tty_interactive_blocked(
                "vpp jira push",
                ["--yes (or --dry-run)"],
                "vpp jira push --yes",
            )
            raise JiraError(diag.format_plain(), exit_code=2, diagnostic=diag)
        print(_format_plan_table(plan))
        answer = input("\nProceed with Jira sync? [y/N]: ").strip().lower()
        if answer not in ("y", "yes"):
            print("Jira sync cancelled (0 writes performed).")
            return 0

    # Phase 3a: Execute HTTP sync with zero DB lock held
    receipts, resolved_accounts = engine.execute_http_sync(plan)

    # Phase 3b: Persist assets_d rules + receipts + cached accountIds + ledger event in a short RW DB handle
    with VppDatabase(db_path, read_only=False) as db:
        if assets_matcher is not None:
            sync_assets_d_rules_to_db(db, assets_matcher)
        result = engine.persist_sync_results(db, plan, receipts, resolved_accounts)

    if receipt_out:
        _write_pfh_protected_output(
            pfh,
            args,
            runtime,
            out_raw=str(receipt_out),
            content=json.dumps(result, indent=2, ensure_ascii=True) + "\n",
            db_path=db_path,
            label="Jira sync receipt",
            restrictive_mode=0o600,
        )

    if json_out:
        print(json.dumps(result, indent=2, ensure_ascii=True))
    else:
        c = result["counts"]
        print(
            f"Jira sync complete: CREATE={c['CREATE']} | UPDATE={c['UPDATE']} | "
            f"REOPEN={c['REOPEN']} | CLOSE={c['CLOSE']} | NOOP={c['NOOP']} | ERROR={c['ERROR']}"
        )
        for r in result["receipts"]:
            key_str = r.get("jira_key") or "-"
            url_str = f" ({r['browse_url']})" if r.get("browse_url") else ""
            print(f"  [{r['action']}] {r['jira_project']} {key_str}{url_str} — {r.get('detail') or ''}")

    return 1 if result["counts"].get("ERROR", 0) > 0 else 0


def run_jira_command(args: Any) -> int:
    """Entry point for `vpp jira {init,owners,push}`."""
    if bool(getattr(args, "debug_path_policy", False)):
        _init_jira_runtime(args)
        return 0
    sub = str(getattr(args, "jira_action", "") or "").strip().lower()
    if sub == "init":
        return _run_jira_init(args)
    if sub == "owners":
        return _run_jira_owners(args)
    if sub == "push":
        return _run_jira_push(args)
    raise VppError(f"Unsupported `vpp jira` subcommand: {sub!r}", exit_code=2)


__all__ = ["run_jira_command"]
