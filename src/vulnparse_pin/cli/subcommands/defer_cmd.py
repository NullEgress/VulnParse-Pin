# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Interactive and scripted ``vpp defer`` CLI subcommand."""

from __future__ import annotations

import os
from pathlib import Path
import stat
from typing import Any, Dict, List, Optional

import duckdb
from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.output import record_deferral_db_update as _record_deferral_db_update
from vulnparse_pin.app.runtime_helpers import (
    authorize_output_dir,
    authorize_output_path,
    authorize_uncreated_output_path,
    authorize_uncreated_overlay_dir,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.intel_health import _verify_sqlite_caches_fail_closed
from vulnparse_pin.cli.subcommands.shared import _authorize_existing_db_path
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    _fn_accepts_kwarg,
    assert_decision_target_not_protected,
    assert_fragment_target_not_protected,
    collect_cfg_yaml_protected_targets,
    collect_workspace_config_protected_targets,
    load_cfg_yaml_protected_targets_from_dir,
    locked_yaml_file,
    make_deterministic_decision_id,
    render_decision_fragment_yaml,
    upsert_decision,
    validate_safe_fragment_id,
    write_decision_fragment,
)
from vulnparse_pin.core.deferral_tx import (
    ABSENT_OCC_SENTINEL,
    DeferralOccConflictError,
    DeferralTxRequest,
    _normalize_occ_sha256_hex,
    execute_transactional_deferral,
)
from vulnparse_pin.core.diagnostics import diag_non_tty_interactive_blocked, diag_occ_conflict
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import list_runs
from vulnparse_pin.triage import verify_triage_evidence_bundle
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text
from vulnparse_pin.cli.subcommands.defer_helpers import (
    _DEFER_CVE_RE, _DEFER_ENV_NAME_RE, _DEFER_NON_TTY_EXAMPLE, _DEFER_VALID_STATUSES,
    _REQUIRED_DEFER_FLAGS, _SUPPRESSED_DECISION_STATUSES, _build_reproducible_defer_command,
    _collect_db_scope_identifiers, _normalize_defer_decision_args,
    _resolve_defer_app_paths, _st, _stdin_is_interactive_tty, _validate_cli_path,
    _validate_uncreated_target_before_occ, _verify_defer_triage_manifest,
)
from vulnparse_pin.cli.subcommands.defer_wizard import (
    _WizardAssetHint, _WizardFindingHint, _match_wizard_asset_ids, _prompt_wizard_line,
    _query_wizard_asset_hints, _query_wizard_finding_hints, _resolve_wizard_hint_db_path,
    _run_interactive_defer_wizard,
)


def _prevalidate_defer_cli_args(args: Any) -> None:
    # Pre-validate explicit CLI path/flag invariants before launching any interactive wizard
    _pre_out_frag = _validate_cli_path(
        getattr(args, "output_fragment", None), "--output-fragment", required=False
    )
    _pre_frag_dir = _validate_cli_path(
        getattr(args, "fragment_dir", None), "--fragment-dir", required=False
    )
    _pre_db_arg = _validate_cli_path(getattr(args, "db", None), "--db", required=False)
    _pre_tm_arg = _validate_cli_path(
        getattr(args, "triage_manifest", None), "--triage-manifest", required=False
    )
    if _pre_out_frag is not None and _pre_frag_dir is not None:
        raise VppError("--output-fragment and --fragment-dir are mutually exclusive.", exit_code=2)
    if _pre_tm_arg is None and (
        bool(getattr(args, "require_hmac", False)) or getattr(args, "triage_hmac_env", None) is not None
    ):
        raise VppError(
            "--require-hmac and --triage-hmac-env on 'vpp defer' require --triage-manifest.",
            exit_code=2,
        )
    _pre_exp_sha = getattr(args, "expected_sha256", None)
    if _pre_exp_sha is not None:
        if not (
            isinstance(_pre_exp_sha, str)
            and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in _pre_exp_sha)
            and _pre_exp_sha.strip().lower() == ABSENT_OCC_SENTINEL
        ):
            try:
                _normalize_occ_sha256_hex(_pre_exp_sha, field_name="--expected-sha256")
            except ValueError as exc:
                raise VppError(str(exc), exit_code=2) from exc
    if (_pre_out_frag is not None or _pre_frag_dir is not None) and _pre_db_arg is not None:
        raise VppError(
            "--output-fragment/--fragment-dir is a zero-DB-write GitOps export and cannot be combined "
            "with --db; pass --decisions <decisions.d/> --db <workspace.db> to update both.",
            exit_code=2,
        )
    if (_pre_out_frag is not None or _pre_frag_dir is not None) and _pre_exp_sha is not None:
        raise VppError(
            "--expected-sha256 cannot be combined with --output-fragment/--fragment-dir because "
            "fragment export does not mutate --decisions.",
            exit_code=2,
        )
    if getattr(args, "status", None) is not None:
        _pre_status = sanitize_terminal_text(args.status, multiline=False).strip().lower()
        if _pre_status not in _DEFER_VALID_STATUSES:
            raise VppError(
                f"--status must be one of: {', '.join(_DEFER_VALID_STATUSES)}.",
                exit_code=2,
            )
    for _pre_attr, _pre_flag, _pre_multi in (
        ("asset_pattern", "--asset", False),
        ("cve_or_rule_id", "--id", False),
        ("rationale", "--rationale", True),
        ("owner", "--owner", False),
    ):
        _pre_val = getattr(args, _pre_attr, None)
        if _pre_val is not None and not sanitize_terminal_text(_pre_val, multiline=_pre_multi).strip():
            raise VppError(
                f"{_pre_flag} must be a non-empty value after terminal/control character sanitization.",
                exit_code=2,
            )


def run_defer_command(args: Any) -> int:
    verify_caches_fn = _cmd_attr("_verify_sqlite_caches_fail_closed", _verify_sqlite_caches_fail_closed)
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    auth_uncreated_out_fn = _cmd_attr("authorize_uncreated_output_path", authorize_uncreated_output_path)
    auth_uncreated_dir_fn = _cmd_attr("authorize_uncreated_overlay_dir", authorize_uncreated_overlay_dir)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    assert_frag_fn = _cmd_attr("assert_fragment_target_not_protected", assert_fragment_target_not_protected)
    make_dec_id_fn = _cmd_attr("make_deterministic_decision_id", make_deterministic_decision_id)
    render_frag_fn = _cmd_attr("render_decision_fragment_yaml", render_decision_fragment_yaml)
    validate_frag_fn = _cmd_attr("validate_safe_fragment_id", validate_safe_fragment_id)
    write_frag_fn = _cmd_attr("write_decision_fragment", write_decision_fragment)
    lock_yaml_fn = _cmd_attr("locked_yaml_file", locked_yaml_file)
    upsert_dec_fn = _cmd_attr("upsert_decision", upsert_decision)
    exec_tx_fn = _cmd_attr("execute_transactional_deferral", execute_transactional_deferral)
    record_deferral_db_update = _cmd_attr("record_deferral_db_update", _record_deferral_db_update)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    triage_cls = _cmd_attr("TriageDecisionPass", TriageDecisionPass)
    remediation_cls = _cmd_attr("RemediationPass", RemediationPass)
    verify_triage_fn = _cmd_attr("verify_triage_evidence_bundle", verify_triage_evidence_bundle)

    args._quiet_banner = True
    args._suppress_nvd_warning = True
    is_debug_policy = bool(getattr(args, "debug_path_policy", False))
    missing_flags = [
        flag_name
        for attr_name, flag_name in _REQUIRED_DEFER_FLAGS
        if getattr(args, attr_name, None) is None
    ]
    if not is_debug_policy and missing_flags:
        is_non_interactive = bool(getattr(args, "non_interactive", False))
        is_tty = _stdin_is_interactive_tty()
        if is_non_interactive or not is_tty:
            diag = diag_non_tty_interactive_blocked(
                "vpp defer",
                missing_flags,
                _DEFER_NON_TTY_EXAMPLE,
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

    if not is_debug_policy and not bool(getattr(args, "no_nvd", False)):
        pre_paths = _resolve_defer_app_paths(app_paths_cls, args)
        verify_caches_fn(
            pre_paths,
            skip_dbs={
                "kev_cache.sqlite3",
                "epss_cache.sqlite3",
                "ghsa_cache.sqlite3",
                "osv_cache.sqlite3",
                "vulncheck_euvd_cache.sqlite3",
            },
        )
    runtime = init_rt_fn(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    _prevalidate_defer_cli_args(args)

    launched_wizard = False
    if missing_flags:
        launched_wizard = True
        confirmed = _run_interactive_defer_wizard(args, pfh)
        if not confirmed:
            print("[INFO] Aborted without writing decision.")
            return 0


    (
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
    ) = _normalize_defer_decision_args(args, make_dec_id_fn)
    if triage_manifest_arg is not None:
        _verify_defer_triage_manifest(
            args,
            triage_manifest_arg=triage_manifest_arg,
            triage_hmac_env=triage_hmac_env,
            require_hmac=require_hmac,
            pfh=pfh,
            verify_triage_fn=verify_triage_fn,
            asset_pattern_clean=asset_pattern_clean,
            cve_or_rule_clean=cve_or_rule_clean,
            pinned_asset_id=pinned_asset_id,
            entry=entry,
        )

    ws_cfg_obj = getattr(args, "_workspace_config", None)
    if ws_cfg_obj is None:
        ws_cfg_obj = getattr(runtime, "workspace_config", None)
    raw_ws_cfg_p = getattr(args, "_workspace_config_path", None)
    if raw_ws_cfg_p is None:
        raw_ws_cfg_p = getattr(runtime, "workspace_config_path", None)
    ws_cfg_path: Optional[Path] = (
        Path(raw_ws_cfg_p)
        if raw_ws_cfg_p is not None and str(raw_ws_cfg_p).strip()
        else None
    )
    ws_p_paths, ws_p_dirs, ws_root = collect_workspace_config_protected_targets(
        ws_cfg_obj,
        ws_cfg_path,
    )

    if is_fragment_export:
        try:
            # Validate decision entry & fragment ID BEFORE creating or authorizing any output directories
            normalized_preview, _ = render_frag_fn(entry)
            safe_frag_id: Optional[str] = None
            if fragment_dir is not None:
                safe_frag_id = validate_frag_fn(normalized_preview["id"])

            dec_arg_opt = _validate_cli_path(
                getattr(args, "decisions", None), "--decisions", required=False
            )
            assets_arg_opt = _validate_cli_path(
                getattr(args, "assets", None), "--assets", required=False
            )
            eff_assets_frag = (
                assets_arg_opt
                if assets_arg_opt is not None
                else getattr(ws_cfg_obj, "assets", None)
            )
            eff_ws_root_frag = (
                ws_root
                if ws_root is not None
                else getattr(pfh, "root_dir", None)
            )

            protected_paths: List[Any] = [
                db_arg,
                getattr(args, "_workspace_db_hint", None),
                assets_arg_opt,
                runtime.cfg_yaml_path,
                runtime.cfg_score_path,
                runtime.cfg_topn_path,
                ws_cfg_path,
                *ws_p_paths,
            ]
            if dec_arg_opt is not None:
                dec_probe = Path(dec_arg_opt).expanduser()
                dec_is_dir_probe = (
                    (os.path.lexists(str(dec_probe)) and stat.S_ISDIR(os.lstat(dec_probe).st_mode))
                    or (not os.path.lexists(str(dec_probe)) and dec_probe.name.endswith(".d"))
                )
                if not dec_is_dir_probe:
                    protected_paths.append(dec_probe)

            protected_dirs: List[Any] = [
                Path.cwd() / "assets.d",
                runtime.paths.config_dir / "assets.d",
                *ws_p_dirs,
            ]
            if assets_arg_opt is not None:
                ap_probe = Path(assets_arg_opt).expanduser()
                ap_is_dir_probe = (
                    (os.path.lexists(str(ap_probe)) and stat.S_ISDIR(os.lstat(ap_probe).st_mode))
                    or (not os.path.lexists(str(ap_probe)) and ap_probe.name.endswith(".d"))
                )
                if ap_is_dir_probe:
                    protected_dirs.append(ap_probe)
            if dec_arg_opt is not None:
                protected_dirs.append(Path(dec_arg_opt).expanduser().parent / "assets.d")
            cfg_yaml_p = getattr(runtime, "cfg_yaml_path", None)
            cfg_anchors = (
                Path.cwd(),
                Path(cfg_yaml_p).expanduser().resolve(strict=False).parent if cfg_yaml_p is not None else None,
                runtime.paths.config_dir,
                getattr(pfh, "root_dir", None),
            )
            cfg_p_paths, cfg_p_dirs, _ = collect_cfg_yaml_protected_targets(
                getattr(runtime, "cfg_yaml", None), anchor_bases=cfg_anchors
            )
            protected_paths.extend(cfg_p_paths)
            protected_dirs.extend(cfg_p_dirs)
            disk_p_paths, disk_p_dirs, _ = load_cfg_yaml_protected_targets_from_dir(
                search_dirs=(
                    Path.cwd(),
                    Path(db_arg).expanduser().parent if db_arg else None,
                    getattr(pfh, "root_dir", None),
                ),
                anchor_bases=cfg_anchors,
                skip_paths=(cfg_yaml_p,) if isinstance(getattr(runtime, "cfg_yaml", None), dict) and cfg_yaml_p else (),
            )
            protected_paths.extend(disk_p_paths)
            protected_dirs.extend(disk_p_dirs)

            def _cli_fragment_base_dir(cand: Path) -> Optional[Path]:
                cand_abs = cand.expanduser().resolve(strict=False)
                pfh_root = getattr(pfh, "root_dir", None)
                if pfh_root is not None:
                    root_abs = Path(pfh_root).expanduser().resolve(strict=False)
                    if cand_abs.is_relative_to(root_abs):
                        return root_abs
                return None

            def _cli_protected_dirs_for(cand: Path) -> List[Any]:
                cand_abs = cand.expanduser().resolve(strict=False)
                dirs: List[Any] = list(protected_dirs)
                for anc in (cand_abs, *cand_abs.parents):
                    if anc.name.lower() == "assets.d":
                        dirs.append(anc)
                        break
                sib_assets_d = cand_abs.parent / "assets.d"
                if sib_assets_d not in dirs:
                    dirs.append(sib_assets_d)
                return dirs

            def _extra_supported_kwargs(fn: Any, candidates: Dict[str, Any]) -> Dict[str, Any]:
                return {k: v for k, v in candidates.items() if _fn_accepts_kwarg(fn, k)}

            frag_ws_kwargs: Dict[str, Any] = {
                "workspace_config": ws_cfg_obj,
                "workspace_config_path": ws_cfg_path,
            }

            if output_fragment is not None:
                raw_frag = Path(output_fragment).expanduser()
                check_sym_fn(raw_frag, label="Decision Fragment")
                if os.path.lexists(str(raw_frag)):
                    st_frag = os.lstat(raw_frag)
                    if stat.S_ISDIR(st_frag.st_mode):
                        raise ValueError(
                            f"--output-fragment target is a directory, not a file: {raw_frag}. "
                            "Use --fragment-dir for directories."
                        )
                    if not stat.S_ISREG(st_frag.st_mode):
                        raise ValueError(f"--output-fragment target is not a regular file: {raw_frag}")
                frag_dirs_for_target = _cli_protected_dirs_for(raw_frag)
                assert_frag_fn(
                    raw_frag,
                    label="Decision Fragment",
                    protected_paths=protected_paths,
                    protected_dirs=frag_dirs_for_target,
                    base_dir=_cli_fragment_base_dir(raw_frag),
                    allow_dir_target=False,
                    **_extra_supported_kwargs(assert_frag_fn, frag_ws_kwargs),
                )
                frag_target = (
                    auth_out_fn(pfh, raw_frag, label="Decision Fragment")
                    if os.path.lexists(str(raw_frag))
                    else auth_uncreated_out_fn(pfh, raw_frag, label="Decision Fragment")
                )
                write_extra = _extra_supported_kwargs(
                    write_frag_fn,
                    {
                        "protected_paths": protected_paths,
                        "protected_dirs": frag_dirs_for_target,
                        "db_path": db_arg,
                        "workspace_root": eff_ws_root_frag,
                        "assets_path": eff_assets_frag,
                        "config_dirs": (runtime.paths.config_dir,),
                        "workspace_config": ws_cfg_obj,
                        "workspace_config_path": ws_cfg_path,
                    },
                )
                written_path, saved, frag_hex = write_frag_fn(
                    frag_target,
                    entry,
                    pfh=pfh,
                    overwrite=True,
                    **write_extra,
                )
            else:
                assert fragment_dir is not None
                assert safe_frag_id is not None
                raw_dir = Path(fragment_dir).expanduser()
                check_sym_fn(raw_dir, label="Decision Fragment Directory")
                if os.path.lexists(str(raw_dir)) and not stat.S_ISDIR(os.lstat(raw_dir).st_mode):
                    raise ValueError(f"--fragment-dir target exists and is not a directory: {raw_dir}")
                frag_dirs_for_dir = _cli_protected_dirs_for(raw_dir)
                assert_frag_fn(
                    raw_dir,
                    label="Decision Fragment Directory",
                    protected_paths=protected_paths,
                    protected_dirs=frag_dirs_for_dir,
                    base_dir=_cli_fragment_base_dir(raw_dir),
                    allow_dir_target=True,
                    **_extra_supported_kwargs(assert_frag_fn, frag_ws_kwargs),
                )
                planned_frag = raw_dir / f"{safe_frag_id}.yaml"
                frag_dirs_for_planned = _cli_protected_dirs_for(planned_frag)
                assert_frag_fn(
                    planned_frag,
                    label="Decision Fragment",
                    protected_paths=protected_paths,
                    protected_dirs=frag_dirs_for_planned,
                    base_dir=_cli_fragment_base_dir(planned_frag),
                    allow_dir_target=False,
                    **_extra_supported_kwargs(assert_frag_fn, frag_ws_kwargs),
                )
                auth_dir = (
                    auth_dir_fn(pfh, raw_dir, label="Decision Fragment Directory")
                    if os.path.lexists(str(raw_dir))
                    else auth_uncreated_dir_fn(pfh, raw_dir, label="Decision Fragment Directory")
                )
                write_extra_dir = _extra_supported_kwargs(
                    write_frag_fn,
                    {
                        "protected_paths": protected_paths,
                        "protected_dirs": frag_dirs_for_dir,
                        "db_path": db_arg,
                        "workspace_root": eff_ws_root_frag,
                        "assets_path": eff_assets_frag,
                        "config_dirs": (runtime.paths.config_dir,),
                        "workspace_config": ws_cfg_obj,
                        "workspace_config_path": ws_cfg_path,
                    },
                )
                written_path, saved, frag_hex = write_frag_fn(
                    None,
                    entry,
                    fragment_dir=auth_dir,
                    pfh=pfh,
                    overwrite=True,
                    **write_extra_dir,
                )
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Failed to write GitOps decision fragment: {exc}", exit_code=1) from exc

        print(
            f"[OK] Wrote GitOps decision fragment '{_st(saved['id'])}' ({_st(saved['status'])}) -> "
            f"{_st(written_path)} (sha256:{_st(frag_hex)})"
        )
        if launched_wizard:
            repro_cmd = _build_reproducible_defer_command(
                args,
                saved,
                output_fragment=output_fragment,
                fragment_dir=fragment_dir,
                dec_str=None,
                db_arg=None,
                requested_run_id=None,
                triage_manifest_arg=triage_manifest_arg,
                triage_hmac_env=triage_hmac_env,
                require_hmac=require_hmac,
            )
            print(f"Reproducible CLI command:\n  {repro_cmd}")
        return 0

    dec_str = _validate_cli_path(getattr(args, "decisions", None), "--decisions", required=True)
    assert dec_str is not None

    requested_run_id = getattr(args, "run_id", None)
    list_runs_fn = _cmd_attr("list_runs", list_runs)
    db_path: Optional[Path] = None
    if db_arg is not None:
        db_path = auth_db_fn(pfh, db_arg, read_only=False)
        try:
            with db_cls(db_path, read_only=True) as _probe_db:
                req_run_clean = str(requested_run_id).strip() if requested_run_id is not None else ""
                if req_run_clean:
                    probe_runs = list_runs_fn(_probe_db)
                    if not any(r.get("run_id") == req_run_clean for r in probe_runs):
                        raise VppError(
                            f"Run '{req_run_clean}' does not exist in workspace.",
                            exit_code=1,
                        )
        except VppError:
            raise
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    assets_arg_dec = _validate_cli_path(
        getattr(args, "assets", None), "--assets", required=False
    )
    eff_assets_dec = (
        assets_arg_dec
        if assets_arg_dec is not None
        else getattr(ws_cfg_obj, "assets", None)
    )
    eff_ws_root_dec = (
        ws_root
        if ws_root is not None
        else getattr(pfh, "root_dir", None)
    )

    raw_decisions = Path(dec_str).expanduser()
    try:
        check_sym_fn(raw_decisions, label="Decisions Config")
        assert_decision_target_not_protected(
            raw_decisions,
            label="Decisions Config",
            allow_dir_target=True,
            protected_paths=ws_p_paths,
            protected_dirs=ws_p_dirs,
            db_path=db_path,
            workspace_root=eff_ws_root_dec,
            assets_path=eff_assets_dec,
            config_dirs=(runtime.paths.config_dir,),
            workspace_config=ws_cfg_obj,
            workspace_config_path=ws_cfg_path,
        )
        if os.path.lexists(str(raw_decisions)):
            st_dec = os.lstat(raw_decisions)
            if stat.S_ISDIR(st_dec.st_mode):
                decisions_target = auth_dir_fn(pfh, raw_decisions, label="Decisions Config")
            elif stat.S_ISREG(st_dec.st_mode):
                decisions_target = auth_out_fn(pfh, raw_decisions, label="Decisions Config")
            else:
                raise ValueError(f"Refusing non-regular file for Decisions Config: {raw_decisions}")
        elif raw_decisions.name.endswith(".d"):
            if norm_expected_sha256 is not None and norm_expected_sha256 != ABSENT_OCC_SENTINEL:
                _validate_uncreated_target_before_occ(
                    pfh, raw_decisions, label="Decisions Config", is_dir=True
                )
                diag = diag_occ_conflict(
                    str(raw_decisions),
                    expected_sha256=norm_expected_sha256,
                    current_sha256=None,
                    surface="cli",
                )
                raise VppError(diag.format_plain(), exit_code=1, diagnostic=diag)
            decisions_target = auth_uncreated_dir_fn(pfh, raw_decisions, label="Decisions Config")
        else:
            if norm_expected_sha256 is not None and norm_expected_sha256 != ABSENT_OCC_SENTINEL:
                _validate_uncreated_target_before_occ(
                    pfh, raw_decisions, label="Decisions Config", is_dir=False
                )
                diag = diag_occ_conflict(
                    str(raw_decisions),
                    expected_sha256=norm_expected_sha256,
                    current_sha256=None,
                    surface="cli",
                )
                raise VppError(diag.format_plain(), exit_code=1, diagnostic=diag)
            decisions_target = auth_uncreated_out_fn(pfh, raw_decisions, label="Decisions Config")
    except VppError:
        raise
    except Exception as exc:
        raise VppError(f"Invalid decisions config '{args.decisions}': {exc}", exit_code=1) from exc

    try:
        tx_result = exec_tx_fn(
            DeferralTxRequest(
                decisions_path=decisions_target,
                entry=entry,
                decisions_pfh=pfh,
                ctx_pfh=pfh,
                db_opener=(lambda: db_cls(db_path, read_only=False)) if db_path is not None else None,
                requested_run_id=requested_run_id if db_path is not None else None,
                bundle=runtime.config_bundle,
                paths=runtime.paths,
                logger=runtime.logger,
                label="Decisions Config",
                ledger_component="Triage",
                ledger_event_type="DECISION_UPSERT",
                lock_fn=lock_yaml_fn,
                upsert_fn=upsert_dec_fn,
                db_record_fn=record_deferral_db_update,
                triage_pass_cls=triage_cls,
                remediation_pass_cls=remediation_cls,
                skip_passes_if_no_findings=False,
                expected_decisions_sha256=norm_expected_sha256,
                workspace_config=ws_cfg_obj,
                workspace_config_path=ws_cfg_path,
                assets_path=Path(eff_assets_dec) if eff_assets_dec is not None else None,
                workspace_root=Path(eff_ws_root_dec) if eff_ws_root_dec is not None else None,
                protected_paths=ws_p_paths,
                protected_dirs=ws_p_dirs,
            )
        )
    except DeferralOccConflictError as exc:
        diag = diag_occ_conflict(
            str(decisions_target),
            expected_sha256=exc.expected_sha256 or norm_expected_sha256,
            current_sha256=exc.current_sha256,
            surface="cli",
        )
        raise VppError(
            diag.format_plain(),
            exit_code=1,
            diagnostic=diag,
        ) from exc
    except VppError:
        raise
    except Exception as exc:
        if db_path is not None:
            raise VppError(
                f"Failed to refresh triage decisions in '{db_path}': {exc}",
                exit_code=1,
            ) from exc
        raise VppError(f"Failed to upsert decision: {exc}", exit_code=1) from exc

    saved = tx_result.decision
    refreshed_run_id = tx_result.run_id
    dest_display = tx_result.written_fragment_path or decisions_target

    print(
        f"[OK] Upserted decision '{_st(saved['id'])}' ({_st(saved['status'])}) for "
        f"{_st(saved['cve_or_rule_id'])} on '{_st(saved['asset_pattern'])}' -> {_st(dest_display)} "
        f"({_st(tx_result.decisions_sha256)})"
    )
    if refreshed_run_id is not None:
        print(
            f"[OK] Refreshed triage decisions and remediation actions for run "
            f"'{_st(refreshed_run_id)}' in {_st(db_path)}"
        )
    if launched_wizard:
        repro_cmd = _build_reproducible_defer_command(
            args,
            saved,
            output_fragment=None,
            fragment_dir=None,
            dec_str=dec_str,
            db_arg=db_arg,
            requested_run_id=str(requested_run_id).strip() if requested_run_id else None,
            triage_manifest_arg=triage_manifest_arg,
            triage_hmac_env=triage_hmac_env,
            require_hmac=require_hmac,
        )
        print(f"Reproducible CLI command:\n  {repro_cmd}")
    return 0


__all__ = [
    "_build_reproducible_defer_command",
    "run_defer_command",
]
