# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import inspect
import os
from pathlib import Path
import stat
import sys
from typing import Any, Dict, List, Optional

import duckdb

from vulnparse_pin.app.bootstrap import build_pfh
from vulnparse_pin.app.runtime_helpers import (
    assert_within_workspace_root_if_confined, authorize_output_dir, authorize_output_path,
    authorize_uncreated_output_path,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import (
    _authorize_existing_db_path, _load_assets_target, _load_decisions_target,
)
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import assert_decision_target_not_protected
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import list_runs

def run_gui_command(args: Any) -> int:
    import logging
    from vulnparse_pin.mcp.server import validate_http_security
    from vulnparse_pin.ui.gui_server import GuiServerConfig, serve_gui
    from vulnparse_pin.cli.subcommands.surfaces_cmd import (
        _authorize_uncreated_overlay_dir,
        _is_overlay_dir_root,
        _resolve_app_paths,
        _validate_cli_path,
        _validate_cli_template_dir,
    )
    from vulnparse_pin.utils.http_hardening import build_http_security_policy

    build_pfh_fn = _cmd_attr("build_pfh", build_pfh)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    list_runs_fn = _cmd_attr("list_runs", list_runs)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    load_assets_fn = _cmd_attr("_load_assets_target", _load_assets_target)
    load_decisions_fn = _cmd_attr("_load_decisions_target", _load_decisions_target)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    auth_uncreated_out_fn = _cmd_attr("authorize_uncreated_output_path", authorize_uncreated_output_path)
    pfh_cls = _cmd_attr("PermFileHandler", PermFileHandler)

    args._quiet_banner = True
    paths = _resolve_app_paths(app_paths_cls, args)
    gui_logger = logging.getLogger("vulnparse_pin.gui.cli")
    if not gui_logger.handlers:
        gui_logger.addHandler(logging.NullHandler())
    gui_logger.propagate = False
    pfh = build_pfh_fn(paths, gui_logger, args)

    if bool(getattr(args, "debug_path_policy", False)):
        print(pfh.describe_policy(), file=sys.stderr)
        return 0

    allow_write = bool(getattr(args, "allow_write", False))
    host = str(getattr(args, "host", "127.0.0.1") or "127.0.0.1").strip()
    port = int(getattr(args, "port", 8787) if getattr(args, "port", None) is not None else 8787)
    auth_token_env = getattr(args, "auth_token_env", None)
    allowed_hosts = getattr(args, "allowed_hosts", None)

    try:
        validate_http_security(host=host, port=port, auth_token_env=auth_token_env)
        build_http_security_policy(
            host=host,
            port=port,
            auth_token_env=auth_token_env,
            allowed_hosts=allowed_hosts,
        )
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc

    ws_root_arg = _validate_cli_path(getattr(args, "workspace_root", None), "--workspace-root", required=False)
    ws_root: Optional[Path] = pfh.allow_workspace_root(ws_root_arg) if ws_root_arg is not None else None

    enforce_root_read_flag = bool(getattr(args, "enforce_root_read", False))
    db_str_gui = _validate_cli_path(getattr(args, "db", None), "--db", required=True)
    assert db_str_gui is not None
    assert_within_workspace_root_if_confined(
        pfh,
        Path(db_str_gui).expanduser(),
        ws_root=ws_root,
        enforce_root_read=enforce_root_read_flag,
        label="DuckDB Workspace",
        op="write" if allow_write else "read",
        check_sym_fn=check_sym_fn,
    )
    db_path = auth_db_fn(pfh, db_str_gui, read_only=not allow_write)
    requested_run_id = getattr(args, "run_id", None)
    try:
        with db_cls(db_path, read_only=True) as db:
            runs = list_runs_fn(db)
            if requested_run_id and not any(r["run_id"] == requested_run_id for r in runs):
                raise VppError(f"Run '{requested_run_id}' does not exist in {db_path}.", exit_code=1)
    except VppError:
        raise
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    assets_arg = _validate_cli_path(getattr(args, "assets", None), "--assets", required=False)
    assets_path: Optional[Path] = None
    if assets_arg is not None:
        raw_assets = Path(assets_arg).expanduser()
        assert_within_workspace_root_if_confined(
            pfh,
            raw_assets,
            ws_root=ws_root,
            enforce_root_read=enforce_root_read_flag,
            label="Assets Config",
            op="write" if allow_write else "read",
            check_sym_fn=check_sym_fn,
        )
        try:
            check_sym_fn(raw_assets, label="Assets Config")
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc
        if os.path.lexists(str(raw_assets)):
            load_assets_fn(pfh, raw_assets, read_only=not allow_write)
            st_assets = os.lstat(raw_assets)
            if stat.S_ISDIR(st_assets.st_mode):
                assets_path = (
                    auth_dir_fn(pfh, raw_assets, label="Assets Config")
                    if allow_write
                    else pfh.ensure_readable_dir(raw_assets, label="Assets Config")
                )
            elif stat.S_ISREG(st_assets.st_mode):
                assets_path = (
                    auth_out_fn(pfh, raw_assets, label="Assets Config")
                    if allow_write
                    else pfh.ensure_readable_file(raw_assets, label="Assets Config")
                )
            else:
                raise VppError(f"Refusing non-regular file for Assets Config: {raw_assets}", exit_code=1)
        elif allow_write:
            if raw_assets.name.endswith(".d"):
                assets_path = _authorize_uncreated_overlay_dir(pfh, raw_assets, label="Assets Config")
            else:
                assets_path = auth_uncreated_out_fn(pfh, raw_assets, label="Assets Config")
        else:
            load_assets_fn(pfh, raw_assets, read_only=True)

    ws_cfg = getattr(args, "_workspace_config", None)
    raw_ws_cfg = getattr(args, "_workspace_config_path", None)
    ws_cfg_path: Optional[Path] = (
        Path(raw_ws_cfg)
        if raw_ws_cfg is not None and str(raw_ws_cfg).strip()
        else None
    )

    decisions_arg = _validate_cli_path(getattr(args, "decisions", None), "--decisions", required=False)
    decisions_path: Optional[Path] = None
    if decisions_arg is not None:
        raw_dec = Path(decisions_arg).expanduser()
        assert_within_workspace_root_if_confined(
            pfh,
            raw_dec,
            ws_root=ws_root,
            enforce_root_read=enforce_root_read_flag,
            label="Decisions Config",
            op="write" if allow_write else "read",
            check_sym_fn=check_sym_fn,
        )
        try:
            check_sym_fn(raw_dec, label="Decisions Config")
            assert_decision_target_not_protected(
                raw_dec,
                label="Decisions Config",
                allow_dir_target=True,
                db_path=db_path,
                workspace_root=ws_root,
                assets_path=assets_path,
                config_dirs=(paths.config_dir,),
                workspace_config=ws_cfg,
                workspace_config_path=ws_cfg_path,
            )
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc
        if os.path.lexists(str(raw_dec)):
            load_decisions_fn(pfh, raw_dec)
            st_dec = os.lstat(raw_dec)
            if stat.S_ISDIR(st_dec.st_mode):
                decisions_path = (
                    auth_dir_fn(pfh, raw_dec, label="Decisions Config")
                    if allow_write
                    else pfh.ensure_readable_dir(raw_dec, label="Decisions Config")
                )
            elif stat.S_ISREG(st_dec.st_mode):
                decisions_path = (
                    auth_out_fn(pfh, raw_dec, label="Decisions Config")
                    if allow_write
                    else pfh.ensure_readable_file(raw_dec, label="Decisions Config")
                )
            else:
                raise VppError(f"Refusing non-regular file for Decisions Config: {raw_dec}", exit_code=1)
        elif allow_write:
            if raw_dec.name.endswith(".d"):
                decisions_path = _authorize_uncreated_overlay_dir(pfh, raw_dec, label="Decisions Config")
            else:
                decisions_path = auth_uncreated_out_fn(pfh, raw_dec, label="Decisions Config")
        else:
            load_decisions_fn(pfh, raw_dec)

    template_dir_arg = _validate_cli_path(getattr(args, "template_dir", None), "--template-dir", required=False)
    template_dir: Optional[Path] = (
        _validate_cli_template_dir(
            template_dir_arg,
            pfh=pfh,
            ws_root=ws_root,
            enforce_root_read=enforce_root_read_flag,
            check_sym_fn=check_sym_fn,
        )
        if template_dir_arg is not None
        else None
    )

    if ws_root is not None:
        dedup_roots: List[Path] = [ws_root.resolve()]
        eff_enforce_root_read = True
    else:
        gui_roots: List[Path] = [db_path.resolve().parent]
        if assets_path is not None:
            gui_roots.append(
                assets_path.resolve() if _is_overlay_dir_root(assets_path) else assets_path.resolve().parent
            )
        if decisions_path is not None:
            gui_roots.append(
                decisions_path.resolve() if _is_overlay_dir_root(decisions_path) else decisions_path.resolve().parent
            )
        if paths.portable:
            gui_roots.append(Path.cwd().resolve())
        dedup_roots = list(dict.fromkeys(gui_roots))
        eff_enforce_root_read = bool(getattr(args, "enforce_root_read", False))

    gui_pfh = pfh_cls(
        logger=gui_logger,
        root_dir=dedup_roots[0],
        allowed_roots=dedup_roots,
        max_log_path_chars=80,
        hide_home=True,
        forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
        forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
        enforce_roots_on_read=eff_enforce_root_read,
        enforce_roots_on_write=bool(getattr(args, "enforce_root_write", True)),
        file_mode=0o600 if getattr(args, "file_mode", None) is None else int(getattr(args, "file_mode")),
        dir_mode=0o700 if getattr(args, "dir_mode", None) is None else int(getattr(args, "dir_mode")),
    )

    cfg = GuiServerConfig(
        db_path=db_path,
        run_id=requested_run_id,
        allow_write=allow_write,
        assets_path=assets_path,
        decisions_path=decisions_path,
        workspace_root=ws_root,
        template_dir=template_dir,
        pfh=gui_pfh,
        portable=paths.portable,
        forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
        forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
        enforce_root_read=eff_enforce_root_read,
        enforce_root_write=bool(getattr(args, "enforce_root_write", True)),
        workspace_config=ws_cfg,
        workspace_config_path=ws_cfg_path,
        offline=bool(getattr(args, "offline", False)),
        allow_private_jira=bool(getattr(args, "allow_private_jira", False)),
    )
    serve_kwargs: Dict[str, Any] = {
        "host": host,
        "port": port,
        "auth_token_env": auth_token_env,
        "open_browser": not bool(getattr(args, "no_open", False)),
    }
    if allowed_hosts:
        serve_kwargs["allowed_hosts"] = allowed_hosts
    else:
        try:
            sig_params = inspect.signature(serve_gui).parameters
            if "allowed_hosts" in sig_params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values()
            ):
                serve_kwargs["allowed_hosts"] = allowed_hosts
        except (TypeError, ValueError):
            pass
    return serve_gui(cfg, **serve_kwargs)
