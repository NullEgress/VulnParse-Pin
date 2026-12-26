# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Interactive prompts, ``vpp init --check``, and ``vpp config show`` helpers."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.assets_context import discover_yaml_overlay_files
from vulnparse_pin.core.diagnostics import diag_overlay_symlink_rejected, diag_workspace_config_invalid
from vulnparse_pin.core.workspace_config import (
    ALLOWED_PROFILES,
    WORKSPACE_CONFIG_FILENAME,
    WorkspaceConfig,
    _has_forbidden_control_chars,
    build_effective_config_provenance,
    discover_workspace_config,
    load_workspace_config,
)
from vulnparse_pin.storage.db import _validate_duckdb_paths
from vulnparse_pin.cli.subcommands.init_fs_validate import (
    _print_debug_path_policy,
    _st,
    _validate_target_dir_path,
)


INIT_PERSONAS: Dict[str, Dict[str, Any]] = {
    "sysadmin": {
        "label": "Sysadmin / IT Generalist",
        "profile": "default",
        "assets": "assets.d",
        "decisions": "decisions.d",
        "ml_mode": "shadow",
        "offline": False,
        "output_dir": "reports",
        "default_export_format": "dossier-html",
        "gui_port": 8787,
    },
    "msp": {
        "label": "MSP / Consultant",
        "profile": "default",
        "assets": "assets.d",
        "decisions": "decisions.d",
        "ml_mode": "shadow",
        "offline": False,
        "output_dir": "reports",
        "default_export_format": "roadmap-html",
        "gui_port": 8787,
    },
    "devsecops": {
        "label": "DevSecOps / CI Engineer",
        "profile": "default",
        "assets": "assets.d",
        "decisions": "decisions.d",
        "ml_mode": "shadow",
        "offline": False,
        "output_dir": "reports",
        "default_export_format": "remediation-md",
        "gui_port": 8787,
    },
    "fceb": {
        "label": "FCEB / Federal Compliance (CISA BOD 26-04)",
        "profile": "bod-26-04",
        "assets": "assets.d",
        "decisions": "decisions.d",
        "ml_mode": "shadow",
        "offline": False,
        "output_dir": "reports",
        "default_export_format": "dossier-html",
        "gui_port": 8787,
    },
}

_STARTER_ASSETS_YAML = (
    "# VulnParse-Pin Asset Context Starter (v2)\n"
    "# Add hostnames, CIDRs, URIs, container images, or repository rules below.\n"
    "version: v2\n"
    "defaults:\n"
    "  criticality: medium\n"
    "  internet_facing: null\n"
    "  owner: secops\n"
    "rules: []\n"
)

_STARTER_DECISIONS_YAML = (
    "# VulnParse-Pin Triage Decisions Starter (v2)\n"
    "# Record auditable deferrals and mitigations with: vpp defer\n"
    "version: v2\n"
    "decisions: []\n"
)

_NEXT_COMMANDS = (
    "vpp scan <path/to/scan.sarif|scan.nessus|scan.xml>",
    "vpp gui",
)


def _parse_interactive_layout_choice(raw: str, *, default_val: str, dir_option: str, file_option: str) -> str:
    if "\x00" in raw or _has_forbidden_control_chars(raw):
        diag = diag_workspace_config_invalid(
            "Invalid layout choice: control, BiDi, or NUL characters are forbidden.",
            "Interactive workspace init rejects control, BiDi, or NUL characters fail-closed.",
            f"Re-run 'vpp init' and choose '{dir_option}' or '{file_option}'.",
            error_code="VPP_INIT_INVALID_INPUT",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    val = raw.strip()
    if not val:
        return default_val
    low = val.lower()
    if low in ("1", "dir", "overlay", "directory", dir_option.lower(), f"{dir_option.lower()}/"):
        return dir_option
    if low in ("2", "file", "single", "yaml", file_option.lower()):
        return file_option
    return val


def _parse_interactive_profile_and_offline(
    raw: str,
    *,
    default_profile: str,
    default_offline: bool,
) -> Tuple[str, bool]:
    if "\x00" in raw or _has_forbidden_control_chars(raw):
        diag = diag_workspace_config_invalid(
            "Invalid profile/offline answer: control, BiDi, or NUL characters are forbidden.",
            "Interactive workspace init rejects control, BiDi, or NUL characters fail-closed.",
            "Re-run 'vpp init' and enter e.g. 'default', 'bod-26-04', or 'bod-26-04 true'.",
            error_code="VPP_INIT_INVALID_INPUT",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    text = raw.strip()
    if not text:
        return default_profile, default_offline
    tokens = [tok.strip().lower() for tok in text.replace(",", " ").split() if tok.strip()]
    profile = default_profile
    offline = default_offline
    for tok in tokens:
        if tok in ALLOWED_PROFILES:
            profile = tok
        elif tok in ("offline", "true", "yes", "y", "1", "offline=true"):
            offline = True
        elif tok in ("online", "false", "no", "n", "0", "offline=false"):
            offline = False
        else:
            diag = diag_workspace_config_invalid(
                f"Invalid profile/offline answer '{_st(tok)}'.",
                "Expected triage profile ('default' or 'bod-26-04') and/or offline toggle ('true'/'false').",
                "Re-run 'vpp init' and enter e.g. 'default', 'bod-26-04', or 'bod-26-04 true'.",
                error_code="VPP_INIT_INVALID_INPUT",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
    return profile, offline


def _run_interactive_init_prompts(args: Any) -> Dict[str, Any]:
    """Run the 5-question stdlib interactive wizard (called ONLY after sys.stdin.isatty() passes)."""
    print("VulnParse-Pin Workspace Setup (press Enter to accept defaults)")
    try:
        ans_persona_raw = input("1. Persona [sysadmin] (sysadmin | msp | devsecops | fceb): ")
        if "\x00" in ans_persona_raw or _has_forbidden_control_chars(ans_persona_raw):
            diag = diag_workspace_config_invalid(
                f"Invalid persona '{_st(ans_persona_raw)}'.",
                "Control, BiDi, or NUL characters are forbidden in persona selection.",
                "Re-run 'vpp init' and select sysadmin, msp, devsecops, or fceb.",
                error_code="VPP_INIT_INVALID_PERSONA",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
        ans_persona = ans_persona_raw.strip().lower()
        persona = ans_persona or "sysadmin"
        if persona not in INIT_PERSONAS:
            diag = diag_workspace_config_invalid(
                f"Unknown persona '{_st(persona)}'.",
                f"Supported personas are: {', '.join(sorted(INIT_PERSONAS))}.",
                "Re-run 'vpp init' and select sysadmin, msp, devsecops, or fceb.",
                error_code="VPP_INIT_INVALID_PERSONA",
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

        preset = INIT_PERSONAS[persona]
        default_db = str(getattr(args, "db", None) or ".vpp.db")
        ans_db_raw = input(f"2. DuckDB workspace path [{default_db}]: ")
        if "\x00" in ans_db_raw or _has_forbidden_control_chars(ans_db_raw):
            diag = diag_workspace_config_invalid(
                "Invalid 'db': path must not contain control, BiDi, or NUL characters.",
                "Control, BiDi, or NUL characters in workspace init paths are rejected fail-closed.",
                "Re-run 'vpp init' and enter a clean relative path for the DuckDB workspace.",
                error_code="VPP_INIT_INVALID_PATH",
                details={"field": "db"},
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)
        ans_db = ans_db_raw.strip()
        db_rel = ans_db or default_db

        default_assets = str(getattr(args, "assets", None) or preset["assets"])
        ans_assets = input(
            f"3. Assets layout [{default_assets}] (assets.d/ overlay directory or assets.yaml): "
        )
        assets_rel = _parse_interactive_layout_choice(
            ans_assets,
            default_val=default_assets,
            dir_option="assets.d",
            file_option="assets.yaml",
        )

        default_decisions = str(getattr(args, "decisions", None) or preset["decisions"])
        ans_decisions = input(
            f"4. Decisions layout [{default_decisions}] (decisions.d/ overlay directory or decisions.yaml): "
        )
        decisions_rel = _parse_interactive_layout_choice(
            ans_decisions,
            default_val=default_decisions,
            dir_option="decisions.d",
            file_option="decisions.yaml",
        )

        default_profile = str(getattr(args, "profile", None) or preset["profile"])
        default_offline = bool(getattr(args, "offline", False) or preset["offline"])
        offline_label = "true" if default_offline else "false"
        ans_prof_off = input(
            f"5. Triage profile & offline default [{default_profile}, offline={offline_label}] "
            "(default | bod-26-04; optional true/false): "
        )
        profile, offline = _parse_interactive_profile_and_offline(
            ans_prof_off,
            default_profile=default_profile,
            default_offline=default_offline,
        )
    except (EOFError, KeyboardInterrupt) as exc:
        raise VppError(
            "Interactive 'vpp init' cancelled before writing files.",
            exit_code=2,
        ) from exc

    return {
        "persona": persona,
        "db": db_rel,
        "assets": assets_rel,
        "decisions": decisions_rel,
        "profile": profile,
        "ml_mode": str(getattr(args, "ml_mode", None) or preset["ml_mode"]),
        "offline": offline,
        "output_dir": str(getattr(args, "output_dir", None) or preset["output_dir"]),
        "default_export_format": str(
            getattr(args, "default_export_format", None) or preset["default_export_format"]
        ),
        "gui_port": int(
            getattr(args, "gui_port")
            if getattr(args, "gui_port", None) is not None
            else preset["gui_port"]
        ),
        "intel_cache_dir": getattr(args, "intel_cache_dir", None),
    }


def _run_init_check(args: Any) -> int:
    if bool(getattr(args, "no_config", False)):
        diag = diag_workspace_config_invalid(
            "--check cannot be combined with --no-config.",
            "'vpp init --check' validates a workspace vpp.toml file and requires config loading.",
            "Remove --no-config and run 'vpp init --check' (or pass '--config <path/to/vpp.toml>').",
            error_code="VPP_CONFIG_CONFLICT",
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

    target_dir_raw = getattr(args, "target_dir", None)
    explicit_cfg = getattr(args, "config", None)
    if target_dir_raw is not None:
        start_dir = _validate_target_dir_path(target_dir_raw, must_exist=True)
    else:
        start_dir = Path.cwd()

    found = discover_workspace_config(
        start_dir=start_dir,
        explicit_path=explicit_cfg,
        no_config=False,
    )
    if found is None:
        display_dir = _st(start_dir)
        diag = diag_workspace_config_invalid(
            f"No {WORKSPACE_CONFIG_FILENAME} found starting from {display_dir}.",
            "'vpp init --check' walked upward to the repository (.git) or filesystem boundary without finding vpp.toml.",
            "Run 'vpp init' to create vpp.toml (or pass '--config <path/to/vpp.toml>').",
            error_code="VPP_CONFIG_NOT_FOUND",
            details={"search_start": display_dir},
        )
        raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag)

    cfg = load_workspace_config(found)

    # Verify DuckDB workspace & sidecars (.wal/.tmp) unconditionally, even before DB creation
    if cfg.db is not None:
        try:
            _validate_duckdb_paths(cfg.db)
        except ValueError as exc:
            diag = diag_overlay_symlink_rejected("DuckDB Workspace", str(cfg.db))
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc

    if cfg.assets is not None and os.path.lexists(str(cfg.assets)):
        try:
            discover_yaml_overlay_files(cfg.assets, label="Assets Config")
        except (ValueError, OSError) as exc:
            msg_l = str(exc).lower()
            diag = (
                diag_overlay_symlink_rejected("Assets Config", str(cfg.assets))
                if "symlink" in msg_l
                else diag_workspace_config_invalid(
                    f"Invalid referenced assets path in {_st(cfg.config_path)}: {_st(exc)}",
                    "Existing paths referenced by vpp.toml must be valid regular files or non-symlink overlay directories.",
                    f"Inspect {_st(cfg.assets)} and fix any invalid entries before re-running 'vpp init --check'.",
                    error_code="VPP_CONFIG_INVALID_PATH",
                )
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc

    if cfg.decisions is not None and os.path.lexists(str(cfg.decisions)):
        try:
            discover_yaml_overlay_files(cfg.decisions, label="Decisions Config")
        except (ValueError, OSError) as exc:
            msg_l = str(exc).lower()
            diag = (
                diag_overlay_symlink_rejected("Decisions Config", str(cfg.decisions))
                if "symlink" in msg_l
                else diag_workspace_config_invalid(
                    f"Invalid referenced decisions path in {_st(cfg.config_path)}: {_st(exc)}",
                    "Existing paths referenced by vpp.toml must be valid regular files or non-symlink overlay directories.",
                    f"Inspect {_st(cfg.decisions)} and fix any invalid entries before re-running 'vpp init --check'.",
                    error_code="VPP_CONFIG_INVALID_PATH",
                )
            )
            raise VppError(diag.format_plain(), exit_code=2, diagnostic=diag) from exc

    if bool(getattr(args, "json_output", False)):
        payload = {
            "ok": True,
            "action": "check",
            "config": cfg.to_summary_dict(),
            "configured_keys": sorted(cfg.configured_keys),
        }
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True))
        return 0

    print(f"[OK] Valid workspace configuration: {_st(cfg.config_path)}")
    print(f"  workspace_root       : {_st(cfg.workspace_root)}")
    for field_name in (
        "db",
        "assets",
        "decisions",
        "profile",
        "ml_mode",
        "offline",
        "output_dir",
        "default_export_format",
        "gui_port",
        "intel_cache_dir",
    ):
        val = getattr(cfg, field_name)
        if val is not None:
            print(f"  {field_name:<21}: {_st(val)}")
    if cfg.vex:
        print(f"  {'vex':<21}: {', '.join(_st(p) for p in cfg.vex)}")
    return 0


def run_config_command(args: Any) -> int:
    if bool(getattr(args, "debug_path_policy", False)):
        return _print_debug_path_policy(args)

    raw_action = getattr(args, "action", "show")
    action_raw_str = "show" if raw_action is None else str(raw_action)
    if "\x00" in action_raw_str or _has_forbidden_control_chars(action_raw_str):
        raise VppError("Unsupported config action containing control characters.", exit_code=2)
    action = (action_raw_str.strip() or "show").lower()
    if action != "show":
        raise VppError(f"Unsupported config action: {action}", exit_code=2)

    cfg: Optional[WorkspaceConfig] = getattr(args, "_workspace_config", None)
    cfg_path: Optional[Path] = getattr(args, "_workspace_config_path", None)
    explicit_dests = getattr(args, "_explicit_cli_dests", frozenset())
    provenance = getattr(args, "_config_provenance", None)
    if not isinstance(provenance, dict):
        provenance = build_effective_config_provenance(
            workspace_cfg=cfg,
            cli_explicit_dests=explicit_dests,
        )

    workspace_root = str(cfg.workspace_root) if cfg is not None else str(Path.cwd())
    no_config = bool(getattr(args, "no_config", False))

    if bool(getattr(args, "json_output", False)):
        payload = {
            "config_path": str(cfg_path) if cfg_path is not None else None,
            "workspace_root": workspace_root,
            "no_config": no_config,
            "settings": provenance,
        }
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True))
        return 0

    cfg_display = _st(cfg_path) if cfg_path is not None else "<none>"
    print(f"Workspace Config : {cfg_display}")
    print(f"Workspace Root   : {_st(workspace_root)}")
    if no_config:
        print("Config Loading   : disabled (--no-config)")
    print("Effective Operational Defaults:")
    for key, entry in provenance.items():
        val = entry.get("value")
        src = entry.get("source", "default")
        if val is None:
            val_display = "<unset>"
        elif isinstance(val, list):
            val_display = ", ".join(_st(v) for v in val) if val else "[]"
        else:
            val_display = _st(val)
        print(f"  {key:<21}: {val_display}  [source: {_st(src)}]")
    return 0
