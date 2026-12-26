# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar test suite for vpp.toml workspace configuration, vpp init, vpp config show, and grouped CLI help."""

from __future__ import annotations

import builtins
from contextlib import ExitStack
from importlib import resources
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from typing import Iterator

import pytest

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.cli.args import SUBCOMMANDS, _VALUE_TAKING_FLAGS, build_parser, get_args
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import AssetContextMatcher, DecisionsRegistry
from vulnparse_pin.core.workspace_config import (
    MAX_WORKSPACE_CONFIG_BYTES,
    WorkspaceConfigError,
    discover_workspace_config,
    load_workspace_config,
)
from vulnparse_pin.main import main as cli_main


@pytest.fixture(autouse=True)
def _isolated_xdg_and_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    xdg_data = tmp_path / "xdg_data"
    xdg_data.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_data))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))
    monkeypatch.delenv("VULNPARSE_PIN_PORTABLE", raising=False)


class _FakeStream(io.StringIO):
    def __init__(self, *, is_tty: bool) -> None:
        super().__init__()
        self._is_tty = is_tty

    def isatty(self) -> bool:
        return self._is_tty


def _write_toml(path: Path, body: str, mode: int = 0o644) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, mode)
    return path


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics, Precedence, Grouped Help, Init & Config Show
# ---------------------------------------------------------------------------


def test_pillar1_grouped_three_tier_help_and_flag_registry_parity(
    capsys: pytest.CaptureFixture[str],
) -> None:
    parser, subparsers_map = build_parser()
    assert SUBCOMMANDS == set(subparsers_map.keys())
    assert {"init", "config"}.issubset(SUBCOMMANDS)

    missing_value_flags = set()
    for sub, subparser in subparsers_map.items():
        for action in subparser._actions:
            if action.option_strings and action.nargs not in (0, "?"):
                for opt in action.option_strings:
                    if opt not in _VALUE_TAKING_FLAGS:
                        missing_value_flags.add((sub, opt))
    assert not missing_value_flags, f"Missing flags in _VALUE_TAKING_FLAGS: {sorted(missing_value_flags)}"

    rc = cli_main(["--help"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "usage: vpp" in out
    assert "Core Daily Workflow:" in out
    assert "Triage & Governance:" in out
    assert "Automation & Advanced:" in out
    for subcmd in sorted(SUBCOMMANDS):
        assert subcmd in out
    assert "vpp gui" in out
    assert "vpp ui" in out
    assert "vpp init" in out
    assert "--no-config" in out
    assert parser.format_help() == out


def test_pillar1_flag_precedence_over_vpp_toml_including_builtin_defaults(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / ".git").mkdir()
    (ws / "assets.d").mkdir()
    (ws / "decisions.d").mkdir()
    (ws / "vex").mkdir()
    vex_file = ws / "vex" / "vendor.openvex.json"
    vex_file.write_text("{}", encoding="utf-8")
    scan_file = ws / "sample.sarif"
    scan_file.write_text("{}", encoding="utf-8")

    cfg_path = _write_toml(
        ws / "vpp.toml",
        "\n".join(
            [
                "version = 1",
                'db = "team.db"',
                'assets = "assets.d"',
                'decisions = "decisions.d"',
                'vex = ["vex/vendor.openvex.json"]',
                'profile = "bod-26-04"',
                'ml_mode = "active"',
                "offline = true",
                'intel_cache_dir = ".vpp-cache"',
                'output_dir = "reports"',
                'default_export_format = "roadmap-html"',
                "gui_port = 9191",
            ]
        )
        + "\n",
    )
    monkeypatch.chdir(ws)

    # 1. Defaults come from vpp.toml when omitted on CLI
    args_scan = get_args(["scan", str(scan_file)])
    assert args_scan.db == str(ws / "team.db")
    assert args_scan.assets == ws / "assets.d"
    assert args_scan.decisions == ws / "decisions.d"
    assert args_scan.vex == [str(vex_file)]
    assert args_scan.profile == "bod-26-04"
    assert args_scan.ml_mode == "active"
    assert args_scan.offline is True
    assert args_scan.intel_cache_dir == ws / ".vpp-cache"
    assert args_scan._workspace_config_path == cfg_path.resolve()
    assert args_scan._config_provenance["db"]["source"] == "vpp.toml"
    assert args_scan._config_provenance["profile"]["source"] == "vpp.toml"

    args_export = get_args(["export"])
    assert args_export.format == "roadmap-html"
    assert args_export.db == str(ws / "team.db")
    assert args_export.offline is True
    assert args_export._workspace_output_dir == ws / "reports"

    args_gui = get_args(["gui"])
    assert args_gui.port == 9191
    assert args_gui.host == "127.0.0.1"
    assert args_gui.db == str(ws / "team.db")

    args_ui = get_args(["ui"])
    assert args_ui.output_dir == str(ws / "reports")

    args_triage_plan = get_args(["triage", "plan"])
    assert args_triage_plan.db == str(ws / "team.db")
    assert args_triage_plan.output_dir == str(ws / "reports")

    # 2. Explicit CLI flags WIN over vpp.toml even when equal to built-in defaults!
    args_override = get_args(
        [
            "scan",
            str(scan_file),
            "--db",
            ".vpp.db",
            "--profile",
            "default",
            "--ml-mode",
            "off",
        ]
    )
    assert args_override.db == ".vpp.db"
    assert args_override.profile == "default"
    assert args_override.ml_mode == "off"
    assert args_override._config_provenance["db"]["source"] == "cli"
    assert args_override._config_provenance["profile"]["source"] == "cli"
    assert args_override._config_provenance["ml_mode"]["source"] == "cli"
    assert args_override._config_provenance["offline"]["source"] == "vpp.toml"

    args_gui_override = get_args(["gui", "--port", "8787"])
    assert args_gui_override.port == 8787
    assert args_gui_override._config_provenance["gui_port"]["source"] == "cli"

    # 3. Global --config / --no-config work before AND after subcommand with zero legacy warnings
    for argv_variant in (
        ["--config", str(cfg_path), "export"],
        ["export", "--config", str(cfg_path)],
        ["--no-config", "scan", str(scan_file)],
        ["scan", "--no-config", str(scan_file)],
    ):
        ns = get_args(argv_variant)
        err_txt = capsys.readouterr().err
        assert "DEPRECATED" not in err_txt
        if "--no-config" in argv_variant:
            assert ns._workspace_config is None
            assert ns.db == ".vpp.db"
            assert ns.profile == "default"
            assert ns.offline is False
        else:
            assert ns._workspace_config is not None
            assert ns.format == "roadmap-html"


def test_pillar1_no_config_bypasses_hostile_toml_and_conflict_exits_2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "hostile_ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    scan_file = ws / "scan.sarif"
    scan_file.write_text("{}", encoding="utf-8")
    bad_cfg = _write_toml(ws / "vpp.toml", "allow_write = true\n")
    monkeypatch.chdir(ws)

    # Without --no-config: fails closed with exit 2
    rc_bad = cli_main(["config", "show"])
    err_bad = capsys.readouterr().err
    assert rc_bad == 2
    assert "VPP_CONFIG_PRIVILEGED_KEY" in err_bad

    # With --no-config: bypasses hostile vpp.toml completely
    args_ok = get_args(["--no-config", "scan", str(scan_file)])
    assert args_ok._workspace_config is None
    assert args_ok.db == ".vpp.db"

    # Combining --config and --no-config fails closed with exit 2 everywhere
    for argv_conflict in (
        ["--config", str(bad_cfg), "--no-config", "config", "show"],
        ["config", "show", "--config", str(bad_cfg), "--no-config"],
        ["--config", str(bad_cfg), "scan", "--no-config", str(scan_file)],
        ["init", "--config", str(bad_cfg), "--no-config"],
    ):
        rc_conf = cli_main(argv_conflict)
        err_conf = capsys.readouterr().err
        assert rc_conf == 2
        assert "VPP_CONFIG_CONFLICT" in err_conf


@pytest.mark.parametrize(
    ("persona", "expected_profile", "expected_fmt"),
    [
        ("sysadmin", "default", "dossier-html"),
        ("msp", "default", "roadmap-html"),
        ("devsecops", "default", "remediation-md"),
        ("fceb", "bod-26-04", "dossier-html"),
    ],
)
def test_pillar1_init_non_interactive_all_personas(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    persona: str,
    expected_profile: str,
    expected_fmt: str,
) -> None:
    ws = tmp_path / f"ws_{persona}"
    ws.mkdir()
    monkeypatch.chdir(ws)
    monkeypatch.setattr(sys, "stdin", _FakeStream(is_tty=False))

    def _forbid_input(*_args, **_kwargs):
        raise AssertionError("Non-interactive vpp init must NEVER call input()")

    monkeypatch.setattr(builtins, "input", _forbid_input)

    rc = cli_main(["init", "--non-interactive", "--persona", persona])
    out = capsys.readouterr().out
    assert rc == 0
    assert "vpp scan <path/to/scan.sarif|scan.nessus|scan.xml>" in out
    assert "vpp gui" in out

    toml_path = ws / "vpp.toml"
    starter_assets = ws / "assets.d" / "00-starter.yaml"
    decisions_keep = ws / "decisions.d" / ".gitkeep"
    assert toml_path.is_file()
    assert starter_assets.is_file()
    assert decisions_keep.is_file()

    if os.name == "posix":
        assert stat.S_IMODE(os.lstat(toml_path).st_mode) == 0o644
        assert stat.S_IMODE(os.lstat(starter_assets).st_mode) == 0o644

    loaded = load_workspace_config(toml_path)
    assert loaded.version == 1
    assert loaded.profile == expected_profile
    assert loaded.default_export_format == expected_fmt
    assert loaded.ml_mode == "shadow"
    assert loaded.offline is False
    assert loaded.gui_port == 8787
    assert loaded.db == (ws / ".vpp.db").resolve()
    assert loaded.assets == (ws / "assets.d").resolve()
    assert loaded.decisions == (ws / "decisions.d").resolve()
    assert loaded.output_dir == (ws / "reports").resolve()

    # Starter assets & decisions directories must validate cleanly against live schemas
    matcher, _ = AssetContextMatcher.from_file_with_sha256(ws / "assets.d")
    assert matcher is not None
    reg, _ = DecisionsRegistry.from_file_with_sha256(ws / "decisions.d")
    assert reg is not None

    # vpp init --check validates immediately
    rc_chk = cli_main(["init", "--check", "--json"])
    chk_payload = json.loads(capsys.readouterr().out)
    assert rc_chk == 0
    assert chk_payload["ok"] is True
    assert chk_payload["config"]["profile"] == expected_profile


def test_pillar1_init_monolithic_layout_and_tty_wizard_and_cancel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Monolithic YAML layout via CLI flags
    ws_mono = tmp_path / "mono"
    ws_mono.mkdir()
    rc_mono = cli_main(
        [
            "init",
            "--non-interactive",
            "--persona",
            "sysadmin",
            "--dir",
            str(ws_mono),
            "--db",
            "custom.db",
            "--assets",
            "assets.yaml",
            "--decisions",
            "decisions.yaml",
            "--output-dir",
            "out_reports",
            "--gui-port",
            "9001",
            "--offline",
            "--intel-cache-dir",
            ".vpp-cache",
            "--json",
        ]
    )
    mono_payload = json.loads(capsys.readouterr().out)
    assert rc_mono == 0
    assert mono_payload["ok"] is True
    assert (ws_mono / "assets.yaml").is_file()
    assert (ws_mono / "decisions.yaml").is_file()
    AssetContextMatcher.from_file_with_sha256(ws_mono / "assets.yaml")
    DecisionsRegistry.from_file_with_sha256(ws_mono / "decisions.yaml")
    loaded_mono = load_workspace_config(ws_mono / "vpp.toml")
    assert loaded_mono.db == (ws_mono / "custom.db").resolve()
    assert loaded_mono.offline is True
    assert loaded_mono.gui_port == 9001
    assert loaded_mono.intel_cache_dir == (ws_mono / ".vpp-cache").resolve()

    # 2. Interactive mocked TTY wizard (5 questions)
    ws_tty = tmp_path / "tty_ws"
    ws_tty.mkdir()
    monkeypatch.chdir(ws_tty)
    monkeypatch.setattr(sys, "stdin", _FakeStream(is_tty=True))
    answers: Iterator[str] = iter(["fceb", "fed.db", "assets.yaml", "decisions.yaml", "bod-26-04 true"])
    prompts_seen: list[str] = []

    def _mock_input(prompt: str = "") -> str:
        prompts_seen.append(prompt)
        return next(answers)

    monkeypatch.setattr(builtins, "input", _mock_input)
    rc_tty = cli_main(["init"])
    out_tty = capsys.readouterr().out
    assert rc_tty == 0
    assert len(prompts_seen) == 5
    assert "vpp gui" in out_tty
    loaded_tty = load_workspace_config(ws_tty / "vpp.toml")
    assert loaded_tty.db == (ws_tty / "fed.db").resolve()
    assert loaded_tty.assets == (ws_tty / "assets.yaml").resolve()
    assert loaded_tty.decisions == (ws_tty / "decisions.yaml").resolve()
    assert loaded_tty.profile == "bod-26-04"
    assert loaded_tty.offline is True

    # 3. Interactive cancel (KeyboardInterrupt / EOFError) writes ZERO partial files
    ws_cancel = tmp_path / "cancel_ws"
    ws_cancel.mkdir()
    monkeypatch.chdir(ws_cancel)
    call_count = 0

    def _abort_input(_prompt: str = "") -> str:
        nonlocal call_count
        call_count += 1
        if call_count == 2:
            raise KeyboardInterrupt()
        return "sysadmin"

    monkeypatch.setattr(builtins, "input", _abort_input)
    rc_cancel = cli_main(["init"])
    err_cancel = capsys.readouterr().err
    assert rc_cancel == 2
    assert "cancelled" in err_cancel.lower()
    assert list(ws_cancel.iterdir()) == []


def test_pillar1_config_show_plain_and_json_provenance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "cfg_show"
    ws.mkdir()
    (ws / ".git").mkdir()
    monkeypatch.chdir(ws)

    # Without vpp.toml
    assert cli_main(["config", "show", "--json"]) == 0
    empty_payload = json.loads(capsys.readouterr().out)
    assert empty_payload["config_path"] is None
    assert empty_payload["settings"]["db"]["source"] == "default"
    assert empty_payload["settings"]["gui_port"]["value"] == 8787

    # Initialize workspace and inspect provenance
    assert cli_main(["init", "--non-interactive", "--persona", "devsecops"]) == 0
    capsys.readouterr()

    assert cli_main(["config", "show", "--json"]) == 0
    cfg_payload = json.loads(capsys.readouterr().out)
    assert cfg_payload["config_path"] == str((ws / "vpp.toml").resolve())
    assert cfg_payload["settings"]["default_export_format"]["value"] == "remediation-md"
    assert cfg_payload["settings"]["default_export_format"]["source"] == "vpp.toml"
    assert cfg_payload["settings"]["intel_cache_dir"]["source"] == "default"

    assert cli_main(["config", "show"]) == 0
    plain = capsys.readouterr().out
    assert "Workspace Config :" in plain
    assert "remediation-md" in plain
    assert "[source: vpp.toml]" in plain

    # --no-config hides vpp.toml cleanly
    assert cli_main(["config", "show", "--no-config", "--json"]) == 0
    nocfg_payload = json.loads(capsys.readouterr().out)
    assert nocfg_payload["config_path"] is None
    assert nocfg_payload["no_config"] is True
    assert nocfg_payload["settings"]["default_export_format"]["source"] == "default"


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (Upward Discovery, Idempotency, Export/Demo/Defer)
# ---------------------------------------------------------------------------


def test_pillar2_upward_discovery_relative_resolution_and_git_boundary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outer = tmp_path / "outer"
    outer.mkdir()
    (outer / ".git").mkdir()
    _write_toml(outer / "vpp.toml", 'version = 1\ndb = "outer.db"\noutput_dir = "outer_reports"\n')

    nested = outer / "a" / "b" / "c"
    nested.mkdir(parents=True)
    monkeypatch.chdir(nested)

    found = discover_workspace_config()
    assert found is not None and found.resolve() == (outer / "vpp.toml").resolve()
    args_nested = get_args(["export", "--format", "dossier-md"])
    assert args_nested.db == str((outer / "outer.db").resolve())
    assert args_nested._workspace_output_dir == (outer / "outer_reports").resolve()

    # Nested child git repo MUST stop upward discovery at child/.git
    child_repo = outer / "subrepo"
    (child_repo / ".git").mkdir(parents=True)
    child_src = child_repo / "pkg"
    child_src.mkdir()
    monkeypatch.chdir(child_src)
    assert discover_workspace_config() is None

    # Placing vpp.toml inside child_repo (same dir as .git) IS discovered
    _write_toml(child_repo / "vpp.toml", 'version = 1\ndb = "child.db"\n')
    found_child = discover_workspace_config()
    assert found_child is not None and found_child.resolve() == (child_repo / "vpp.toml").resolve()


def test_pillar2_init_idempotency_force_and_check_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "idem"
    ws.mkdir()
    (ws / ".git").mkdir()
    monkeypatch.chdir(ws)

    # --check with no vpp.toml fails closed with exit 2 and actionable guidance
    rc_miss = cli_main(["init", "--check"])
    err_miss = capsys.readouterr().err
    assert rc_miss == 2
    assert "VPP_CONFIG_NOT_FOUND" in err_miss
    assert "vpp init" in err_miss

    # Initial creation succeeds
    assert cli_main(["init", "--non-interactive", "--persona", "sysadmin"]) == 0
    capsys.readouterr()

    starter = ws / "assets.d" / "00-starter.yaml"
    custom_marker = "# operator customized starter\n"
    starter.write_text(custom_marker + starter.read_text(encoding="utf-8"), encoding="utf-8")

    # Second run without --force refuses overwrite with exit 2 and preserves both files
    rc_dup = cli_main(["init", "--non-interactive", "--persona", "msp"])
    err_dup = capsys.readouterr().err
    assert rc_dup == 2
    assert "--force" in err_dup
    assert load_workspace_config(ws / "vpp.toml").default_export_format == "dossier-html"
    assert custom_marker in starter.read_text(encoding="utf-8")

    # With --force: replaces vpp.toml cleanly
    rc_force = cli_main(["init", "--non-interactive", "--persona", "msp", "--force"])
    assert rc_force == 0
    assert load_workspace_config(ws / "vpp.toml").default_export_format == "roadmap-html"


def test_pillar2_demo_isolated_and_defer_smart_db_and_fragment_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "demo_defer_ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    _write_toml(
        ws / "vpp.toml",
        'version = 1\ndb = "team.db"\ndecisions = "decisions.d"\noutput_dir = "reports"\n',
    )
    monkeypatch.chdir(ws)

    # vpp demo MUST NEVER have its isolated .vpp-demo.db / vpp_demo_output overridden
    args_demo = get_args(["demo", "--no-ui"])
    assert args_demo.db == ".vpp-demo.db"
    assert args_demo.output_dir == "vpp_demo_output"

    # vpp defer with uncreated team.db keeps args.db=None and exposes _workspace_db_hint
    args_defer_uncreated = get_args(["defer", "--non-interactive"])
    assert args_defer_uncreated.non_interactive is True
    assert args_defer_uncreated.db is None
    assert args_defer_uncreated._workspace_db_hint == (ws / "team.db").resolve()
    assert args_defer_uncreated.decisions == str((ws / "decisions.d").resolve())

    # Once team.db exists on disk, vpp defer defaults args.db to it EXCEPT for fragment exports
    (ws / "team.db").write_bytes(b"")
    args_defer_existing = get_args(
        [
            "defer",
            "--asset",
            "web-01",
            "--id",
            "CVE-2024-1234",
            "--status",
            "deferred",
            "--rationale",
            "Compensating control",
            "--owner",
            "secops",
        ]
    )
    assert args_defer_existing.db == str((ws / "team.db").resolve())

    args_defer_frag = get_args(
        [
            "defer",
            "--asset",
            "web-01",
            "--id",
            "CVE-2024-1234",
            "--status",
            "deferred",
            "--rationale",
            "PR fragment",
            "--owner",
            "secops",
            "--output-fragment",
            "frag.yaml",
        ]
    )
    assert args_defer_frag.db is None


def test_pillar2_export_output_dir_stdout_override_and_no_config_parity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "exp_ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    monkeypatch.chdir(ws)

    assert cli_main(["init", "--non-interactive", "--persona", "sysadmin", "--offline"]) == 0
    capsys.readouterr()

    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        scan_copy = ws / "demo.nessus"
        shutil.copy2(demo_dir / "demo.nessus", scan_copy)

        # Scan picks up db, assets.d, decisions.d, offline=true automatically from vpp.toml!
        rc_scan = cli_main(["scan", str(scan_copy), "--run-id", "run-ergo-1"])
        capsys.readouterr()
        assert rc_scan == 0
        assert (ws / ".vpp.db").is_file()

    # 1. Bare `vpp export` uses default_export_format="dossier-html" and output_dir="reports"
    assert cli_main(["export"]) == 0
    out_default = capsys.readouterr().out
    expected_html = ws / "reports" / "dossier_run-ergo-1.html"
    assert expected_html.is_file()
    assert str(expected_html) in out_default

    # 2. `-o -` routes text/HTML/JSON-text formats explicitly to stdout without writing reports/
    assert cli_main(["export", "--format", "dossier-md", "-o", "-"]) == 0
    stdout_md = capsys.readouterr().out
    assert "run-ergo-1" in stdout_md or "#" in stdout_md
    assert not (ws / "reports" / "dossier_run-ergo-1.md").exists()

    assert cli_main(["export", "--format", "handoff-json", "-o", "-"]) == 0
    stdout_handoff = capsys.readouterr().out
    handoff_parsed = json.loads(stdout_handoff)
    assert "handoff_id" in handoff_parsed
    assert not (ws / "reports" / "handoff_run-ergo-1.json").exists()

    # 3. Other formats route to output_dir/<canonical_name>
    assert cli_main(["export", "--format", "csv"]) == 0
    capsys.readouterr()
    assert (ws / "reports" / "vpp_run-ergo-1.csv").is_file()

    assert cli_main(["export", "--format", "json"]) == 0
    capsys.readouterr()
    assert (ws / "reports" / "vpp_run-ergo-1.json").is_file()

    assert cli_main(["export", "--format", "handoff-json"]) == 0
    capsys.readouterr()
    assert (ws / "reports" / "handoff_run-ergo-1.json").is_file()

    assert cli_main(["export", "--format", "agent-pr-bundle"]) == 0
    capsys.readouterr()
    assert (ws / "reports" / "vpp_handoff_run-ergo-1" / "handoff.json").is_file()

    # 4. `-o -` rejected fail-closed for non-text formats
    rc_bad_stdout = cli_main(["export", "--format", "agent-pr-bundle", "-o", "-"])
    capsys.readouterr()
    assert rc_bad_stdout == 2

    # 5. With --no-config: v2.2.0 behavior is 100% preserved
    rc_no_fmt = cli_main(["export", "--no-config", "--db", str(ws / ".vpp.db")])
    err_no_fmt = capsys.readouterr().err
    assert rc_no_fmt == 2
    assert "--format" in err_no_fmt

    nocfg_dir = tmp_path / "nocfg_cwd"
    nocfg_dir.mkdir()
    monkeypatch.chdir(nocfg_dir)
    assert (
        cli_main(
            [
                "export",
                "--no-config",
                "--db",
                str(ws / ".vpp.db"),
                "--format",
                "dossier-md",
            ]
        )
        == 0
    )
    out_v220 = capsys.readouterr().out
    assert "#" in out_v220
    assert list(nocfg_dir.iterdir()) == []

    assert (
        cli_main(
            [
                "export",
                "--no-config",
                "--db",
                str(ws / ".vpp.db"),
                "--format",
                "csv",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (nocfg_dir / "vpp_run-ergo-1.csv").is_file()


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (AppPaths, Bootstrap, Diagnostics, Zero-TUI Import)
# ---------------------------------------------------------------------------


def test_pillar3_intel_cache_dir_override_and_symlink_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "cache_ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    _write_toml(ws / "vpp.toml", 'version = 1\nintel_cache_dir = ".vpp-cache"\n')
    monkeypatch.chdir(ws)

    args = get_args(["export", "--format", "dossier-md"])
    assert args.intel_cache_dir == (ws / ".vpp-cache").resolve()

    paths = AppPaths.resolve(portable=False, cache_dir_override=args.intel_cache_dir)
    expected_cache = (ws / ".vpp-cache").resolve()
    assert paths.cache_dir == expected_cache
    assert paths.nvd_dir == expected_cache / "nvd"
    assert paths.nvd_feeds_dir == expected_cache / "nvd" / "feeds"
    assert paths.kev_dir == expected_cache / "kev"
    assert paths.epss_dir == expected_cache / "epss"
    assert paths.exploitdb_dir == expected_cache / "exploit_db"

    args._quiet_banner = True
    args._read_only_bootstrap = True
    args.no_nvd = True
    args._suppress_nvd_warning = True
    rt = initialize_runtime(args, quiet_banner=True)
    assert rt.paths.cache_dir == expected_cache

    # Symlink cache_dir_override fails closed
    real_ext = tmp_path / "ext_cache"
    real_ext.mkdir()
    sym_cache = ws / "sym_cache"
    sym_cache.symlink_to(real_ext)
    with pytest.raises(ValueError, match="symlink"):
        AppPaths.resolve(cache_dir_override=sym_cache)


def test_pillar3_diagnostics_rendering_debug_policy_and_zero_tui_imports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. init and config support --debug-path-policy
    assert cli_main(["init", "--debug-path-policy"]) == 0
    assert cli_main(["config", "--debug-path-policy"]) == 0
    capsys.readouterr()

    # 2. main() prints VppDiagnostic cleanly without redundant [ERROR] prefix
    ws = tmp_path / "diag_ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    _write_toml(ws / "vpp.toml", "unknown_xyz = 1\n")
    monkeypatch.chdir(ws)
    rc = cli_main(["config", "show"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "[VPP_CONFIG_UNKNOWN_KEY]" in err
    assert "Why blocked:" in err
    assert "Fix:" in err
    assert not err.lstrip().startswith("[ERROR]")

    # 3. Fresh subprocess confirms zero textual/rich imports
    repo_root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src")
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, vulnparse_pin.main, vulnparse_pin.cli.args, "
                "vulnparse_pin.cli.subcommands.init_config_cmd, vulnparse_pin.core.workspace_config; "
                "assert 'textual' not in sys.modules and 'rich' not in sys.modules"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}"


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Gates (Fail-Closed Security & Trust Boundaries)
# ---------------------------------------------------------------------------


def test_pillar4_non_tty_vpp_init_fails_closed_without_calling_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "ci_ws"
    ws.mkdir()
    monkeypatch.chdir(ws)
    monkeypatch.setattr(sys, "stdin", _FakeStream(is_tty=False))

    def _forbid_input(*_args, **_kwargs):
        raise AssertionError("Non-TTY vpp init MUST fail closed without calling input()")

    monkeypatch.setattr(builtins, "input", _forbid_input)

    rc = cli_main(["init"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "VPP_NON_TTY_INTERACTIVE_BLOCKED" in err
    assert "--non-interactive" in err
    assert list(ws.iterdir()) == []


def test_pillar4_adversarial_vpp_toml_filesystem_hazards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Symlink vpp.toml
    real_cfg = _write_toml(tmp_path / "real.toml", "version = 1\n")
    ws_sym = tmp_path / "ws_sym"
    ws_sym.mkdir()
    (ws_sym / ".git").mkdir()
    (ws_sym / "vpp.toml").symlink_to(real_cfg)
    with pytest.raises(WorkspaceConfigError) as exc_sym:
        load_workspace_config(ws_sym / "vpp.toml")
    assert exc_sym.value.exit_code == 2
    assert exc_sym.value.diagnostic is not None
    assert exc_sym.value.diagnostic.error_code == "VPP_CONFIG_SYMLINK_PATH"

    # 2. Symlink ancestor directory
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    _write_toml(real_dir / "vpp.toml", "version = 1\n")
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(WorkspaceConfigError) as exc_anc:
        load_workspace_config(sym_dir / "vpp.toml")
    assert exc_anc.value.exit_code == 2
    assert exc_anc.value.diagnostic is not None
    assert exc_anc.value.diagnostic.error_code == "VPP_CONFIG_SYMLINK_PATH"

    # 3. Directory named vpp.toml
    ws_dir = tmp_path / "ws_dir"
    (ws_dir / "vpp.toml").mkdir(parents=True)
    with pytest.raises(WorkspaceConfigError) as exc_dir:
        load_workspace_config(ws_dir / "vpp.toml")
    assert exc_dir.value.exit_code == 2

    # 4. FIFO named vpp.toml (POSIX)
    if os.name == "posix" and hasattr(os, "mkfifo"):
        ws_fifo = tmp_path / "ws_fifo"
        ws_fifo.mkdir()
        fifo_cfg = ws_fifo / "vpp.toml"
        os.mkfifo(fifo_cfg)
        with pytest.raises(WorkspaceConfigError) as exc_fifo:
            load_workspace_config(fifo_cfg)
        assert exc_fifo.value.exit_code == 2
        assert exc_fifo.value.diagnostic is not None
        assert exc_fifo.value.diagnostic.error_code == "VPP_CONFIG_NOT_REGULAR"

    # 5. World-writable vpp.toml (POSIX)
    if os.name == "posix":
        ws_ww = tmp_path / "ws_ww"
        ws_ww.mkdir()
        ww_cfg = _write_toml(ws_ww / "vpp.toml", "version = 1\n", mode=0o666)
        os.chmod(ww_cfg, 0o666)
        with pytest.raises(WorkspaceConfigError) as exc_ww:
            load_workspace_config(ww_cfg)
        assert exc_ww.value.exit_code == 2
        assert exc_ww.value.diagnostic is not None
        assert exc_ww.value.diagnostic.error_code == "VPP_CONFIG_WORLD_WRITABLE"

    # 6. Oversized > 1 MiB vpp.toml
    ws_big = tmp_path / "ws_big"
    ws_big.mkdir()
    big_body = "version = 1\n" + ("# " + ("a" * 100) + "\n") * ((MAX_WORKSPACE_CONFIG_BYTES // 100) + 20)
    big_cfg = _write_toml(ws_big / "vpp.toml", big_body)
    with pytest.raises(WorkspaceConfigError) as exc_big:
        load_workspace_config(big_cfg)
    assert exc_big.value.exit_code == 2
    assert exc_big.value.diagnostic is not None
    assert exc_big.value.diagnostic.error_code == "VPP_CONFIG_TOO_LARGE"

    # 7. vpp init --force MUST STILL refuse symlink vpp.toml and symlink --dir
    monkeypatch.chdir(ws_sym)
    assert cli_main(["init", "--non-interactive", "--persona", "sysadmin", "--force"]) == 2
    assert cli_main(["init", "--non-interactive", "--persona", "sysadmin", "--dir", str(sym_dir)]) == 2


@pytest.mark.parametrize(
    ("toml_line", "expected_code"),
    [
        ('db = "../escape.db"', "VPP_CONFIG_PATH_ESCAPE"),
        ('assets = "/etc/passwd"', "VPP_CONFIG_PATH_ESCAPE"),
        ('decisions = "~/decisions.yaml"', "VPP_CONFIG_PATH_ESCAPE"),
        ('output_dir = "C:escape"', "VPP_CONFIG_PATH_ESCAPE"),
    ],
)
def test_pillar4_adversarial_path_traversal_and_symlinked_relpath(
    tmp_path: Path,
    toml_line: str,
    expected_code: str,
) -> None:
    ws = tmp_path / "escape_ws"
    ws.mkdir()
    cfg = _write_toml(ws / "vpp.toml", f"version = 1\n{toml_line}\n")
    with pytest.raises(WorkspaceConfigError) as exc:
        load_workspace_config(cfg)
    assert exc.value.exit_code == 2
    assert exc.value.diagnostic is not None
    assert exc.value.diagnostic.error_code == expected_code

    # Symlinked relative path inside workspace
    ext_target = tmp_path / "outside.yaml"
    ext_target.write_text("version: v2\nrules: []\n", encoding="utf-8")
    ws_link = tmp_path / "ws_link"
    ws_link.mkdir()
    (ws_link / "linked_assets.yaml").symlink_to(ext_target)
    cfg_link = _write_toml(ws_link / "vpp.toml", 'version = 1\nassets = "linked_assets.yaml"\n')
    with pytest.raises(WorkspaceConfigError) as exc_link:
        load_workspace_config(cfg_link)
    assert exc_link.value.exit_code == 2
    assert exc_link.value.diagnostic is not None
    assert exc_link.value.diagnostic.error_code == "VPP_CONFIG_SYMLINK_PATH"

    # vpp init refuses path escape & self-clobbering vpp.toml
    ws_init = tmp_path / "ws_init_esc"
    ws_init.mkdir()
    assert cli_main(["init", "--non-interactive", "--dir", str(ws_init), "--db", "../escape.db"]) == 2
    assert cli_main(["init", "--non-interactive", "--dir", str(ws_init), "--assets", "/etc/passwd"]) == 2
    assert cli_main(["init", "--non-interactive", "--dir", str(ws_init), "--assets", "vpp.toml"]) == 2
    assert not (ws_init / "vpp.toml").exists()


@pytest.mark.parametrize(
    "forbidden_toml",
    [
        "allow_write = true",
        'mcp_scopes = "read,defer"',
        "allow_large = true",
        'trusted_proxy_cidrs = ["10.0.0.0/8"]',
        'host = "0.0.0.0"',
        'webhook_secret = "s3cr3t"',
        "vex_override = true",
        "[security]\nallow_write = true",
    ],
)
def test_pillar4_adversarial_privileged_keys_rejected(
    tmp_path: Path,
    forbidden_toml: str,
) -> None:
    ws = tmp_path / "priv_ws"
    ws.mkdir()
    cfg = _write_toml(ws / "vpp.toml", f"version = 1\n{forbidden_toml}\n")
    with pytest.raises(WorkspaceConfigError) as exc:
        load_workspace_config(cfg)
    assert exc.value.exit_code == 2
    assert exc.value.diagnostic is not None
    assert exc.value.diagnostic.error_code == "VPP_CONFIG_PRIVILEGED_KEY"


def test_pillar4_unknown_keys_bool_gui_port_and_non_loopback_host_ignores_gui_port(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "type_ws"
    ws.mkdir()
    (ws / ".git").mkdir()

    # Unknown key
    cfg_unk = _write_toml(ws / "vpp.toml", 'version = 1\nnot_a_real_key = "x"\n')
    with pytest.raises(WorkspaceConfigError) as exc_unk:
        load_workspace_config(cfg_unk)
    assert exc_unk.value.exit_code == 2
    assert exc_unk.value.diagnostic is not None
    assert exc_unk.value.diagnostic.error_code == "VPP_CONFIG_UNKNOWN_KEY"

    # Bool as gui_port (Python isinstance(True, int) trap!)
    cfg_bool = _write_toml(ws / "vpp.toml", "version = 1\ngui_port = true\n")
    with pytest.raises(WorkspaceConfigError) as exc_bool:
        load_workspace_config(cfg_bool)
    assert exc_bool.value.exit_code == 2
    assert exc_bool.value.diagnostic is not None
    assert exc_bool.value.diagnostic.error_code == "VPP_CONFIG_INVALID_VALUE"

    # Valid gui_port is ONLY applied for loopback hosts; non-loopback --host ignores gui_port
    _write_toml(ws / "vpp.toml", "version = 1\ngui_port = 9292\n")
    monkeypatch.chdir(ws)

    for lb_host in ("127.0.0.1", "localhost", "::1"):
        ns_lb = get_args(["gui", "--host", lb_host])
        assert ns_lb.host == lb_host
        assert ns_lb.port == 9292

    for non_lb_host in ("0.0.0.0", "10.0.0.5", "192.168.1.10"):
        ns_ext = get_args(["gui", "--host", non_lb_host])
        assert ns_ext.host == non_lb_host
        assert ns_ext.port == 8787


# ---------------------------------------------------------------------------
# Loop 2 Adversarial Regression Gates (LENS-A-01..11, LENS-C-01..03)
# ---------------------------------------------------------------------------


def test_loop2_gate_lens_a01_c02_unsafe_parent_hardlink_and_bsd_emlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.name == "posix":
        # 1. World-writable parent dir (0o777) rejected with VPP_CONFIG_UNSAFE_PARENT_DIR
        ww_parent = tmp_path / "ww_parent"
        ww_parent.mkdir()
        ww_cfg = _write_toml(ww_parent / "vpp.toml", "version = 1\n", mode=0o644)
        os.chmod(ww_parent, 0o777)
        try:
            with pytest.raises(WorkspaceConfigError) as exc_ww:
                load_workspace_config(ww_cfg)
            assert exc_ww.value.exit_code == 2
            assert exc_ww.value.diagnostic is not None
            assert exc_ww.value.diagnostic.error_code == "VPP_CONFIG_UNSAFE_PARENT_DIR"
        finally:
            os.chmod(ww_parent, 0o700)

        # 2. Sticky world-writable parent dir (0o1777 like /tmp) ALSO rejected
        sticky_parent = tmp_path / "sticky_parent"
        sticky_parent.mkdir()
        sticky_cfg = _write_toml(sticky_parent / "vpp.toml", "version = 1\n", mode=0o644)
        os.chmod(sticky_parent, 0o1777)
        try:
            with pytest.raises(WorkspaceConfigError) as exc_sticky:
                load_workspace_config(sticky_cfg)
            assert exc_sticky.value.exit_code == 2
            assert exc_sticky.value.diagnostic is not None
            assert exc_sticky.value.diagnostic.error_code == "VPP_CONFIG_UNSAFE_PARENT_DIR"
        finally:
            os.chmod(sticky_parent, 0o700)

        # 3. Hardlinked vpp.toml (st_nlink > 1) rejected with VPP_CONFIG_HARDLINK_REJECTED
        hl_ws = tmp_path / "hl_ws"
        hl_ws.mkdir()
        hl_cfg = _write_toml(hl_ws / "vpp.toml", "version = 1\n", mode=0o644)
        os.link(hl_cfg, tmp_path / "outside_hardlink.toml")
        with pytest.raises(WorkspaceConfigError) as exc_hl:
            load_workspace_config(hl_cfg)
        assert exc_hl.value.exit_code == 2
        assert exc_hl.value.diagnostic is not None
        assert exc_hl.value.diagnostic.error_code == "VPP_CONFIG_HARDLINK_REJECTED"

        # 4. BSD/FreeBSD EMLINK on O_NOFOLLOW open maps to VPP_CONFIG_SYMLINK_PATH
        import errno as _errno

        bsd_ws = tmp_path / "bsd_ws"
        bsd_ws.mkdir()
        bsd_cfg = _write_toml(bsd_ws / "vpp.toml", "version = 1\n", mode=0o644)
        emlink_code = getattr(_errno, "EMLINK", _errno.ELOOP)
        real_open = os.open

        def _fake_open(path_arg, flags, *a, **kw):
            if str(path_arg) in ("vpp.toml", str(bsd_cfg)) and (flags & getattr(os, "O_NOFOLLOW", 0)):
                raise OSError(emlink_code, "Too many links (BSD O_NOFOLLOW)")
            return real_open(path_arg, flags, *a, **kw)

        monkeypatch.setattr(os, "open", _fake_open)
        with pytest.raises(WorkspaceConfigError) as exc_bsd:
            load_workspace_config(bsd_cfg)
        assert exc_bsd.value.exit_code == 2
        assert exc_bsd.value.diagnostic is not None
        assert exc_bsd.value.diagnostic.error_code == "VPP_CONFIG_SYMLINK_PATH"


def test_loop2_gate_lens_a02_c02_a10_preclose_lstat_no_resolve_and_non_posix_sanitized(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import vulnparse_pin.core.workspace_config as wc_mod

    ws = tmp_path / "toctou_ws"
    ws.mkdir()
    cfg = _write_toml(ws / "vpp.toml", "version = 1\n")

    # 1. Degenerate root path "/" rejected with exit 2
    with pytest.raises(WorkspaceConfigError) as exc_root:
        load_workspace_config(Path("/"))
    assert exc_root.value.exit_code == 2
    assert exc_root.value.diagnostic is not None
    assert exc_root.value.diagnostic.error_code == "VPP_CONFIG_INVALID_PATH"

    # 2. Post-close Path.resolve MUST NOT be called by _read_workspace_config_bytes_safe
    def _forbid_resolve(self: Path, strict: bool = False) -> Path:
        raise AssertionError("Path.resolve must NOT be called during _read_workspace_config_bytes_safe")

    monkeypatch.setattr(Path, "resolve", _forbid_resolve)
    loaded = load_workspace_config(cfg)
    assert loaded.config_path == Path(os.path.normpath(str(cfg)))
    monkeypatch.undo()

    # 3. Pre-close inode swap detected fail-closed via VPP_CONFIG_TOCTOU
    if os.name == "posix":
        other = _write_toml(ws / "other.toml", "version = 1\n")
        other_st = os.lstat(other)
        real_lstat = os.lstat
        seen_cfg_lstats = 0

        def _swapped_lstat(path_arg, *a, **kw):
            nonlocal seen_cfg_lstats
            res = real_lstat(path_arg, *a, **kw)
            if os.fspath(path_arg) == str(Path(os.path.normpath(str(cfg)))):
                seen_cfg_lstats += 1
                # First lstat is in _check_no_symlinks_stdlib; second is pre-close identity check
                if seen_cfg_lstats >= 2:
                    return other_st
            return res

        monkeypatch.setattr(os, "lstat", _swapped_lstat)
        with pytest.raises(WorkspaceConfigError) as exc_swap:
            load_workspace_config(cfg)
        assert exc_swap.value.exit_code == 2
        assert exc_swap.value.diagnostic is not None
        assert exc_swap.value.diagnostic.error_code == "VPP_CONFIG_TOCTOU"
        monkeypatch.undo()

    # 4. Non-POSIX lstat/open OSError wrapped in WorkspaceConfigError(exit_code=2) with sanitized exc
    monkeypatch.setattr(wc_mod, "_is_posix_platform", lambda: False)
    real_lstat_np = os.lstat
    call_idx = 0

    def _fail_lstat_np(path_arg, *a, **kw):
        nonlocal call_idx
        if os.fspath(path_arg) == str(Path(os.path.normpath(str(cfg)))):
            call_idx += 1
            if call_idx >= 2:
                raise PermissionError("Access denied\n\x1b[31mINJECTED\x1b[0m")
        return real_lstat_np(path_arg, *a, **kw)

    monkeypatch.setattr(os, "lstat", _fail_lstat_np)
    with pytest.raises(WorkspaceConfigError) as exc_np:
        load_workspace_config(cfg)
    assert exc_np.value.exit_code == 2
    assert exc_np.value.diagnostic is not None
    assert exc_np.value.diagnostic.error_code == "VPP_CONFIG_UNREADABLE"
    assert "\x1b" not in exc_np.value.diagnostic.summary
    assert "\n" not in exc_np.value.diagnostic.summary
    monkeypatch.undo()

    # Also verify non-POSIX open() OSError is wrapped and sanitized
    monkeypatch.setattr(wc_mod, "_is_posix_platform", lambda: False)
    real_path_open = Path.open

    def _fail_open_np(self: Path, *a, **kw):
        if str(self) == str(Path(os.path.normpath(str(cfg)))):
            raise OSError("Sharing violation\r\n\x1b[33mESC\x1b[0m")
        return real_path_open(self, *a, **kw)

    monkeypatch.setattr(Path, "open", _fail_open_np)
    with pytest.raises(WorkspaceConfigError) as exc_np_open:
        load_workspace_config(cfg)
    assert exc_np_open.value.exit_code == 2
    assert exc_np_open.value.diagnostic is not None
    assert exc_np_open.value.diagnostic.error_code == "VPP_CONFIG_UNREADABLE"
    assert "\x1b" not in exc_np_open.value.diagnostic.summary
    assert "\n" not in exc_np_open.value.diagnostic.summary
    assert "\r" not in exc_np_open.value.diagnostic.summary


@pytest.mark.parametrize(
    ("toml_body", "expected_code"),
    [
        # LENS-A-06: BiDi/Cf/Zl/Zp including U+061C Arabic Letter Mark
        ('db = "team\u061c.db"', "VPP_CONFIG_INVALID_PATH"),
        ('output_dir = "rep\u2028orts"', "VPP_CONFIG_INVALID_PATH"),
        ('assets = "assets\u2029.yaml"', "VPP_CONFIG_INVALID_PATH"),
        # Closed positive relative-path invariant rejecting ANY ".." before normpath
        ('db = "../escape_ws/team.db"', "VPP_CONFIG_PATH_ESCAPE"),
        ('db = "sub/../team.db"', "VPP_CONFIG_PATH_ESCAPE"),
        ('db = "evil_sym/../ok.db"', "VPP_CONFIG_PATH_ESCAPE"),
        # VCS metadata segments case-insensitive
        ('output_dir = ".git"', "VPP_CONFIG_PATH_ESCAPE"),
        ('output_dir = ".git/hooks"', "VPP_CONFIG_PATH_ESCAPE"),
        ('assets = ".GIT/config"', "VPP_CONFIG_PATH_ESCAPE"),
        ('decisions = "sub/.hg/store"', "VPP_CONFIG_PATH_ESCAPE"),
        ('intel_cache_dir = ".SVN/cache"', "VPP_CONFIG_PATH_ESCAPE"),
        # Workspace root "." rejected for all path fields
        ('db = "."', "VPP_CONFIG_INVALID_PATH"),
        ('assets = "./"', "VPP_CONFIG_INVALID_PATH"),
        ('decisions = "./."', "VPP_CONFIG_INVALID_PATH"),
        ('output_dir = "."', "VPP_CONFIG_INVALID_PATH"),
        ('intel_cache_dir = "."', "VPP_CONFIG_INVALID_PATH"),
        ('vex = ["."]', "VPP_CONFIG_INVALID_PATH"),
        # vpp.toml self-collision & pairwise path collisions
        ('db = "vpp.toml"', "VPP_CONFIG_PATH_COLLISION"),
        ('assets = "./vpp.toml"', "VPP_CONFIG_PATH_COLLISION"),
        ('vex = ["vpp.toml"]', "VPP_CONFIG_PATH_COLLISION"),
        ('db = "shared"\nassets = "shared"', "VPP_CONFIG_PATH_COLLISION"),
        ('assets = "same.d"\ndecisions = "same.d"', "VPP_CONFIG_PATH_COLLISION"),
        ('output_dir = "out"\nintel_cache_dir = "out"', "VPP_CONFIG_PATH_COLLISION"),
        ('db = "team.db"\nvex = ["team.db"]', "VPP_CONFIG_PATH_COLLISION"),
        ('output_dir = "reports"\nvex = ["reports"]', "VPP_CONFIG_PATH_COLLISION"),
        ('intel_cache_dir = ".cache"\nvex = [".cache"]', "VPP_CONFIG_PATH_COLLISION"),
    ],
)
def test_loop2_gate_lens_a06_c01_workspace_config_path_invariants(
    tmp_path: Path,
    toml_body: str,
    expected_code: str,
) -> None:
    ws = tmp_path / "escape_ws"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (ws / "evil_sym").symlink_to(outside)
    cfg = _write_toml(ws / "vpp.toml", f"version = 1\n{toml_body}\n")
    with pytest.raises(WorkspaceConfigError) as exc:
        load_workspace_config(cfg)
    assert exc.value.exit_code == 2
    assert exc.value.diagnostic is not None
    assert exc.value.diagnostic.error_code == expected_code


def test_loop2_gate_lens_a06_c01_apppaths_cache_dir_override_hardening(tmp_path: Path) -> None:
    # 1. Filesystem root rejected
    with pytest.raises(ValueError, match="root"):
        AppPaths.resolve(cache_dir_override=Path("/"))

    # 2. Non-directory existing intermediate before ".." rejected (e.g. file/..)
    reg_file = tmp_path / "not_a_dir.txt"
    reg_file.write_text("hi", encoding="utf-8")
    with pytest.raises(ValueError, match="non-directory"):
        AppPaths.resolve(cache_dir_override=reg_file / "..")

    # 3. World-writable existing cache dir rejected (both 0o777 and sticky 0o1777);
    #    non-existent child under sticky 0o1777 parent is allowed (created 0o700 by ensure_dirs)
    if os.name == "posix":
        ww_cache = tmp_path / "ww_cache"
        ww_cache.mkdir()
        os.chmod(ww_cache, 0o777)
        try:
            with pytest.raises(ValueError, match="world-writable"):
                AppPaths.resolve(cache_dir_override=ww_cache)
            with pytest.raises(ValueError, match="world-writable"):
                AppPaths.resolve(cache_dir_override=ww_cache / "nested")
        finally:
            os.chmod(ww_cache, 0o700)

        sticky_cache = tmp_path / "sticky_cache"
        sticky_cache.mkdir()
        os.chmod(sticky_cache, 0o1777)
        try:
            with pytest.raises(ValueError, match="world-writable"):
                AppPaths.resolve(cache_dir_override=sticky_cache)
            resolved_child = AppPaths.resolve(cache_dir_override=sticky_cache / "private_cache")
            assert resolved_child.cache_dir == sticky_cache / "private_cache"
        finally:
            os.chmod(sticky_cache, 0o700)


def test_loop2_gate_lens_a07_nested_list_forbidden_keys_depth_cap_and_vulncheck_token_env(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "nested_priv_ws"
    ws.mkdir()

    # 1. Nested list-of-lists-of-tables containing privileged key -> VPP_CONFIG_PRIVILEGED_KEY
    cfg_nested = _write_toml(ws / "vpp.toml", "version = 1\nvex = [[{ allow_write = true }]]\n")
    with pytest.raises(WorkspaceConfigError) as exc_nested:
        load_workspace_config(cfg_nested)
    assert exc_nested.value.exit_code == 2
    assert exc_nested.value.diagnostic is not None
    assert exc_nested.value.diagnostic.error_code == "VPP_CONFIG_PRIVILEGED_KEY"

    # 2. vulncheck_token_env forbidden -> VPP_CONFIG_PRIVILEGED_KEY
    cfg_vc = _write_toml(ws / "vpp.toml", 'version = 1\nvulncheck_token_env = "VULNCHECK_API_TOKEN"\n')
    with pytest.raises(WorkspaceConfigError) as exc_vc:
        load_workspace_config(cfg_vc)
    assert exc_vc.value.exit_code == 2
    assert exc_vc.value.diagnostic is not None
    assert exc_vc.value.diagnostic.error_code == "VPP_CONFIG_PRIVILEGED_KEY"

    # 3. Nesting beyond depth cap (64) fails closed -> VPP_CONFIG_NESTING_TOO_DEEP
    deep_toml = "version = 1\nvex = " + ("[" * 70) + ("[]" ) + ("]" * 70) + "\n"
    cfg_deep = _write_toml(ws / "vpp.toml", deep_toml)
    with pytest.raises(WorkspaceConfigError) as exc_deep:
        load_workspace_config(cfg_deep)
    assert exc_deep.value.exit_code == 2
    assert exc_deep.value.diagnostic is not None
    assert exc_deep.value.diagnostic.error_code == "VPP_CONFIG_NESTING_TOO_DEEP"


def test_loop2_gate_lens_a03_no_offline_overrides_vpp_toml_across_all_four_commands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "offline_ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    scan_file = ws / "scan.sarif"
    scan_file.write_text("{}", encoding="utf-8")
    _write_toml(ws / "vpp.toml", "version = 1\noffline = true\n")
    monkeypatch.chdir(ws)

    command_argvs = (
        ("scan", ["scan", str(scan_file)]),
        ("diff", ["diff"]),
        ("export", ["export", "--format", "dossier-md"]),
        ("intel", ["intel", "status"]),
    )
    for label, base_argv in command_argvs:
        # Default inherits offline=True from vpp.toml
        ns_toml = get_args(base_argv)
        assert ns_toml.offline is True, label
        assert ns_toml._config_provenance["offline"] == {"value": True, "source": "vpp.toml"}, label

        # Explicit --no-offline overrides vpp.toml to False with source="cli"
        ns_no_off = get_args([*base_argv, "--no-offline"])
        assert ns_no_off.offline is False, label
        assert "offline" in ns_no_off._explicit_cli_dests, label
        assert ns_no_off._config_provenance["offline"] == {"value": False, "source": "cli"}, label

        # Explicit --offline sets True with source="cli"
        ns_off = get_args([*base_argv, "--offline"])
        assert ns_off.offline is True, label
        assert ns_off._config_provenance["offline"] == {"value": True, "source": "cli"}, label


def test_loop2_gate_lens_a04_triage_verify_and_pack_db_injection_rules(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "triage_db_ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    _write_toml(ws / "vpp.toml", 'version = 1\ndb = "team.db"\n')
    team_db = ws / "team.db"
    team_db.write_bytes(b"")
    plan_file = ws / "triage_plan.json"
    plan_file.write_text("{}", encoding="utf-8")
    arts_dir = ws / "artifacts"
    arts_dir.mkdir()
    bundle_dir = ws / "bundle"
    bundle_dir.mkdir()
    monkeypatch.chdir(ws)

    # 1. triage verify NEVER auto-injects workspace_cfg.db
    ns_verify = get_args(["triage", "verify", str(bundle_dir)])
    assert ns_verify.db is None
    assert ns_verify._config_provenance["db"] == {"value": None, "source": "default"}

    # 2. triage pack with existing --plan file NEVER auto-injects workspace_cfg.db
    ns_pack_file = get_args(["triage", "pack", "--plan", str(plan_file), "--artifacts-dir", str(arts_dir)])
    assert ns_pack_file.db is None
    assert ns_pack_file._config_provenance["db"] == {"value": None, "source": "default"}

    # 3. triage pack with non-existent triage_id DOES auto-inject existing regular team.db
    triage_id = "trg_v1_0123456789abcdef"
    ns_pack_id = get_args(["triage", "pack", "--plan", triage_id, "--artifacts-dir", str(arts_dir)])
    assert ns_pack_id.db == str(team_db.resolve())
    assert ns_pack_id._config_provenance["db"]["source"] == "vpp.toml"

    # 4. triage pack with triage_id does NOT auto-inject when team.db does not exist yet
    team_db.unlink()
    ns_pack_no_db = get_args(["triage", "pack", "--plan", triage_id, "--artifacts-dir", str(arts_dir)])
    assert ns_pack_no_db.db is None
    assert ns_pack_no_db._config_provenance["db"] == {"value": None, "source": "default"}

    # 5. triage plan STILL auto-injects workspace_cfg.db even when uncreated
    ns_plan = get_args(["triage", "plan"])
    assert ns_plan.db == str((ws / "team.db").resolve())
    assert ns_plan._config_provenance["db"]["source"] == "vpp.toml"


def test_loop2_gate_lens_a08_triage_plan_ml_mode_and_accurate_applied_provenance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "prov_ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    _write_toml(
        ws / "vpp.toml",
        'version = 1\ndb = "team.db"\noutput_dir = "reports"\nml_mode = "shadow"\ngui_port = 9292\n',
    )
    monkeypatch.chdir(ws)

    # 1. triage plan applies ml_mode from vpp.toml and respects explicit CLI override
    ns_plan_toml = get_args(["triage", "plan"])
    assert ns_plan_toml.ml_mode == "shadow"
    assert ns_plan_toml._config_provenance["ml_mode"] == {"value": "shadow", "source": "vpp.toml"}

    ns_plan_cli = get_args(["triage", "plan", "--ml-mode", "active"])
    assert ns_plan_cli.ml_mode == "active"
    assert ns_plan_cli._config_provenance["ml_mode"] == {"value": "active", "source": "cli"}

    # 2. vpp gui --host 0.0.0.0 suppresses gui_port and reports source="default", value=8787
    ns_gui_ext = get_args(["gui", "--host", "0.0.0.0"])
    assert ns_gui_ext.port == 8787
    assert ns_gui_ext._config_provenance["gui_port"] == {"value": 8787, "source": "default"}

    ns_gui_lb = get_args(["gui", "--host", "127.0.0.1"])
    assert ns_gui_lb.port == 9292
    assert ns_gui_lb._config_provenance["gui_port"] == {"value": 9292, "source": "vpp.toml"}

    # 3. vpp demo ignores db & output_dir from vpp.toml and reports source="default" + actual values
    ns_demo = get_args(["demo", "--no-ui"])
    assert ns_demo.db == ".vpp-demo.db"
    assert ns_demo.output_dir == "vpp_demo_output"
    assert ns_demo._config_provenance["db"] == {"value": ".vpp-demo.db", "source": "default"}
    assert ns_demo._config_provenance["output_dir"] == {"value": "vpp_demo_output", "source": "default"}

    # 4. vpp config show --json still reports configured vpp.toml keys with source="vpp.toml"
    assert cli_main(["config", "show", "--json"]) == 0
    cfg_json = json.loads(capsys.readouterr().out)
    assert cfg_json["settings"]["gui_port"] == {"value": 9292, "source": "vpp.toml"}
    assert cfg_json["settings"]["ml_mode"] == {"value": "shadow", "source": "vpp.toml"}
    assert cfg_json["settings"]["db"]["source"] == "vpp.toml"


def test_loop2_gate_lens_a09_c03_init_hardening_rollback_and_stdin_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vulnparse_pin.cli.errors import VppError
    from vulnparse_pin.cli.subcommands.init_config_cmd import _atomic_write_workspace_file

    # 1. --dir / rejected in both init and init --check
    assert cli_main(["init", "--non-interactive", "--dir", "/"]) == 2
    capsys.readouterr()
    assert cli_main(["init", "--check", "--dir", "/"]) == 2
    capsys.readouterr()

    # 2. init --check validates explicit --dir exists and is not a symlink (no upward escape!)
    parent_ws = tmp_path / "parent_with_cfg"
    parent_ws.mkdir()
    _write_toml(parent_ws / "vpp.toml", "version = 1\n")
    missing_sub = parent_ws / "does_not_exist"
    assert cli_main(["init", "--check", "--dir", str(missing_sub)]) == 2
    capsys.readouterr()

    sym_sub = parent_ws / "sym_sub"
    sym_sub.symlink_to(parent_ws)
    assert cli_main(["init", "--check", "--dir", str(sym_sub)]) == 2
    capsys.readouterr()

    # 3. Pairwise collisions in vpp init rejected with zero orphan files
    coll_ws = tmp_path / "coll_ws"
    coll_ws.mkdir()
    assert cli_main(["init", "--non-interactive", "--dir", str(coll_ws), "--assets", "shared", "--decisions", "shared"]) == 2
    assert cli_main(["init", "--non-interactive", "--dir", str(coll_ws), "--db", "reports", "--output-dir", "reports"]) == 2
    assert cli_main(["init", "--non-interactive", "--dir", str(coll_ws), "--output-dir", "same", "--intel-cache-dir", "same"]) == 2
    capsys.readouterr()
    assert list(coll_ws.iterdir()) == []

    # 4. Canonical normalized relative paths written into vpp.toml
    norm_ws = tmp_path / "norm_ws"
    norm_ws.mkdir()
    rc_norm = cli_main(
        [
            "init",
            "--non-interactive",
            "--dir",
            str(norm_ws),
            "--db",
            "./sub/./team.db",
            "--assets",
            "./assets.d/",
            "--output-dir",
            "./reports/",
        ]
    )
    capsys.readouterr()
    assert rc_norm == 0
    toml_raw = (norm_ws / "vpp.toml").read_text(encoding="utf-8")
    assert 'db = "sub/team.db"' in toml_raw
    assert 'assets = "assets.d"' in toml_raw
    assert 'output_dir = "reports"' in toml_raw

    # 5. Rollback on corrupt existing assets.d/bad.yaml leaves ZERO orphan vpp.toml or newly created dirs
    rb_ws = tmp_path / "rollback_ws"
    (rb_ws / "assets.d").mkdir(parents=True)
    bad_yaml = rb_ws / "assets.d" / "bad.yaml"
    bad_yaml.write_text("version: v999\nrules: not-a-list\n", encoding="utf-8")
    rc_rb = cli_main(["init", "--non-interactive", "--dir", str(rb_ws)])
    capsys.readouterr()
    assert rc_rb == 2
    assert not (rb_ws / "vpp.toml").exists()
    assert not (rb_ws / "decisions.d").exists()
    assert bad_yaml.is_file()

    # 6. init --check unconditionally checks DuckDB WAL sidecar even when .vpp.db does NOT exist yet
    wal_ws = tmp_path / "wal_ws"
    wal_ws.mkdir()
    _write_toml(wal_ws / "vpp.toml", 'version = 1\ndb = ".vpp.db"\n')
    outside_wal = tmp_path / "evil_wal_target"
    outside_wal.write_text("x", encoding="utf-8")
    (wal_ws / ".vpp.db.wal").symlink_to(outside_wal)
    assert not (wal_ws / ".vpp.db").exists()
    rc_wal = cli_main(["init", "--check", "--dir", str(wal_ws)])
    err_wal = capsys.readouterr().err
    assert rc_wal == 2
    assert "symlink" in err_wal.lower()

    # 7. sys.stdin = None and closed sys.stdin fail closed with exit 2 (VPP_NON_TTY_INTERACTIVE_BLOCKED)
    stdin_ws = tmp_path / "stdin_ws"
    stdin_ws.mkdir()
    monkeypatch.chdir(stdin_ws)
    monkeypatch.setattr(sys, "stdin", None)
    assert cli_main(["init"]) == 2
    assert "VPP_NON_TTY_INTERACTIVE_BLOCKED" in capsys.readouterr().err

    closed_stream = io.StringIO()
    closed_stream.close()
    monkeypatch.setattr(sys, "stdin", closed_stream)
    assert cli_main(["init"]) == 2
    assert "VPP_NON_TTY_INTERACTIVE_BLOCKED" in capsys.readouterr().err
    monkeypatch.undo()

    # 8. _atomic_write_workspace_file overwrite=False FileExistsError rejects symlink/hardlink race
    if os.name == "posix":
        race_ws = tmp_path / "race_ws"
        race_ws.mkdir()
        target = race_ws / "target.toml"
        outside_f = tmp_path / "outside_race.toml"
        outside_f.write_text("x", encoding="utf-8")
        real_open = os.open

        import vulnparse_pin.cli.subcommands.init_config_cmd as init_mod

        def _race_open(path_arg, flags, *a, **kw):
            if str(path_arg) in (target.name, str(target)) and (flags & os.O_EXCL):
                os.link(outside_f, target)
                raise FileExistsError("concurrent hardlink race")
            return real_open(path_arg, flags, *a, **kw)

        monkeypatch.setattr(init_mod, "_dir_fd_supported", lambda _fn=None: True)
        monkeypatch.setattr(os, "open", _race_open)
        with pytest.raises(VppError) as exc_race:
            _atomic_write_workspace_file(
                target,
                b"version = 1\n",
                workspace_root=race_ws,
                label="Workspace Config",
                overwrite=False,
            )
        assert exc_race.value.exit_code == 2
        assert exc_race.value.diagnostic is not None
        assert exc_race.value.diagnostic.error_code == "VPP_INIT_HARDLINK_REJECTED"
        monkeypatch.undo()

        # 9. _atomic_write_workspace_file overwrite=True rejects parent swap before os.replace
        swap_ws = tmp_path / "swap_ws"
        swap_ws.mkdir()
        other_dir = tmp_path / "other_parent"
        other_dir.mkdir()
        swap_target = swap_ws / "vpp.toml"
        swap_target.write_text("version = 1\n", encoding="utf-8")

        real_open_dir = init_mod.open_dir_pinned_nofollow
        open_dir_calls = 0

        def _swapped_parent_open(dir_path, *a, **kw):
            nonlocal open_dir_calls
            open_dir_calls += 1
            if open_dir_calls == 2:
                return real_open_dir(other_dir, *a, **kw)
            return real_open_dir(dir_path, *a, **kw)

        monkeypatch.setattr(init_mod, "open_dir_pinned_nofollow", _swapped_parent_open)
        with pytest.raises(VppError) as exc_parent_swap:
            _atomic_write_workspace_file(
                swap_target,
                b"version = 1\nprofile = \"default\"\n",
                workspace_root=swap_ws,
                label="Workspace Config",
                overwrite=True,
            )
        assert exc_parent_swap.value.exit_code == 2
        assert exc_parent_swap.value.diagnostic is not None
        assert exc_parent_swap.value.diagnostic.error_code == "VPP_INIT_TOCTOU"
        monkeypatch.undo()


def test_loop2_gate_lens_a11_pure_stdlib_imports_no_heavy_deps() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src")
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                "import vulnparse_pin.core.workspace_config, "
                "vulnparse_pin.core.diagnostics, "
                "vulnparse_pin.cli.errors, "
                "vulnparse_pin.cli.args; "
                "heavy = {'duckdb', 'lxml', 'textual', 'rich'}; "
                "loaded = sorted(heavy.intersection(sys.modules)); "
                "assert heavy.isdisjoint(sys.modules), f'Unexpected heavy imports: {loaded}'"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}"


# ---------------------------------------------------------------------------
# Loop 3 Audit Remediation Gates (LA2-01..06, LC-L2-05, LC-L2-06, LC-L2-09)
# ---------------------------------------------------------------------------


def test_loop3_gate_la2_01_deep_toml_recursion_error_and_cli_main_sanitization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import vulnparse_pin.main as main_mod
    from vulnparse_pin.io.pfhandler import FilePathError

    # 1. 600-deep nested array TOML -> VPP_CONFIG_NESTING_TOO_DEEP (exit 2), zero traceback in cli_main
    ws_arr = tmp_path / "deep_arr_ws"
    ws_arr.mkdir()
    deep_arr_body = "version = 1\nvex = " + ("[" * 600) + ("]" * 600) + "\n"
    cfg_arr = _write_toml(ws_arr / "vpp.toml", deep_arr_body)

    with pytest.raises(WorkspaceConfigError) as exc_arr:
        load_workspace_config(cfg_arr)
    assert exc_arr.value.exit_code == 2
    assert exc_arr.value.diagnostic is not None
    assert exc_arr.value.diagnostic.error_code == "VPP_CONFIG_NESTING_TOO_DEEP"

    monkeypatch.chdir(ws_arr)
    rc_arr = cli_main(["config", "show"])
    err_arr = capsys.readouterr().err
    assert rc_arr == 2
    assert "VPP_CONFIG_NESTING_TOO_DEEP" in err_arr
    assert "Traceback" not in err_arr

    # 2. 600-deep nested inline-table TOML -> VPP_CONFIG_NESTING_TOO_DEEP (exit 2), zero traceback in cli_main
    ws_tbl = tmp_path / "deep_tbl_ws"
    ws_tbl.mkdir()
    deep_tbl_body = "version = 1\nvex = " + ("{a = " * 600) + "1" + ("}" * 600) + "\n"
    cfg_tbl = _write_toml(ws_tbl / "vpp.toml", deep_tbl_body)

    with pytest.raises(WorkspaceConfigError) as exc_tbl:
        load_workspace_config(cfg_tbl)
    assert exc_tbl.value.exit_code == 2
    assert exc_tbl.value.diagnostic is not None
    assert exc_tbl.value.diagnostic.error_code == "VPP_CONFIG_NESTING_TOO_DEEP"

    monkeypatch.chdir(ws_tbl)
    rc_tbl = cli_main(["config", "show"])
    err_tbl = capsys.readouterr().err
    assert rc_tbl == 2
    assert "VPP_CONFIG_NESTING_TOO_DEEP" in err_tbl
    assert "Traceback" not in err_tbl

    # 3. Unexpected FilePathError / Exception during get_args() is caught and sanitized cleanly (no traceback)
    def _raise_path_err(_argv=None):
        raise FilePathError("denied \x1b[31mpath\x1b[0m")

    monkeypatch.setattr(main_mod, "get_args", _raise_path_err)
    rc_fp = cli_main(["config", "show"])
    err_fp = capsys.readouterr().err
    assert rc_fp == 1
    assert "Path policy error" in err_fp
    assert "\x1b" not in err_fp
    assert "Traceback" not in err_fp

    def _raise_generic(_argv=None):
        raise RuntimeError("boom \x1b[31mraw\x1b[0m")

    monkeypatch.setattr(main_mod, "get_args", _raise_generic)
    rc_ex = cli_main(["config", "show"])
    err_ex = capsys.readouterr().err
    assert rc_ex == 1
    assert "[ERROR]" in err_ex
    assert "\x1b" not in err_ex
    assert "Traceback" not in err_ex


@pytest.mark.parametrize(
    "bad_char",
    ["\u2028", "\u2029", "\x85", "\n", "\r", "\x1f"],
)
def test_loop3_gate_la2_02_leading_trailing_control_chars_rejected_before_strip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    bad_char: str,
) -> None:
    from vulnparse_pin.cli.errors import VppError
    from vulnparse_pin.cli.subcommands.init_config_cmd import _normalize_relative_posix_str

    ws = tmp_path / f"ctrl_ws_{ord(bad_char):x}"
    ws.mkdir()

    def _toml_lit(val: str) -> str:
        return json.dumps(val, ensure_ascii=True)

    for pos, make_val in (
        ("lead", lambda base: f"{bad_char}{base}"),
        ("trail", lambda base: f"{base}{bad_char}"),
    ):
        # 1. vpp.toml path fields (db, assets, decisions, output_dir, intel_cache_dir, vex)
        for field_name, sample_val in (
            ("db", "team.db"),
            ("assets", "assets.d"),
            ("decisions", "decisions.d"),
            ("output_dir", "reports"),
            ("intel_cache_dir", ".cache"),
        ):
            cfg = _write_toml(
                ws / "vpp.toml",
                f"version = 1\n{field_name} = {_toml_lit(make_val(sample_val))}\n",
            )
            with pytest.raises(WorkspaceConfigError) as exc_p:
                load_workspace_config(cfg)
            assert exc_p.value.exit_code == 2
            assert exc_p.value.diagnostic is not None
            assert exc_p.value.diagnostic.error_code == "VPP_CONFIG_INVALID_PATH", (
                f"Expected VPP_CONFIG_INVALID_PATH for {field_name} ({pos} U+{ord(bad_char):04X})"
            )

        cfg_vex = _write_toml(
            ws / "vpp.toml",
            f"version = 1\nvex = [{_toml_lit(make_val('vex/a.json'))}]\n",
        )
        with pytest.raises(WorkspaceConfigError) as exc_vex:
            load_workspace_config(cfg_vex)
        assert exc_vex.value.exit_code == 2
        assert exc_vex.value.diagnostic is not None
        assert exc_vex.value.diagnostic.error_code == "VPP_CONFIG_INVALID_PATH"

        # 2. vpp.toml enum scalar fields (profile, ml_mode, default_export_format)
        for field_name, sample_val in (
            ("profile", "default"),
            ("ml_mode", "shadow"),
            ("default_export_format", "dossier-html"),
        ):
            cfg_e = _write_toml(
                ws / "vpp.toml",
                f"version = 1\n{field_name} = {_toml_lit(make_val(sample_val))}\n",
            )
            with pytest.raises(WorkspaceConfigError) as exc_e:
                load_workspace_config(cfg_e)
            assert exc_e.value.exit_code == 2
            assert exc_e.value.diagnostic is not None
            assert exc_e.value.diagnostic.error_code == "VPP_CONFIG_INVALID_VALUE", (
                f"Expected VPP_CONFIG_INVALID_VALUE for {field_name} ({pos} U+{ord(bad_char):04X})"
            )

        # 3. --config explicit path (API + CLI)
        bad_cfg_arg = make_val(str(ws / "vpp.toml"))
        with pytest.raises(WorkspaceConfigError) as exc_disc:
            discover_workspace_config(explicit_path=bad_cfg_arg)
        assert exc_disc.value.exit_code == 2
        assert exc_disc.value.diagnostic is not None
        assert exc_disc.value.diagnostic.error_code == "VPP_CONFIG_INVALID_PATH"

        rc_cfg = cli_main(["config", "show", "--config", bad_cfg_arg])
        capsys.readouterr()
        assert rc_cfg == 2

        # 4. vpp init --db (CLI + _normalize_relative_posix_str direct)
        with pytest.raises(VppError) as exc_norm:
            _normalize_relative_posix_str(make_val("team.db"), field_name="db")
        assert exc_norm.value.exit_code == 2

        init_ws = tmp_path / f"init_ctrl_{ord(bad_char):x}_{pos}"
        init_ws.mkdir()
        rc_init = cli_main(
            [
                "init",
                "--non-interactive",
                "--dir",
                str(init_ws),
                "--db",
                make_val("team.db"),
            ]
        )
        capsys.readouterr()
        assert rc_init == 2
        assert list(init_ws.iterdir()) == []


def test_loop3_gate_la2_03_lc_l2_09_vex_sidecars_and_nested_containment_collisions(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "coll_l3_ws"
    ws.mkdir()

    # 1. All collision combinations fail closed with VPP_CONFIG_PATH_COLLISION (exit 2)
    colliding_configs = [
        # vex vs assets / decisions (exact & nested)
        'assets = "assets.yaml"\nvex = ["assets.yaml"]',
        'decisions = "decisions.yaml"\nvex = ["decisions.yaml"]',
        'assets = "assets.d"\nvex = ["assets.d/v.json"]',
        'decisions = "decisions.d"\nvex = ["decisions.d/v.json"]',
        # DuckDB sidecars (.wal / .tmp) vs other workspace targets
        'db = "team.db"\nassets = "team.db.wal"',
        'db = "team.db"\ndecisions = "team.db.tmp"',
        'db = "team.db"\noutput_dir = "team.db.wal"',
        'db = "team.db"\nintel_cache_dir = "team.db.tmp"',
        'db = "team.db"\nvex = ["team.db.wal"]',
        'db = "team.db"\nvex = ["team.db.tmp"]',
        # Pairwise ancestor/descendant containment collisions
        'assets = "assets.d"\ndb = "assets.d/vpp.db"',
        'decisions = "decisions.d"\noutput_dir = "decisions.d/out"',
        'output_dir = "reports"\nintel_cache_dir = "reports/cache"',
        'intel_cache_dir = ".cache"\ndb = ".cache/vpp.db"',
        'db = "team.db"\noutput_dir = "team.db.wal/out"',
    ]
    for body in colliding_configs:
        cfg_path = _write_toml(ws / "vpp.toml", f"version = 1\n{body}\n")
        with pytest.raises(WorkspaceConfigError) as exc_c:
            load_workspace_config(cfg_path)
        assert exc_c.value.exit_code == 2
        assert exc_c.value.diagnostic is not None
        assert exc_c.value.diagnostic.error_code == "VPP_CONFIG_PATH_COLLISION", (
            f"Expected VPP_CONFIG_PATH_COLLISION for:\n{body}"
        )

    # 2. run_init_command rejects .wal/.tmp and nested containment collisions with zero files written
    for extra_args in (
        ["--db", "team.db", "--assets", "team.db.wal"],
        ["--db", "team.db", "--decisions", "team.db.tmp"],
        ["--db", "team.db", "--output-dir", "team.db.wal"],
        ["--assets", "assets.d", "--db", "assets.d/vpp.db"],
        ["--decisions", "decisions.d", "--output-dir", "decisions.d/out"],
    ):
        init_ws = tmp_path / f"init_coll_{abs(hash(tuple(extra_args))) % 100000}"
        init_ws.mkdir(exist_ok=True)
        rc = cli_main(["init", "--non-interactive", "--dir", str(init_ws), *extra_args])
        err = capsys.readouterr().err
        assert rc == 2, f"Expected exit 2 for {extra_args}"
        assert "VPP_INIT_PATH_COLLISION" in err
        assert list(init_ws.iterdir()) == []

    # 3. Distinct sibling files inside vex/ STILL pass alongside standard workspace targets
    ok_ws = tmp_path / "sibling_vex_ws"
    ok_ws.mkdir()
    (ok_ws / "vex").mkdir()
    (ok_ws / "vex" / "a.json").write_text("{}", encoding="utf-8")
    (ok_ws / "vex" / "b.json").write_text("{}", encoding="utf-8")
    ok_cfg_path = _write_toml(
        ok_ws / "vpp.toml",
        "\n".join(
            [
                "version = 1",
                'db = ".vpp.db"',
                'assets = "assets.d"',
                'decisions = "decisions.d"',
                'output_dir = "reports"',
                'intel_cache_dir = ".vpp-cache"',
                'vex = ["vex/a.json", "vex/b.json"]',
            ]
        )
        + "\n",
    )
    loaded = load_workspace_config(ok_cfg_path)
    assert loaded.vex == (ok_ws / "vex" / "a.json", ok_ws / "vex" / "b.json")


def test_loop3_gate_la2_04_lc_l2_05_world_writable_init_dir_and_pinned_rollback(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vulnparse_pin.cli.subcommands.init_config_cmd import _rollback_init_mutations

    if os.name == "posix":
        # 1. Both 0o777 and sticky 0o1777 fail closed BEFORE writing or overwriting (even with --force + >1 MiB vpp.toml)
        for mode_val, label in ((0o777, "ww_777"), (0o1777, "sticky_1777")):
            empty_dir = tmp_path / f"init_empty_{label}"
            empty_dir.mkdir()
            os.chmod(empty_dir, mode_val)
            try:
                rc = cli_main(["init", "--non-interactive", "--dir", str(empty_dir)])
                err = capsys.readouterr().err
                assert rc == 2
                assert "VPP_CONFIG_UNSAFE_PARENT_DIR" in err
                assert list(empty_dir.iterdir()) == []
            finally:
                os.chmod(empty_dir, 0o700)

            force_dir = tmp_path / f"init_force_{label}"
            force_dir.mkdir()
            big_payload = (b"# existing large file\n" * 60000)
            assert len(big_payload) > MAX_WORKSPACE_CONFIG_BYTES
            existing_cfg = force_dir / "vpp.toml"
            existing_cfg.write_bytes(big_payload)
            os.chmod(force_dir, mode_val)
            try:
                rc_f = cli_main(["init", "--non-interactive", "--force", "--dir", str(force_dir)])
                err_f = capsys.readouterr().err
                assert rc_f == 2
                assert "VPP_CONFIG_UNSAFE_PARENT_DIR" in err_f
                assert existing_cfg.read_bytes() == big_payload
                assert sorted(p.name for p in force_dir.iterdir()) == ["vpp.toml"]
            finally:
                os.chmod(force_dir, 0o700)

        # 2. _rollback_init_mutations refuses to unlink hardlinked (st_nlink=2) or symlink-swapped paths
        rb_ws = tmp_path / "pinned_rb_ws"
        rb_ws.mkdir()

        # Hardlinked tracked file -> must NOT be unlinked
        hl_file = rb_ws / "tracked_hardlink.yaml"
        hl_file.write_text("original", encoding="utf-8")
        hl_peer = tmp_path / "external_hardlink_peer.yaml"
        os.link(hl_file, hl_peer)
        assert os.lstat(hl_file).st_nlink == 2

        # Symlink-swapped tracked file -> must NOT be unlinked
        victim_file = tmp_path / "external_victim.yaml"
        victim_file.write_text("keep-me", encoding="utf-8")
        sym_file = rb_ws / "tracked_swapped_symlink.yaml"
        sym_file.symlink_to(victim_file)

        # Symlink-swapped tracked directory -> must NOT be removed
        victim_dir = tmp_path / "external_victim_dir"
        victim_dir.mkdir()
        sym_dir = rb_ws / "tracked_swapped_dir"
        sym_dir.symlink_to(victim_dir)

        # Genuine single-link created file & real empty dir -> MUST be rolled back cleanly
        real_dir = rb_ws / "genuine_created_dir"
        real_dir.mkdir()
        real_file = real_dir / "genuine_created.yaml"
        real_file.write_text("temp", encoding="utf-8")

        _rollback_init_mutations(
            created_files=[hl_file, sym_file, real_file],
            created_dirs=[sym_dir, real_dir],
            overwritten_backups=[],
            workspace_root=rb_ws,
        )

        assert hl_file.exists() and hl_peer.exists()
        assert os.lstat(hl_file).st_nlink == 2
        assert sym_file.is_symlink() and victim_file.read_text(encoding="utf-8") == "keep-me"
        assert sym_dir.is_symlink() and victim_dir.is_dir()
        assert not real_file.exists()
        assert not real_dir.exists()


def test_loop3_gate_la2_05_export_explicit_output_provenance_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "export_prov_ws"
    ws.mkdir()
    _write_toml(
        ws / "vpp.toml",
        "\n".join(
            [
                "version = 1",
                'db = "team.db"',
                'output_dir = "reports"',
                'default_export_format = "dossier-html"',
            ]
        )
        + "\n",
    )
    monkeypatch.chdir(ws)

    # Explicit -o - suppresses vpp.toml output_dir -> provenance must report value=None, source="default"
    ns_stdout = get_args(["export", "--format", "dossier-md", "-o", "-"])
    assert ns_stdout._config_provenance["output_dir"] == {"value": None, "source": "default"}
    assert ns_stdout._config_provenance["default_export_format"] == {
        "value": "dossier-md",
        "source": "cli",
    }

    # Without -o, vpp.toml output_dir IS applied -> provenance reports resolved reports dir & source="vpp.toml"
    ns_default_out = get_args(["export", "--format", "dossier-md"])
    assert ns_default_out._config_provenance["output_dir"] == {
        "value": str(ws / "reports"),
        "source": "vpp.toml",
    }


def test_loop3_gate_la2_06_lc_l2_09_darwin_pinned_open_single_close_and_segment_walk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import errno as _errno
    import vulnparse_pin.core.workspace_config as wc_mod

    # 1. Mocked os.open failure inside Darwin trusted-root branch closes original fd EXACTLY ONCE
    #    and propagates the original OSError (never EBADF from a double close)
    opened_calls: list[tuple[str, object]] = []
    closed_fds: list[int] = []
    next_fd_box = [100]

    def _fake_open_fail(path_arg, flags, *a, **kw):
        dir_fd = kw.get("dir_fd")
        opened_calls.append((str(path_arg), dir_fd))
        if path_arg == "/" and dir_fd is None:
            fd_val = next_fd_box[0]
            next_fd_box[0] += 1
            return fd_val
        if path_arg == "var" and dir_fd == 100:
            raise OSError(_errno.ELOOP, "symlink at /var")
        if path_arg == "private" and dir_fd == 101:
            fd_val = next_fd_box[0]
            next_fd_box[0] += 1
            return fd_val
        if path_arg == "var" and dir_fd == 102:
            raise OSError(_errno.EACCES, "simulated darwin open failure")
        raise AssertionError(f"Unexpected os.open call: path={path_arg!r}, dir_fd={dir_fd!r}")

    def _fake_close(fd_val: int) -> None:
        if fd_val in closed_fds:
            raise OSError(_errno.EBADF, f"double close of fd {fd_val}")
        closed_fds.append(fd_val)

    monkeypatch.setattr(wc_mod, "_dir_fd_supported_stdlib", lambda _fn=None: True)
    monkeypatch.setattr(os, "open", _fake_open_fail)
    monkeypatch.setattr(os, "close", _fake_close)
    monkeypatch.setattr(os, "lstat", lambda _p: os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0)))
    monkeypatch.setattr(
        wc_mod,
        "_is_trusted_darwin_root_symlink",
        lambda cur, _st: Path("/private/var") if cur == Path("/var") else None,
    )

    with pytest.raises(OSError) as exc_darwin:
        wc_mod._open_dir_pinned_nofollow_stdlib(Path("/var/folders/ws"))
    assert exc_darwin.value.errno == _errno.EACCES
    # Original fd 100, intermediate / fd 101, and /private fd 102 each closed EXACTLY once
    assert closed_fds.count(100) == 1
    assert closed_fds.count(101) == 1
    assert closed_fds.count(102) == 1
    # Verify segment-by-segment dir_fd opens (never full-string "/private/var")
    assert all(call_path != "/private/var" for call_path, _ in opened_calls)
    assert ("private", 101) in opened_calls
    assert ("var", 102) in opened_calls

    # 2. Happy path: opens /private/var segment-by-segment, swaps fd safely, closes original fd once
    opened_ok: list[tuple[str, object]] = []
    closed_ok: list[int] = []
    ok_fd_box = [200]

    def _fake_open_ok(path_arg, flags, *a, **kw):
        dir_fd = kw.get("dir_fd")
        opened_ok.append((str(path_arg), dir_fd))
        if path_arg == "var" and dir_fd == 200:
            raise OSError(_errno.ELOOP, "symlink at /var")
        fd_val = ok_fd_box[0]
        ok_fd_box[0] += 1
        return fd_val

    def _fake_close_ok(fd_val: int) -> None:
        if fd_val in closed_ok:
            raise OSError(_errno.EBADF, f"double close of fd {fd_val}")
        closed_ok.append(fd_val)

    monkeypatch.setattr(os, "open", _fake_open_ok)
    monkeypatch.setattr(os, "close", _fake_close_ok)
    final_fd = wc_mod._open_dir_pinned_nofollow_stdlib(Path("/var/ws"))
    assert final_fd == 204
    assert closed_ok == [201, 202, 200, 203]
    assert ("private", 201) in opened_ok
    assert ("var", 202) in opened_ok
    assert ("ws", 203) in opened_ok


def test_loop3_gate_lc_l2_06_apppaths_existing_1777_rejected_child_allowed(tmp_path: Path) -> None:
    if os.name != "posix":
        return
    sticky_dir = tmp_path / "existing_sticky_1777"
    sticky_dir.mkdir()
    os.chmod(sticky_dir, 0o1777)
    try:
        with pytest.raises(ValueError, match="world-writable"):
            AppPaths.resolve(cache_dir_override=sticky_dir)

        resolved_child = AppPaths.resolve(cache_dir_override=sticky_dir / "private_cache")
        assert resolved_child.cache_dir == sticky_dir / "private_cache"
    finally:
        os.chmod(sticky_dir, 0o700)


# ---------------------------------------------------------------------------
# Loop 4 Audit Remediation Gates (LA3-01, LA3-02)
# ---------------------------------------------------------------------------


def test_loop4_gate_la3_01_init_no_path_resolve_toctou_and_ghost_dotdot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # (a) Neither `vpp init --non-interactive --dir <ws>` nor `vpp init --check --dir <ws>`
    #     (nor `--force` overwrite) may ever call Path.resolve()
    ws = tmp_path / "no_resolve_ws"

    def _forbid_resolve(self: Path, strict: bool = False) -> Path:
        raise AssertionError("Path.resolve forbidden")

    with monkeypatch.context() as mp:
        mp.setattr(Path, "resolve", _forbid_resolve)
        rc_init = cli_main(["init", "--non-interactive", "--dir", str(ws)])
        _ = capsys.readouterr()
        assert rc_init == 0

        rc_check = cli_main(["init", "--check", "--dir", str(ws)])
        _ = capsys.readouterr()
        assert rc_check == 0

        rc_force = cli_main(["init", "--non-interactive", "--force", "--dir", str(ws)])
        _ = capsys.readouterr()
        assert rc_force == 0

    assert (ws / "vpp.toml").is_file()
    assert (ws / "assets.d" / "00-starter.yaml").is_file()

    # (b) Swapping ws -> victim_dir right after open_dir_pinned_nofollow opens dir_fd
    #     must fail closed with exit 2 (VPP_INIT_TOCTOU) and leave victim_dir untouched
    if os.name == "posix":
        import vulnparse_pin.cli.subcommands.init_config_cmd as init_mod

        swap_ws = tmp_path / "toctou_init_ws"
        swap_ws.mkdir(mode=0o755)
        os.chmod(swap_ws, 0o755)
        moved_ws = tmp_path / "toctou_init_ws_moved"
        victim_dir = tmp_path / "toctou_victim_dir"
        victim_dir.mkdir(mode=0o755)
        os.chmod(victim_dir, 0o755)
        victim_toml = victim_dir / "vpp.toml"
        victim_toml.write_text("# victim untouched\n", encoding="utf-8")

        real_open_dir = init_mod.open_dir_pinned_nofollow
        swapped = False

        def _swap_after_pin(dir_path, *a, **kw):
            nonlocal swapped
            fd = real_open_dir(dir_path, *a, **kw)
            if not swapped and Path(os.path.normpath(str(dir_path))) == Path(os.path.normpath(str(swap_ws))):
                swapped = True
                os.rename(swap_ws, moved_ws)
                os.symlink(victim_dir, swap_ws)
            return fd

        with monkeypatch.context() as mp:
            mp.setattr(init_mod, "open_dir_pinned_nofollow", _swap_after_pin)
            rc_swap = cli_main(["init", "--non-interactive", "--force", "--dir", str(swap_ws)])
            err_swap = capsys.readouterr().err

        assert swapped is True
        assert rc_swap == 2
        assert "VPP_INIT_TOCTOU" in err_swap
        assert victim_toml.read_text(encoding="utf-8") == "# victim untouched\n"
        assert sorted(p.name for p in victim_dir.iterdir()) == ["vpp.toml"]
        assert list(moved_ws.iterdir()) == []

    # (c) `<existing>/ghost/..` (and `<existing>/ghost/../sub` and `--check`) must fail closed
    #     with exit 2 (VPP_INIT_INVALID_DIR) and create zero dirs/files
    existing_parent = tmp_path / "existing_ghost_parent"
    existing_parent.mkdir()
    for bad_dir in (
        str(existing_parent / "ghost" / ".."),
        str(existing_parent / "ghost" / ".." / "sub"),
    ):
        rc_ghost = cli_main(["init", "--non-interactive", "--dir", bad_dir])
        err_ghost = capsys.readouterr().err
        assert rc_ghost == 2
        assert "VPP_INIT_INVALID_DIR" in err_ghost
        assert not (existing_parent / "ghost").exists()
        assert list(existing_parent.iterdir()) == []

    rc_ghost_check = cli_main(["init", "--check", "--dir", str(existing_parent / "ghost" / "..")])
    err_ghost_check = capsys.readouterr().err
    assert rc_ghost_check == 2
    assert "VPP_INIT_INVALID_DIR" in err_ghost_check
    assert list(existing_parent.iterdir()) == []


def test_loop4_gate_la3_02_rollback_snapshot_uses_pinned_dir_fd_and_rejects_symlink_ancestor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.name != "posix":
        return

    from vulnparse_pin.cli.subcommands.init_config_cmd import _snapshot_regular_file_for_rollback

    ws = tmp_path / "rb_snapshot_ws"
    ws.mkdir()

    # (a) assets.d swapped to symlink -> external dir containing 00-starter.yaml:
    #     must return None without ever opening the external file
    ext_dir = tmp_path / "external_snapshot_target"
    ext_dir.mkdir()
    ext_file = ext_dir / "00-starter.yaml"
    ext_file.write_text("version: v2\nrules: []\n", encoding="utf-8")
    (ws / "assets.d").symlink_to(ext_dir)

    real_open = os.open
    open_calls_a: list[tuple[object, object]] = []

    def _spy_open_a(path_arg, flags, mode=0o777, *, dir_fd=None):
        open_calls_a.append((path_arg, dir_fd))
        if dir_fd is None:
            return real_open(path_arg, flags, mode)
        return real_open(path_arg, flags, mode, dir_fd=dir_fd)

    with monkeypatch.context() as mp:
        mp.setattr(os, "open", _spy_open_a)
        snap_sym = _snapshot_regular_file_for_rollback(ws / "assets.d" / "00-starter.yaml")

    assert snap_sym is None
    assert open_calls_a == []

    # (b) Regular path: os.open receives relative path.name + dir_fd (int >= 0) + O_NOFOLLOW
    reg_dir = ws / "real_assets.d"
    reg_dir.mkdir()
    reg_file = reg_dir / "00-starter.yaml"
    reg_payload = b"version: v2\nrules: []\n"
    reg_file.write_bytes(reg_payload)
    os.chmod(reg_file, 0o640)

    open_calls_b: list[tuple[object, int, object]] = []

    def _spy_open_b(path_arg, flags, mode=0o777, *, dir_fd=None):
        open_calls_b.append((path_arg, flags, dir_fd))
        if dir_fd is None:
            return real_open(path_arg, flags, mode)
        return real_open(path_arg, flags, mode, dir_fd=dir_fd)

    with monkeypatch.context() as mp:
        mp.setattr(os, "open", _spy_open_b)
        snap_reg = _snapshot_regular_file_for_rollback(reg_file)

    assert snap_reg is not None
    snap_path, snap_bytes, snap_mode = snap_reg
    assert snap_path == reg_file
    assert snap_bytes == reg_payload
    assert snap_mode == 0o640
    assert len(open_calls_b) == 1
    called_name, called_flags, called_dir_fd = open_calls_b[0]
    assert called_name == reg_file.name
    assert isinstance(called_dir_fd, int) and called_dir_fd >= 0
    assert bool(called_flags & getattr(os, "O_NOFOLLOW", 0))

    # (c) Concurrent inode swap before pre-close dir_fd lstat returns None
    swap_file = reg_dir / "swap_target.yaml"
    swap_file.write_bytes(b"version: v2\n")
    replacement_file = reg_dir / "swap_replacement.yaml"
    replacement_file.write_bytes(b"version: v2\n")

    def _swap_on_open(path_arg, flags, mode=0o777, *, dir_fd=None):
        fd_val = (
            real_open(path_arg, flags, mode, dir_fd=dir_fd)
            if dir_fd is not None
            else real_open(path_arg, flags, mode)
        )
        if path_arg == swap_file.name and isinstance(dir_fd, int) and dir_fd >= 0:
            os.replace(replacement_file, swap_file)
        return fd_val

    with monkeypatch.context() as mp:
        mp.setattr(os, "open", _swap_on_open)
        snap_swapped = _snapshot_regular_file_for_rollback(swap_file)
    assert snap_swapped is None


def test_loop5_lc_l4_03_custom_toml_blocks_vpp_toml_and_toml_targets(
    tmp_path: Path,
) -> None:
    """LC-L4-03: Custom --config custom.toml must still block vpp.toml and any .toml leaf/ancestor."""
    payloads = (
        ('db = "vpp.toml"', "db_vpp_toml"),
        ('output_dir = "vpp.toml"', "out_vpp_toml"),
        ('db = "other.toml"', "db_other_toml"),
        ('assets = "sub.toml/a.yaml"', "assets_toml_ancestor"),
        ('decisions = "CFG.TOML/dec.yaml"', "decisions_upper_toml_ancestor"),
        ('vex = ["nested/vendor.TOML"]', "vex_upper_toml_leaf"),
    )
    for toml_line, slug in payloads:
        ws = tmp_path / f"custom_toml_{slug}"
        ws.mkdir()
        cfg = _write_toml(ws / "custom.toml", f"version = 1\n{toml_line}\n")
        with pytest.raises(WorkspaceConfigError) as exc_info:
            load_workspace_config(cfg)
        assert exc_info.value.exit_code == 2
        assert exc_info.value.diagnostic is not None
        assert exc_info.value.diagnostic.error_code == "VPP_CONFIG_PATH_COLLISION", (
            f"Expected VPP_CONFIG_PATH_COLLISION for {toml_line!r}, got "
            f"{exc_info.value.diagnostic.error_code!r}"
        )


def test_loop5_lc_l4_04_init_force_preserves_large_assets_yaml_on_failure_and_blocks_overcap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """LC-L4-04: vpp init --force snapshots YAML up to 32 MiB and fails closed BEFORE overwriting over-cap files."""
    import vulnparse_pin.cli.subcommands.init_config_cmd as init_mod

    orig_assets = (
        b"version: v2\nrules: []\n"
        + (b"# " + (b"A" * 100) + b"\n") * 16000
    )
    assert len(orig_assets) > int(1.5 * 1024 * 1024)
    orig_toml = b'version = 1\nprofile = "default"\n'

    # (a1) Real end-to-end failure (corrupt decisions.d/corrupt.yaml): 1.5 MiB assets.yaml restored byte-for-byte
    ws_a1 = tmp_path / "large_assets_dir_fail"
    ws_a1.mkdir()
    (ws_a1 / "vpp.toml").write_bytes(orig_toml)
    (ws_a1 / "assets.yaml").write_bytes(orig_assets)
    dec_dir = ws_a1 / "decisions.d"
    dec_dir.mkdir()
    (dec_dir / "corrupt.yaml").write_text(":::corrupt: [yaml\n", encoding="utf-8")

    rc_a1 = cli_main(
        [
            "init",
            "--force",
            "--non-interactive",
            "--dir",
            str(ws_a1),
            "--assets",
            "assets.yaml",
            "--decisions",
            "decisions.d",
        ]
    )
    _ = capsys.readouterr()
    assert rc_a1 != 0
    assert (ws_a1 / "assets.yaml").read_bytes() == orig_assets
    assert (ws_a1 / "vpp.toml").read_bytes() == orig_toml

    # (a2) Monolithic --decisions decisions.yaml failure: 1.5 MiB assets.yaml & corrupt decisions.yaml preserved
    ws_a2 = tmp_path / "large_assets_file_fail"
    ws_a2.mkdir()
    (ws_a2 / "vpp.toml").write_bytes(orig_toml)
    (ws_a2 / "assets.yaml").write_bytes(orig_assets)
    corrupt_dec_bytes = b":::corrupt: [yaml\n"
    (ws_a2 / "decisions.yaml").write_bytes(corrupt_dec_bytes)

    def _boom_decisions(*_a: object, **_kw: object) -> object:
        raise ValueError("corrupt decisions.yaml")

    with monkeypatch.context() as mp:
        mp.setattr(init_mod.DecisionsRegistry, "from_file_with_sha256", staticmethod(_boom_decisions))
        rc_a2 = cli_main(
            [
                "init",
                "--force",
                "--non-interactive",
                "--dir",
                str(ws_a2),
                "--assets",
                "assets.yaml",
                "--decisions",
                "decisions.yaml",
            ]
        )
    _ = capsys.readouterr()
    assert rc_a2 != 0
    assert (ws_a2 / "assets.yaml").read_bytes() == orig_assets
    assert (ws_a2 / "decisions.yaml").read_bytes() == corrupt_dec_bytes
    assert (ws_a2 / "vpp.toml").read_bytes() == orig_toml

    # (b) Snapshot cap mocked to 64 bytes with 128-byte existing assets.yaml -> fail closed exit 2 BEFORE any write
    ws_b = tmp_path / "overcap_fail"
    ws_b.mkdir()
    (ws_b / "vpp.toml").write_bytes(orig_toml)
    small_assets = b"version: v2\nrules: []\n" + (b"#" * 106)
    assert len(small_assets) == 128
    (ws_b / "assets.yaml").write_bytes(small_assets)

    write_calls: list[Path] = []
    real_atomic_write = init_mod._atomic_write_workspace_file

    def _spy_atomic_write(target_path: Path, *a: object, **kw: object) -> bool:
        write_calls.append(target_path)
        return real_atomic_write(target_path, *a, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(init_mod, "_MAX_YAML_ROLLBACK_SNAPSHOT_BYTES", 64)
        mp.setattr(init_mod, "_atomic_write_workspace_file", _spy_atomic_write)
        rc_b = cli_main(
            [
                "init",
                "--force",
                "--non-interactive",
                "--dir",
                str(ws_b),
                "--assets",
                "assets.yaml",
            ]
        )
    err_b = capsys.readouterr().err
    assert rc_b == 2
    assert "VPP_INIT_BACKUP_TOO_LARGE" in err_b
    assert write_calls == []
    assert (ws_b / "assets.yaml").read_bytes() == small_assets
    assert (ws_b / "vpp.toml").read_bytes() == orig_toml

