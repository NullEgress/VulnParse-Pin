# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 1 adversarial gate tests for v2.1.0 distro packaging & release hardening (F-01..F-09, C-01..C-02)."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace

import pytest
from ruamel.yaml import YAML

from vulnparse_pin.cli.args import build_parser, get_args, parse_mode, valid_https_url
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.utils.ghsa_enrichment import GHSAEnrichmentSource

REPO_ROOT = Path(__file__).resolve().parents[1]
_YAML = YAML(typ="safe", pure=True)
_SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
_DOCKER_SHA_RE = re.compile(r"^FROM\s+\S+@sha256:[0-9a-f]{64}\s+AS\s+\w+", re.IGNORECASE)


def _load_workflow(name: str) -> dict:
    return _YAML.load((REPO_ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"))


def test_f01_f02_f03_f04_f05_c01_workflows_and_dockerfile_hardening() -> None:
    """Verify GPG isolation, DAG publish gating, [mcp] SBOM parity, SHA pinning, and tag-TOCTOU guards."""
    release = _load_workflow("release.yml")
    ci = _load_workflow("ci.yml")
    docs = _load_workflow("docs-pages.yml")

    # F-04 / C-01: Every uses: across all workflows must be pinned to a 40-char immutable commit SHA
    for wf_name, wf in (("release.yml", release), ("ci.yml", ci), ("docs-pages.yml", docs)):
        for job_name, job in (wf.get("jobs") or {}).items():
            for step in job.get("steps") or []:
                uses = step.get("uses")
                if uses:
                    assert _SHA_PIN_RE.match(uses), f"{wf_name}:{job_name} uses unpinned action ref: {uses}"

    # F-01: GPG secrets must NEVER exist at job-level env; must exist only on dedicated signing step
    fin = release["jobs"]["finalize-release"]
    assert "GPG_PRIVATE_KEY" not in (fin.get("env") or {})
    assert "GPG_PASSPHRASE" not in (fin.get("env") or {})
    gpg_steps = [
        s for s in fin["steps"]
        if "GPG_PRIVATE_KEY" in (s.get("env") or {}) or "GPG_PASSPHRASE" in (s.get("env") or {})
    ]
    assert len(gpg_steps) == 1, f"Expected exactly 1 GPG signing step in finalize-release, found {len(gpg_steps)}"
    gpg_run = gpg_steps[0]["run"]
    assert "mktemp -d" in gpg_run and "chmod 700" in gpg_run
    assert "gpgconf --kill gpg-agent" in gpg_run
    assert "--passphrase-fd 0" in gpg_run
    assert "--passphrase " not in gpg_run
    assert "printf '%s'" in gpg_run
    assert "printf '%b'" not in gpg_run
    assert "gpg --batch --verify SHA256SUMS.asc SHA256SUMS" in gpg_run

    # F-02: publish-pypi and publish-ghcr MUST depend on finalize-release (SBOM + sign + attest)
    pypi_needs = release["jobs"]["publish-pypi"]["needs"]
    ghcr_needs = release["jobs"]["publish-ghcr"]["needs"]
    assert "finalize-release" in (pypi_needs if isinstance(pypi_needs, list) else [pypi_needs])
    assert "finalize-release" in (ghcr_needs if isinstance(ghcr_needs, list) else [ghcr_needs])

    # F-02 / C-01: build job verifies METADATA headers only and checks forbidden copyleft regex
    build_text = "\n".join(s.get("run", "") for s in release["jobs"]["build"]["steps"])
    assert 're.split(r"\\r?\\n\\r?\\n"' in build_text
    assert "forbidden_license_re" in build_text

    # F-03 / C-01 / F-05: [mcp,sbom] + groff-base/gnupg/zstd included in CI and release test matrices
    rel_test_text = "\n".join(s.get("run", "") for s in release["jobs"]["test-matrix"]["steps"])
    rel_sbom_text = "\n".join(s.get("run", "") for s in fin["steps"])
    ci_text = "\n".join(s.get("run", "") for s in ci["jobs"]["test-and-compliance"]["steps"])
    pkg_repo_text = "\n".join(s.get("run", "") for s in release["jobs"]["publish-pkg-repos"]["steps"])
    assert "[dev,ui,mcp,sbom]" in rel_test_text
    assert "[ui,mcp]" in rel_sbom_text and "saw_mcp" in rel_sbom_text
    assert "[dev,ui,mcp,sbom]" in ci_text and "[ui,mcp]" in ci_text and "saw_mcp" in ci_text
    for required_pkg in ("groff-base", "gnupg", "zstd"):
        assert required_pkg in ci_text, f"ci.yml test-and-compliance missing apt package {required_pkg}"
        assert required_pkg in rel_test_text, f"release.yml test-matrix missing apt package {required_pkg}"
    assert "zstd" in pkg_repo_text, "release.yml publish-pkg-repos missing zstd package"

    # F-05 / F-06 / NEW-03: Zero CodeQL suppressions, tag-only workflow_dispatch ({}),
    # immutable github.sha checkouts across all 9 checkout steps, and strict refs/tags/v* on all 10 downstream jobs.
    for wf_name in ("release.yml", "ci.yml", "docs-pages.yml"):
        raw_wf = (REPO_ROOT / ".github" / "workflows" / wf_name).read_text(encoding="utf-8")
        assert "codeql[" not in raw_wf.lower(), f"Forbidden CodeQL suppression comment in {wf_name}"

    on_block = release.get("on") if "on" in release else release.get(True)
    assert isinstance(on_block, dict)
    assert on_block.get("workflow_dispatch") == {}, "workflow_dispatch must have zero inputs to prevent cache poisoning"

    vg = release["jobs"]["validation-gate"]
    assert "release_sha" in (vg.get("outputs") or {})
    first_step_run = vg["steps"][0].get("run", "")
    assert "^v[0-9]+" in first_step_run
    assert "GITHUB_REF_TYPE_VAL" in first_step_run and "refs/tags/" in first_step_run
    assert "uses" not in vg["steps"][0]

    checkout_count = 0
    for job_name, job in release["jobs"].items():
        if job_name != "validation-gate":
            cond = str(job.get("if") or "")
            assert cond.startswith("startsWith(github.ref, 'refs/tags/v')"), (
                f"Downstream job {job_name} must gate strictly on refs/tags/v*, got: {cond!r}"
            )
            assert "workflow_dispatch" not in cond, (
                f"Downstream job {job_name} must not bypass tag gate via workflow_dispatch: {cond!r}"
            )
        for step in job.get("steps") or []:
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                checkout_count += 1
                assert (step.get("with") or {}).get("ref") == "${{ github.sha }}", (
                    f"{job_name} checkout must pin immutable github.sha, got: {step.get('with')}"
                )
            run_block = step.get("run") or ""
            assert "${{ inputs." not in run_block, f"Unsafe inline inputs expression in {job_name}"
            assert "${{ steps." not in run_block, f"Unsafe inline steps expression in {job_name}"
    assert checkout_count == 9, f"Expected 9 github.sha actions/checkout steps in release.yml, found {checkout_count}"

    # F-04 / C-01: Dockerfile pins both FROM stages by multi-arch sha256 digest and fails closed on PIP_NO_INDEX
    dockerfile_lines = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines()
    from_lines = [ln.strip() for ln in dockerfile_lines if ln.strip().upper().startswith("FROM ")]
    assert len(from_lines) == 2
    for fl in from_lines:
        assert _DOCKER_SHA_RE.match(fl), f"Unpinned FROM in Dockerfile: {fl}"
    dockerfile_text = "\n".join(dockerfile_lines)
    assert "1|true|yes|on" in dockerfile_text
    assert "requires PIP_FIND_LINKS" in dockerfile_text


def test_f06_stdlib_only_args_import_and_prog_parameterization() -> None:
    """build_parser(prog=...) must import cleanly in an isolated stdlib-only interpreter with 3rd-party blocked."""
    probe = r"""
import sys

BLOCKED = ("jsonschema", "ruamel", "duckdb", "lxml", "textual", "mcp", "requests", "jinja2")

class _BlockThirdParty:
    def find_spec(self, fullname, path, target=None):
        root = fullname.split(".", 1)[0]
        if root in BLOCKED:
            raise ModuleNotFoundError(f"Blocked third-party import during packaging build: {fullname}")
        return None

sys.meta_path.insert(0, _BlockThirdParty())
sys.path.insert(0, sys.argv[1])

from vulnparse_pin.cli.args import build_parser

p_default, subs_default = build_parser()
assert p_default.prog == "vpp"
assert len(subs_default) == 17
assert "init" in subs_default
assert "config" in subs_default
assert "jira" in subs_default

p_alt, subs_alt = build_parser(prog="vulnparse-pin")
assert p_alt.prog == "vulnparse-pin"
assert "usage: vulnparse-pin" in p_alt.format_help()
assert len(subs_alt) == 17
assert "init" in subs_alt
assert "config" in subs_alt
assert "jira" in subs_alt
print("STDLIB_ONLY_BUILD_PARSER_OK")
"""
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(REPO_ROOT / "src")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Isolated stdlib import failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "STDLIB_ONLY_BUILD_PARSER_OK" in proc.stdout

    # Runtime validation still fails closed when valid_https_url is invoked
    with pytest.raises(argparse.ArgumentTypeError):
        valid_https_url("http://127.0.0.1/hook")


def test_f07_octal_mode_help_defaults_and_strict_parsing(tmp_path: Path) -> None:
    """Help text must show octal 0o600/0o700 (never 384/448), keep int defaults, and reject hex/signed modes."""
    parser, subs = build_parser()
    for name, sub in subs.items():
        help_txt = sub.format_help()
        assert "(default: 384)" not in help_txt, f"Decimal 384 leaked in {name} --help"
        assert "(default: 448)" not in help_txt, f"Decimal 448 leaked in {name} --help"
        assert "(default: 0o600)" in help_txt, f"Missing octal default 0o600 in {name} --help"
        assert "(default: 0o700)" in help_txt, f"Missing octal default 0o700 in {name} --help"
        assert isinstance(sub.get_default("file_mode"), int)
        assert sub.get_default("file_mode") == 0o600
        assert isinstance(sub.get_default("dir_mode"), int)
        assert sub.get_default("dir_mode") == 0o700

    sample = tmp_path / "scan.sarif"
    sample.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    parsed = get_args(["scan", str(sample), "--file-mode", "0o000", "--dir-mode", "0o750"])
    assert parsed.file_mode == 0
    assert parsed.dir_mode == 0o750

    for bad in ("0x180", "0X1ff", "-1", "+600", "0o1000", "0o60_0", "384"):
        with pytest.raises(argparse.ArgumentTypeError):
            parse_mode(bad)


def test_f08_c02_post_double_dash_literals_and_symlink_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Post-'--' tokens must stay literal, symlinked GHSA dirs fail closed, and symlinked scan inputs defer to PFH."""
    # Post-'--' --debug-path-policy must NOT disable required args or trigger debug mode
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exc_missing:
        get_args(["verify", "--", "--debug-path-policy"])
    assert exc_missing.value.code == 2

    lit_debug = tmp_path / "--debug-path-policy"
    lit_debug.write_text("{}", encoding="utf-8")
    args_verify = get_args(["verify", "--", "--debug-path-policy"])
    assert args_verify.command == "verify"
    assert args_verify.debug_path_policy is False
    assert args_verify.runmanifest == Path("--debug-path-policy")

    lit_rm = tmp_path / "--verify-runmanifest=literal.json"
    lit_rm.write_text("{}", encoding="utf-8")
    args_verify_rm = get_args(["verify", "--", "--verify-runmanifest=literal.json"])
    assert args_verify_rm.command == "verify"
    assert args_verify_rm.runmanifest == Path("--verify-runmanifest=literal.json")

    # Symlinked input file must NOT fail at parse time with exit 2 (defers to PFHandler -> exit 1 or allowed with flag)
    real_sarif = tmp_path / "real.sarif"
    real_sarif.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    link_sarif = tmp_path / "link.sarif"
    link_sarif.symlink_to(real_sarif)
    parsed_link = get_args(["scan", str(link_sarif), "--allow-symlinks-read"])
    assert parsed_link.files == [link_sarif]
    assert parsed_link.file == link_sarif
    assert parsed_link.forbid_symlinks_read is False

    # C-02: Symlinked GHSA directory must raise FilePathError (fail-closed), NEVER silently return False
    real_ghsa_dir = tmp_path / "ghsa_real"
    real_ghsa_dir.mkdir()
    link_ghsa_dir = tmp_path / "ghsa_link"
    link_ghsa_dir.symlink_to(real_ghsa_dir, target_is_directory=True)
    pfh = PermFileHandler(
        logger=None,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
    )
    stub_logger = SimpleNamespace(
        debug=lambda *a, **k: None,
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        error=lambda *a, **k: None,
    )
    ctx = SimpleNamespace(pfh=pfh, logger=stub_logger, paths=None)
    enricher = GHSAEnrichmentSource(ctx)
    with pytest.raises(FilePathError):
        enricher.load_offline(db_path=str(link_ghsa_dir))

    # C-02: Symlinked diff base input under default forbid_symlinks_read fails closed with exit 1
    rc_diff = cli_main(["diff", str(link_sarif), str(real_sarif), "--portable"])
    assert rc_diff == 1


def test_f09_gitignore_and_dockerignore_secret_and_packaging_hygiene(tmp_path: Path) -> None:
    """Tracked packaging files must NOT be ignored, while secrets/packages/bytecode inside packaging/ MUST be ignored."""
    repo_dir = tmp_path / "git_check"
    repo_dir.mkdir()
    git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, env=git_env, check=True)
    (repo_dir / ".gitignore").write_text((REPO_ROOT / ".gitignore").read_text(encoding="utf-8"), encoding="utf-8")

    must_ignore = [
        "packaging/private.key",
        "packaging/signing.pem",
        "packaging/SHA256SUMS.asc",
        "packaging/release.gpg",
        "packaging/cert.p12",
        "packaging/vulnparse-pin_2.1.0_amd64.deb",
        "packaging/vulnparse-pin-2.1.0.x86_64.rpm",
        "packaging/vpp.whl",
        "packaging/bottle.tar.gz",
        "packaging/__pycache__/gen.pyc",
        "packaging/.env",
        "packaging/.env.prod",
        "packaging/secret.env",
        "packaging/.vpp.db",
        "examples/validation-reports/.env",
        "samples/operational_v21/.vpp.db",
        "plugins/vpp-mcp/.env",
        "plugins/vpp-mcp/.env.prod",
        "plugins/vpp-mcp/.vpp.db",
        "plugins/vpp-mcp/secret.key",
        "benchmarks/ml/.env",
        "benchmarks/ml/bench_v2_results.json",
    ]
    for path_str in must_ignore:
        proc = subprocess.run(
            ["git", "check-ignore", "-q", path_str],
            cwd=repo_dir,
            env=git_env,
            check=False,
        )
        assert proc.returncode == 0, f"Sensitive/artifact path MUST be gitignored: {path_str}"

    must_track = [
        "packaging/generate_cli_assets.py",
        "packaging/python_standalone.json",
        "packaging/nfpm.yaml.tmpl",
        "plugins/vpp-mcp/plugin.json",
        "plugins/vpp-mcp/mcp_config.json",
        "plugins/vpp-mcp/.mcp.json",
        "benchmarks/ml/scorecard.json",
    ]
    for path_str in must_track:
        proc = subprocess.run(
            ["git", "check-ignore", "-q", path_str],
            cwd=repo_dir,
            env=git_env,
            check=False,
        )
        assert proc.returncode == 1, f"Tracked packaging source MUST NOT be gitignored: {path_str}"

    dockerignore_lines = {ln.strip() for ln in (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()}
    for required in ("*.gpg", "*.p12", "*.deb", "*.rpm", "*.whl", ".env*", ".lab_targets/", "FINDINGS_BOARD.md"):
        assert required in dockerignore_lines, f".dockerignore missing {required}"


def test_f10_darwin_ssv_root_symlinks_allowed_while_nested_and_linux_symlinks_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-10: macOS root SSV symlinks (/var, /tmp, /etc -> /private/*) pass strictly for root-owned Darwin targets; nested & non-Darwin symlinks fail closed."""
    import logging
    import stat

    import vulnparse_pin.io.pfhandler as pfh_mod
    import vulnparse_pin.storage.db as db_mod

    # Real sandbox mirror of /private/var/folders/{work, evil_link}
    work_dir = tmp_path / "private" / "var" / "folders" / "work"
    work_dir.mkdir(parents=True)
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    evil_link = tmp_path / "private" / "var" / "folders" / "evil_link"
    evil_link.symlink_to(outside_dir)
    real_tmp_mirror = tmp_path / "private" / "tmp"
    real_tmp_mirror.mkdir(parents=True)

    root_lnk_st = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
    user_lnk_st = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=501)
    root_dir_st = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
    user_dir_st = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=501)

    orig_lstat = os.lstat
    orig_readlink = os.readlink
    state: dict[str, object] = {
        "var_st": root_lnk_st,
        "var_target": "private/var",
        "private_var_st": root_dir_st,
        "tmp_st": root_lnk_st,
        "tmp_target": "private/tmp",
        "private_tmp_st": root_dir_st,
    }

    def _fake_lstat(path_obj: object, *args: object, **kwargs: object) -> object:
        p_str = Path(str(path_obj)).as_posix()
        if p_str == "/var":
            return state["var_st"]
        if p_str == "/private/var":
            return state["private_var_st"]
        if p_str == "/tmp":
            return state["tmp_st"]
        if p_str == "/private/tmp":
            return state["private_tmp_st"]
        if p_str.startswith("/private/var/"):
            rel = p_str[len("/private/var/") :]
            return orig_lstat(tmp_path / "private" / "var" / rel)
        return orig_lstat(str(path_obj))

    def _fake_readlink(path_obj: object, *args: object, **kwargs: object) -> str:
        p_str = Path(str(path_obj)).as_posix()
        if p_str == "/var":
            return str(state["var_target"])
        if p_str == "/tmp":
            return str(state["tmp_target"])
        if p_str.startswith("/private/var/"):
            rel = p_str[len("/private/var/") :]
            return orig_readlink(tmp_path / "private" / "var" / rel)
        return orig_readlink(str(path_obj))

    monkeypatch.setattr(os, "lstat", _fake_lstat)
    monkeypatch.setattr(os, "readlink", _fake_readlink)

    pfh = PermFileHandler(logging.getLogger("test.darwin.ssv"), root_dir=tmp_path)

    # 1. Non-Darwin (Linux) MUST NEVER allow /var or /tmp symlinks even when root-owned
    monkeypatch.setattr(pfh_mod.sys, "platform", "linux")
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) is None
    with pytest.raises(FilePathError, match="forbidden symlink"):
        pfh._inspect_raw_symlinks(Path("/var/folders/work/demo.db"), label="Demo DB", op="write", raise_on_error=True)
    with pytest.raises(ValueError, match="Refusing symlink"):
        db_mod._check_no_symlinks_or_loops(Path("/var/folders/work/demo.db"), label="Demo DB")

    # 2. Darwin: genuine root-owned /var -> private/var passes cleanly across PFH and db._check_no_symlinks_or_loops
    monkeypatch.setattr(pfh_mod.sys, "platform", "darwin")
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) == Path("/private/var")
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/tmp"), root_lnk_st) == Path("/private/tmp")
    pfh._inspect_raw_symlinks(Path("/var/folders/work/demo.db"), label="Demo DB", op="write", raise_on_error=True)
    db_mod._check_no_symlinks_or_loops(Path("/var/folders/work/demo.db"), label="Demo DB")

    # 2b. Darwin allow_workspace_root canonicalizes root-owned /tmp -> /private/tmp
    orig_resolve = Path.resolve

    def _fake_resolve(self_path: Path, strict: bool = False) -> Path:
        if self_path.as_posix() == "/private/tmp":
            return real_tmp_mirror
        return orig_resolve(self_path, strict=strict)

    monkeypatch.setattr(Path, "resolve", _fake_resolve)
    assert pfh.allow_workspace_root(Path("/tmp")) == real_tmp_mirror

    # 3. Nested user symlink INSIDE /var/folders/evil_link MUST STILL fail closed on Darwin
    with pytest.raises(FilePathError, match="forbidden symlink"):
        pfh._inspect_raw_symlinks(
            Path("/var/folders/evil_link/demo.db"), label="Demo DB", op="write", raise_on_error=True
        )
    with pytest.raises(ValueError, match="Refusing symlink"):
        db_mod._check_no_symlinks_or_loops(Path("/var/folders/evil_link/demo.db"), label="Demo DB")

    # 4. Depth-2 /var/tmp, non-root symlink uid, hijacked target, symlinked /private/var, or non-root /private/var ALL fail closed
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var/tmp"), root_lnk_st) is None
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), user_lnk_st) is None

    state["var_st"] = user_lnk_st
    with pytest.raises(FilePathError, match="forbidden symlink"):
        pfh._inspect_raw_symlinks(Path("/var/folders/work/demo.db"), label="Demo DB", op="write", raise_on_error=True)
    state["var_st"] = root_lnk_st

    state["var_target"] = "/Users/attacker/var"
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) is None
    with pytest.raises(ValueError, match="Refusing symlink"):
        db_mod._check_no_symlinks_or_loops(Path("/var/folders/work/demo.db"), label="Demo DB")
    state["var_target"] = "private/var"

    state["private_var_st"] = root_lnk_st
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) is None
    state["private_var_st"] = user_dir_st
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) is None


def _load_cli_asset_generator():
    """Load packaging/generate_cli_assets.py via importlib without mutating sys.path."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "generate_cli_assets_p4",
        REPO_ROOT / "packaging" / "generate_cli_assets.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    # Register in sys.modules before exec_module so @dataclass(frozen=True) resolves cleanly on Python 3.11+.
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(spec.name, None)
        raise
    return mod


def _run_bash_completion(bash_file: Path, cwd: Path, words: list[str], cword: int) -> list[str]:
    """Source bash_file and execute _vpp_completions for the supplied COMP_WORDS/COMP_CWORD."""
    quoted_words = " ".join("'" + w.replace("'", "'\\''") + "'" for w in words)
    script = (
        f"set -euo pipefail\n"
        f"source '{str(bash_file).replace(chr(39), chr(39) + chr(92) + chr(39) + chr(39))}'\n"
        f"COMP_WORDS=({quoted_words})\n"
        f"COMP_CWORD={cword}\n"
        f"_vpp_completions\n"
        f"printf '%s\\n' \"${{COMPREPLY[@]}}\"\n"
    )
    proc = subprocess.run(
        ["bash", "-c", script],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"bash completion failed ({proc.returncode}): {proc.stderr}"
    return [line for line in proc.stdout.splitlines() if line]


def _extract_fish_function(fish_script: str, func_name: str) -> str:
    """Return the exact text of a named fish function block."""
    match = re.search(
        rf"^function {re.escape(func_name)}\n(.*?)^end$",
        fish_script,
        re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"Missing fish function {func_name}"
    return match.group(1)


def test_p4_toplevel_config_completion_bash_fish_zsh(tmp_path: Path) -> None:
    """Verify top-level --config PATH completion and value skipping in vpp.bash, vpp.fish, and _vpp."""
    gen = _load_cli_asset_generator()
    out_dir = tmp_path / "assets"
    assets = gen.generate_cli_assets(out_dir)

    bash_file = assets["vpp.bash"]
    bash_syntax = subprocess.run(["bash", "-n", str(bash_file)], capture_output=True, text=True, check=False)
    assert bash_syntax.returncode == 0, f"bash -n failed: {bash_syntax.stderr}"

    work_dir = tmp_path / "work"
    work_dir.mkdir()
    (work_dir / "alpha.toml").write_text("", encoding="utf-8")
    (work_dir / "beta.toml").write_text("", encoding="utf-8")
    (work_dir / "cfgdir").mkdir()

    # Real CLI live bash completion checks
    assert set(_run_bash_completion(bash_file, work_dir, ["vpp", "--config", ""], 2)) == {
        "alpha.toml",
        "beta.toml",
        "cfgdir",
    }
    assert _run_bash_completion(bash_file, work_dir, ["vpp", "--config", "alpha"], 2) == ["alpha.toml"]
    assert _run_bash_completion(bash_file, work_dir, ["vpp", "--config", "alpha.toml", "sc"], 3) == ["scan"]
    assert _run_bash_completion(bash_file, work_dir, ["vpp", "--config", "scan", "sc"], 3) == ["scan"]

    scan_flags = _run_bash_completion(bash_file, work_dir, ["vpp", "--config", "alpha.toml", "scan", "--"], 4)
    assert "--file" in scan_flags and "--output" in scan_flags
    assert "demo" not in scan_flags

    scan_flags_named_scan = _run_bash_completion(bash_file, work_dir, ["vpp", "--config", "scan", "scan", "--"], 4)
    assert "--file" in scan_flags_named_scan and "--output" in scan_flags_named_scan

    scan_flags_after_dashdash_val = _run_bash_completion(
        bash_file, work_dir, ["vpp", "--config", "--", "scan", "--"], 4
    )
    assert "--file" in scan_flags_after_dashdash_val and "--output" in scan_flags_after_dashdash_val

    assert set(_run_bash_completion(bash_file, work_dir, ["vpp", "--", "--config", ""], 3)) == {
        "alpha.toml",
        "beta.toml",
        "cfgdir",
    }

    top_flags = _run_bash_completion(bash_file, work_dir, ["vpp", "--config", "alpha.toml", "--"], 3)
    assert "--config" in top_flags and "--no-config" in top_flags
    assert "--file" not in top_flags

    assets_nested = _run_bash_completion(bash_file, work_dir, ["vpp", "--config", "alpha.toml", "assets", ""], 4)
    assert {"compile", "audit", "bootstrap"}.issubset(set(assets_nested))

    # P4P2-C4: Consumed top-level --config value literally named '--config' must complete subcommands, not files.
    after_consumed_config = _run_bash_completion(bash_file, work_dir, ["vpp", "--config", "--config", ""], 3)
    assert {"scan", "demo", "intel", "init", "config"}.issubset(set(after_consumed_config))
    assert "alpha.toml" not in after_consumed_config
    assert set(_run_bash_completion(bash_file, work_dir, ["vpp", "--config", "--config", "--config", ""], 4)) == {
        "alpha.toml",
        "beta.toml",
        "cfgdir",
    }

    # P4P2-C4: Subcommand-level value-taking flags must be skipped when detecting nested subcommands and consumed $prev.
    intel_after_cfg_status = _run_bash_completion(bash_file, work_dir, ["vpp", "intel", "--config", "status", ""], 4)
    assert set(intel_after_cfg_status) == {"status", "sync"}
    intel_after_cfg_cfg = _run_bash_completion(bash_file, work_dir, ["vpp", "intel", "--config", "--config", ""], 4)
    assert set(intel_after_cfg_cfg) == {"status", "sync"}
    assert set(_run_bash_completion(bash_file, work_dir, ["vpp", "intel", "--config", ""], 3)) == {
        "alpha.toml",
        "beta.toml",
        "cfgdir",
    }
    assert set(_run_bash_completion(bash_file, work_dir, ["vpp", "intel", "--nvd", "sync", ""], 4)) == {
        "status",
        "sync",
    }
    intel_after_nested = _run_bash_completion(bash_file, work_dir, ["vpp", "intel", "--config", "status", "status", "--"], 5)
    assert "--config" in intel_after_nested and "--json" in intel_after_nested

    # Fish completion assertions for both vpp and vulnparse-pin
    fish_text = assets["vpp.fish"].read_text(encoding="utf-8")
    for prog_name in ("vpp", "vulnparse-pin"):
        assert f"complete -c {prog_name} -n '__vpp_needs_top_option' -l 'config' -r -F -d " in fish_text
        assert f"complete -c {prog_name} -f -n '__vpp_needs_command' -a 'scan' -d " in fish_text
        assert f"complete -c {prog_name} -n '__vpp_needs_command' -l 'no-config' -d " in fish_text

    needs_cmd_body = _extract_fish_function(fish_text, "__vpp_needs_command")
    assert "if __vpp_pending_top_value\n        return 1\n    end" in needs_cmd_body
    pending_body = _extract_fish_function(fish_text, "__vpp_pending_top_value")
    assert "contains -- $tok '--config'" in pending_body
    assert "test $skip_next -eq 1" in pending_body

    for func_name in ("__vpp_active_command", "__vpp_after_double_dash", "__vpp_needs_nested"):
        body = _extract_fish_function(fish_text, func_name)
        assert "set -l skip_next 0" in body
        cfg_pos = body.find("contains -- $tok '--config'")
        dd_pos = body.find("test \"$tok\" = '--'")
        assert cfg_pos != -1 and dd_pos != -1 and cfg_pos < dd_pos, (
            f"{func_name} must skip '--config' value before checking '--'"
        )
    active_body = _extract_fish_function(fish_text, "__vpp_active_command")
    assert active_body.find("contains -- $tok '--config'") < active_body.find("contains -- $tok 'scan'")
    nested_body = _extract_fish_function(fish_text, "__vpp_needs_nested")
    assert nested_body.find("contains -- $tok '--config'") < nested_body.find('test "$tok" = "$parent"')
    assert "case 'intel'" in nested_body
    assert "set sub_val_flags " in nested_body
    assert nested_body.find("contains -- $tok $sub_val_flags") < nested_body.find("contains -- $tok $argv")
    assert "test $skip_next -eq 0" in nested_body

    # Zsh completion assertions
    zsh_text = assets["_vpp"].read_text(encoding="utf-8")
    assert re.search(r"'--config\[[^\]]*\]:PATH:_files'", zsh_text) is not None
    assert "'1:command:->command'" in zsh_text
    assert "'*::arg:->args'" in zsh_text


def test_p4_toplevel_value_global_options_custom_and_empty_parsers(tmp_path: Path) -> None:
    """Verify choice/dir/non-path value-taking global options and zero-value-option parsers."""
    gen = _load_cli_asset_generator()

    work_dir = tmp_path / "work"
    work_dir.mkdir()
    (work_dir / "alpha.toml").write_text("", encoding="utf-8")
    (work_dir / "cfgdir").mkdir()

    # Custom parser with choice, dir, and non-path value-taking global options
    custom = argparse.ArgumentParser(prog="vpp")
    custom.add_argument("--env", choices=("dev", "prod"), help="Target env")
    custom.add_argument("--config-dir", metavar="DIR", help="Config directory")
    custom.add_argument("--tenant", metavar="ID", help="Tenant identifier")
    custom_sub = custom.add_subparsers(dest="cmd")
    custom_scan = custom_sub.add_parser("scan")
    custom_scan.add_argument("--target", help="Scan target")

    custom_bash = tmp_path / "custom.bash"
    custom_bash.write_text(gen.render_bash_completion(custom), encoding="utf-8")
    assert subprocess.run(["bash", "-n", str(custom_bash)], capture_output=True, text=True, check=False).returncode == 0
    assert set(_run_bash_completion(custom_bash, work_dir, ["vpp", "--env", ""], 2)) == {"dev", "prod"}
    assert _run_bash_completion(custom_bash, work_dir, ["vpp", "--env=p"], 1) == ["--env=prod"]
    assert _run_bash_completion(custom_bash, work_dir, ["vpp", "--config-dir", ""], 2) == ["cfgdir"]
    assert _run_bash_completion(custom_bash, work_dir, ["vpp", "--tenant", ""], 2) == []
    assert _run_bash_completion(custom_bash, work_dir, ["vpp", "--tenant", "scan", "sc"], 3) == ["scan"]

    custom_fish = gen.render_fish_completion(custom)
    assert "complete -c vpp -n '__vpp_needs_top_option' -l 'env' -r -f -a 'dev prod' -d 'Target env'" in custom_fish
    assert (
        "complete -c vpp -n '__vpp_needs_top_option' -l 'config-dir' -r -f "
        "-a '(__fish_complete_directories)' -d 'Config directory'"
    ) in custom_fish
    assert "complete -c vpp -n '__vpp_needs_top_option' -l 'tenant' -r -f -d 'Tenant identifier'" in custom_fish
    assert "contains -- $tok '--env' '--config-dir' '--tenant'" in _extract_fish_function(
        custom_fish, "__vpp_active_command"
    )
    assert "if __vpp_pending_top_value\n        return 1\n    end" in _extract_fish_function(
        custom_fish, "__vpp_needs_command"
    )
    assert _run_bash_completion(custom_bash, work_dir, ["vpp", "--env", "--env", ""], 3) == ["scan"]
    assert _run_bash_completion(custom_bash, work_dir, ["vpp", "--env", "--env=p"], 2) == []
    assert _run_bash_completion(custom_bash, work_dir, ["vpp", "--env", "--env", "--env=p"], 3) == ["--env=prod"]

    # Zero value-taking global options
    zero = argparse.ArgumentParser(prog="vpp")
    zero.add_argument("--verbose", action="store_true", help="Verbose output")
    zero_sub = zero.add_subparsers(dest="cmd")
    zero_sub.add_parser("scan")

    zero_bash_text = gen.render_bash_completion(zero)
    assert 'case "$prev" in' not in zero_bash_text
    zero_bash = tmp_path / "zero.bash"
    zero_bash.write_text(zero_bash_text, encoding="utf-8")
    assert subprocess.run(["bash", "-n", str(zero_bash)], capture_output=True, text=True, check=False).returncode == 0
    assert _run_bash_completion(zero_bash, work_dir, ["vpp", "--verbose", "sc"], 2) == ["scan"]

    zero_fish = gen.render_fish_completion(zero)
    assert "skip_next" not in _extract_fish_function(zero_fish, "__vpp_active_command")
    assert "contains -- '--' $cmd" in _extract_fish_function(zero_fish, "__vpp_after_double_dash")
    assert "skip_next" not in _extract_fish_function(zero_fish, "__vpp_needs_nested")
    assert "complete -c vpp -n '__vpp_needs_command' -l 'verbose' -d 'Verbose output'" in zero_fish

