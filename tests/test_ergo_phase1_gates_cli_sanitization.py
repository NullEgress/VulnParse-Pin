# SPDX-License-Identifier: Apache-2.0

"""Adversarial Phase 1 gate tests for CLI precedence, terminal/YAML sanitization, and deferral OCC."""

from __future__ import annotations

import io
import json
import logging
import os
from pathlib import Path
import time
from types import SimpleNamespace
from typing import Any

import pytest

from vulnparse_pin import __version__
from vulnparse_pin.app.bootstrap import build_pfh
from vulnparse_pin.cli.args import build_parser, get_args
from vulnparse_pin.cli.commands import (
    _print_v2_summary,
    run_assets_command,
    run_defer_command,
    run_export_command,
    run_ml_command,
    run_simulate_command,
    run_verify_command,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    DecisionsRegistry,
    _prepare_decision_entry,
    assert_decision_target_not_protected,
    upsert_decision,
    upsert_decision_in_directory,
    write_decision_fragment,
)
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.deferral_tx import (
    ABSENT_OCC_SENTINEL,
    DeferralOccConflictError,
    DeferralTxRequest,
    execute_transactional_deferral,
)
from vulnparse_pin.io.pfhandler import FilePathError
from vulnparse_pin.main import main, print_summary_banner
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import ensure_run, insert_ledger_events
from vulnparse_pin.triage import pack_triage_evidence
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text
from vulnparse_pin.utils.runmanifest import build_runmanifest_from_db, write_runmanifest


def _make_pfh(root: Path, *, allow_symlinks_read: bool = False):
    paths = SimpleNamespace(
        base_dir=root,
        config_dir=root / "cfg",
        cache_dir=root / "cache",
        log_dir=root / "logs",
        output_dir=root / "outputs",
    )
    logger = logging.getLogger("test_ergo_phase1_cli_sanitization")
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    logger.propagate = False
    return build_pfh(
        paths,
        logger,
        SimpleNamespace(
            forbid_symlinks_read=not allow_symlinks_read,
            forbid_symlinks_write=True,
            enforce_root_read=False,
            enforce_root_write=True,
            file_mode=0o600,
            dir_mode=0o700,
        ),
    )


def _assert_no_terminal_escapes_or_bidi(text: str) -> None:
    assert "\x1b" not in text
    for ch in text:
        code = ord(ch)
        if ch not in ("\n", "\t"):
            assert code >= 0x20, f"Found C0 control U+{code:04X} in {text!r}"
        assert not (0x7F <= code <= 0x9F), f"Found DEL/C1 control U+{code:04X} in {text!r}"
        assert code not in {
            0x061C,
            0x200B,
            0x200C,
            0x200D,
            0x200E,
            0x200F,
            0x202A,
            0x202B,
            0x202C,
            0x202D,
            0x202E,
            0x2066,
            0x2067,
            0x2068,
            0x2069,
            0xFEFF,
        }, f"Found BiDi/format code point U+{code:04X} in {text!r}"


def test_portable_env_precedence_and_surfaces_protected_config_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VULNPARSE_PIN_PORTABLE", raising=False)

    # 1. Omitted -P leaves args.portable as None and resolves False when env is unset
    args_unset = get_args(["intel", "status"])
    assert args_unset.portable is None
    assert "portable" not in args_unset._explicit_cli_dests
    paths_unset = AppPaths.resolve(portable=args_unset.portable)
    assert paths_unset.portable is False

    # --enforce-root-read warns when neither -P nor VULNPARSE_PIN_PORTABLE is active
    _ = get_args(["intel", "status", "--enforce-root-read"])
    assert "--enforce-root-read without --portable" in capsys.readouterr().err

    # 2. VULNPARSE_PIN_PORTABLE=1 activates portable AppPaths when -P is omitted
    monkeypatch.setenv("VULNPARSE_PIN_PORTABLE", "1")
    args_env = get_args(["intel", "status", "--enforce-root-read"])
    assert args_env.portable is None
    assert "portable" not in args_env._explicit_cli_dests
    assert "--enforce-root-read without --portable" not in capsys.readouterr().err

    paths_env = AppPaths.resolve(portable=args_env.portable)
    assert paths_env.portable is True
    assert paths_env.base_dir == tmp_path.resolve()
    expected_cfg_dir = (tmp_path / "data" / "versions" / __version__ / "config").resolve()
    assert paths_env.config_dir == expected_cfg_dir

    # Protected config directory files remain fail-closed against decision overwrites
    with pytest.raises(ValueError, match="protected"):
        assert_decision_target_not_protected(
            expected_cfg_dir / "config.yaml",
            config_dirs=(paths_env.config_dir,),
        )
    with pytest.raises(ValueError, match="protected"):
        assert_decision_target_not_protected(
            expected_cfg_dir / "assets.yaml",
            config_dirs=(paths_env.config_dir,),
        )

    # 3. Explicit -P sets args.portable is True and records 'portable' in _explicit_cli_dests
    monkeypatch.delenv("VULNPARSE_PIN_PORTABLE", raising=False)
    args_p = get_args(["intel", "status", "-P", "--feed=kev"])
    assert args_p.portable is True
    assert "portable" in args_p._explicit_cli_dests
    assert "feed" in args_p._explicit_cli_dests
    assert "offline" not in args_p._explicit_cli_dests

    # Option values mentioning flags (including --flag=-P) must NOT pollute _explicit_cli_dests
    args_val = get_args(
        [
            "defer",
            "--asset",
            "web-01",
            "--id",
            "CVE-2024-1111",
            "--status",
            "deferred",
            "--rationale=-P --require-hmac",
            "--owner",
            "secops",
        ]
    )
    assert "portable" not in args_val._explicit_cli_dests
    assert "require_hmac" not in args_val._explicit_cli_dests
    assert {"asset_pattern", "cve_or_rule_id", "status", "rationale", "owner"} <= args_val._explicit_cli_dests

    # 4. --help displays (default: False) for --portable and never (default: None)
    _, subparsers_map = build_parser()
    for sub_name in ("scan", "intel", "verify", "defer", "triage"):
        help_norm = " ".join(subparsers_map[sub_name].format_help().split())
        assert (
            "Use ./data folder next to executable/script for application data "
            "(config/cache/logs/output). (default: False)"
        ) in help_norm
        assert (
            "Use ./data folder next to executable/script for application data "
            "(config/cache/logs/output). (default: None)"
        ) not in help_norm


def test_verify_runmanifest_rejects_hmac_flags_and_type_confusion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    scan_in = tmp_path / "sample.sarif"
    scan_in.write_text("{}", encoding="utf-8")
    db_path = tmp_path / "rm.vpp.db"
    with VppDatabase(db_path) as db:
        ensure_run(db, "run_rm_1", profile="default", input_files=[str(scan_in)])
        ledger = LedgerService()
        ledger.append_event(
            component="Scoring",
            event_type="decision",
            subject_ref="s:1",
            reason_code="RC1",
            reason_text="ok",
        )
        snap = ledger.snapshot()
        insert_ledger_events(
            db,
            "run_rm_1",
            [
                {
                    "seq": e.seq,
                    "ts": e.ts,
                    "component": e.component,
                    "event_type": e.event_type,
                    "subject_ref": e.subject_ref,
                    "why": {
                        "reason_code": e.why.reason_code,
                        "reason_text": e.why.reason_text,
                        "factor_refs": e.why.factor_refs,
                        "confidence": e.why.confidence,
                        "weight_context": e.why.weight_context,
                    },
                    "evidence_digest": e.evidence_digest,
                    "prev_hash": e.prev_hash,
                    "entry_hash": e.entry_hash,
                }
                for e in snap.entries
            ],
        )
        rm_payload = build_runmanifest_from_db(db, "run_rm_1")

    rm_file = tmp_path / "runmanifest.json"
    write_runmanifest(None, rm_payload, rm_file)

    # SimpleNamespace backward compatibility
    assert run_verify_command(SimpleNamespace(runmanifest=str(rm_file))) == 0
    _ = capsys.readouterr()

    # RunManifest target MUST reject --require-hmac and --triage-hmac-env with exit code 2
    with pytest.raises(VppError) as exc_req:
        run_verify_command(get_args(["verify", "--portable", str(rm_file), "--require-hmac"]))
    assert exc_req.value.exit_code == 2
    assert "RunManifest" in exc_req.value.message

    assert main(["verify", "--portable", str(rm_file), "--require-hmac"]) == 2
    assert main(["verify", "--portable", str(rm_file), "--triage-hmac-env", "SOME_HMAC_VAR"]) == 2
    _ = capsys.readouterr()

    # Build a real TriageEvidenceManifest@1.0 bundle + .tar.gz archive
    plan_payload = {
        "schema_version": "TriagePlan@1.0",
        "triage_id": "trg_v1_0123456789abcdef",
        "run_id": "run_rm_1",
        "created_at_utc": "2026-03-01T00:00:00Z",
        "status": "PLANNED",
        "playbook_ids": ["linux_os_baseline"],
        "target_asset_ids": ["aid_v2_edge01"],
        "target_finding_ids": ["fid_v2_0001"],
        "targets": [
            {
                "asset_id": "aid_v2_edge01",
                "safe_asset_slug": "edge-01",
                "hostname": "edge-01.example.internal",
                "ip_address": "10.10.1.5",
                "cves": ["CVE-2024-3400"],
                "finding_ids": ["fid_v2_0001"],
                "playbook_id": "linux_os_baseline",
                "playbook_ids": ["linux_os_baseline"],
                "os_family": "linux",
            }
        ],
    }
    arts_src = tmp_path / "raw_arts"
    (arts_src / "edge-01").mkdir(parents=True)
    (arts_src / "edge-01" / "process_list.txt").write_text("PID CMD\n1 /sbin/init\n", encoding="utf-8")

    bundle_dir = tmp_path / "triage_bundle"
    archive_tgz = tmp_path / "triage_bundle.tar.gz"
    pack_triage_evidence(
        plan=plan_payload,
        artifacts_source=arts_src,
        output_dir=bundle_dir,
        archive_path=archive_tgz,
        hmac_key=b"phase1-hmac-signing-secret",
    )

    # Unset --triage-hmac-env on triage target must exit 2 (VppError), not 1
    monkeypatch.delenv("UNSET_TRIAGE_MAC_ENV", raising=False)
    assert (
        main(
            [
                "verify",
                "--portable",
                str(bundle_dir),
                "--triage-hmac-env",
                "UNSET_TRIAGE_MAC_ENV",
                "--require-hmac",
            ]
        )
        == 2
    )
    # Direct SimpleNamespace call with invalid env var name exits 2 without echoing secret
    with pytest.raises(VppError) as exc_bad_env:
        run_verify_command(
            SimpleNamespace(
                runmanifest=str(bundle_dir),
                portable=True,
                triage_hmac_env="raw-secret-key-leak!",
                require_hmac=True,
            )
        )
    assert exc_bad_env.value.exit_code == 2
    assert "raw-secret-key-leak!" not in exc_bad_env.value.message

    # Symlinked .tar.gz archive: rejected by default, verified cleanly under --allow-symlinks-read
    sym_tgz = tmp_path / "linked_bundle.tar.gz"
    sym_tgz.symlink_to(archive_tgz)
    monkeypatch.setenv("TEST_TRIAGE_MAC_OK", "phase1-hmac-signing-secret")
    assert (
        main(
            [
                "verify",
                "--portable",
                str(sym_tgz),
                "--triage-hmac-env",
                "TEST_TRIAGE_MAC_OK",
                "--require-hmac",
            ]
        )
        == 1
    )
    assert (
        main(
            [
                "verify",
                "--portable",
                "--allow-symlinks-read",
                str(sym_tgz),
                "--triage-hmac-env",
                "TEST_TRIAGE_MAC_OK",
                "--require-hmac",
            ]
        )
        == 0
    )


def test_terminal_and_decision_persistence_strips_ansi_osc_c1_bidi_across_all_surfaces(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)

    hostile_inline = (
        "\x1b[31;1mALERT\x1b[0m"
        "\x1b]8;;https://evil.invalid\x07LINK\x1b]8;;\x07"
        "\x1b]52;c;YWJj\x1b\\"
        "\x1bP+q544e\x1b\\"
        "\x1b_Gi=31;AAAA\x9c"
        "\x1b^pm_payload\x07"
        "\x1bXsos_payload\x9c"
        "\x1bc\x1b(0"
        "\x9b31mC1CSI\x9b0m"
        "\x9d0;evil_title\x9c"
        "\x90c1dcs\x9c\x98c1sos\x07\x9ec1pm\x1b\\"
        "\u202e\u202a\u2066\u2069\u200b\u200f\ufeff"
        "\x00\x07\x08\x7f\x85"
        "clean\r\ntext\tok"
        "\x9funterminated_apc"
    )

    single = sanitize_terminal_text(hostile_inline, multiline=False)
    assert single == "ALERTLINKC1CSIclean text ok"
    _assert_no_terminal_escapes_or_bidi(single)

    multi = sanitize_terminal_text(hostile_inline, multiline=True)
    assert multi == "ALERTLINKC1CSIclean\ntext\tok"
    _assert_no_terminal_escapes_or_bidi(multi)

    assert sanitize_terminal_text("abcdef", max_chars=4) == "abcd"
    with pytest.raises(ValueError):
        sanitize_terminal_text("abc", max_chars=0)

    # Linear-time O(N) guarantee on pathological repeated unclosed OSC/C1 sequences
    t0 = time.perf_counter()
    pathological = ("\x1b]" * 15_000) + "\x1b[31mOK" + ("\x9d" * 15_000)
    assert sanitize_terminal_text(pathological) == "OK"
    assert (time.perf_counter() - t0) < 0.5

    # 1. VppError and main() stderr sanitization
    err = VppError(f"boom {hostile_inline}", exit_code=2)
    _assert_no_terminal_escapes_or_bidi(err.message)
    assert "ALERTLINKC1CSI" in err.message

    rc_unknown = main(["scan", "--help"]) if False else None
    _ = rc_unknown
    monkeypatch.setattr(
        "vulnparse_pin.main.get_args",
        lambda _argv=None: SimpleNamespace(command=f"badcmd{hostile_inline}"),
    )
    assert main([]) == 2
    err_unknown = capsys.readouterr().err
    _assert_no_terminal_escapes_or_bidi(err_unknown)

    # print_summary_banner sanitization
    dummy_ctx = SimpleNamespace(logger=SimpleNamespace(info=lambda *_a, **_k: None))
    dummy_scan = SimpleNamespace(
        assets=[],
        derived={
            "Scoring@3.0": SimpleNamespace(
                data={
                    "highest_risk_asset": f"web-01{hostile_inline}",
                    "highest_risk_asset_score": 9.5,
                }
            )
        },
    )
    print_summary_banner(
        dummy_ctx,
        dummy_scan,
        output_file=Path(f"/tmp/dir_{hostile_inline}/out.json"),
        sources={"nvd": f"ok{hostile_inline}"},
    )
    banner_out = capsys.readouterr().out
    _assert_no_terminal_escapes_or_bidi(banner_out)

    # 2. Central decision persistence (_prepare_decision_entry, upsert_decision, directory, fragment, CLI defer)
    prepared = _prepare_decision_entry(
        {
            "id": "dec-\x1b[31mclean-1\u202e",
            "asset_pattern": "prod-\x9b31mweb-*\u200b",
            "asset_id": "aid_v2_\x1b]0;pwn\x07abc",
            "cve_or_rule_id": "CVE-2024-9999\x1b[0m",
            "status": "deferred",
            "owner": "secops\r\nteam\u202e",
            "rationale": "Line 1\r\nLine 2\x1b]8;;https://evil\x07\u202e\tTabbed",
        }
    )
    assert prepared["id"] == "dec-clean-1"
    assert prepared["asset_pattern"] == "prod-web-*"
    assert prepared["asset_id"] == "aid_v2_abc"
    assert prepared["cve_or_rule_id"] == "CVE-2024-9999"
    assert prepared["owner"] == "secops team"
    assert prepared["rationale"] == "Line 1\nLine 2\tTabbed"

    # Empty post-sanitization fields MUST fail closed (especially asset_pattern so it never becomes wildcard!)
    for bad_field in ("id", "asset_pattern", "asset_id", "cve_or_rule_id", "owner", "rationale"):
        payload = {
            "id": "dec-valid-1",
            "asset_pattern": "prod-web-01",
            "asset_id": "aid_v2_1234",
            "cve_or_rule_id": "CVE-2024-1234",
            "status": "deferred",
            "owner": "secops",
            "rationale": "Valid justification.",
        }
        payload[bad_field] = "\x1b[31m\u202e\x9d0;pwn\x07"
        with pytest.raises(ValueError):
            _prepare_decision_entry(payload, generate_id_if_omitted=False)

    pfh = _make_pfh(tmp_path)
    dec_yaml = tmp_path / "decisions.yaml"
    upsert_decision(
        dec_yaml,
        {
            "id": "dec-\x1b[31mone\u202e",
            "asset_pattern": "host-\x9b32m01\u202e",
            "cve_or_rule_id": "CVE-2024-4242\x1b[0m",
            "status": "mitigated",
            "owner": "alice\x1b]0;title\x07",
            "rationale": "WAF rule\r\nenforced\u202e.",
        },
        pfh=pfh,
    )
    dec_dir = tmp_path / "decisions.d"
    upsert_decision_in_directory(
        dec_dir,
        {
            "asset_pattern": "host-\x1b[33m02\u202e",
            "cve_or_rule_id": "CVE-2024-4343\x9b0m",
            "status": "accepted",
            "owner": "bob\u2066",
            "rationale": "Isolated\x1b[2J segment.",
        },
        pfh=pfh,
    )
    frag_file = tmp_path / "single_frag.yaml"
    write_decision_fragment(
        frag_file,
        {
            "asset_pattern": "host-\x1b[35m03\u202e",
            "cve_or_rule_id": "CVE-2024-4444",
            "status": "deferred",
            "owner": "carol\x07",
            "rationale": "Patch scheduled\u202e.",
        },
        pfh=pfh,
    )
    for persisted in (dec_yaml, *dec_dir.glob("*.yaml"), frag_file):
        raw_disk = persisted.read_text(encoding="utf-8")
        _assert_no_terminal_escapes_or_bidi(raw_disk)
    assert len(DecisionsRegistry.from_file(dec_yaml, pfh=pfh).entries) == 1
    assert len(DecisionsRegistry.from_file(dec_dir, pfh=pfh).entries) == 1

    # 3. Sibling CLI subcommand stdout/stderr sanitization (_print_v2_summary, assets, simulate, ml)
    db_p = tmp_path / "surf.vpp.db"
    hostile_rid = "run_\x1b[31m1\u202e\x9b2J"
    with VppDatabase(db_p) as db:
        ensure_run(db, hostile_rid, profile="bod-26-04\x1b[31m")
        _print_v2_summary(
            db,
            hostile_rid,
            profile="bod-26-04\x1b[31m\u202e",
            db_path=Path(f"ws_{hostile_inline}.db"),
            outputs={"json\x1b[31m": Path(f"out_{hostile_inline}.json")},
        )
    _assert_no_terminal_escapes_or_bidi(capsys.readouterr().out)

    assert (
        run_assets_command(
            SimpleNamespace(
                action="audit",
                db=str(db_p),
                run_id=None,
                portable=True,
                json_output=False,
                output=None,
                output_md=None,
                merge=None,
                assets=None,
                fail_on="none",
            )
        )
        == 0
    )
    _assert_no_terminal_escapes_or_bidi(capsys.readouterr().out)

    assert (
        run_simulate_command(
            SimpleNamespace(
                db=str(db_p),
                run_id=None,
                portable=True,
                json_output=False,
                output_html=None,
                output_md=None,
                output_json=None,
                action_id=[],
                top=1,
                action_type=[],
                target=None,
                goal=None,
                target_risk_pct=None,
            )
        )
        == 0
    )
    _assert_no_terminal_escapes_or_bidi(capsys.readouterr().out)

    assert (
        run_ml_command(
            SimpleNamespace(
                action="status",
                db=str(db_p),
                run_id=None,
                portable=True,
                json_output=False,
                corpus=None,
                output=None,
                model_dir=None,
                model="aci",
                provider="core",
                task="pre_kev_breakout",
            )
        )
        == 0
    )
    _assert_no_terminal_escapes_or_bidi(capsys.readouterr().out)


def test_export_default_filename_blocks_run_id_path_traversal_and_rejects_nul_whitespace_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "nested" / "workspace"
    ws.mkdir(parents=True)
    monkeypatch.chdir(ws)

    db_path = ws / "trav.vpp.db"
    traversal_run_id = "../../pwned_outside"
    with VppDatabase(db_path) as db:
        ensure_run(db, traversal_run_id, profile="default")
        db.execute(
            """
            INSERT INTO assets (run_id, asset_id, canonical_key, hostname, ip_address)
            VALUES (?, ?, ?, ?, ?)
            """,
            [traversal_run_id, "a-1", "host:api-01", "api-01.example.test", "10.0.0.10"],
        )
        db.execute(
            """
            INSERT INTO findings (
                run_id, finding_id, asset_id, scoring_track, primary_cve, title, scanner_severity
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                traversal_run_id,
                "f-1",
                "a-1",
                "A",
                "CVE-2024-0001",
                "OpenSSL RCE",
                "Critical",
            ],
        )
        db.execute(
            """
            INSERT INTO triage_decisions (
                run_id, finding_id, asset_id, profile, priority_tier, oal_compat, ssvc_action, sla_bucket, sla_days, decision_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                traversal_run_id,
                "f-1",
                "a-1",
                "default",
                "P1",
                "P1",
                "Act",
                "immediate",
                3,
                "active",
            ],
        )
        db.execute(
            """
            INSERT INTO remediation_actions (
                run_id, action_id, rank, action_type, target_key, title, summary,
                finding_count, asset_count, kev_count, p1_count, p2_count,
                pre_kev_count, operational_risk_reduced, cumulative_risk_share, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                traversal_run_id,
                "act-1",
                1,
                "upgrade_package",
                "pkg:openssl",
                "Upgrade openssl",
                "Patch CVE-2024-0001",
                1,
                1,
                1,
                1,
                0,
                0,
                10.0,
                1.0,
                json.dumps({"finding_ids": ["f-1"], "asset_ids": ["a-1"], "cves": ["CVE-2024-0001"]}),
            ],
        )
        db.execute(
            """
            INSERT INTO remediation_action_findings (run_id, action_id, finding_id, is_primary_action)
            VALUES (?, ?, ?, ?)
            """,
            [traversal_run_id, "act-1", "f-1", True],
        )

    for fmt, expected_local_name in (
        ("csv", "vpp_pwned_outside.csv"),
        ("json", "vpp_pwned_outside.json"),
        ("agent-pr-bundle", "vpp_handoff_pwned_outside"),
    ):
        rc = run_export_command(
            SimpleNamespace(
                db=str(db_path),
                format=fmt,
                output=None,
                portable=True,
                csv_profile="full",
                overlay_mode="namespace",
                pretty_print=False,
                no_csv_sanitize=False,
                confirm_unsafe_csv=False,
                no_record_handoff=True,
            )
        )
        assert rc == 0
        assert (ws / expected_local_name).exists()
        # Verify nothing escaped into parent or grandparent directories
        assert not (tmp_path / expected_local_name).exists()
        assert not (tmp_path / "nested" / expected_local_name).exists()
        assert not list(tmp_path.glob("*pwned*"))
    _ = capsys.readouterr()

    # "-" on export --output is valid and non-empty
    parsed_dash = get_args(["export", "--format", "json", "--output", "-"])
    assert parsed_dash.output == "-"

    # Direct-call validation on run_export_command rejects whitespace/NUL db/output/run_id
    with pytest.raises(VppError) as exc_db:
        run_export_command(SimpleNamespace(db="   ", format="json", portable=True))
    assert exc_db.value.exit_code == 2

    with pytest.raises(VppError) as exc_out:
        run_export_command(
            SimpleNamespace(db=str(db_path), format="json", output="bad\x00.json", portable=True)
        )
    assert exc_out.value.exit_code == 2

    with pytest.raises(VppError) as exc_rid:
        run_export_command(
            SimpleNamespace(db=str(db_path), format="json", run_id="bad\x1b[31m", portable=True)
        )
    assert exc_rid.value.exit_code == 2

    # CLI get_args rejects empty/whitespace/NUL paths and control chars in --run-id / --baseline-run-id
    scan_file = ws / "in.sarif"
    scan_file.write_text("{}", encoding="utf-8")
    invalid_cli_cases = [
        ["scan", str(scan_file), "--db", "   "],
        ["scan", str(scan_file), "--output", "\x00bad.json"],
        ["scan", str(scan_file), "--output-all", "   "],
        ["scan", str(scan_file), "--kev-feed", "  "],
        ["scan", str(scan_file), "--log-file", "   "],
        ["scan", str(scan_file), "--run-id", "run\x00id"],
        ["scan", str(scan_file), "--baseline-run-id", "base\x1b[31m"],
        ["export", "--format", "json", "--db", "  "],
        ["export", "--format", "json", "--output", "   "],
        ["export", "--format", "json", "--log-file", "\x00log"],
        ["export", "--format", "json", "--run-id", "run\nid"],
        ["demo", "--db", "   "],
        ["demo", "--output-dir", "\x00dir"],
        ["intel", "sync", "--kev-feed", "   "],
        ["intel", "sync", "--nvd", "  "],
    ]
    for bad_argv in invalid_cli_cases:
        with pytest.raises(SystemExit) as sys_exc:
            get_args(bad_argv)
        assert sys_exc.value.code == 2, f"Expected exit 2 for {bad_argv!r}"


def test_cli_surface_validation_debug_policy_template_dir_auth_env_and_occ_norm(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)

    # 1. ERGO-P1-012: Closed feed-to-flag allowlist on `vpp intel`
    mismatched_intel_cases = [
        ["intel", "sync", "--feed", "nvd", "--vulncheck-online"],
        ["intel", "sync", "--feed", "kev", "--vulncheck-kev", "vc.json"],
        ["intel", "sync", "--feed", "kev", "--euvd-online"],
        ["intel", "sync", "--feed", "nvd", "--euvd", "euvd.json"],
        ["intel", "sync", "--feed", "kev", "--nvd", "nvd.json"],
        ["intel", "sync", "--feed", "nvd", "--ghsa", "ghsa.json"],
        ["intel", "sync", "--feed", "nvd", "--osv", "osv.zip"],
        ["intel", "sync", "--feed", "nvd", "--kev-feed", "kev.json"],
        ["intel", "sync", "--feed", "nvd", "--epss-feed", "epss.csv.gz"],
        ["intel", "sync", "--feed", "nvd", "--exploit-db", "edb.csv"],
        ["intel", "sync", "--feed", "nvd", "--vulncheck-token-env", "CUSTOM_VC_TOKEN"],
    ]
    for argv_case in mismatched_intel_cases:
        with pytest.raises(SystemExit) as exc_intel:
            get_args(argv_case)
        assert exc_intel.value.code == 2, f"Expected exit 2 for {argv_case!r}"
    _ = capsys.readouterr()

    # Matching feed flags continue to parse cleanly
    ok_intel = get_args(["intel", "sync", "--feed", "vulncheck", "--vulncheck-online"])
    assert ok_intel.feed == "vulncheck" and ok_intel.vulncheck_online is True

    # 2. ERGO-P1-014: --debug-path-policy succeeds cleanly on defer and demo
    assert main(["defer", "--portable", "--debug-path-policy"]) == 0
    assert main(["demo", "--portable", "--gui", "--no-ui", "--debug-path-policy"]) == 0
    _ = capsys.readouterr()

    # 3. ERGO-P1-014: valid_existing_dir rejects regular files on --template-dir across all 6 subcommands
    not_a_dir = tmp_path / "regular_file.j2"
    not_a_dir.write_text("hello", encoding="utf-8")
    real_tpl_dir = tmp_path / "templates"
    real_tpl_dir.mkdir()
    scan_in = tmp_path / "scan.sarif"
    scan_in.write_text("{}", encoding="utf-8")

    template_dir_cases = [
        (["scan", str(scan_in), "--template-dir", str(not_a_dir)], ["scan", str(scan_in), "--template-dir", str(real_tpl_dir)]),
        (["demo", "--template-dir", str(not_a_dir)], ["demo", "--template-dir", str(real_tpl_dir)]),
        (["diff", "--template-dir", str(not_a_dir)], ["diff", "--template-dir", str(real_tpl_dir)]),
        (["ui", "--template-dir", str(not_a_dir)], ["ui", "--template-dir", str(real_tpl_dir)]),
        (["export", "--format", "dossier-md", "--template-dir", str(not_a_dir)], ["export", "--format", "dossier-md", "--template-dir", str(real_tpl_dir)]),
        (["gui", "--template-dir", str(not_a_dir)], ["gui", "--template-dir", str(real_tpl_dir)]),
    ]
    for bad_tpl_argv, good_tpl_argv in template_dir_cases:
        with pytest.raises(SystemExit) as exc_tpl:
            get_args(bad_tpl_argv)
        assert exc_tpl.value.code == 2
        parsed_good = get_args(good_tpl_argv)
        assert Path(parsed_good.template_dir) == real_tpl_dir
    _ = capsys.readouterr()

    # 4. ERGO-P1-014: --auth-token-env rejects raw secret strings on mcp and gui WITHOUT echoing secret
    leaked_secret = "sk-live-SUPER-SECRET-BEARER-998877"
    for subcmd in ("mcp", "gui"):
        with pytest.raises(SystemExit) as exc_auth:
            get_args([subcmd, "--auth-token-env", leaked_secret])
        assert exc_auth.value.code == 2
        captured = capsys.readouterr()
        assert leaked_secret not in captured.err
        assert leaked_secret not in captured.out

    # 5. ERGO-P1-014: defer_cmd normalizes expected_sha256 BEFORE uncreated-target OCC check (never echoing raw string)
    raw_bad_occ = "not-hex-\x1b[31mRAW-SECRET-OCC"
    with pytest.raises(VppError) as exc_occ_norm:
        run_defer_command(
            SimpleNamespace(
                portable=True,
                no_nvd=True,
                asset_pattern="web-01",
                cve_or_rule_id="CVE-2024-1234",
                status="deferred",
                rationale="Testing OCC normalization.",
                owner="secops",
                decisions=str(tmp_path / "uncreated_decisions.yaml"),
                expected_sha256=raw_bad_occ,
            )
        )
    assert exc_occ_norm.value.exit_code == 2
    assert "RAW-SECRET-OCC" not in exc_occ_norm.value.message
    _assert_no_terminal_escapes_or_bidi(exc_occ_norm.value.message)


def test_deferral_tx_symlink_before_occ_and_absent_sentinel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    assert ABSENT_OCC_SENTINEL == "absent"

    pfh = _make_pfh(tmp_path)
    base_entry: dict[str, Any] = {
        "id": "dec-occ-test-1",
        "asset_pattern": "edge-gw-01",
        "cve_or_rule_id": "CVE-2024-7777",
        "status": "deferred",
        "rationale": "Compensating firewall segmentation active.",
        "owner": "netsec",
        "created_at": "2026-03-01",
    }

    # 1. ERGO-P1-015: Dangling symlink ancestor and outside-dir symlink ancestor MUST fail with
    # FilePathError/ValueError BEFORE the pre-lock OCC existence check (never DeferralOccConflictError!).
    dangling_parent = tmp_path / "dangling_link"
    dangling_parent.symlink_to(tmp_path / "does_not_exist_target")
    with pytest.raises((FilePathError, ValueError)) as exc_dangling:
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=dangling_parent / "decisions.yaml",
                entry=base_entry,
                decisions_pfh=pfh,
                expected_decisions_sha256="a" * 64,
            )
        )
    assert not isinstance(exc_dangling.value, DeferralOccConflictError)

    real_outside = tmp_path / "real_subdir"
    real_outside.mkdir()
    sym_dir = tmp_path / "sym_subdir"
    sym_dir.symlink_to(real_outside)
    with pytest.raises((FilePathError, ValueError)) as exc_sym_anc:
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=sym_dir / "absent_decisions.yaml",
                entry=base_entry,
                decisions_pfh=pfh,
                expected_decisions_sha256="b" * 64,
            )
        )
    assert not isinstance(exc_sym_anc.value, DeferralOccConflictError)

    # 2. ERGO-P1-009: Single-file absent OCC sentinel ("absent", case-insensitive)
    single_dec = tmp_path / "fresh_decisions.yaml"
    assert not single_dec.exists()

    res1 = execute_transactional_deferral(
        DeferralTxRequest(
            decisions_path=single_dec,
            entry=base_entry,
            decisions_pfh=pfh,
            expected_decisions_sha256="ABSENT",
        )
    )
    assert single_dec.is_file()
    assert res1.decisions_sha256.startswith("sha256:")

    # Second create with "absent" MUST raise DeferralOccConflictError reporting current_sha256
    second_entry = dict(base_entry, id="dec-occ-test-2", cve_or_rule_id="CVE-2024-8888")
    with pytest.raises(DeferralOccConflictError) as exc_single_conflict:
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=single_dec,
                entry=second_entry,
                decisions_pfh=pfh,
                expected_decisions_sha256="absent",
            )
        )
    assert exc_single_conflict.value.expected_sha256 == "absent"
    assert exc_single_conflict.value.current_sha256 == res1.decisions_sha256
    assert len(DecisionsRegistry.from_file(single_dec, pfh=pfh).entries) == 1

    # 3. ERGO-P1-009: Overlay directory (.d/) absent OCC sentinel
    overlay_dec = tmp_path / "fresh_decisions.d"
    assert not overlay_dec.exists()

    res_dir = execute_transactional_deferral(
        DeferralTxRequest(
            decisions_path=overlay_dec,
            entry=base_entry,
            decisions_pfh=pfh,
            expected_decisions_sha256="absent",
        )
    )
    assert overlay_dec.is_dir()
    assert res_dir.decisions_sha256.startswith("sha256:")

    with pytest.raises(DeferralOccConflictError) as exc_dir_conflict:
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=overlay_dec,
                entry=second_entry,
                decisions_pfh=pfh,
                expected_decisions_sha256="absent",
            )
        )
    assert exc_dir_conflict.value.expected_sha256 == "absent"
    assert exc_dir_conflict.value.current_sha256 == res_dir.decisions_sha256
    assert len(DecisionsRegistry.from_file(overlay_dec, pfh=pfh).entries) == 1

    # 4. End-to-end CLI `vpp defer --expected-sha256 absent`
    cli_dec = tmp_path / "cli_absent_decisions.yaml"
    cli_argv = [
        "defer",
        "--portable",
        "--decisions",
        str(cli_dec),
        "--expected-sha256",
        "absent",
        "--asset",
        "api-01",
        "--id",
        "CVE-2024-9001",
        "--status",
        "deferred",
        "--rationale",
        "Initial atomic creation.",
        "--owner",
        "secops",
    ]
    assert main(cli_argv) == 0
    assert main(cli_argv) == 1
