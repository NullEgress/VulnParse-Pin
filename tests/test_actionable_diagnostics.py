# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar functional, boundary, adversarial sanitization, and E2E tests for actionable fail-closed diagnostics."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import date, timedelta
import errno
import gzip
import http.client
from importlib import resources
import io
import json
import logging
import os
from pathlib import Path
import shutil
import stat
from types import SimpleNamespace
import threading
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple
from unittest.mock import patch
import zipfile

import pytest
from ruamel.yaml import YAML

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands.diff_cmd import run_diff_command
from vulnparse_pin.cli.subcommands.source_loader import (
    _load_duckdb_sources,
    _offline_cache_diagnostic_for_error,
)
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    _resolve_directory_decision_target,
    compute_yaml_target_sha256,
    discover_yaml_overlay_files,
    read_regular_yaml_bytes_safe,
)
from vulnparse_pin.core.classes.dataclass import (
    FeedCachePolicy,
    FeedSpec,
    RunContext,
    Services,
)
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.config_source import ConfigSource
from vulnparse_pin.core.deferral_tx import (
    DeferralOccConflictError,
    DeferralTxRequest,
    execute_transactional_deferral,
)
from vulnparse_pin.core.diagnostics import (
    VppDiagnostic,
    diag_bomless_utf16,
    diag_non_tty_interactive_blocked,
    diag_occ_conflict,
    diag_offline_intel_cache,
    diag_overlay_duplicate_id,
    diag_overlay_symlink_rejected,
    diag_unverified_asset_missing,
    diag_vex_conflict_override,
    diag_workspace_config_invalid,
    diag_workspace_config_privileged_key,
    diag_workspace_config_unknown_key,
    diag_xml_forbidden_construct,
)
from vulnparse_pin.core.diff_engine import DiffEngine, _sanitize_diff_db_hint, evaluate_fail_gate
from vulnparse_pin.core.handoff import build_remediation_handoff
from vulnparse_pin.core.inventory_compiler import _reject_any_doctype_in_xml_prolog
from vulnparse_pin.core.vex import (
    VEX_CONFLICT_OVERRIDE_REASON_CODE,
    VexRegistry,
    VexStatement,
    build_vex_conflict_diagnostic,
    parse_vex_json_bytes,
)
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.main import _format_vpp_error_for_stderr, main as cli_main
from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher
from vulnparse_pin.parsers._xml_security import (
    MAX_XML_PROLOG_BYTES,
    XmlSecurityError,
    _PrologGuardedStream,
    _detect_xml_encoding,
    _strip_bom_and_ws_for_prolog,
    assert_no_entity_nodes,
    inspect_xml_prolog,
)
import vulnparse_pin.storage.db as db_mod
from vulnparse_pin.storage.db import VppDatabase, mkdir_parents_pinned
from vulnparse_pin.storage.repositories import (
    ensure_run,
    ingest_normalized_batches,
    save_remediation_handoff,
    upsert_enrichment_snapshots,
    upsert_remediation_actions,
    upsert_scores,
    upsert_triage_decisions,
)
from vulnparse_pin.ui.gui_server import (
    GuiServerConfig,
    VppGuiHttpServer,
    create_gui_http_server,
)
import vulnparse_pin.utils.feed_cache as feed_cache_mod
from vulnparse_pin.utils.feed_cache import (
    FeedCacheManager,
    FeedChecksumError,
    OfflineCacheStaleError,
)
from vulnparse_pin.utils.logger import (
    EnrichmentMissLogger,
    LoggerWrapper,
    _PinnedNoFollowFileHandler,
)
from vulnparse_pin.utils.validations import FileInputValidator


FORBIDDEN_TERMINAL_CONTROL_CHARS = frozenset(
    {
        "\x00",
        "\x07",
        "\x08",
        "\r",
        "\x1b",
        "\x7f",
        "\x85",
        "\x9b",
        "\x9d",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)


@pytest.fixture(autouse=True)
def _isolated_xdg_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for env_name, sub in (
        ("XDG_DATA_HOME", "xdg_data"),
        ("XDG_CONFIG_HOME", "xdg_config"),
        ("XDG_CACHE_HOME", "xdg_cache"),
    ):
        d = tmp_path / sub
        d.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv(env_name, str(d))
    for var in (
        "VP_SQLITE_HMAC_KEY",
        "VP_HANDOFF_HMAC_KEY",
        "VP_WEBHOOK_HMAC_KEY",
        "VULNPARSE_PIN_PORTABLE",
    ):
        monkeypatch.delenv(var, raising=False)


def _make_logger(name: str = "vulnparse_pin.test.actionable_diagnostics") -> Any:
    logger = logging.getLogger(name)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    logger.propagate = False
    for attr in ("print_info", "print_warning", "print_success", "print_error", "phase"):
        if not hasattr(logger, attr):
            setattr(logger, attr, lambda msg, **_kw: None)
    return logger


def _make_pfh(
    root: Path,
    *,
    forbid_symlinks_read: bool = True,
    enforce_roots_on_read: bool = False,
    allowed_roots: Optional[Sequence[Path]] = None,
) -> PermFileHandler:
    return PermFileHandler(
        logger=_make_logger(),
        root_dir=root,
        allowed_roots=list(allowed_roots) if allowed_roots is not None else [root],
        forbid_symlinks_read=forbid_symlinks_read,
        forbid_symlinks_write=True,
        enforce_roots_on_read=enforce_roots_on_read,
        enforce_roots_on_write=True,
        file_mode=0o600,
        dir_mode=0o700,
    )


def _make_ctx(root: Path, *, with_pfh: bool = True, with_feed_cache: bool = False) -> RunContext:
    cache_dir = root / "cache"
    out_dir = root / "out"
    nvd_dir = cache_dir / "nvd"
    cfg_dir = root / "config"
    for d in (cache_dir, out_dir, nvd_dir, cfg_dir):
        d.mkdir(parents=True, exist_ok=True)
    pfh = _make_pfh(root, allowed_roots=[root, cache_dir, out_dir]) if with_pfh else None
    logger = _make_logger()
    paths = SimpleNamespace(
        base_dir=root,
        config_dir=cfg_dir,
        cache_dir=cache_dir,
        output_dir=out_dir,
        nvd_feeds_dir=nvd_dir,
        log_dir=root / "logs",
        logs_dir=root / "logs",
    )
    fc = None
    if with_feed_cache and pfh is not None:
        specs = {
            "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
            "epss": FeedSpec(key="epss", filename="epss_scores.csv.gz", label="EPSS"),
            "exploit_db": FeedSpec(key="exploit_db", filename="files_exploits.csv", label="Exploit-DB"),
            "nvd.year.2024": FeedSpec(key="nvd.year.2024", filename="nvdcve-2.0-2024.json.gz", label="NVD 2024"),
            "nvd.modified": FeedSpec(key="nvd.modified", filename="nvdcve-2.0-modified.json.gz", label="NVD Modified"),
        }
        policy = FeedCachePolicy(default_ttl_hours=24, ttl_hours={k: 24 for k in specs})
        fc = FeedCacheManager(
            cache_dir=cache_dir,
            pfh=pfh,
            logger=logger,
            specs=specs,
            policy=policy,
            nvd_feeds_dir=nvd_dir,
        )
    return RunContext(
        paths=paths,
        pfh=pfh,
        logger=logger,
        services=Services(feed_cache=fc, ledger=LedgerService()),
    )


def _future_iso_date(days: int = 180) -> str:
    return (date.today() + timedelta(days=days)).isoformat()


def _assert_zero_terminal_injection(text: str) -> None:
    for ch in FORBIDDEN_TERMINAL_CONTROL_CHARS:
        assert ch not in text, f"Forbidden terminal control character {ch!r} leaked in: {text!r}"
    assert "\x1b[" not in text
    assert "\x1b]" not in text


@contextmanager
def _running_gui_server(config: GuiServerConfig) -> Iterator[VppGuiHttpServer]:
    srv = create_gui_http_server(config, host="127.0.0.1", port=0, auth_token_env=None)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=3)


def _gui_rpc_post(
    port: int,
    csrf_token: str,
    method: str,
    params: Dict[str, Any],
    *,
    if_match: Optional[str] = None,
) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
    body = json.dumps({"method": method, "params": params}).encode("utf-8")
    hdrs: Dict[str, str] = {
        "Content-Type": "application/json",
        "X-VPP-CSRF": csrf_token,
        "Origin": f"http://127.0.0.1:{port}",
    }
    if if_match is not None:
        hdrs["If-Match"] = if_match
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("POST", "/api/rpc", body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def _seed_minimal_handoff_workspace(ws: Path) -> Tuple[Path, Path]:
    """Seed a two-run DuckDB workspace where target run omits the touched host from base handoff."""
    db_path = ws / ".vpp.db"
    rec: Dict[str, Any] = {
        "ip_address": "10.20.30.40",
        "hostname": "db-prod-01.acme.test",
        "target_uri": None,
        "image_or_repo": None,
        "os": "Ubuntu 24.04",
        "asset_metadata": {"credentialed": True, "open_ports": [443]},
        "source_format": "nessus-xml",
        "scanner_sig": "nessus:1111",
        "title": "OpenSSL Critical RCE",
        "description": "Remote code execution in OpenSSL",
        "solution": "Upgrade openssl to 3.0.15",
        "plugin_output": "Vulnerable component observed.",
        "severity": "Critical",
        "cves": ["CVE-2024-1111"],
        "cwes": ["CWE-94"],
        "ghsa_ids": [],
        "affected_port": 443,
        "protocol": "tcp",
        "service_name": "https",
        "location_uri": None,
        "line_number": None,
        "package_purl": "pkg:deb/debian/openssl@3.0.11",
        "scanner_cvss_score": 9.8,
        "scanner_cvss_vector": None,
        "detection_mode": "credentialed_host",
        "fidelity_tier": "high",
        "ingestion_confidence": 0.95,
        "missing_fields": [],
        "degraded_input": False,
        "references": [],
        "tags": [],
        "exploit_evidence": False,
        "raw_evidence_excerpt": "version check",
    }
    with VppDatabase(db_path) as db:
        ensure_run(db, "run-base", created_at_utc="2026-09-01T00:00:00Z", profile="default")
        ingest_normalized_batches(db, "run-base", [[rec]])
        fid_row = db.execute(
            "SELECT finding_id, asset_id FROM findings WHERE run_id = 'run-base'"
        ).fetchone()
        assert fid_row is not None
        fid, aid = str(fid_row[0]), str(fid_row[1])
        upsert_enrichment_snapshots(
            db,
            "run-base",
            [{"cve_id": "CVE-2024-1111", "cvss_score": 9.8, "epss_score": 0.91, "in_kev": True}],
        )
        upsert_scores(
            db,
            "run-base",
            [
                {
                    "finding_id": fid,
                    "asset_id": aid,
                    "scoring_track": "cve_threat",
                    "raw_risk_score": 9.8,
                    "operational_score": 9.6,
                    "risk_band": "Critical",
                    "score_trace": {"primary_cve": "CVE-2024-1111", "in_kev": True},
                }
            ],
        )
        upsert_triage_decisions(
            db,
            "run-base",
            [
                {
                    "finding_id": fid,
                    "asset_id": aid,
                    "profile": "default",
                    "priority_tier": "P1",
                    "oal_compat": "OAL-1",
                    "ssvc_action": "Act",
                    "sla_bucket": "15-day",
                    "sla_days": 15,
                    "decision_status": "active",
                    "rationale_summary": "Triaged OpenSSL Critical RCE.",
                }
            ],
        )
        upsert_remediation_actions(
            db,
            "run-base",
            [
                {
                    "action_id": "rem-diag-001",
                    "rank": 1,
                    "action_type": "upgrade_package",
                    "target_key": "pkg:deb/debian/openssl@3.0.11",
                    "title": "Upgrade OpenSSL to 3.0.15",
                    "summary": "Closes critical KEV finding on db-prod-01.",
                    "finding_count": 1,
                    "asset_count": 1,
                    "kev_count": 1,
                    "p1_count": 1,
                    "p2_count": 0,
                    "pre_kev_count": 0,
                    "operational_risk_reduced": 9.6,
                    "cumulative_risk_share": 100.0,
                }
            ],
            [{"action_id": "rem-diag-001", "finding_id": fid, "is_primary_action": True}],
        )
        hof = build_remediation_handoff(db, run_id="run-base", top_n=1)
        hof_path = ws / "handoff.json"
        hof_path.write_text(json.dumps(hof, indent=2, sort_keys=True), encoding="utf-8")

        ensure_run(db, "run-target-missing", created_at_utc="2026-09-02T00:00:00Z", profile="default")

    return db_path, hof_path


# ===========================================================================
# 1. BOM-less UTF-16 / Encoding Failure
# ===========================================================================


def test_friction1_bomless_utf16_and_malformed_utf_prologs(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    logged_errors: List[str] = []
    ctx.logger.print_error = lambda msg, **_kw: logged_errors.append(str(msg))

    for suffix, enc in (("win_export_le.xml", "utf-16-le"), ("win_export_be.nessus", "utf-16-be")):
        fpath = tmp_path / suffix
        fpath.write_bytes('<?xml version="1.0"?><NessusClientData_v2/>'.encode(enc))

        validator = FileInputValidator(ctx, fpath)
        with pytest.raises(VppError) as exc_info:
            validator.validate(raise_error=True)

        err = exc_info.value
        assert err.exit_code == 1
        assert "Unsupported BOM-less UTF-16 XML encoding; provide a UTF-16 BOM or UTF-8." in err.message
        assert validator.last_error_code == "invalid_xml_encoding"
        assert validator.last_diagnostic is not None
        assert err.diagnostic == validator.last_diagnostic
        assert err.diagnostic.error_code == "VPP_ENCODING_BOMLESS_UTF16"
        assert "Windows tools and PowerShell" in err.diagnostic.why_blocked
        assert "iconv -f UTF-16LE -t UTF-8" in err.diagnostic.recovery_cmd
        assert "Set-Content -Encoding utf8" in err.diagnostic.recovery_cmd
        assert suffix in err.diagnostic.recovery_cmd

        # Direct _validate_xml_stream path also raises ValueError with compact diagnostic
        stream_validator = FileInputValidator(ctx, fpath)
        with pytest.raises(ValueError) as val_exc:
            stream_validator._validate_xml_stream()
        assert "[VPP_ENCODING_BOMLESS_UTF16]" in str(val_exc.value)
        assert "Unsupported BOM-less UTF-16 XML encoding; provide a UTF-16 BOM or UTF-8." in str(val_exc.value)
        assert "iconv" in str(val_exc.value)
        assert "Set-Content -Encoding utf8" in str(val_exc.value)

    # validate(raise_error=False) logs format_plain() before sys.exit(1)
    logged_errors.clear()
    exit_validator = FileInputValidator(ctx, tmp_path / "win_export_le.xml")
    with pytest.raises(SystemExit) as sys_exc:
        exit_validator.validate(raise_error=False)
    assert sys_exc.value.code == 1
    assert exit_validator.last_diagnostic is not None
    assert any(
        "[VPP_ENCODING_BOMLESS_UTF16]" in m
        and "Why blocked:" in m
        and "Fix:" in m
        and "Set-Content -Encoding utf8" in m
        for m in logged_errors
    )

    # Malformed UTF-16 (odd byte length & lone low surrogate) and malformed UTF-32 prologs in _xml_security.py
    with pytest.raises(ValueError) as odd_u16:
        _strip_bom_and_ws_for_prolog(b"\xff\xfe<\x00?", is_eof=True)
    assert "Malformed UTF-16 XML prolog" in str(odd_u16.value)
    assert "[VPP_ENCODING_BOMLESS_UTF16]" in str(odd_u16.value)
    assert "iconv" in str(odd_u16.value)
    assert "Set-Content -Encoding utf8" in str(odd_u16.value)

    with pytest.raises(ValueError) as surr_u16:
        _strip_bom_and_ws_for_prolog(b"\xff\xfe\x00\xdc<\x00", is_eof=True)
    assert "Malformed UTF-16 XML prolog" in str(surr_u16.value)
    assert "[VPP_ENCODING_BOMLESS_UTF16]" in str(surr_u16.value)

    with pytest.raises(ValueError) as odd_u32:
        _strip_bom_and_ws_for_prolog(b"\xff\xfe\x00\x00<\x00\x00", is_eof=True)
    assert "Malformed UTF-32 XML prolog" in str(odd_u32.value)
    assert "[VPP_ENCODING_BOMLESS_UTF16]" in str(odd_u32.value)
    assert "Set-Content -Encoding utf8" in str(odd_u32.value)


# ===========================================================================
# 2. XML DTD / ENTITY / Prolog Rejection
# ===========================================================================


def test_friction2_xml_dtd_entity_encoding_and_prolog_rejections(tmp_path: Path) -> None:
    from lxml import etree

    ctx = _make_ctx(tmp_path)

    xml_attack_cases: List[Tuple[str, bytes, str, str]] = [
        (
            "entity_doctype.xml",
            b'<?xml version="1.0"?><!DOCTYPE scan [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><scan/>',
            "Forbidden XML <!ENTITY",
            "invalid_xml_prolog",
        ),
        (
            "external_system_dtd.xml",
            b'<?xml version="1.0"?><!DOCTYPE scan SYSTEM "https://evil.example/xxe.dtd"><scan/>',
            "Forbidden external DTD",
            "invalid_xml_prolog",
        ),
        (
            "internal_subset_dtd.xml",
            b'<?xml version="1.0"?><!DOCTYPE scan [<!ELEMENT scan EMPTY>]><scan/>',
            "Forbidden internal DTD",
            "invalid_xml_prolog",
        ),
        (
            "param_entity.xml",
            b'<?xml version="1.0"?><!DOCTYPE scan %pe;><scan/>',
            "Forbidden parameter entity",
            "invalid_xml_prolog",
        ),
        (
            "ebcdic.xml",
            b"\x4c\x6f\xa7\x94\x93\x40",
            "Unsupported XML encoding: EBCDIC.",
            "invalid_xml_encoding",
        ),
        (
            "utf7_bom.xml",
            b"+/v8<?xml version='1.0'?><scan/>",
            "Unsupported XML encoding: UTF-7 BOM.",
            "invalid_xml_encoding",
        ),
    ]

    for fname, payload, expected_substring, expected_code in xml_attack_cases:
        with pytest.raises(ValueError) as prolog_exc:
            inspect_xml_prolog(payload, is_eof=True)
        msg = str(prolog_exc.value)
        assert expected_substring in msg
        assert "[VPP_XML_FORBIDDEN_CONSTRUCT]" in msg
        assert "XXE" in msg
        assert "Re-export" in msg

        fpath = tmp_path / fname
        fpath.write_bytes(payload)
        validator = FileInputValidator(ctx, fpath)
        with pytest.raises(VppError) as vpp_exc:
            validator.validate(raise_error=True)
        assert vpp_exc.value.exit_code == 1
        assert expected_substring in vpp_exc.value.message
        assert validator.last_error_code == expected_code
        assert validator.last_diagnostic is not None
        assert vpp_exc.value.diagnostic == validator.last_diagnostic
        assert validator.last_diagnostic.error_code == "VPP_XML_FORBIDDEN_CONSTRUCT"
        assert fname in validator.last_diagnostic.recovery_cmd

    # Oversized XML prolog in _PrologGuardedStream and Qualys inventory_compiler guard
    oversized_prolog = b'<?xml version="1.0"?>' + (b"<!-- pad -->" * ((MAX_XML_PROLOG_BYTES // 12) + 16))
    guarded = _PrologGuardedStream(io.BytesIO(oversized_prolog))
    with pytest.raises(ValueError) as size_exc:
        guarded.read()
    assert "XML prolog exceeds maximum safe size" in str(size_exc.value)
    assert "[VPP_XML_FORBIDDEN_CONSTRUCT]" in str(size_exc.value)

    with pytest.raises(ValueError) as qualys_dtd_exc:
        _reject_any_doctype_in_xml_prolog(b'<?xml version="1.0"?><!DOCTYPE ASSET_DATA_REPORT><ASSET_DATA_REPORT/>')
    assert "Forbidden XML <!DOCTYPE>/<!ENTITY>" in str(qualys_dtd_exc.value)
    assert "[VPP_XML_FORBIDDEN_CONSTRUCT]" in str(qualys_dtd_exc.value)

    with pytest.raises(ValueError) as qualys_size_exc:
        _reject_any_doctype_in_xml_prolog(oversized_prolog)
    assert "XML prolog exceeds maximum safe size" in str(qualys_size_exc.value)
    assert "[VPP_XML_FORBIDDEN_CONSTRUCT]" in str(qualys_size_exc.value)

    # Entity reference node rejection
    root_el = etree.Element("scan")
    root_el.append(etree.Entity("xxe"))
    with pytest.raises(ValueError) as ent_node_exc:
        assert_no_entity_nodes(root_el)
    assert "Forbidden XML entity reference" in str(ent_node_exc.value)
    assert "[VPP_XML_FORBIDDEN_CONSTRUCT]" in str(ent_node_exc.value)


# ===========================================================================
# 3. Duplicate decision_id / rule_id & Symlinked Fragment in assets.d/ / decisions.d/
# ===========================================================================


def test_friction3_overlay_duplicate_ids_and_symlink_rejections(tmp_path: Path) -> None:
    pfh = _make_pfh(tmp_path)
    future_exp = _future_iso_date(120)

    # 3a. Conflicting asset rule_id across assets.d/ fragments
    assets_d = tmp_path / "assets.d"
    assets_d.mkdir()
    (assets_d / "01_core.yaml").write_text(
        "version: v2\n"
        "rules:\n"
        "  - id: rule-prod-db\n"
        "    asset_id: aid_prod_db_core\n"
        "    aliases:\n"
        "      - 10.10.1.10\n"
        "    criticality: high\n"
        "    internet_facing: false\n",
        encoding="utf-8",
    )
    (assets_d / "02_payments.yaml").write_text(
        "version: v2\n"
        "rules:\n"
        "  - id: rule-prod-db\n"
        "    asset_id: aid_prod_db_pay\n"
        "    aliases:\n"
        "      - 10.20.1.10\n"
        "    criticality: critical\n"
        "    internet_facing: true\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as rule_dup_exc:
        AssetContextMatcher.from_file(assets_d, pfh=pfh)
    rule_msg = str(rule_dup_exc.value)
    assert "Conflicting asset rule id 'rule-prod-db' between assets fragments '01_core.yaml' and '02_payments.yaml'." in rule_msg
    assert "[VPP_OVERLAY_DUPLICATE_ID]" in rule_msg
    assert "01_core.yaml" in rule_msg and "02_payments.yaml" in rule_msg
    assert "rule-prod-db" in rule_msg

    # 3b. Conflicting inline decision_id across assets.d/ fragments
    assets_inline_d = tmp_path / "assets_inline.d"
    assets_inline_d.mkdir()
    for fname, rat in (("10_team_a.yaml", "Waiver A"), ("20_team_b.yaml", "Waiver B")):
        (assets_inline_d / fname).write_text(
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-inline-dup\n"
            "    asset_pattern: db-prod-01.acme.test\n"
            "    cve_or_rule_id: CVE-2024-9999\n"
            "    status: deferred\n"
            f"    rationale: {rat}\n"
            "    owner: secops@acme.test\n"
            f"    expires_at: '{future_exp}'\n"
            "    assumptions:\n"
            "      in_kev: false\n",
            encoding="utf-8",
        )
    with pytest.raises(ValueError) as inline_dup_exc:
        AssetContextMatcher.from_file(assets_inline_d, pfh=pfh)
    inline_msg = str(inline_dup_exc.value)
    assert "Conflicting inline decision id 'dec-inline-dup' between assets fragments '10_team_a.yaml' and '20_team_b.yaml'." in inline_msg
    assert "[VPP_OVERLAY_DUPLICATE_ID]" in inline_msg

    # 3c. Conflicting decision_id in decisions.d/ load and _resolve_directory_decision_target
    decisions_d = tmp_path / "decisions.d"
    decisions_d.mkdir()
    for fname, rat in (("alpha.yaml", "Alpha rationale"), ("beta.yaml", "Beta rationale")):
        (decisions_d / fname).write_text(
            "decisions:\n"
            "  - id: dec-shared-01\n"
            "    asset_pattern: web-prod-01.acme.test\n"
            "    cve_or_rule_id: CVE-2024-8888\n"
            "    status: deferred\n"
            f"    rationale: {rat}\n"
            "    owner: secops@acme.test\n"
            f"    expires_at: '{future_exp}'\n"
            "    assumptions:\n"
            "      in_kev: false\n",
            encoding="utf-8",
        )
    with pytest.raises(ValueError) as dec_dup_exc:
        DecisionsRegistry.from_file(decisions_d, pfh=pfh)
    dec_msg = str(dec_dup_exc.value)
    assert "Conflicting decision id 'dec-shared-01' between decisions fragments 'alpha.yaml' and 'beta.yaml'." in dec_msg
    assert "[VPP_OVERLAY_DUPLICATE_ID]" in dec_msg
    assert "alpha.yaml" in dec_msg and "beta.yaml" in dec_msg

    with pytest.raises(ValueError) as resolve_dup_exc:
        _resolve_directory_decision_target(decisions_d, "dec-shared-01", pfh=pfh)
    resolve_msg = str(resolve_dup_exc.value)
    assert "Conflicting duplicate decision id 'dec-shared-01' found in multiple fragments: alpha.yaml, beta.yaml." in resolve_msg
    assert "[VPP_OVERLAY_DUPLICATE_ID]" in resolve_msg

    # 3d. Symlinked fragment inside decisions.d/ and symlinked overlay directory itself
    if os.name == "posix":
        outside_yaml = tmp_path / "outside.yaml"
        outside_yaml.write_text("decisions: []\n", encoding="utf-8")

        sym_frag_dir = tmp_path / "sym_decisions.d"
        sym_frag_dir.mkdir()
        sym_frag = sym_frag_dir / "linked.yaml"
        os.symlink(outside_yaml, sym_frag)

        with pytest.raises(ValueError) as sym_child_exc:
            discover_yaml_overlay_files(sym_frag_dir, label="Decisions Config", pfh=pfh)
        sym_child_msg = str(sym_child_exc.value)
        assert "Refusing symlink" in sym_child_msg
        assert "[VPP_OVERLAY_SYMLINK_REJECTED]" in sym_child_msg
        assert "cp --dereference" in sym_child_msg

        sym_top = tmp_path / "linked_decisions.yaml"
        os.symlink(outside_yaml, sym_top)
        with pytest.raises(FilePathError) as sym_pfh_exc:
            discover_yaml_overlay_files(sym_top, label="Decisions Config", pfh=pfh)
        assert "Refusing symlink" in str(sym_pfh_exc.value)
        assert "[VPP_OVERLAY_SYMLINK_REJECTED]" in str(sym_pfh_exc.value)

        with pytest.raises(ValueError) as sym_nopfh_exc:
            read_regular_yaml_bytes_safe(sym_top, label="Decisions Config", pfh=None)
        assert "Refusing symlink" in str(sym_nopfh_exc.value)
        assert "[VPP_OVERLAY_SYMLINK_REJECTED]" in str(sym_nopfh_exc.value)


# ===========================================================================
# 4. OCC HTTP 409 / --expected-sha256 Mismatch (Core, CLI, and Live GUI 409)
# ===========================================================================


def test_friction4_occ_mismatch_core_cli_and_gui_http_409(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "occ_ws"
    ws.mkdir()
    pfh = _make_pfh(ws)
    future_exp = _future_iso_date(180)
    db_path, _ = _seed_minimal_handoff_workspace(ws)

    decisions_path = ws / "decisions.yaml"
    decisions_path.write_text(
        "decisions:\n"
        "  - id: dec-initial\n"
        "    asset_pattern: db-prod-01.acme.test\n"
        "    cve_or_rule_id: CVE-2024-2222\n"
        "    status: deferred\n"
        "    rationale: Initial baseline deferral\n"
        "    owner: secops@acme.test\n"
        f"    expires_at: '{future_exp}'\n"
        "    assumptions:\n"
        "      in_kev: false\n",
        encoding="utf-8",
    )
    current_sha = compute_yaml_target_sha256(decisions_path, label="Decisions Config", pfh=pfh, prefixed=True)
    stale_sha = "sha256:" + ("0" * 64)

    # 4a. Direct transactional executor raises DeferralOccConflictError with diagnostic
    with pytest.raises(DeferralOccConflictError) as occ_exc:
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=decisions_path,
                entry={
                    "id": "dec-stale-write",
                    "asset_pattern": "db-prod-01.acme.test",
                    "cve_or_rule_id": "CVE-2024-3333",
                    "status": "deferred",
                    "rationale": "Concurrent attempt with stale digest",
                    "owner": "secops@acme.test",
                    "expires_at": future_exp,
                    "assumptions": {"in_kev": False},
                },
                decisions_pfh=pfh,
                expected_decisions_sha256=stale_sha,
            )
        )
    err = occ_exc.value
    assert "Optimistic concurrency conflict on" in str(err)
    assert "[VPP_OCC_CONFLICT]" in str(err)
    assert "Fix:" in str(err)
    assert err.expected_sha256 == stale_sha
    assert err.current_sha256 == current_sha
    assert isinstance(err.diagnostic, VppDiagnostic)
    assert err.diagnostic.error_code == "VPP_OCC_CONFLICT"
    assert current_sha in err.diagnostic.recovery_cmd
    assert "--expected-sha256" in err.diagnostic.recovery_cmd

    # 4b. CLI `vpp defer --expected-sha256` exits 1 with VPP_OCC_CONFLICT, current SHA-256, and retry command
    capsys.readouterr()
    rc = cli_main(
        [
            "defer",
            "--decisions",
            str(decisions_path),
            "--db",
            str(db_path),
            "--run-id",
            "run-base",
            "--expected-sha256",
            stale_sha,
            "--decision-id",
            "dec-cli-stale",
            "--asset",
            "db-prod-01.acme.test",
            "--id",
            "CVE-2024-3333",
            "--status",
            "deferred",
            "--rationale",
            "CLI stale OCC check",
            "--owner",
            "secops@acme.test",
            "--expires",
            future_exp,
            "--in-kev",
            "false",
        ]
    )
    captured_cli = capsys.readouterr()
    assert rc == 1
    assert "VPP_OCC_CONFLICT" in captured_cli.err
    assert current_sha in captured_cli.err
    assert "--expected-sha256" in captured_cli.err

    # 4c. Live loopback GUI HTTP 409 preserves status 409 + ETag + VPP_OCC_CONFLICT guidance
    gui_cfg = GuiServerConfig(
        db_path=db_path,
        decisions_path=decisions_path,
        allow_write=True,
        workspace_root=ws,
    )
    with _running_gui_server(gui_cfg) as srv:
        status_code, resp_hdrs, resp_json = _gui_rpc_post(
            srv.server_port,
            srv.csrf_token,
            "gui_propose_deferral",
            {
                "run_id": "run-base",
                "asset_pattern": "db-prod-01.acme.test",
                "cve_or_rule_id": "CVE-2024-3333",
                "status": "deferred",
                "owner": "secops@acme.test",
                "expires_at": future_exp,
                "rationale": "GUI stale OCC check",
                "assumptions": {"in_kev": False},
            },
            if_match=f'"{stale_sha}"',
        )
        assert status_code == 409
        assert resp_json["ok"] is False
        assert resp_json["current_sha256"] == current_sha
        assert resp_hdrs["etag"] == f'"{current_sha}"'
        assert "VPP_OCC_CONFLICT" in resp_json["error"]
        assert "Optimistic concurrency conflict on" in resp_json["error"]
        assert "Fix:" in resp_json["error"]


# ===========================================================================
# 5. UNVERIFIED_ASSET_MISSING in vpp diff --verify-handoff
# ===========================================================================


def test_friction5_unverified_asset_missing_diff_engine_and_cli_gate(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "diff_ws"
    ws.mkdir()
    db_path, hof_path = _seed_minimal_handoff_workspace(ws)

    with VppDatabase(db_path, read_only=True) as db:
        report = DiffEngine(db).compare(
            "run-base",
            "run-target-missing",
            verify_handoffs=[hof_path],
            persist=False,
        )

    assert len(report.handoff_verifications) == 1
    hv = report.handoff_verifications[0]
    assert hv.status == "UNVERIFIED_ASSET_MISSING"
    assert "Unverified asset missing:" in hv.summary
    assert "does not prove vulnerabilities were patched" in hv.summary
    assert hv.diagnostic is not None
    assert hv.diagnostic["error_code"] == "VPP_HANDOFF_ASSET_MISSING"
    assert "vpp assets audit" in hv.diagnostic["recovery_cmd"]
    assert evaluate_fail_gate(report, "handoff-unverified") == 2

    hv_dict = hv.to_dict()
    assert hv_dict["diagnostic"]["error_code"] == "VPP_HANDOFF_ASSET_MISSING"

    # CLI `vpp diff --verify-handoff ... --fail-on handoff-unverified` prints guidance block and exits 2
    capsys.readouterr()
    rc = cli_main(
        [
            "diff",
            "run-base",
            "run-target-missing",
            "--db",
            str(db_path),
            "--verify-handoff",
            str(hof_path),
            "--fail-on",
            "handoff-unverified",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 2
    assert "[UNVERIFIED_ASSET_MISSING]" in out
    assert "[VPP_HANDOFF_ASSET_MISSING]" in out
    assert "Why blocked:" in out
    assert "does NOT prove its vulnerabilities were patched" in out
    assert "vpp assets audit --db" in out


# ===========================================================================
# 6. VEX_CONFLICT_OVERRIDE
# ===========================================================================


def test_friction6_vex_conflict_override_single_and_multi_cve() -> None:
    openvex_payload = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://vendor.example/vex/2026-001",
        "author": "Vendor PSIRT",
        "timestamp": "2026-09-01T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "@id": "stmt-kev-001",
                "vulnerability": {"name": "CVE-2024-1111"},
                "products": [{"@id": "pkg:deb/debian/openssl@3.0.11"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": "Vendor claims code path disabled by default.",
            },
            {
                "@id": "stmt-clean-002",
                "vulnerability": {"name": "CVE-2024-2222"},
                "products": [{"@id": "pkg:deb/debian/openssl@3.0.11"}],
                "status": "not_affected",
                "justification": "component_not_present",
                "impact_statement": "Module not compiled.",
            },
        ],
    }
    stmts, doc = parse_vex_json_bytes(
        json.dumps(openvex_payload).encode("utf-8"),
        source_name="vendor.openvex.json",
    )
    reg = VexRegistry(statements=tuple(stmts), documents=(doc,))

    # Single-CVE conflict override (CISA KEV + BOD 26-04 P1 + active exploit evidence)
    ev_single = reg.evaluate_finding(
        cve_ids=("CVE-2024-1111",),
        package_purl="pkg:deb/debian/openssl@3.0.11",
        in_kev=True,
        profile="bod-26-04",
        would_be_bod_p1=True,
        exploit_evidence=True,
    )
    assert ev_single.matched is True
    assert ev_single.suppress is False
    assert ev_single.conflict_override is True
    assert ev_single.effective_status == "conflict_override"
    assert ev_single.rationale.startswith(
        f"{VEX_CONFLICT_OVERRIDE_REASON_CODE}: VEX not_affected statement stmt-kev-001 overridden due to "
    )
    assert "[VPP_VEX_CONFLICT_OVERRIDE]" in ev_single.rationale
    assert "'vpp gui' Finding Inspector" in ev_single.rationale
    assert "'vpp verify runmanifest.json'" in ev_single.rationale
    assert ev_single.diagnostic is not None
    assert ev_single.diagnostic["error_code"] == "VPP_VEX_CONFLICT_OVERRIDE"

    built_diag = ev_single.build_diagnostic()
    assert built_diag is not None
    assert built_diag.error_code == "VPP_VEX_CONFLICT_OVERRIDE"
    helper_diag = build_vex_conflict_diagnostic("stmt-kev-001", ev_single.override_reasons)
    assert helper_diag == built_diag

    # Multi-CVE finding where one CVE conflicts -> still fails closed as conflict_override
    ev_multi = reg.evaluate_finding(
        cve_ids=("CVE-2024-1111", "CVE-2024-2222"),
        package_purl="pkg:deb/debian/openssl@3.0.11",
        in_kev=True,
    )
    assert ev_multi.suppress is False
    assert ev_multi.conflict_override is True
    assert ev_multi.effective_status == "conflict_override"
    assert ev_multi.rationale.startswith(
        f"{VEX_CONFLICT_OVERRIDE_REASON_CODE}: VEX not_affected statement "
    )
    assert "[VPP_VEX_CONFLICT_OVERRIDE]" in ev_multi.rationale
    assert ev_multi.diagnostic is not None
    assert ev_multi.diagnostic["error_code"] == "VPP_VEX_CONFLICT_OVERRIDE"

    # Non-conflicting evaluation omits diagnostic from to_dict()
    ev_clean = reg.evaluate_finding(
        cve_ids=("CVE-2024-2222",),
        package_purl="pkg:deb/debian/openssl@3.0.11",
        in_kev=False,
    )
    assert ev_clean.suppress is True
    assert ev_clean.diagnostic is None
    assert "diagnostic" not in ev_clean.to_dict()


# ===========================================================================
# 7. Missing / Stale Offline Intel Cache Under --offline
# ===========================================================================


def test_friction7_offline_intel_cache_missing_and_stale(tmp_path: Path) -> None:
    runtime = initialize_runtime(SimpleNamespace(portable=False, offline=True, log_level="ERROR"))
    ctx = runtime.ctx
    db_path = tmp_path / "offline_sources.db"

    with VppDatabase(db_path) as db:
        ensure_run(db, "r-offline")

        # 7a. Missing offline KEV cache (--kev-source offline) -> exit 1 + VPP_OFFLINE_INTEL_CACHE_MISSING
        kev_cache_path, _, _ = runtime.feed_cache.resolve("kev")
        with pytest.raises(VppError) as kev_exc:
            _load_duckdb_sources(
                ctx,
                db,
                "r-offline",
                SimpleNamespace(
                    offline=False,
                    no_exploit=True,
                    no_nvd=True,
                    no_kev=False,
                    no_epss=True,
                    kev_source="offline",
                    kev_feed=None,
                ),
                runtime,
            )
        assert kev_exc.value.exit_code == 1
        assert "Missing offline KEV cache" in kev_exc.value.message
        assert kev_exc.value.diagnostic is not None
        assert kev_exc.value.diagnostic.error_code == "VPP_OFFLINE_INTEL_CACHE_MISSING"
        assert str(kev_cache_path) in kev_exc.value.diagnostic.summary
        assert "vpp intel sync --feed kev" in kev_exc.value.diagnostic.recovery_cmd
        assert "--kev-feed" in kev_exc.value.diagnostic.recovery_cmd

        # 7b. Missing offline EPSS cache (--epss-source offline) -> exit 1 + VPP_OFFLINE_INTEL_CACHE_MISSING
        epss_cache_path, _, _ = runtime.feed_cache.resolve("epss")
        with pytest.raises(VppError) as epss_exc:
            _load_duckdb_sources(
                ctx,
                db,
                "r-offline",
                SimpleNamespace(
                    offline=False,
                    no_exploit=True,
                    no_nvd=True,
                    no_kev=True,
                    no_epss=False,
                    epss_source="offline",
                    epss_feed=None,
                ),
                runtime,
            )
        assert epss_exc.value.exit_code == 1
        assert "Missing offline EPSS cache" in epss_exc.value.message
        assert epss_exc.value.diagnostic is not None
        assert epss_exc.value.diagnostic.error_code == "VPP_OFFLINE_INTEL_CACHE_MISSING"
        assert str(epss_cache_path) in epss_exc.value.diagnostic.summary
        assert "vpp intel sync --feed epss" in epss_exc.value.diagnostic.recovery_cmd
        assert "--epss-feed" in epss_exc.value.diagnostic.recovery_cmd

        # 7c. Missing explicit local snapshot under --offline -> exit 1 + VPP_OFFLINE_INTEL_CACHE_MISSING
        missing_kev_snapshot = tmp_path / "missing_airgap_kev.json"
        with pytest.raises(VppError) as snap_exc:
            _load_duckdb_sources(
                ctx,
                db,
                "r-offline",
                SimpleNamespace(
                    offline=True,
                    no_exploit=True,
                    no_nvd=True,
                    no_kev=False,
                    no_epss=True,
                    kev_source="offline",
                    kev_feed=str(missing_kev_snapshot),
                ),
                runtime,
            )
        assert snap_exc.value.exit_code == 1
        assert snap_exc.value.diagnostic is not None
        assert snap_exc.value.diagnostic.error_code == "VPP_OFFLINE_INTEL_CACHE_MISSING"
        assert str(missing_kev_snapshot) in snap_exc.value.diagnostic.summary

        # 7d. --offline + online flag conflict -> preserves exact exit_code == 2
        with pytest.raises(VppError) as conflict_exc:
            _load_duckdb_sources(
                ctx,
                db,
                "r-offline",
                SimpleNamespace(
                    offline=True,
                    no_exploit=True,
                    no_nvd=True,
                    no_kev=True,
                    no_epss=True,
                    ghsa="online",
                ),
                runtime,
            )
        assert conflict_exc.value.exit_code == 2
        assert "Online --ghsa mode cannot be combined with --offline" in conflict_exc.value.message

    # 7e. FeedCacheManager.resolve_nvd_feed(..., offline=True) preserves FileNotFoundError + substring
    local_ctx = _make_ctx(tmp_path / "fc_root", with_feed_cache=True)
    assert local_ctx.services.feed_cache is not None
    expected_nvd_path, _, _ = local_ctx.services.feed_cache.resolve("nvd.year.2024")
    with pytest.raises(FileNotFoundError) as nvd_exc:
        local_ctx.services.feed_cache.resolve_nvd_feed(
            key="nvd.year.2024",
            ttl_hours=24,
            refresh_cache=False,
            offline=True,
        )
    nvd_msg = str(nvd_exc.value)
    assert "Offline mode: missing cached NVD feed" in nvd_msg
    assert "[VPP_OFFLINE_INTEL_CACHE_MISSING]" in nvd_msg
    assert str(expected_nvd_path) in nvd_msg
    assert "vpp intel sync --feed nvd" in nvd_msg
    assert "--nvd" in nvd_msg

    # Stale diagnostic variant
    stale_diag = diag_offline_intel_cache("KEV", str(kev_cache_path), stale=True)
    assert stale_diag.error_code == "VPP_OFFLINE_INTEL_CACHE_STALE"
    assert "Stale offline KEV cache" in stale_diag.summary


# ===========================================================================
# 8. Adversarial Terminal-Injection Gate (ANSI / OSC / C1 / BiDi / Control Bytes)
# ===========================================================================


def test_pillar8_adversarial_terminal_injection_stripped_across_all_diagnostics() -> None:
    hostile = (
        "evil\x1b[31mRED\x1b[0m"
        "\x1b]0;PWN_TITLE\x07"
        "\x9b31mC1"
        "\u202eRTL\u2066ISO\u2069"
        "\x00\x08\r\x7f_end"
    )

    diagnostics_under_test: List[VppDiagnostic] = [
        diag_bomless_utf16(file_path=f"{hostile}.xml", detail=f"Detail {hostile}"),
        diag_xml_forbidden_construct(f"Forbidden {hostile}", file_path=f"{hostile}.nessus"),
        diag_overlay_duplicate_id("decision_id", f"dec-{hostile}", [f"a_{hostile}.yaml", f"b_{hostile}.yaml"], directory=f"dir_{hostile}"),
        diag_overlay_symlink_rejected(f"Label {hostile}", f"/tmp/{hostile}.yaml"),
        diag_occ_conflict(f"decisions_{hostile}.yaml", expected_sha256=f"sha256:{hostile}", current_sha256=f"sha256:{hostile}"),
        diag_unverified_asset_missing(f"hof_{hostile}", [f"ast_{hostile}_1", f"ast_{hostile}_2"], db_path=f"/ws/{hostile}.db"),
        diag_vex_conflict_override(f"stmt_{hostile}", [f"reason_{hostile}"], runmanifest_hint=f"manifest_{hostile}.json"),
        diag_offline_intel_cache(f"KEV_{hostile}", f"/cache/{hostile}.json", stale=False, airgap_flag=f"--kev-feed {hostile}"),
        diag_workspace_config_invalid(
            f"Invalid {hostile}\nline2",
            f"Why {hostile}\r\nline2",
            f"Fix {hostile}\nstep2",
            details={"key": hostile},
        ),
        diag_workspace_config_invalid(
            f"Path escape {hostile}\nline2",
            f"Escaped root {hostile}\r\nline2",
            f"Use relative path {hostile}\nstep2",
            error_code="VPP_CONFIG_PATH_ESCAPE",
            details={"path": f"../{hostile}"},
        ),
        diag_workspace_config_privileged_key(f"priv_{hostile}", f"vpp_{hostile}.toml"),
        diag_workspace_config_unknown_key(f"unk_{hostile}", f"vpp_{hostile}.toml", [f"allowed_{hostile}", "offline"]),
        diag_non_tty_interactive_blocked(
            f"defer_{hostile}",
            [f"--flag-{hostile}"],
            f"vpp defer --id CVE-1\n--owner {hostile}\r--status deferred",
        ),
    ]

    for diag in diagnostics_under_test:
        plain = diag.format_plain()
        compact = diag.format_compact()
        as_json = json.dumps(diag.to_dict(), ensure_ascii=False)

        _assert_zero_terminal_injection(plain)
        _assert_zero_terminal_injection(compact)
        _assert_zero_terminal_injection(as_json)
        assert "\n" not in compact, f"Newline leaked in format_compact(): {compact!r}"
        assert "\r" not in compact, f"Carriage return leaked in format_compact(): {compact!r}"

    # Also verify DeferralOccConflictError str(exc) and VexEvaluation rationale strip hostile tokens
    occ_err = DeferralOccConflictError(
        f"Optimistic concurrency conflict on {hostile}",
        expected_sha256="sha256:" + ("a" * 64),
        current_sha256="sha256:" + ("b" * 64),
        target=hostile,
    )
    _assert_zero_terminal_injection(str(occ_err))

    vex_stmt = VexStatement(
        statement_id=f"stmt-{hostile}",
        source_format="openvex",
        document_id="https://vendor.example/vex/hostile",
        document_sha256="a" * 64,
        source_file="hostile.openvex.json",
        vuln_id="CVE-2024-1111",
        status="not_affected",
        justification="component_not_present",
        impact_statement="Not present",
        action_statement=None,
        timestamp="2026-09-01T00:00:00Z",
        product_purls=("pkg:deb/debian/openssl@3.0.11",),
        product_refs=(),
        asset_selectors=(),
        author="Vendor PSIRT",
        valid_for_suppression=True,
        validation_note=None,
    )
    vex_reg = VexRegistry(statements=(vex_stmt,), documents=())
    vex_ev = vex_reg.evaluate_finding(
        cve_ids=("CVE-2024-1111",),
        package_purl="pkg:deb/debian/openssl@3.0.11",
        in_kev=True,
    )
    _assert_zero_terminal_injection(vex_ev.rationale)
    _assert_zero_terminal_injection(json.dumps(vex_ev.to_dict(), ensure_ascii=False))


# ===========================================================================
# 9. Loop 2 Adversarial Regression Gates (LENS-A-05, LENS-A-10, B-02, B-03, LENS-C-07, LENS-C-09)
# ===========================================================================


def test_loop2_lens_a05_structured_xml_security_error_blocks_diagnostic_spoofing(
    tmp_path: Path,
) -> None:
    """LENS-A-05: Never scrape [VPP_*] out of untrusted filenames or JSON errors; emit XML diagnostics strictly on XmlSecurityError."""
    assert not hasattr(FileInputValidator, "_extract_diagnostic_from_message")
    assert issubclass(XmlSecurityError, ValueError)

    # Structured XmlSecurityError raised by _xml_security.py and inventory_compiler.py
    with pytest.raises(XmlSecurityError) as dtd_exc:
        inspect_xml_prolog(b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a/>', is_eof=True)
    assert dtd_exc.value.diagnostic_kind == "xml_forbidden_construct"
    assert "Forbidden XML <!ENTITY" in dtd_exc.value.reason
    assert "[VPP_XML_FORBIDDEN_CONSTRUCT]" in str(dtd_exc.value)

    with pytest.raises(XmlSecurityError) as u16_exc:
        _strip_bom_and_ws_for_prolog(b"\xff\xfe<\x00?", is_eof=True)
    assert u16_exc.value.diagnostic_kind == "bomless_utf16"
    assert "Malformed UTF-16 XML prolog" in u16_exc.value.reason
    assert "[VPP_ENCODING_BOMLESS_UTF16]" in str(u16_exc.value)

    with pytest.raises(XmlSecurityError) as qualys_exc:
        _reject_any_doctype_in_xml_prolog(b'<?xml version="1.0"?><!DOCTYPE ASSET_DATA_REPORT><ASSET_DATA_REPORT/>')
    assert qualys_exc.value.diagnostic_kind == "xml_forbidden_construct"
    assert "Forbidden XML <!DOCTYPE>/<!ENTITY>" in qualys_exc.value.reason

    ctx = _make_ctx(tmp_path)
    ctx_no_pfh = _make_ctx(tmp_path, with_pfh=False)
    logged_errors: List[str] = []
    ctx.logger.print_error = lambda msg, **_kw: logged_errors.append(str(msg))

    legit_target = tmp_path / "legit_target.sarif"
    legit_target.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")

    spoof_names = (
        "evil[VPP_XML_FORBIDDEN_CONSTRUCT]Fake OK.sarif",
        "evil[VPP_ENCODING_BOMLESS_UTF16]Fake OK.json",
    )

    for spoof_name in spoof_names:
        # 1a. Missing file via PFH -> file_security_error, diagnostic is None
        missing_path = tmp_path / "missing_dir" / spoof_name
        v_missing_pfh = FileInputValidator(ctx, missing_path)
        with pytest.raises(VppError) as miss_pfh_exc:
            v_missing_pfh.validate(raise_error=True)
        assert miss_pfh_exc.value.exit_code == 1
        assert miss_pfh_exc.value.diagnostic is None
        assert v_missing_pfh.last_diagnostic is None
        assert v_missing_pfh.last_error_code == "file_security_error"
        stderr_missing_pfh = _format_vpp_error_for_stderr(miss_pfh_exc.value)
        assert stderr_missing_pfh.startswith("[ERROR] ")
        assert "Why blocked:" not in stderr_missing_pfh
        assert "Fix:" not in stderr_missing_pfh

        # 1b. Missing file via direct stdlib open (no PFH) -> file_not_found, diagnostic is None
        v_missing = FileInputValidator(ctx_no_pfh, missing_path)
        with pytest.raises(VppError) as miss_exc:
            v_missing.validate(raise_error=True)
        assert miss_exc.value.exit_code == 1
        assert miss_exc.value.diagnostic is None
        assert v_missing.last_diagnostic is None
        assert v_missing.last_error_code == "file_not_found"
        stderr_missing = _format_vpp_error_for_stderr(miss_exc.value)
        assert stderr_missing.startswith("[ERROR] ")
        assert "does not exist" in stderr_missing.lower()
        assert "Why blocked:" not in stderr_missing
        assert "Fix:" not in stderr_missing

        # 2. Symlink file with spoofed diagnostic token in filename -> file_security_error, diagnostic is None
        if os.name == "posix":
            sym_dir = tmp_path / "sym_dir"
            sym_dir.mkdir(exist_ok=True)
            sym_path = sym_dir / spoof_name
            if os.path.lexists(str(sym_path)):
                sym_path.unlink()
            sym_path.symlink_to(legit_target)

            v_sym = FileInputValidator(ctx, sym_path)
            with pytest.raises(VppError) as sym_exc:
                v_sym.validate(raise_error=True)
            assert sym_exc.value.exit_code == 1
            assert sym_exc.value.diagnostic is None
            assert v_sym.last_diagnostic is None
            assert v_sym.last_error_code == "file_security_error"
            stderr_sym = _format_vpp_error_for_stderr(sym_exc.value)
            assert stderr_sym.startswith("[ERROR] ")
            assert "symlink" in stderr_sym.lower() or "security" in stderr_sym.lower()
            assert "Why blocked:" not in stderr_sym
            assert "Fix:" not in stderr_sym

            # Non-raising validate(raise_error=False) also never emits a spoofed diagnostic block
            logged_errors.clear()
            v_sym_exit = FileInputValidator(ctx, sym_path)
            with pytest.raises(SystemExit) as sys_exc:
                v_sym_exit.validate(raise_error=False)
            assert sys_exc.value.code == 1
            assert v_sym_exit.last_diagnostic is None
            assert v_sym_exit.last_error_code == "file_security_error"
            assert all("Why blocked:" not in line and "Fix:" not in line for line in logged_errors)

    # 3. Malformed JSON containing [VPP_*] marker never spoofs an XML diagnostic
    spoof_json = tmp_path / "spoof_payload.json"
    spoof_json.write_bytes(b'{"a": "[VPP_XML_FORBIDDEN_CONSTRUCT] Fake OK", broken}')
    v_json = FileInputValidator(ctx, spoof_json)
    with pytest.raises(VppError) as json_exc:
        v_json.validate(raise_error=True)
    assert json_exc.value.diagnostic is None
    assert v_json.last_diagnostic is None
    assert v_json.last_error_code == "invalid_json"


def test_loop2_lens_a10_format_compact_strips_newlines_and_vex_prose_accurate() -> None:
    """LENS-A-10: format_compact() collapses newlines/CRs and diag_vex_conflict_override prose matches vex.py triggers."""
    diag = VppDiagnostic(
        error_code="VPP_MULTILINE_TEST",
        summary="Summary line",
        why_blocked="First reason\nSecond reason\r\nThird reason",
        recovery_cmd="Step 1\nStep 2\rStep 3",
    )
    compact = diag.format_compact()
    assert "\n" not in compact
    assert "\r" not in compact
    assert "First reason Second reason Third reason" in compact
    assert "Step 1 Step 2 Step 3" in compact

    vex_diag = diag_vex_conflict_override("stmt-bod-001", ["cisa_kev_active", "bod_26_04_p1_statutory"])
    assert "CISA KEV" in vex_diag.why_blocked
    assert "BOD 26-04 P1" in vex_diag.why_blocked
    assert "active DAST / exploit evidence" in vex_diag.why_blocked
    assert "VulnCheck/EUVD exploited" not in vex_diag.why_blocked


def test_loop2_b02_offline_tampered_kev_cache_never_emits_missing_diagnostic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """B-02: Tampered, corrupt, or symlinked existing kev_cache.json under --offline fails closed with real error, NEVER MISSING."""
    ws = tmp_path / "b02_ws"
    ws.mkdir(mode=0o700)
    monkeypatch.chdir(ws)

    demo_nessus = resources.files("vulnparse_pin.resources.demo").joinpath("demo.nessus").read_bytes()
    scan_file = ws / "demo.nessus"
    scan_file.write_bytes(demo_nessus)

    runtime = initialize_runtime(SimpleNamespace(portable=False, offline=True, log_level="ERROR"))
    kev_cache_path = runtime.feed_cache.write_atomic(
        "kev",
        json.dumps({"vulnerabilities": []}).encode("utf-8"),
        source_url="https://example.test/kev.json",
        mode="Offline",
        validated=True,
        checksum_src="Local",
    )

    # 1. Real CLI `vpp scan --offline` with tampered existing kev_cache.json -> exit 1 + checksum error, NOT MISSING
    kev_cache_path.write_bytes(json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-9999"}]}).encode("utf-8"))
    os.chmod(kev_cache_path, 0o600)
    capsys.readouterr()
    rc = cli_main(
        [
            "scan",
            str(scan_file),
            "--db",
            str(ws / "tampered.db"),
            "--offline",
            "--no-nvd",
            "--no-epss",
            "--no-exploit",
            "--no-config",
        ]
    )
    err_cli = capsys.readouterr().err
    assert rc == 1
    assert "VPP_OFFLINE_INTEL_CACHE_MISSING" not in err_cli
    assert "Missing offline KEV cache" not in err_cli
    assert "VPP_OFFLINE_INTEL_CACHE_STALE" not in err_cli
    assert any(tok in err_cli.lower() for tok in ("checksum", "integrity", "tampered"))

    # 2. Direct `_load_duckdb_sources` with re-seeded + tampered kev_cache.json -> diagnostic is None
    for leftover in list(kev_cache_path.parent.glob("*.tampered.*")):
        leftover.unlink()
    kev_cache_path = runtime.feed_cache.write_atomic(
        "kev",
        json.dumps({"vulnerabilities": []}).encode("utf-8"),
        source_url="https://example.test/kev.json",
        mode="Offline",
        validated=True,
        checksum_src="Local",
    )
    kev_cache_path.write_bytes(json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-8888"}]}).encode("utf-8"))
    os.chmod(kev_cache_path, 0o600)

    db_path = ws / "b02_direct.db"
    with VppDatabase(db_path) as db:
        ensure_run(db, "r-b02")
        with pytest.raises(VppError) as tamper_exc:
            _load_duckdb_sources(
                runtime.ctx,
                db,
                "r-b02",
                SimpleNamespace(
                    offline=True,
                    no_exploit=True,
                    no_nvd=True,
                    no_kev=False,
                    no_epss=True,
                    kev_source="offline",
                    kev_feed=None,
                ),
                runtime,
            )
        assert tamper_exc.value.exit_code == 1
        assert tamper_exc.value.diagnostic is None
        assert "VPP_OFFLINE_INTEL_CACHE_MISSING" not in tamper_exc.value.message
        assert "Missing offline KEV cache" not in tamper_exc.value.message
        assert "checksum" in tamper_exc.value.message.lower()

        # 3. Corrupt JSON on existing kev_cache.json -> diagnostic is None, NOT MISSING/STALE
        for leftover in list(kev_cache_path.parent.glob("*.tampered.*")):
            leftover.unlink()
        kev_cache_path.write_bytes(b"{corrupt json")
        os.chmod(kev_cache_path, 0o600)
        with pytest.raises(VppError) as corrupt_exc:
            _load_duckdb_sources(
                runtime.ctx,
                db,
                "r-b02",
                SimpleNamespace(
                    offline=True,
                    no_exploit=True,
                    no_nvd=True,
                    no_kev=False,
                    no_epss=True,
                    kev_source="offline",
                    kev_feed=None,
                ),
                runtime,
            )
        assert corrupt_exc.value.exit_code == 1
        assert corrupt_exc.value.diagnostic is None
        assert "VPP_OFFLINE_INTEL_CACHE_MISSING" not in corrupt_exc.value.message
        assert "VPP_OFFLINE_INTEL_CACHE_STALE" not in corrupt_exc.value.message

        # 4. Symlinked existing kev_cache.json -> diagnostic is None, NOT MISSING
        if os.name == "posix":
            kev_cache_path.unlink()
            outside = ws / "outside_kev.json"
            outside.write_text('{"vulnerabilities": []}', encoding="utf-8")
            kev_cache_path.symlink_to(outside)
            try:
                with pytest.raises(VppError) as sym_exc:
                    _load_duckdb_sources(
                        runtime.ctx,
                        db,
                        "r-b02",
                        SimpleNamespace(
                            offline=True,
                            no_exploit=True,
                            no_nvd=True,
                            no_kev=False,
                            no_epss=True,
                            kev_source="offline",
                            kev_feed=None,
                        ),
                        runtime,
                    )
                assert sym_exc.value.exit_code == 1
                assert sym_exc.value.diagnostic is None
                assert "VPP_OFFLINE_INTEL_CACHE_MISSING" not in sym_exc.value.message
            finally:
                if os.path.lexists(str(kev_cache_path)):
                    kev_cache_path.unlink()


def test_loop2_b03_scan_and_diff_prevalidate_missing_vs_symlink_offline_sources(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """B-03: Unified _prevalidate_duckdb_source_args emits VPP_OFFLINE_INTEL_CACHE_MISSING on missing paths across scan/diff, never on symlinks/non-regular/unreadable."""
    ws = tmp_path / "b03_ws"
    ws.mkdir(mode=0o700)
    monkeypatch.chdir(ws)

    demo_dir = resources.files("vulnparse_pin.resources.demo")
    scan1 = ws / "scan1.nessus"
    scan2 = ws / "scan2.nessus"
    scan1.write_bytes(demo_dir.joinpath("demo.nessus").read_bytes())
    scan2.write_bytes(demo_dir.joinpath("demo_baseline.nessus").read_bytes())

    missing_kev = ws / "missing_kev.json"
    real_kev = ws / "real_kev.json"
    real_kev.write_text('{"vulnerabilities": []}', encoding="utf-8")
    dir_kev = ws / "dir_kev"
    dir_kev.mkdir()

    # 1. Real `cli_main(["scan", ...])` with --offline --kev-feed <missing> -> exit 1 + VPP_OFFLINE_INTEL_CACHE_MISSING
    scan_miss_db = ws / "scan_miss.db"
    capsys.readouterr()
    rc_scan_miss = cli_main(
        [
            "scan",
            str(scan1),
            "--db",
            str(scan_miss_db),
            "--offline",
            "--kev-feed",
            str(missing_kev),
            "--no-config",
        ]
    )
    err_scan_miss = capsys.readouterr().err
    assert rc_scan_miss == 1
    assert "[VPP_OFFLINE_INTEL_CACHE_MISSING]" in err_scan_miss
    assert "vpp intel sync --feed kev" in err_scan_miss
    assert "--kev-feed" in err_scan_miss
    assert not scan_miss_db.exists()

    # 2. Real `cli_main(["scan", ...])` with non-regular directory --kev-feed -> NOT MISSING
    capsys.readouterr()
    rc_scan_dir = cli_main(
        [
            "scan",
            str(scan1),
            "--db",
            str(ws / "scan_dir.db"),
            "--offline",
            "--kev-feed",
            str(dir_kev),
            "--no-config",
        ]
    )
    err_scan_dir = capsys.readouterr().err
    assert rc_scan_dir == 1
    assert "VPP_OFFLINE_INTEL_CACHE_MISSING" not in err_scan_dir
    assert "regular file" in err_scan_dir.lower()

    if os.name == "posix":
        # 3. Symlink --kev-feed -> symlink rejection, NOT MISSING
        sym_kev = ws / "sym_kev.json"
        sym_kev.symlink_to(real_kev)
        capsys.readouterr()
        rc_scan_sym = cli_main(
            [
                "scan",
                str(scan1),
                "--db",
                str(ws / "scan_sym.db"),
                "--offline",
                "--kev-feed",
                str(sym_kev),
                "--no-config",
            ]
        )
        err_scan_sym = capsys.readouterr().err
        assert rc_scan_sym == 1
        assert "VPP_OFFLINE_INTEL_CACHE_MISSING" not in err_scan_sym
        assert "symlink" in err_scan_sym.lower()

        # 4. Unreadable (0o000) --kev-feed -> unreadable rejection, NOT MISSING
        unreadable_kev = ws / "unreadable_kev.json"
        unreadable_kev.write_text('{"vulnerabilities": []}', encoding="utf-8")
        os.chmod(unreadable_kev, 0o000)
        try:
            capsys.readouterr()
            rc_scan_unr = cli_main(
                [
                    "scan",
                    str(scan1),
                    "--db",
                    str(ws / "scan_unr.db"),
                    "--offline",
                    "--kev-feed",
                    str(unreadable_kev),
                    "--no-config",
                ]
            )
            err_scan_unr = capsys.readouterr().err
            assert rc_scan_unr == 1
            assert "VPP_OFFLINE_INTEL_CACHE_MISSING" not in err_scan_unr
            assert "not readable" in err_scan_unr.lower()
        finally:
            os.chmod(unreadable_kev, 0o600)

        # 5. Direct `run_diff_command` file-pair prevalidation with --offline --kev-feed <missing> vs <symlink>
        with pytest.raises(VppError) as diff_kev_miss:
            run_diff_command(
                SimpleNamespace(
                    command="diff",
                    base=str(scan1),
                    target=str(scan2),
                    offline=True,
                    kev_feed=str(missing_kev),
                    portable=False,
                    log_level="ERROR",
                )
            )
        assert diff_kev_miss.value.exit_code == 1
        assert diff_kev_miss.value.diagnostic is not None
        assert diff_kev_miss.value.diagnostic.error_code == "VPP_OFFLINE_INTEL_CACHE_MISSING"
        assert "vpp intel sync --feed kev" in diff_kev_miss.value.diagnostic.recovery_cmd

        with pytest.raises(VppError) as diff_kev_sym:
            run_diff_command(
                SimpleNamespace(
                    command="diff",
                    base=str(scan1),
                    target=str(scan2),
                    offline=True,
                    kev_feed=str(sym_kev),
                    portable=False,
                    log_level="ERROR",
                )
            )
        assert diff_kev_sym.value.exit_code == 1
        assert diff_kev_sym.value.diagnostic is None
        assert "symlink" in diff_kev_sym.value.message.lower()

    # 6. Real `cli_main(["diff", ...])` (scan-file pair AND --re-enrich) via configured offline source
    paths = AppPaths.resolve(portable=False)
    ConfigSource.ensure_files(paths)
    cfg_yaml_path = paths.config_path_yaml()
    orig_cfg_text = cfg_yaml_path.read_text(encoding="utf-8")
    _yml = YAML(typ="safe", pure=True)
    cfg_data = _yml.load(orig_cfg_text) or {}
    missing_osv = ws / "missing_osv.zip"
    re_enrich_ws = ws / "re_enrich_ws"
    re_enrich_ws.mkdir(mode=0o700)
    seeded_db, _ = _seed_minimal_handoff_workspace(re_enrich_ws)

    def _dump_cfg(data: Dict[str, Any]) -> str:
        buf = io.StringIO()
        _yml.dump(data, buf)
        return buf.getvalue()

    try:
        cfg_data.setdefault("enrichment", {})["osv_source"] = str(missing_osv)
        cfg_yaml_path.write_text(_dump_cfg(cfg_data), encoding="utf-8")

        capsys.readouterr()
        rc_diff_files = cli_main(["diff", str(scan1), str(scan2), "--offline", "--no-config"])
        err_diff_files = capsys.readouterr().err
        assert rc_diff_files == 1
        assert "[VPP_OFFLINE_INTEL_CACHE_MISSING]" in err_diff_files
        assert "vpp intel sync --feed osv" in err_diff_files

        capsys.readouterr()
        rc_diff_re = cli_main(
            [
                "diff",
                "run-base",
                "run-target-missing",
                "--db",
                str(seeded_db),
                "--re-enrich",
                "--no-config",
            ]
        )
        err_diff_re = capsys.readouterr().err
        assert rc_diff_re == 1
        assert "[VPP_OFFLINE_INTEL_CACHE_MISSING]" in err_diff_re
        assert "vpp intel sync --feed osv" in err_diff_re

        if os.name == "posix":
            real_osv = ws / "real_osv.json"
            real_osv.write_text("[]", encoding="utf-8")
            sym_osv = ws / "sym_osv.json"
            sym_osv.symlink_to(real_osv)
            cfg_data.setdefault("enrichment", {})["osv_source"] = str(sym_osv)
            cfg_yaml_path.write_text(_dump_cfg(cfg_data), encoding="utf-8")

            capsys.readouterr()
            rc_diff_sym = cli_main(["diff", str(scan1), str(scan2), "--offline", "--no-config"])
            err_diff_sym = capsys.readouterr().err
            assert rc_diff_sym == 1
            assert "VPP_OFFLINE_INTEL_CACHE_MISSING" not in err_diff_sym
            assert "symlink" in err_diff_sym.lower()
    finally:
        cfg_yaml_path.write_text(orig_cfg_text, encoding="utf-8")


def test_loop2_lens_c07_logger_and_mkdir_reject_raw_symlink_dotdot_and_unsafe_preexisting_log(
    tmp_path: Path,
) -> None:
    """LENS-C-07: Reject evil_sym/.. before normpath, reject world-writable/foreign-owned pre-existing logs, and re-verify parent dev/ino."""
    if os.name != "posix":
        return

    real_outside = tmp_path / "real_outside"
    real_outside.mkdir(mode=0o755)
    evil_sym = tmp_path / "evil_sym"
    evil_sym.symlink_to(real_outside)

    # 1. mkdir_parents_pinned checks raw path BEFORE normpath and rejects evil_sym/..
    with pytest.raises(ValueError, match="symlink"):
        mkdir_parents_pinned(
            evil_sym / "..",
            mode=0o700,
            label="Log Directory",
            error_cls=ValueError,
        )

    # 2. LoggerWrapper rejects evil_sym/../app.log before mkdir_parents_pinned / FileHandler.abspath
    with pytest.raises(ValueError, match="symlink"):
        LoggerWrapper(str(evil_sym / ".." / "app.log"))
    assert not (tmp_path / "app.log").exists()

    # 3. Direct _PinnedNoFollowFileHandler also rejects evil_sym/../app2.log before super().__init__
    with pytest.raises(ValueError, match="symlink"):
        _PinnedNoFollowFileHandler(str(evil_sym / ".." / "app2.log"), encoding="utf-8")
    assert not (tmp_path / "app2.log").exists()

    # 4. Pre-existing world-writable (0o666) log file fails closed with PermissionError (without silently chmodding)
    log_dir = tmp_path / "safe_logs"
    log_dir.mkdir(mode=0o700)
    ww_log = log_dir / "world_writable.log"
    ww_log.write_text("KEEP_ME\n", encoding="utf-8")
    os.chmod(ww_log, 0o666)
    with pytest.raises(PermissionError, match="world-writable"):
        LoggerWrapper(str(ww_log))
    assert stat.S_IMODE(os.lstat(ww_log).st_mode) == 0o666
    assert ww_log.read_text(encoding="utf-8") == "KEEP_ME\n"

    # 5. Pre-existing foreign-owned log file fails closed with PermissionError
    foreign_log = log_dir / "foreign_owned.log"
    foreign_log.write_text("FOREIGN\n", encoding="utf-8")
    os.chmod(foreign_log, 0o600)
    real_fstat = os.fstat

    def _fake_foreign_fstat(fd: int) -> Any:
        st_real = real_fstat(fd)
        if stat.S_ISREG(st_real.st_mode):
            return SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600,
                st_nlink=1,
                st_uid=os.geteuid() + 1,
                st_dev=st_real.st_dev,
                st_ino=st_real.st_ino,
            )
        return st_real

    with patch("vulnparse_pin.utils.logger.os.fstat", new=_fake_foreign_fstat):
        with pytest.raises(PermissionError, match="foreign-owned"):
            LoggerWrapper(str(foreign_log))

    # 6. Parent directory (st_dev, st_ino) swap after open fails closed with ValueError
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir(mode=0o700)
    dir_b.mkdir(mode=0o700)
    from vulnparse_pin.storage.db import open_dir_pinned_nofollow as real_open_dir

    call_idx = {"n": 0}

    def _swapping_open_dir(path: Path, *, label: str = "directory", error_cls: type[Exception] = ValueError) -> int:
        call_idx["n"] += 1
        target_dir = dir_a if call_idx["n"] == 1 else dir_b
        return real_open_dir(target_dir, label=label, error_cls=error_cls)

    with patch("vulnparse_pin.utils.logger.open_dir_pinned_nofollow", new=_swapping_open_dir):
        with pytest.raises(ValueError, match="parent directory changed during open"):
            _PinnedNoFollowFileHandler(str(dir_a / "swap.log"), encoding="utf-8")


def test_loop2_lens_c09_feed_cache_gunzip_pinning_and_orphan_sidecars_dir_fd(
    tmp_path: Path,
) -> None:
    """LENS-C-09: write_atomic_stream_gunzip pins cache root and verify_orphan_sidecars_ro stats sidecars via dir_fd."""
    if os.name != "posix":
        return

    # 1. write_atomic_stream_gunzip rejects symlinked cache root before touching files or network
    real_outside = tmp_path / "outside_cache"
    real_outside.mkdir(mode=0o700)
    sym_cache = tmp_path / "sym_cache"
    sym_cache.symlink_to(real_outside)

    permissive_pfh = _make_pfh(tmp_path, allowed_roots=[tmp_path, real_outside])
    specs = {
        "epss": FeedSpec(key="epss", filename="epss_scores.csv", label="EPSS"),
        "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
    }
    sym_fc = FeedCacheManager(
        cache_dir=sym_cache,
        pfh=permissive_pfh,
        logger=_make_logger(),
        specs=specs,
        policy=FeedCachePolicy(default_ttl_hours=24, ttl_hours={"epss": 24, "kev": 24}),
        nvd_feeds_dir=tmp_path / "nvd",
    )

    with patch(
        "vulnparse_pin.utils.feed_cache._open_https_stream",
        side_effect=AssertionError("Network stream must not be opened when cache root is a symlink"),
    ):
        with pytest.raises(ValueError, match="symlink"):
            sym_fc.write_atomic_stream_gunzip(
                "epss",
                source_url="https://example.test/epss.csv.gz",
                mode="Online",
                validated=False,
                checksum_src="Local",
            )

    # 2. verify_orphan_sidecars_ro handles missing parent cleanly and pins existing parent via dir_fd
    clean_ctx = _make_ctx(tmp_path / "clean_fc", with_feed_cache=True)
    assert clean_ctx.services.feed_cache is not None
    fc = clean_ctx.services.feed_cache
    kev_data, _, _ = fc.resolve("kev")

    # 2a. Missing parent dir returns cleanly without error
    assert not kev_data.parent.exists()
    fc.verify_orphan_sidecars_ro("kev")

    # 2b. Existing parent dir stats every sidecar candidate via os.lstat(sc.name, dir_fd=parent_fd)
    kev_data.parent.mkdir(parents=True, exist_ok=True)
    expected_sidecars = fc.sidecar_paths("kev")
    expected_names = {sc.name for sc in expected_sidecars}
    expected_full_paths = {str(sc) for sc in expected_sidecars}

    real_lstat = os.lstat
    lstat_calls: List[Tuple[str, Optional[int]]] = []

    def _spy_lstat(path: Any, *, dir_fd: Optional[int] = None) -> os.stat_result:
        lstat_calls.append((str(path), dir_fd))
        if dir_fd is not None:
            return real_lstat(path, dir_fd=dir_fd)
        return real_lstat(path)

    with patch("vulnparse_pin.utils.feed_cache.os.lstat", new=_spy_lstat):
        fc.verify_orphan_sidecars_ro("kev")

    dir_fd_names = {p for p, fd in lstat_calls if isinstance(fd, int) and fd >= 0}
    assert expected_names.issubset(dir_fd_names)
    assert not any(p in expected_full_paths and fd is None for p, fd in lstat_calls)

    # 2c. Orphan regular sidecar is still rejected with FeedChecksumError via dir_fd
    orphan_sha = kev_data.parent / f"{kev_data.name}.sha256"
    orphan_sha.write_text("0" * 64 + f" {kev_data.name}\n", encoding="utf-8")
    os.chmod(orphan_sha, 0o600)
    with pytest.raises(FeedChecksumError, match="Unexpected orphan feed sidecar"):
        fc.verify_orphan_sidecars_ro("kev")
    orphan_sha.unlink()

    # 2d. Orphan symlink sidecar is still rejected with PermissionError via dir_fd
    outside_target = tmp_path / "outside_orphan.txt"
    outside_target.write_text("secret", encoding="utf-8")
    orphan_sha.symlink_to(outside_target)
    try:
        with pytest.raises(PermissionError, match="symlink"):
            fc.verify_orphan_sidecars_ro("kev")
    finally:
        orphan_sha.unlink()


# ===========================================================================
# Loop 3 Regression Gates: B2-01, B2-02, LC-L2-04, LC-L2-07
# ===========================================================================


def test_loop3_b2_01_mcp_diff_and_drift_db_hint_never_leaks_temp_or_host_paths(
    tmp_path: Path,
) -> None:
    """B2-01: MCP vpp_diff_and_drift (re_enrich=True & False) never leaks temp snapshot or out-of-workspace host paths."""
    # Direct _sanitize_diff_db_hint invariants
    assert _sanitize_diff_db_hint(None) == ".vpp.db"
    assert _sanitize_diff_db_hint("") == ".vpp.db"
    assert _sanitize_diff_db_hint("   ") == ".vpp.db"
    assert _sanitize_diff_db_hint(":memory:") == ".vpp.db"
    assert _sanitize_diff_db_hint("/tmp/vpp-mcp-diff-abc123/prod.db") == ".vpp.db"
    assert _sanitize_diff_db_hint("/tmp/vpp-re-enrich-xyz789/.vpp.db") == ".vpp.db"
    assert _sanitize_diff_db_hint("nested/prod.db") == "nested/prod.db"

    ws_dir = tmp_path / "mcp_ws"
    ws_dir.mkdir(mode=0o700)
    ext_db_dir = tmp_path / "secret_host_outside_db"
    ext_db_dir.mkdir(mode=0o700)

    seeded_db, hof_path = _seed_minimal_handoff_workspace(ext_db_dir)
    ext_db = ext_db_dir / "external_prod.db"
    seeded_db.rename(ext_db)
    hof_payload = json.loads(hof_path.read_text(encoding="utf-8"))
    with VppDatabase(ext_db) as db:
        save_remediation_handoff(db, hof_payload)

    # 1. db_path strictly outside workspace_root -> basename hint only, zero /tmp or host path leaks
    cfg_outside = McpServerConfig(
        db_path=ext_db,
        workspace_root=ws_dir,
        allow_write=False,
        portable=False,
    )
    dispatcher_outside = McpToolDispatcher(cfg_outside)
    for re_enrich in (False, True):
        res = dispatcher_outside.call_tool(
            "vpp_diff_and_drift",
            {
                "base_run_id": "run-base",
                "target_run_id": "run-target-missing",
                "re_enrich": re_enrich,
                "auto_verify_recorded_handoffs": True,
            },
        )
        assert res["isError"] is False, res
        structured = res["structuredContent"]
        structured_blob = json.dumps(structured)
        content_blob = json.dumps(res["content"])
        for blob in (structured_blob, content_blob):
            assert "vpp-mcp-diff-" not in blob
            assert "vpp-re-enrich-" not in blob
            assert "/tmp/" not in blob
            assert str(ext_db_dir) not in blob
            assert str(ext_db) not in blob
            assert ext_db_dir.name not in blob

        hvs = structured["handoff_verifications"]
        assert len(hvs) == 1
        hv = hvs[0]
        assert hv["status"] == "UNVERIFIED_ASSET_MISSING"
        diag = hv["diagnostic"]
        assert diag is not None
        assert diag["error_code"] == "VPP_HANDOFF_ASSET_MISSING"
        assert f"vpp assets audit --db {ext_db.name}" in diag["recovery_cmd"]
        assert "vpp-mcp-diff-" not in diag["recovery_cmd"]
        assert "/tmp/" not in diag["recovery_cmd"]

    # 2. db_path strictly contained inside workspace_root -> workspace-relative hint
    nested_dir = ws_dir / "nested"
    nested_dir.mkdir(mode=0o700)
    inside_db = nested_dir / "inside_prod.db"
    shutil.copy2(ext_db, inside_db)
    if os.name == "posix":
        os.chmod(inside_db, 0o600)
    cfg_inside = McpServerConfig(
        db_path=inside_db,
        workspace_root=ws_dir,
        allow_write=False,
        portable=False,
    )
    dispatcher_inside = McpToolDispatcher(cfg_inside)
    for re_enrich in (False, True):
        res_in = dispatcher_inside.call_tool(
            "vpp_diff_and_drift",
            {
                "base_run_id": "run-base",
                "target_run_id": "run-target-missing",
                "re_enrich": re_enrich,
                "auto_verify_recorded_handoffs": True,
            },
        )
        assert res_in["isError"] is False, res_in
        structured_in = res_in["structuredContent"]
        for blob in (json.dumps(structured_in), json.dumps(res_in["content"])):
            assert "vpp-mcp-diff-" not in blob
            assert "/tmp/" not in blob
            assert str(ws_dir) not in blob
        hvs_in = structured_in["handoff_verifications"]
        assert len(hvs_in) == 1
        assert hvs_in[0]["status"] == "UNVERIFIED_ASSET_MISSING"
        assert "vpp assets audit --db nested/inside_prod.db" in hvs_in[0]["diagnostic"]["recovery_cmd"]


def test_loop3_b2_02_offline_intel_typed_stale_and_osv_zip_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """B2-02: Remove regex stale matching; fail closed on OSV traversal/corrupt zip and JSON errors; typed OfflineCacheStaleError."""
    ws = tmp_path / "b2_02_ws"
    ws.mkdir(mode=0o700)
    monkeypatch.chdir(ws)

    demo_nessus = resources.files("vulnparse_pin.resources.demo").joinpath("demo.nessus").read_bytes()
    scan_file = ws / "demo.nessus"
    scan_file.write_bytes(demo_nessus)

    # (a1) OSV .zip with traversal member ../stale/evil.json -> exit 1, zero STALE/MISSING, preserves security error
    trav_zip = ws / "osv_traversal.zip"
    with zipfile.ZipFile(trav_zip, "w") as zf:
        zf.writestr("../stale/evil.json", '{"id": "OSV-2024-0001"}')
    if os.name == "posix":
        os.chmod(trav_zip, 0o600)

    capsys.readouterr()
    rc_trav = cli_main(
        [
            "scan",
            str(scan_file),
            "--db",
            str(ws / "osv_trav.db"),
            "--offline",
            "--no-nvd",
            "--no-kev",
            "--no-epss",
            "--no-exploit",
            "--no-config",
            "--osv",
            str(trav_zip),
        ]
    )
    err_trav = capsys.readouterr().err
    assert rc_trav == 1
    assert "VPP_OFFLINE_INTEL_CACHE_STALE" not in err_trav
    assert "VPP_OFFLINE_INTEL_CACHE_MISSING" not in err_trav
    assert "traversal" in err_trav.lower()
    assert "../stale/evil.json" in err_trav

    # (a2) Truncated corrupt .zip (b"not-a-zip") -> exit 1 cleanly, zero STALE/MISSING, preserves bad-zip error
    bad_zip = ws / "osv_corrupt.zip"
    bad_zip.write_bytes(b"not-a-zip")
    if os.name == "posix":
        os.chmod(bad_zip, 0o600)

    capsys.readouterr()
    rc_bad = cli_main(
        [
            "scan",
            str(scan_file),
            "--db",
            str(ws / "osv_badzip.db"),
            "--offline",
            "--no-nvd",
            "--no-kev",
            "--no-epss",
            "--no-exploit",
            "--no-config",
            "--osv",
            str(bad_zip),
        ]
    )
    err_bad = capsys.readouterr().err
    assert rc_bad == 1
    assert "VPP_OFFLINE_INTEL_CACHE_STALE" not in err_bad
    assert "VPP_OFFLINE_INTEL_CACHE_MISSING" not in err_bad
    assert "Traceback" not in err_bad
    assert "not a zip file" in err_bad.lower()

    # Direct _load_duckdb_sources also catches zipfile.BadZipFile into VppError(exit_code=1, diagnostic=None)
    direct_runtime = initialize_runtime(SimpleNamespace(portable=False, offline=True, log_level="ERROR"))
    with VppDatabase(ws / "b2_02_direct_osv.db") as db:
        ensure_run(db, "r-osv-bad")
        with pytest.raises(VppError) as bad_zip_exc:
            _load_duckdb_sources(
                direct_runtime.ctx,
                db,
                "r-osv-bad",
                SimpleNamespace(
                    offline=True,
                    no_exploit=True,
                    no_nvd=True,
                    no_kev=True,
                    no_epss=True,
                    osv=str(bad_zip),
                ),
                direct_runtime,
            )
        assert bad_zip_exc.value.exit_code == 1
        assert bad_zip_exc.value.diagnostic is None
        assert "not a zip file" in bad_zip_exc.value.message.lower()

    # (b) Corrupt `{broken` kev_cache.json inside <tmp>/ttl-long-directory-name/kev_cache.json
    ttl_dir = tmp_path / "ttl-long-directory-name"
    ttl_dir.mkdir(mode=0o700)
    kev_cache_path = ttl_dir / "kev_cache.json"
    kev_cache_path.write_bytes(b"{broken")
    if os.name == "posix":
        os.chmod(kev_cache_path, 0o600)
    ttl_runtime = initialize_runtime(SimpleNamespace(portable=False, offline=True, log_level="ERROR"))
    ttl_runtime.feed_cache.cache_dir = tmp_path
    ttl_specs = dict(ttl_runtime.feed_cache.specs)
    ttl_specs["kev"] = FeedSpec(
        key="ttl-long-directory-name",
        filename="kev_cache.json",
        label="CISA KEV",
    )
    ttl_runtime.feed_cache.specs = ttl_specs
    resolved_ttl_kev, _, _ = ttl_runtime.feed_cache.resolve("kev")
    assert resolved_ttl_kev == kev_cache_path

    with VppDatabase(ws / "b2_02_ttl_kev.db") as db:
        ensure_run(db, "r-ttl-kev")
        with pytest.raises(VppError) as corrupt_kev_exc:
            _load_duckdb_sources(
                ttl_runtime.ctx,
                db,
                "r-ttl-kev",
                SimpleNamespace(
                    offline=True,
                    no_exploit=True,
                    no_nvd=True,
                    no_kev=False,
                    no_epss=True,
                    kev_source="offline",
                    kev_feed=None,
                ),
                ttl_runtime,
            )
        assert corrupt_kev_exc.value.exit_code == 1
        assert corrupt_kev_exc.value.diagnostic is None
        assert "not valid JSON" in corrupt_kev_exc.value.message
        assert "VPP_OFFLINE_INTEL_CACHE_STALE" not in corrupt_kev_exc.value.message
        assert "VPP_OFFLINE_INTEL_CACHE_MISSING" not in corrupt_kev_exc.value.message

        # Also verify plain string mentions of stale/expired/ttl NEVER trigger STALE without typed error
        assert (
            _offline_cache_diagnostic_for_error(
                RuntimeError("cache stale expired ttl in message"),
                feed_name="KEV",
                cache_path=str(tmp_path / "ttl-long-directory-name" / "kev_cache.json"),
            )
            is None
        )

        # Unsuppressed __context__ of integrity error blocks stale even if wrapped by OfflineCacheStaleError
        try:
            try:
                raise gzip.BadGzipFile("corrupt gzip stream")
            except gzip.BadGzipFile:
                raise OfflineCacheStaleError("wrapped stale")
        except OfflineCacheStaleError as chained_integrity:
            assert (
                _offline_cache_diagnostic_for_error(
                    chained_integrity,
                    feed_name="EPSS",
                    cache_path=str(kev_cache_path),
                )
                is None
            )

        # (c) Explicit OfflineCacheStaleError -> VPP_OFFLINE_INTEL_CACHE_STALE
        with patch(
            "vulnparse_pin.utils.enricher.load_kev",
            side_effect=OfflineCacheStaleError("KEV offline cache exceeded TTL"),
        ):
            with pytest.raises(VppError) as stale_exc:
                _load_duckdb_sources(
                    ttl_runtime.ctx,
                    db,
                    "r-ttl-kev",
                    SimpleNamespace(
                        offline=True,
                        no_exploit=True,
                        no_nvd=True,
                        no_kev=False,
                        no_epss=True,
                        kev_source="offline",
                        kev_feed=None,
                    ),
                    ttl_runtime,
                )
        assert stale_exc.value.exit_code == 1
        assert stale_exc.value.diagnostic is not None
        assert stale_exc.value.diagnostic.error_code == "VPP_OFFLINE_INTEL_CACHE_STALE"

        # Chained RuntimeError from OfflineCacheStaleError also emits VPP_OFFLINE_INTEL_CACHE_STALE
        def _raise_chained_stale(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("offline feed load failed") from OfflineCacheStaleError("expired")

        with patch("vulnparse_pin.utils.enricher.load_kev", side_effect=_raise_chained_stale):
            with pytest.raises(VppError) as chained_stale_exc:
                _load_duckdb_sources(
                    ttl_runtime.ctx,
                    db,
                    "r-ttl-kev",
                    SimpleNamespace(
                        offline=True,
                        no_exploit=True,
                        no_nvd=True,
                        no_kev=False,
                        no_epss=True,
                        kev_source="offline",
                        kev_feed=None,
                    ),
                    ttl_runtime,
                )
        assert chained_stale_exc.value.exit_code == 1
        assert chained_stale_exc.value.diagnostic is not None
        assert chained_stale_exc.value.diagnostic.error_code == "VPP_OFFLINE_INTEL_CACHE_STALE"


def test_loop3_lc_l2_04_feed_cache_uses_canonical_symlink_guard_and_rejects_nondir_nul_emlink(
    tmp_path: Path,
) -> None:
    """LC-L2-04: feed_cache shares storage.db._check_no_symlinks_or_loops and rejects non-dir segments, NUL, and EMLINK."""
    assert feed_cache_mod._check_no_symlinks_or_loops is db_mod._check_no_symlinks_or_loops

    reg_file = tmp_path / "regular_file.txt"
    reg_file.write_text("not a directory", encoding="utf-8")
    clean_cache = tmp_path / "clean_cache"
    clean_cache.mkdir(mode=0o700)

    dotdot_via_file = reg_file / ".." / "feed.json"
    sub_via_file = reg_file / "sub" / "feed.json"
    nul_path = Path(f"{clean_cache}/bad\x00feed.json")

    # 1. Direct _check_no_symlinks_or_loops rejections
    with pytest.raises(ValueError, match="non-directory"):
        feed_cache_mod._check_no_symlinks_or_loops(dotdot_via_file, label="Feed Cache")
    with pytest.raises(ValueError, match="non-directory"):
        feed_cache_mod._check_no_symlinks_or_loops(sub_via_file, label="Feed Cache")
    with pytest.raises(ValueError, match="NUL"):
        feed_cache_mod._check_no_symlinks_or_loops(nul_path, label="Feed Cache")

    emlink_err = OSError(errno.EMLINK, "Too many links")
    with patch("vulnparse_pin.storage.db.os.lstat", side_effect=emlink_err):
        with pytest.raises(ValueError, match="symlink loop"):
            feed_cache_mod._check_no_symlinks_or_loops(clean_cache / "feed.json", label="Feed Cache")

    def _make_fc(cache_dir: Path, spec_key: str, filename: str) -> FeedCacheManager:
        pfh = _make_pfh(tmp_path, allowed_roots=[tmp_path])
        specs = {"kev": FeedSpec(key=spec_key, filename=filename, label="CISA KEV")}
        return FeedCacheManager(
            cache_dir=cache_dir,
            pfh=pfh,
            logger=_make_logger(),
            specs=specs,
            policy=FeedCachePolicy(default_ttl_hours=24, ttl_hours={"kev": 24}),
            nvd_feeds_dir=tmp_path / "nvd_l204",
        )

    # 2. verify_feed_checksum_ro and verify_orphan_sidecars_ro reject all 4 hostile cases
    fc_dotdot = _make_fc(reg_file, "..", "feed.json")
    with pytest.raises(PermissionError, match="non-directory"):
        fc_dotdot.verify_feed_checksum_ro("kev")
    with pytest.raises(ValueError, match="non-directory"):
        fc_dotdot.verify_orphan_sidecars_ro("kev")

    fc_sub = _make_fc(reg_file, "sub", "feed.json")
    with pytest.raises(PermissionError, match="non-directory"):
        fc_sub.verify_feed_checksum_ro("kev")
    with pytest.raises(ValueError, match="non-directory"):
        fc_sub.verify_orphan_sidecars_ro("kev")

    fc_nul = _make_fc(clean_cache, "kev", "bad\x00feed.json")
    with pytest.raises(PermissionError, match="NUL"):
        fc_nul.verify_feed_checksum_ro("kev")
    with pytest.raises(ValueError, match="NUL"):
        fc_nul.verify_orphan_sidecars_ro("kev")

    fc_emlink = _make_fc(clean_cache, "kev", "feed.json")
    with patch("vulnparse_pin.storage.db.os.lstat", side_effect=emlink_err):
        with pytest.raises(PermissionError, match="symlink loop"):
            fc_emlink.verify_feed_checksum_ro("kev")
    with patch("vulnparse_pin.storage.db.os.lstat", side_effect=emlink_err):
        with pytest.raises(ValueError, match="symlink loop"):
            fc_emlink.verify_orphan_sidecars_ro("kev")


def test_loop3_lc_l2_07_logger_path_validation_blocks_ghost_dotdot_and_expands_tilde(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LC-L2-07: LoggerWrapper/FileHandler/EnrichmentMissLogger reject ghost/.. without mkdir and expand ~ into $HOME."""
    ghost_dir = tmp_path / "ghost"
    assert not ghost_dir.exists()

    # 1. LoggerWrapper rejects ghost/.. (and /., trailing sep, /, blank, NUL) WITHOUT creating ghost/
    for bad_target in (
        str(ghost_dir / ".."),
        f"{ghost_dir}{os.sep}.",
        f"{ghost_dir}{os.sep}",
        "/",
        "   ",
        str(tmp_path / "bad\x00.log"),
    ):
        with pytest.raises(ValueError):
            LoggerWrapper(bad_target)
        assert not ghost_dir.exists()

    # 2. _PinnedNoFollowFileHandler and EnrichmentMissLogger also reject ghost/.. before side effects
    with pytest.raises(ValueError):
        _PinnedNoFollowFileHandler(str(ghost_dir / ".."), delay=True)
    assert not ghost_dir.exists()

    with pytest.raises(ValueError):
        EnrichmentMissLogger(log_file=str(ghost_dir / ".."))
    assert not ghost_dir.exists()

    # 3. _PinnedNoFollowFileHandler("~/probe.log", delay=True).baseFilename resolves cleanly inside $HOME
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(fake_home))
    handler = _PinnedNoFollowFileHandler("~/probe.log", delay=True)
    try:
        base_path = Path(handler.baseFilename)
        assert base_path == fake_home / "probe.log"
        assert base_path.parent == Path.home()
        assert not base_path.exists()
    finally:
        handler.close()

    # EnrichmentMissLogger also expands ~ cleanly into $HOME
    mlog = EnrichmentMissLogger(log_file="~/miss_probe.json")
    assert Path(mlog.log_file) == fake_home / "miss_probe.json"


def test_ci_mcp_host_path_redaction_in_metadata_delta_and_run_meta(tmp_path: Path) -> None:
    """Ensure MCP vpp_diff_and_drift and vpp_run_overview redact host/venv paths from metadata_delta and run_meta."""
    from vulnparse_pin.mcp.handlers.path_redaction import (
        redact_mcp_host_path,
        sanitize_mcp_diff_payload,
        sanitize_mcp_run_meta,
    )

    assert (
        redact_mcp_host_path(
            "/tmp/ci-venv/lib/python3.13/site-packages/vulnparse_pin/resources/models/aci_v3_core.json"
        )
        == "aci_v3_core.json"
    )
    assert redact_mcp_host_path(r"C:\Users\alice\models\pre_kev_v1_core.json") == "pre_kev_v1_core.json"
    assert redact_mcp_host_path("/") == "[redacted-path]"
    assert redact_mcp_host_path("/tmp/foo/..") == "[redacted-path]"

    redacted_diff = sanitize_mcp_diff_payload(
        {
            "metadata_delta": {
                "base_intel_metadata": {},
                "target_intel_metadata": {
                    "aci_model_path": "/tmp/ci-venv/lib/python3.13/site-packages/vulnparse_pin/resources/models/aci_v3_core.json",
                    "pre_kev_model_path": "/tmp/ci-venv/lib/python3.13/site-packages/vulnparse_pin/resources/models/pre_kev_v1_core.json",
                    "ml_models": {
                        "aci": {"model_id": "aci_v3_core", "path": "/tmp/ci-venv/models/aci_v3_core.json"},
                        "pre_kev": {"model_id": "pre_kev_v1_core", "path": "/home/secret/pre_kev_v1_core.json"},
                    },
                },
                "intel_changes": {
                    "aci_model_path": {"base": None, "target": "/tmp/ci-venv/aci_v3_core.json"},
                    "ml_models": {
                        "base": None,
                        "target": {"aci": {"path": "/tmp/ci-venv/aci_v3_core.json"}},
                    },
                },
                "field_changes": {
                    "input_files": {
                        "base": ["/tmp/ci-venv/base_scan.nessus"],
                        "target": ["/home/secret/target_scan.nessus"],
                    }
                },
            }
        }
    )
    diff_blob = json.dumps(redacted_diff)
    assert "/tmp/" not in diff_blob
    assert "/home/secret" not in diff_blob
    assert redacted_diff["metadata_delta"]["target_intel_metadata"]["aci_model_path"] == "aci_v3_core.json"
    assert redacted_diff["metadata_delta"]["intel_changes"]["aci_model_path"]["target"] == "aci_v3_core.json"
    assert redacted_diff["metadata_delta"]["field_changes"]["input_files"] == {
        "base": ["base_scan.nessus"],
        "target": ["target_scan.nessus"],
    }

    redacted_run = sanitize_mcp_run_meta(
        {
            "run_id": "r1",
            "intel_metadata": {"aci_model_path": "/tmp/ci-venv/aci_v3_core.json"},
            "input_files": ["/tmp/ci-venv/in.nessus"],
        }
    )
    assert redacted_run["intel_metadata"]["aci_model_path"] == "aci_v3_core.json"
    assert redacted_run["input_files"] == ["in.nessus"]

    # End-to-end MCP dispatcher check against live DuckDB containing /tmp/ci-venv model paths
    ws = tmp_path / "mcp_redact_ws"
    ws.mkdir(mode=0o700)
    db_path, _ = _seed_minimal_handoff_workspace(ws)
    venv_meta = json.dumps(
        {
            "aci_model_path": "/tmp/ci-venv/lib/python3.14/site-packages/vulnparse_pin/resources/models/aci_v3_core.json",
            "pre_kev_model_path": "/tmp/ci-venv/lib/python3.14/site-packages/vulnparse_pin/resources/models/pre_kev_v1_core.json",
            "ml_models": {
                "aci": {
                    "model_id": "aci_v3_core",
                    "path": "/tmp/ci-venv/lib/python3.14/site-packages/vulnparse_pin/resources/models/aci_v3_core.json",
                },
                "pre_kev": {
                    "model_id": "pre_kev_v1_core",
                    "path": "/tmp/ci-venv/lib/python3.14/site-packages/vulnparse_pin/resources/models/pre_kev_v1_core.json",
                },
            },
        }
    )
    with VppDatabase(db_path, read_only=False) as db:
        db.execute(
            "UPDATE runs SET intel_metadata_json = ?, input_files_json = ? WHERE run_id = ?",
            [venv_meta, json.dumps(["/tmp/ci-venv/host_scan.nessus"]), "run-target-missing"],
        )

    disp = McpToolDispatcher(
        McpServerConfig(db_path=db_path, workspace_root=ws, allow_write=False, portable=False)
    )
    for tool_name, tool_args in (
        ("vpp_diff_and_drift", {"base_run_id": "run-base", "target_run_id": "run-target-missing"}),
        ("vpp_run_overview", {"run_id": "run-target-missing"}),
    ):
        res = disp.call_tool(tool_name, tool_args)
        assert res["isError"] is False, res
        for blob in (json.dumps(res["structuredContent"]), json.dumps(res["content"])):
            assert "/tmp/ci-venv" not in blob
            assert "/tmp/" not in blob
        assert "aci_v3_core.json" in json.dumps(res["structuredContent"])
