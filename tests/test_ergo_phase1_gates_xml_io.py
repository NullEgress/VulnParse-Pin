# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 1 adversarial gate tests for ERGO-P1-003, ERGO-P1-013, and ERGO-P1-007."""

from __future__ import annotations

import gzip
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from vulnparse_pin.app import normalization as norm_mod
from vulnparse_pin.app.normalization import validate_scanner_input
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.classes.dataclass import RunContext
from vulnparse_pin.parsers import PARSER_SPECS
from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.mcp.handlers.scan_handlers import _sanitize_scan_error_message
from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher, VALID_MCP_SCOPES
from vulnparse_pin.parsers._xml_security import (
    HEAD_SNIFF_BYTES,
    _detect_xml_encoding,
    _trim_incomplete_utf16_tail,
    inspect_xml_prolog,
    safe_iterparse,
    sniff_xml_head_events,
)
from vulnparse_pin.parsers.nessusXML_parser import NessusXMLParser
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.utils import validations as val_mod
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.utils.validations import FileInputValidator


def _make_ctx(tmp_path: Path, *, with_pfh: bool = True) -> RunContext | SimpleNamespace:
    logger = LoggerWrapper(log_file=str(tmp_path / "ergo_p1_xml_io.log"))
    if not with_pfh:
        return SimpleNamespace(logger=logger, pfh=None, args=SimpleNamespace(file=None))
    pfh = PermFileHandler(
        logger=logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
    )
    return RunContext(paths=AppPaths.resolve(portable=True), pfh=pfh, logger=logger)


# ---------------------------------------------------------------------------
# ERGO-P1-003: W3C XML 1.0 Appendix F closed positive encoding allowlist
# ---------------------------------------------------------------------------


def test_xml_prolog_rejects_ebcdic_unusual_ucs4_and_encoding_switch(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    detector = SchemaDetector(PARSER_SPECS)

    # 1. EBCDIC payloads (cp037, cp500, raw Appendix F magic, with/without 0x40 spaces, XXE)
    ebcdic_payloads = [
        b"\x4c\x6f\xa7\x94\x93" + b" version='1.0'?><root/>".decode("ascii").encode("cp037"),
        '<?xml version="1.0"?><NessusClientData_v2/>'.encode("cp037"),
        '   <?xml version="1.0" encoding="IBM037"?><NessusClientData_v2/>'.encode("cp037"),
        '<?xml version="1.0" encoding="IBM500"?><NessusClientData_v2/>'.encode("cp500"),
        '  <NessusClientData_v2/>'.encode("cp500"),
        '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x/>'.encode("cp037"),
        b"\x40\x40\x40\x40" + '<?xml version="1.0"?><root/>'.encode("cp037"),
        b"\x40\x40\x40\x40",
    ]
    for raw in ebcdic_payloads:
        with pytest.raises(ValueError, match="(?i)ebcdic"):
            _detect_xml_encoding(raw)
        with pytest.raises(ValueError):
            inspect_xml_prolog(raw, is_eof=True)
        with pytest.raises(ValueError):
            inspect_xml_prolog(raw, is_eof=False)
        with pytest.raises(ValueError):
            sniff_xml_head_events(raw)
        with pytest.raises(ValueError):
            list(safe_iterparse(io.BytesIO(raw)))

    # EBCDIC file fails closed in NessusXMLParser.detect_file and SchemaDetector
    eb_path = tmp_path / "ebcdic_xxe.nessus"
    eb_path.write_bytes(
        '<?xml version="1.0" encoding="IBM037"?>'
        '<!DOCTYPE NessusClientData_v2 [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        '<NessusClientData_v2/>'.encode("cp037")
    )
    assert NessusXMLParser.detect_file(eb_path, ctx=ctx)[0] == 0.0
    with pytest.raises(ValueError):
        detector.select(ctx, eb_path)

    # 2. GB18030 BOM, UTF-7 BOM, unusual-endian UCS-4 (2143/3412), and BOM-less UTF-32
    disallowed_byte_encodings = [
        ("GB18030", b"\x84\x31\x95\x33<?xml version=\"1.0\"?><NessusClientData_v2/>"),
        ("UTF-7", b"+/v8<?xml version=\"1.0\"?><NessusClientData_v2/>"),
        ("UCS-4", b"\xfe\xff\x00\x00" + b"<NessusClientData_v2/>"),
        ("UCS-4", b"\x00\x00\xff\xfe" + b"<NessusClientData_v2/>"),
        ("UTF-32", b"\x00\x00\x00<" + 'NessusClientData_v2/>'.encode("utf-32-be")),
        ("UTF-32", b"<\x00\x00\x00" + 'NessusClientData_v2/>'.encode("utf-32-le")),
        ("UTF-32", b"\x00\x00\x00 \x00\x00\x00<" + 'root/>'.encode("utf-32-be")),
        ("UTF-32", b" \x00\x00\x00<\x00\x00\x00" + 'root/>'.encode("utf-32-le")),
        ("UCS-4", b"\x00\x00<\x00\x00\x00?\x00"),
        ("UCS-4", b"\x00<\x00\x00\x00?\x00\x00"),
    ]
    for pattern, raw in disallowed_byte_encodings:
        with pytest.raises(ValueError, match=f"(?i){pattern}"):
            _detect_xml_encoding(raw)
        with pytest.raises(ValueError):
            inspect_xml_prolog(raw, is_eof=True)
        with pytest.raises(ValueError):
            sniff_xml_head_events(raw)

    # 3. Unexpected non-'<' content before root & invalid root start tag char fail closed
    for malformed in (
        b"unexpected prose <NessusClientData_v2/>",
        b"@leading_non_markup<root/>",
        b"<123invalid/>",
        b"</closing_root>",
        b"< spaced_root/>",
        b"<?xml version='1.0'?>\n<9bad/>",
    ):
        with pytest.raises(ValueError):
            inspect_xml_prolog(malformed, is_eof=True)
        with pytest.raises(ValueError):
            inspect_xml_prolog(malformed, is_eof=False)

    # 4. XML declaration encoding-switch & disallowed declared encodings fail closed
    bad_decl_payloads = [
        b'<?xml version="1.0" encoding="IBM037"?><root/>',
        b'<?xml version="1.0" encoding="cp037"?><root/>',
        b'<?xml version="1.0" encoding="cp500"?><root/>',
        b'<?xml version="1.0" encoding="ebcdic-cp-us"?><root/>',
        b'<?xml version="1.0" encoding="UTF-7"?><root/>',
        b'<?xml version="1.0" encoding="GB18030"?><root/>',
        # Byte-encoding switches (8-bit bytes claiming UTF-16/UTF-32)
        b'<?xml version="1.0" encoding="UTF-16"?><root/>',
        b'<?xml version="1.0" encoding="UTF-16LE"?><root/>',
        b'<?xml version="1.0" encoding="UTF-32"?><root/>',
        # UTF-8 BOM claiming ISO-8859-1 or UTF-16
        b'\xef\xbb\xbf<?xml version="1.0" encoding="ISO-8859-1"?><root/>',
        b'\xef\xbb\xbf<?xml version="1.0" encoding="UTF-16"?><root/>',
        # Malformed / duplicate encoding attribute
        b'<?xml version="1.0" encoding=UTF-8?><root/>',
        b'<?xml version="1.0" encoding="UTF-8" encoding="IBM037"?><root/>',
        # UTF-16LE BOM claiming UTF-8 or UTF-16BE
        b"\xff\xfe" + '<?xml version="1.0" encoding="UTF-8"?><root/>'.encode("utf-16-le"),
        b"\xff\xfe" + '<?xml version="1.0" encoding="UTF-16BE"?><root/>'.encode("utf-16-le"),
        # UTF-16BE BOM claiming UTF-16LE or UTF-8
        b"\xfe\xff" + '<?xml version="1.0" encoding="UTF-16LE"?><root/>'.encode("utf-16-be"),
        b"\xfe\xff" + '<?xml version="1.0" encoding="UTF-8"?><root/>'.encode("utf-16-be"),
        # UTF-32 BOM endian/family mismatch
        b"\xff\xfe\x00\x00" + '<?xml version="1.0" encoding="UTF-32BE"?><root/>'.encode("utf-32-le"),
        b"\x00\x00\xfe\xff" + '<?xml version="1.0" encoding="UTF-32LE"?><root/>'.encode("utf-32-be"),
        b"\xff\xfe\x00\x00" + '<?xml version="1.0" encoding="UTF-8"?><root/>'.encode("utf-32-le"),
    ]
    for raw in bad_decl_payloads:
        with pytest.raises(ValueError):
            inspect_xml_prolog(raw, is_eof=True)
        with pytest.raises(ValueError):
            sniff_xml_head_events(raw)

    # 5. Positive allowlist controls still pass cleanly
    valid_payloads = [
        b'<?xml version="1.0" encoding="UTF-8"?><root/>',
        b'\xef\xbb\xbf<?xml version="1.0" encoding="UTF-8"?><root/>',
        b'<?xml version="1.0" encoding="US-ASCII"?><root/>',
        b'<?xml version="1.0" encoding="ISO-8859-1"?><root/>',
        b'<?xml version="1.0" encoding="windows-1252"?><root/>',
        b'<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="s.xsl"?><root/>',
        b"\xff\xfe" + '<?xml version="1.0" encoding="UTF-16"?><root/>'.encode("utf-16-le"),
        b"\xff\xfe" + '<?xml version="1.0" encoding="UTF-16LE"?><root/>'.encode("utf-16-le"),
        b"\xfe\xff" + '<?xml version="1.0" encoding="UTF-16"?><root/>'.encode("utf-16-be"),
        b"\xfe\xff" + '<?xml version="1.0" encoding="UTF-16BE"?><root/>'.encode("utf-16-be"),
        b"\xff\xfe\x00\x00" + '<?xml version="1.0" encoding="UTF-32"?><root/>'.encode("utf-32-le"),
        b"\x00\x00\xfe\xff" + '<?xml version="1.0" encoding="UTF-32BE"?><root/>'.encode("utf-32-be"),
    ]
    for raw in valid_payloads:
        reached, _ = inspect_xml_prolog(raw, is_eof=True)
        assert reached is True

    # Non-XML UTF-8 CSV header starting with 'L' (0x4C) must not false-positive in _detect_xml_encoding
    assert _detect_xml_encoding(b"Location,IP,Hostname\nUS-East,10.0.0.1,web-1\n") == (None, 0)


# ---------------------------------------------------------------------------
# ERGO-P1-013: UTF-16LE/BE surrogate pair straddling 65,536-byte chunk boundary
# ---------------------------------------------------------------------------


def test_utf16_le_be_surrogate_pair_straddling_65536_chunk_boundary(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    emoji = "\U0001F600"  # U+1F600 -> UTF-16 high 0xD83D, low 0xDE00

    for label, bom, codec, decl_enc, high_bytes, low_bytes in (
        ("le", b"\xff\xfe", "utf-16-le", "UTF-16", b"\x3d\xd8", b"\x00\xde"),
        ("be", b"\xfe\xff", "utf-16-be", "UTF-16", b"\xd8\x3d", b"\xde\x00"),
    ):
        assert emoji.encode(codec) == high_bytes + low_bytes

        # 1. Direct _trim_incomplete_utf16_tail invariants (1/2/3-byte splits vs lone low surrogate)
        base = bom + "<r>".encode(codec)
        full_pair = base + high_bytes + low_bytes
        assert _trim_incomplete_utf16_tail(base + high_bytes[:1], "utf-16", 2) == base
        assert _trim_incomplete_utf16_tail(base + high_bytes, "utf-16", 2) == base
        assert _trim_incomplete_utf16_tail(base + high_bytes + low_bytes[:1], "utf-16", 2) == base
        assert _trim_incomplete_utf16_tail(full_pair, "utf-16", 2) == full_pair
        # Lone low surrogate MUST NEVER be dropped
        assert _trim_incomplete_utf16_tail(base + low_bytes, "utf-16", 2) == base + low_bytes
        # Two consecutive high surrogates only drop 1, leaving 1 unpaired high surrogate to fail closed
        assert _trim_incomplete_utf16_tail(base + high_bytes + high_bytes, "utf-16", 2) == base + high_bytes

        # 2. Surrogate pair straddling 65,536-byte boundary inside element body (HEAD_SNIFF_BYTES)
        body_prefix = (
            f'<?xml version="1.0" encoding="{decl_enc}"?>'
            '<NessusClientData_v2><Report name="SurrogateTest">'
            '<ReportHost name="10.10.0.1">'
            '<ReportItem pluginID="1001" pluginName="Surrogate" severity="2" port="443" protocol="tcp">'
            '<description>'
        ).encode(codec)
        pad_chars = (HEAD_SNIFF_BYTES - 2 - len(bom) - len(body_prefix)) // 2
        body_xml = (
            bom
            + body_prefix
            + ("A" * pad_chars).encode(codec)
            + emoji.encode(codec)
            + "</description></ReportItem></ReportHost></Report></NessusClientData_v2>".encode(codec)
        )
        assert body_xml[HEAD_SNIFF_BYTES - 2 : HEAD_SNIFF_BYTES] == high_bytes
        assert body_xml[HEAD_SNIFF_BYTES : HEAD_SNIFF_BYTES + 2] == low_bytes

        root_tag, _ = sniff_xml_head_events(body_xml[:HEAD_SNIFF_BYTES])
        assert root_tag == "NessusClientData_v2"

        body_path = tmp_path / f"surrogate_body_{label}.nessus"
        body_path.write_bytes(body_xml)
        assert FileInputValidator(ctx, body_path).validate(raise_error=True) == body_path
        conf, _ = NessusXMLParser.detect_file(body_path, ctx=ctx)
        assert conf >= 0.50
        parsed = NessusXMLParser(ctx, body_path).parse()
        assert emoji in parsed.assets[0].findings[0].description

        # 3. Surrogate pair straddling 65,536-byte boundary inside XML prolog comment
        prolog_prefix = f'<?xml version="1.0" encoding="{decl_enc}"?><!-- '.encode(codec)
        prolog_pad_chars = (HEAD_SNIFF_BYTES - 2 - len(bom) - len(prolog_prefix)) // 2
        prolog_xml = (
            bom
            + prolog_prefix
            + ("P" * prolog_pad_chars).encode(codec)
            + emoji.encode(codec)
            + ' --><NessusClientData_v2><Report name="P"><ReportHost name="10.10.0.2">'
            '<ReportItem pluginID="1002" pluginName="Prolog" severity="1" port="80" protocol="tcp"/>'
            "</ReportHost></Report></NessusClientData_v2>".encode(codec)
        )
        assert prolog_xml[HEAD_SNIFF_BYTES - 2 : HEAD_SNIFF_BYTES] == high_bytes
        assert prolog_xml[HEAD_SNIFF_BYTES : HEAD_SNIFF_BYTES + 2] == low_bytes

        # Non-EOF slices across 1, 2, and 3 bytes into the surrogate pair all succeed cleanly
        for cut in (HEAD_SNIFF_BYTES - 1, HEAD_SNIFF_BYTES, HEAD_SNIFF_BYTES + 1):
            reached, _ = inspect_xml_prolog(prolog_xml[:cut], is_eof=False)
            assert reached is False

        prolog_path = tmp_path / f"surrogate_prolog_{label}.nessus"
        prolog_path.write_bytes(prolog_xml)
        assert FileInputValidator(ctx, prolog_path).validate(raise_error=True) == prolog_path
        events = list(safe_iterparse(io.BytesIO(prolog_xml), events=("start",), tag=("NessusClientData_v2",)))
        assert len(events) == 1

        # 4. Genuine EOF lone high surrogate MUST STILL FAIL CLOSED
        eof_lone_high = bom + f'<?xml version="1.0" encoding="{decl_enc}"?><root>'.encode(codec) + high_bytes
        with pytest.raises(ValueError, match="Malformed UTF-16"):
            inspect_xml_prolog(eof_lone_high, is_eof=True)
        with pytest.raises(ValueError, match="Malformed UTF-16"):
            sniff_xml_head_events(eof_lone_high)

        eof_lone_high_path = tmp_path / f"eof_lone_high_{label}.xml"
        eof_lone_high_path.write_bytes(eof_lone_high)
        with pytest.raises(VppError, match="UTF-16"):
            FileInputValidator(ctx, eof_lone_high_path).validate(raise_error=True)

        # Exact 65,536-byte EOF lone high surrogate in prolog MUST STILL FAIL CLOSED
        eof_64k_lone_high = prolog_xml[:HEAD_SNIFF_BYTES]
        eof_64k_path = tmp_path / f"eof_64k_lone_high_{label}.xml"
        eof_64k_path.write_bytes(eof_64k_lone_high)
        with pytest.raises(VppError, match="UTF-16"):
            FileInputValidator(ctx, eof_64k_path).validate(raise_error=True)

        # Lone low surrogate MUST fail closed even when is_eof=False
        lone_low = bom + f'<?xml version="1.0" encoding="{decl_enc}"?><!-- '.encode(codec) + low_bytes
        with pytest.raises(ValueError, match="Malformed UTF-16"):
            inspect_xml_prolog(lone_low, is_eof=False)


# ---------------------------------------------------------------------------
# ERGO-P1-007: Single-FD fstat TOCTOU hardening & root-cause propagation
# ---------------------------------------------------------------------------


def test_file_validator_single_fd_fstat_toctou_and_root_cause_propagation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _make_ctx(tmp_path)

    # 1. Single-open invariant across JSON, >2 MiB SARIF, JSONL, CSV, XML, and GZIP
    #    AND zero post-open os.path.exists / os.access / os.path.getsize TOCTOU calls
    small_json = tmp_path / "small.json"
    small_json.write_text('{"ok": true}\n', encoding="utf-8")

    big_sarif = tmp_path / "big.sarif"
    big_sarif.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "BenchTool"}},
                        "results": [
                            {"ruleId": f"R{i}", "message": {"text": "X" * 240}}
                            for i in range(9500)
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert big_sarif.stat().st_size > 2 * 1024 * 1024

    jsonl_path = tmp_path / "events.jsonl"
    jsonl_path.write_text('{"id": 1}\n{"id": 2}\n', encoding="utf-8")

    csv_path = tmp_path / "scan.csv"
    csv_path.write_text("Host,Plugin ID,Risk\n10.0.0.1,100,High\n", encoding="utf-8")

    xml_path = tmp_path / "scan.nessus"
    xml_path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?><NessusClientData_v2/>',
        encoding="utf-8",
    )

    gz_path = tmp_path / "scan.json.gz"
    gz_path.write_bytes(gzip.compress(b'{"class_uid": 2002, "metadata": {"version": "1.1.0"}}'))

    open_counts: dict[str, int] = {}
    orig_open_for_read = ctx.pfh.open_for_read

    def _counting_open_for_read(path, *args, **kwargs):
        key = str(Path(path).resolve())
        open_counts[key] = open_counts.get(key, 0) + 1
        return orig_open_for_read(path, *args, **kwargs)

    monkeypatch.setattr(ctx.pfh, "open_for_read", _counting_open_for_read)

    with monkeypatch.context() as mp:
        mp.setattr(
            val_mod.os.path,
            "exists",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("os.path.exists TOCTOU")),
        )
        mp.setattr(
            val_mod.os.path,
            "getsize",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("os.path.getsize TOCTOU")),
        )
        for sample_path in (small_json, big_sarif, jsonl_path, csv_path, xml_path, gz_path):
            key = str(sample_path.resolve())
            open_counts[key] = 0
            assert FileInputValidator(ctx, sample_path).validate(raise_error=True) == sample_path
            assert open_counts[key] == 1, f"Expected single open for {sample_path.name}, got {open_counts[key]}"

    # Also verify zero os.access/os.path.exists/os.path.getsize calls in FileInputValidator when pfh=None
    ctx_no_pfh_toctou = _make_ctx(tmp_path, with_pfh=False)
    with monkeypatch.context() as mp:
        mp.setattr(
            val_mod.os.path,
            "exists",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("os.path.exists TOCTOU")),
        )
        mp.setattr(
            val_mod.os,
            "access",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("os.access TOCTOU")),
        )
        mp.setattr(
            val_mod.os.path,
            "getsize",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("os.path.getsize TOCTOU")),
        )
        assert FileInputValidator(ctx_no_pfh_toctou, xml_path).validate(raise_error=True) == xml_path

    # 2. fstat-based size-limit enforcement (no os.path.getsize)
    real_fstat = os.fstat
    target_stat = xml_path.stat()
    fake_750mb = 750 * 1024 * 1024

    class _FakeLargeStat:
        def __init__(self, real_st: os.stat_result) -> None:
            self._real = real_st
            self.st_mode = real_st.st_mode
            self.st_size = fake_750mb

        def __getattr__(self, name: str):
            return getattr(self._real, name)

    with monkeypatch.context() as mp:
        mp.setattr(
            val_mod.os,
            "fstat",
            lambda fd: (
                _FakeLargeStat(st)
                if (st := real_fstat(fd)).st_ino == target_stat.st_ino
                and st.st_dev == target_stat.st_dev
                else st
            ),
        )
        v_oversize = FileInputValidator(ctx, xml_path, allow_large=False)
        with pytest.raises(VppError, match="exceeds size limit"):
            v_oversize.validate(raise_error=True)
        assert v_oversize.last_error_code == "file_too_large"
        assert v_oversize.last_error and "exceeds size limit" in v_oversize.last_error

        assert FileInputValidator(ctx, xml_path, allow_large=True).validate(raise_error=True) == xml_path

    # 3. Root cause preservation for BOM-less UTF-16, XXE, EBCDIC, unsupported extension
    bomless_u16 = tmp_path / "bomless_u16.nessus"
    bomless_u16.write_bytes('<?xml version="1.0"?><NessusClientData_v2/>'.encode("utf-16-le"))
    v_u16 = FileInputValidator(ctx, bomless_u16)
    with pytest.raises(VppError, match="BOM-less UTF-16") as u16_exc:
        v_u16.validate(raise_error=True)
    assert v_u16.last_error_code == "invalid_xml_encoding"
    assert "BOM-less UTF-16" in u16_exc.value.message
    with pytest.raises(VppError, match="BOM-less UTF-16"):
        validate_scanner_input(ctx, bomless_u16)

    xxe_path = tmp_path / "xxe_attack.xml"
    xxe_path.write_bytes(
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE SCAN [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b"<SCAN/>"
    )
    v_xxe = FileInputValidator(ctx, xxe_path)
    with pytest.raises(VppError, match="ENTITY") as xxe_exc:
        v_xxe.validate(raise_error=True)
    assert v_xxe.last_error_code == "invalid_xml_prolog"
    assert "ENTITY" in xxe_exc.value.message
    with pytest.raises(VppError, match="ENTITY"):
        validate_scanner_input(ctx, xxe_path)

    bad_ext = tmp_path / "notes.txt"
    bad_ext.write_text("hello world", encoding="utf-8")
    v_ext = FileInputValidator(ctx, bad_ext)
    with pytest.raises(VppError, match="File extension") as ext_exc:
        v_ext.validate(raise_error=True)
    assert "extention" not in ext_exc.value.message.lower()
    assert v_ext.last_error_code == "unsupported_extension"

    # Backward compatibility: default validate() without raise_error still raises SystemExit(1)
    # and populates last_error
    v_legacy = FileInputValidator(ctx, xxe_path)
    with pytest.raises(SystemExit) as sys_exc:
        v_legacy.validate()
    assert sys_exc.value.code == 1
    assert v_legacy.last_error and "ENTITY" in v_legacy.last_error

    # Legacy monkeypatched validator in normalization.py without raise_error parameter
    class _LegacyExitingValidator:
        def __init__(self, *_a, **_kw) -> None:
            self.last_error = "Legacy custom validation failure detail"

        def validate(self):
            raise SystemExit(1)

    with monkeypatch.context() as mp:
        mp.setattr(norm_mod, "FileInputValidator", _LegacyExitingValidator)
        with pytest.raises(VppError, match="Legacy custom validation failure detail"):
            validate_scanner_input(ctx, xml_path)

    # 4. Symlink, broken symlink, symlinked parent, and non-blocking FIFO rejection when pfh=None
    if os.name == "posix":
        no_pfh_ctx = _make_ctx(tmp_path, with_pfh=False)

        sym_link = tmp_path / "sym_scan.xml"
        os.symlink(xml_path, sym_link)
        v_sym = FileInputValidator(no_pfh_ctx, sym_link)
        with pytest.raises(VppError, match="(?i)symlink"):
            v_sym.validate(raise_error=True)
        assert v_sym.last_error_code == "file_security_error"

        broken_link = tmp_path / "broken_scan.xml"
        os.symlink(tmp_path / "does_not_exist.xml", broken_link)
        v_broken = FileInputValidator(no_pfh_ctx, broken_link)
        with pytest.raises(VppError, match="(?i)symlink"):
            v_broken.validate(raise_error=True)
        assert v_broken.last_error_code == "file_security_error"

        real_sub = tmp_path / "real_sub"
        real_sub.mkdir()
        inner_xml = real_sub / "inner.xml"
        inner_xml.write_text("<NessusClientData_v2/>", encoding="utf-8")
        sym_dir = tmp_path / "sym_sub"
        os.symlink(real_sub, sym_dir)
        v_symdir = FileInputValidator(no_pfh_ctx, sym_dir / "inner.xml")
        with pytest.raises(VppError, match="(?i)symlink"):
            v_symdir.validate(raise_error=True)
        assert v_symdir.last_error_code == "file_security_error"

        fifo_path = tmp_path / "pipe_scan.xml"
        os.mkfifo(fifo_path)
        v_fifo = FileInputValidator(no_pfh_ctx, fifo_path)
        with pytest.raises(VppError, match="(?i)non-regular"):
            v_fifo.validate(raise_error=True)
        assert v_fifo.last_error_code == "file_security_error"

        # Valid regular file with pfh=None succeeds via _open_regular_nofollow_rb
        assert FileInputValidator(no_pfh_ctx, xml_path).validate(raise_error=True) == xml_path

    # 5. DummyPFH compatibility (implements ONLY open_for_read, NOT ensure_readable_file)
    class _DummyPFH:
        def __init__(self) -> None:
            self.reads: list[tuple[object, str]] = []

        def open_for_read(self, path, mode="r", **kwargs):
            self.reads.append((path, mode))
            return open(path, mode)

    dummy_pfh = _DummyPFH()
    dummy_ctx = SimpleNamespace(pfh=dummy_pfh, logger=MagicMock())
    assert FileInputValidator(dummy_ctx, small_json).validate() == small_json
    assert len(dummy_pfh.reads) == 1

    # In-memory BytesIO stream fallback (no fileno())
    class _MemPFH:
        def open_for_read(self, _path, mode="rb", **_kwargs):
            return io.BytesIO(b'{"in_memory": true}')

    mem_ctx = SimpleNamespace(pfh=_MemPFH(), logger=MagicMock())
    assert FileInputValidator(mem_ctx, tmp_path / "virtual.json").validate(raise_error=True) == tmp_path / "virtual.json"

    # 6. MCP vpp_scan_and_diff surfaces exact sanitized root cause & rolls back run
    ws_dir = tmp_path / "mcp_ws"
    ws_dir.mkdir()
    db_path = ws_dir / "vpp.duckdb"
    with VppDatabase(db_path, read_only=False):
        pass

    mcp_bomless = ws_dir / "mcp_bomless.nessus"
    mcp_bomless.write_bytes('<?xml version="1.0"?><NessusClientData_v2/>'.encode("utf-16-le"))
    mcp_xxe = ws_dir / "mcp_xxe.xml"
    mcp_xxe.write_bytes(
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE SCAN [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b"<SCAN/>"
    )

    disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws_dir,
            allow_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )
    res_u16 = disp.call_tool("vpp_scan_and_diff", {"inputs": ["mcp_bomless.nessus"]})
    assert res_u16.get("isError") is True
    err_u16 = res_u16["structuredContent"]["error"]
    assert "BOM-less UTF-16" in err_u16
    assert str(ws_dir) not in err_u16

    res_xxe = disp.call_tool("vpp_scan_and_diff", {"inputs": ["mcp_xxe.xml"]})
    assert res_xxe.get("isError") is True
    err_xxe = res_xxe["structuredContent"]["error"]
    assert "ENTITY" in err_xxe
    assert str(ws_dir) not in err_xxe

    # Confirm failed runs were rolled back cleanly
    with VppDatabase(db_path, read_only=True) as db:
        assert db.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0

    # Sanitizer strips ANSI/BiDi/control chars and escapes markdown fences while preserving cause
    dirty_err = f"Input validation failed for {mcp_xxe}: \x1b[31m\u202eForbidden <!ENTITY>\x1b[0m ```sh\nrm -rf```"
    sanitized_err = _sanitize_scan_error_message(dirty_err, [mcp_xxe])
    assert "Forbidden <!ENTITY>" in sanitized_err
    assert "\x1b" not in sanitized_err
    assert "\u202e" not in sanitized_err
    assert "```" not in sanitized_err
    assert str(ws_dir) not in sanitized_err


def test_pfhandler_ensure_readable_single_stat_never_calls_os_path_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Python 3.14+ pathlib.Path.exists() delegates to os.path.exists; PFH read checks must use single lstat/stat."""
    from vulnparse_pin.io.pfhandler import FilePathError

    ctx = _make_ctx(tmp_path)
    sample_dir = tmp_path / "subdir"
    sample_dir.mkdir()
    sample_file = sample_dir / "scan.json"
    sample_file.write_text('{"ok": true}\n', encoding="utf-8")

    with monkeypatch.context() as mp:
        mp.setattr(
            os.path,
            "exists",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("os.path.exists called")),
        )
        assert ctx.pfh.ensure_readable_dir(sample_dir) == sample_dir.resolve()
        assert ctx.pfh.ensure_readable_file(sample_file) == sample_file.resolve()
        with ctx.pfh.open_for_read(sample_file, mode="rb") as fh:
            assert fh.read() == b'{"ok": true}\n'
        with pytest.raises(FilePathError, match="does not exist"):
            ctx.pfh.ensure_readable_file(tmp_path / "missing.json")
        with pytest.raises(FilePathError, match="does not exist"):
            ctx.pfh.ensure_readable_dir(tmp_path / "missing_dir")
        with pytest.raises(FilePathError, match="not a file"):
            ctx.pfh.ensure_readable_file(sample_dir)
        with pytest.raises(FilePathError, match="not a directory"):
            ctx.pfh.ensure_readable_dir(sample_file)
        if os.name == "posix":
            sym_file = tmp_path / "sym.json"
            sym_file.symlink_to(sample_file)
            with pytest.raises(FilePathError, match="symlink"):
                ctx.pfh.ensure_readable_file(sym_file)
