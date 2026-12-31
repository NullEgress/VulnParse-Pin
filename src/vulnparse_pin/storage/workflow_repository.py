# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""DuckDB repository helpers, registry mergers, and validated exports for GUI workflow decisions."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ruamel.yaml import YAML

from vulnparse_pin.core.assets_context import (
    DecisionEntry,
    DecisionsRegistry,
    _validate_against_schema,
)
from vulnparse_pin.core.vex import (
    VALID_VEX_JUSTIFICATIONS,
    VexRegistry,
    VexStatement,
    _compute_aggregate_sha256,
    load_vex_registry_from_db,
    parse_vex_json_bytes,
)
from vulnparse_pin.storage.repositories import (
    _db_transaction,
    _get_conn,
    _table_exists,
)
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

ALLOWED_GUI_DECISION_MODES = frozenset({"vex_dismiss", "snooze"})
ALLOWED_GUI_DECISION_STATUSES = frozenset({"not_affected", "accepted", "deferred"})

__all__ = [
    "ALLOWED_GUI_DECISION_MODES",
    "ALLOWED_GUI_DECISION_STATUSES",
    "build_merged_vex_registry_with_gui",
    "delete_gui_decision",
    "get_gui_decision",
    "list_gui_decisions",
    "load_gui_decisions_as_registry",
    "serialize_gui_decisions_openvex",
    "serialize_gui_decisions_yaml",
    "upsert_gui_decision",
]


def _ts_to_iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return sanitize_terminal_text(value.isoformat(), max_chars=64, multiline=False).strip() or None
    text = sanitize_terminal_text(str(value), max_chars=64, multiline=False).strip()
    return text or None


def _iso_date_prefix(value: Any) -> Optional[str]:
    raw = _ts_to_iso(value)
    if not raw:
        return None
    if len(raw) >= 10 and raw[4:5] == "-" and raw[7:8] == "-":
        return raw[:10]
    return raw


def _parse_assumptions_dict(raw: Any) -> Dict[str, Any]:
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return {}
        try:
            parsed = json.loads(stripped)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Malformed assumptions JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("assumptions JSON must decode to a mapping/object.")
        return dict(parsed)
    raise ValueError("assumptions must be a mapping or JSON object string.")


def _decision_entry_to_dict(entry: DecisionEntry) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "id": entry.id,
        "cve_or_rule_id": entry.cve_or_rule_id,
        "status": entry.status,
        "rationale": entry.rationale,
        "assumptions": dict(entry.assumptions or {}),
    }
    if entry.asset_id:
        out["asset_id"] = entry.asset_id
    if entry.asset_pattern:
        out["asset_pattern"] = entry.asset_pattern
    if entry.owner:
        out["owner"] = entry.owner
    if entry.created_at:
        out["created_at"] = entry.created_at
    if entry.expires_at:
        out["expires_at"] = entry.expires_at
    if entry.forensic_evidence:
        out["forensic_evidence"] = dict(entry.forensic_evidence)
    return out


def upsert_gui_decision(db: Any, record: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate, sanitize, and atomically upsert a GUI decision record into ``gui_decisions``."""
    required_fields = (
        "decision_id",
        "mode",
        "run_id",
        "finding_id",
        "asset_pattern",
        "cve_or_rule_id",
        "status",
        "rationale",
        "owner",
        "created_at_utc",
    )
    for field in required_fields:
        if field not in record or record[field] is None or not str(record[field]).strip():
            raise ValueError(f"Missing required field: {field}")

    mode = str(record["mode"]).strip().lower()
    if mode not in ALLOWED_GUI_DECISION_MODES:
        raise ValueError(f"Invalid mode {mode!r}; expected one of {sorted(ALLOWED_GUI_DECISION_MODES)}.")

    status = str(record["status"]).strip().lower()
    if status not in ALLOWED_GUI_DECISION_STATUSES:
        raise ValueError(
            f"Invalid status {status!r}; expected one of {sorted(ALLOWED_GUI_DECISION_STATUSES)}."
        )

    decision_id = sanitize_terminal_text(str(record["decision_id"]), max_chars=128, multiline=False).strip()
    run_id = sanitize_terminal_text(str(record["run_id"]), max_chars=128, multiline=False).strip()
    finding_id = sanitize_terminal_text(str(record["finding_id"]), max_chars=128, multiline=False).strip()
    asset_pattern = sanitize_terminal_text(str(record["asset_pattern"]), max_chars=1024, multiline=False).strip()
    cve_or_rule_id = sanitize_terminal_text(str(record["cve_or_rule_id"]), max_chars=128, multiline=False).strip()
    rationale = sanitize_terminal_text(str(record["rationale"]), max_chars=4096, multiline=True).strip()
    owner = sanitize_terminal_text(str(record["owner"]), max_chars=256, multiline=False).strip()

    for fname, fval in (
        ("decision_id", decision_id),
        ("run_id", run_id),
        ("finding_id", finding_id),
        ("asset_pattern", asset_pattern),
        ("cve_or_rule_id", cve_or_rule_id),
        ("rationale", rationale),
        ("owner", owner),
    ):
        if not fval:
            raise ValueError(f"Field '{fname}' cannot be empty after sanitization.")

    raw_asset_id = record.get("asset_id")
    asset_id = (
        sanitize_terminal_text(str(raw_asset_id), max_chars=128, multiline=False).strip()
        if raw_asset_id is not None and str(raw_asset_id).strip()
        else None
    )
    raw_purl = record.get("package_purl")
    package_purl = (
        sanitize_terminal_text(str(raw_purl), max_chars=1024, multiline=False).strip()
        if raw_purl is not None and str(raw_purl).strip()
        else None
    )
    raw_just = record.get("vex_justification")
    vex_justification = (
        sanitize_terminal_text(str(raw_just), max_chars=128, multiline=False).strip()
        if raw_just is not None and str(raw_just).strip()
        else None
    )
    if mode == "vex_dismiss":
        if status != "not_affected":
            raise ValueError("mode='vex_dismiss' requires status='not_affected'.")
        if not vex_justification or vex_justification not in VALID_VEX_JUSTIFICATIONS:
            raise ValueError(
                f"Invalid VEX justification {vex_justification!r}; must be in VALID_VEX_JUSTIFICATIONS."
            )
    else:
        if status not in ("accepted", "deferred"):
            raise ValueError("mode='snooze' requires status in {'accepted', 'deferred'}.")

    assumptions_dict = _parse_assumptions_dict(
        record["assumptions"] if "assumptions" in record else record.get("assumptions_json")
    )
    assumptions_json = json.dumps(assumptions_dict, sort_keys=True, ensure_ascii=True, allow_nan=False)

    created_at_utc = _ts_to_iso(record.get("created_at_utc"))
    if not created_at_utc:
        raise ValueError("created_at_utc must be a non-empty ISO-8601 timestamp.")
    expires_at_utc = _ts_to_iso(record.get("expires_at_utc"))
    conflict_override = bool(record.get("conflict_override", False))
    raw_cr = record.get("conflict_reason")
    conflict_reason = (
        sanitize_terminal_text(str(raw_cr), max_chars=1024, multiline=False).strip()
        if raw_cr is not None and str(raw_cr).strip()
        else None
    )

    with _db_transaction(db) as conn:
        conn.execute("DELETE FROM gui_decisions WHERE decision_id = ?", [decision_id])
        conn.execute(
            """
            INSERT INTO gui_decisions (
                decision_id, mode, run_id, finding_id,
                asset_id, asset_pattern, cve_or_rule_id, package_purl,
                status, vex_justification, rationale, owner,
                created_at_utc, expires_at_utc, assumptions_json,
                conflict_override, conflict_reason, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            """,
            [
                decision_id,
                mode,
                run_id,
                finding_id,
                asset_id,
                asset_pattern,
                cve_or_rule_id,
                package_purl,
                status,
                vex_justification,
                rationale,
                owner,
                created_at_utc,
                expires_at_utc,
                assumptions_json,
                conflict_override,
                conflict_reason,
            ],
        )

    return {
        "decision_id": decision_id,
        "mode": mode,
        "run_id": run_id,
        "finding_id": finding_id,
        "asset_id": asset_id,
        "asset_pattern": asset_pattern,
        "cve_or_rule_id": cve_or_rule_id,
        "package_purl": package_purl,
        "status": status,
        "vex_justification": vex_justification,
        "rationale": rationale,
        "owner": owner,
        "created_at_utc": created_at_utc,
        "expires_at_utc": expires_at_utc,
        "assumptions": assumptions_dict,
        "assumptions_json": assumptions_json,
        "conflict_override": conflict_override,
        "conflict_reason": conflict_reason,
    }


def delete_gui_decision(db: Any, decision_id: str) -> bool:
    """Delete a GUI decision by ``decision_id``. Returns True if a row existed and was deleted."""
    conn = _get_conn(db)
    if not _table_exists(conn, "gui_decisions"):
        return False
    clean_id = str(decision_id or "").strip()
    if not clean_id:
        return False
    with _db_transaction(db) as tx_conn:
        existed = (
            tx_conn.execute(
                "SELECT 1 FROM gui_decisions WHERE decision_id = ? LIMIT 1",
                [clean_id],
            ).fetchone()
            is not None
        )
        if not existed:
            return False
        tx_conn.execute("DELETE FROM gui_decisions WHERE decision_id = ?", [clean_id])
    return True


def _row_to_decision_dict(cols: Sequence[str], row: Sequence[Any]) -> Dict[str, Any]:
    data = dict(zip(cols, row))
    data["created_at_utc"] = _ts_to_iso(data.get("created_at_utc"))
    data["expires_at_utc"] = _ts_to_iso(data.get("expires_at_utc"))
    data["conflict_override"] = bool(data.get("conflict_override", False))
    data["assumptions"] = _parse_assumptions_dict(data.get("assumptions_json"))
    return data


def get_gui_decision(db: Any, decision_id: str) -> Optional[Dict[str, Any]]:
    """Return a single ``gui_decisions`` row as a dict, or ``None`` (RO-safe)."""
    conn = _get_conn(db)
    if not _table_exists(conn, "gui_decisions"):
        return None
    cur = conn.execute(
        """
        SELECT
            decision_id, mode, run_id, finding_id,
            asset_id, asset_pattern, cve_or_rule_id, package_purl,
            status, vex_justification, rationale, owner,
            created_at_utc, expires_at_utc, assumptions_json,
            conflict_override, conflict_reason
        FROM gui_decisions
        WHERE decision_id = ?
        LIMIT 1
        """,
        [str(decision_id or "").strip()],
    )
    row = cur.fetchone()
    if row is None:
        return None
    cols = [d[0] for d in cur.description]
    return _row_to_decision_dict(cols, row)


def list_gui_decisions(
    db: Any,
    *,
    run_id: Optional[str] = None,
    mode: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return ``gui_decisions`` rows filtered by optional ``run_id`` and ``mode`` (RO-safe)."""
    conn = _get_conn(db)
    if not _table_exists(conn, "gui_decisions"):
        return []

    clauses = ["1=1"]
    params: List[Any] = []
    if run_id is not None and str(run_id).strip():
        clauses.append("run_id = ?")
        params.append(str(run_id).strip())
    if mode is not None and str(mode).strip():
        clauses.append("mode = ?")
        params.append(str(mode).strip().lower())

    sql = (
        "SELECT decision_id, mode, run_id, finding_id, "
        "asset_id, asset_pattern, cve_or_rule_id, package_purl, "
        "status, vex_justification, rationale, owner, "
        "created_at_utc, expires_at_utc, assumptions_json, "
        "conflict_override, conflict_reason "
        "FROM gui_decisions "
        f"WHERE {' AND '.join(clauses)} "
        "ORDER BY created_at_utc DESC, decision_id ASC"
    )
    cur = conn.execute(sql, params)
    rows = cur.fetchall()
    if not rows:
        return []
    cols = [d[0] for d in cur.description]
    return [_row_to_decision_dict(cols, r) for r in rows]


def load_gui_decisions_as_registry(
    db: Any,
    base_registry: Optional[DecisionsRegistry] = None,
) -> Optional[DecisionsRegistry]:
    """
    Merge workspace-scoped ``mode='snooze'`` rows from ``gui_decisions`` with ``base_registry``.

    Always constructs a fresh immutable ``DecisionsRegistry`` so internal lookup indexes stay valid.
    Returns ``base_registry`` untouched when ``gui_decisions`` is absent or has zero snooze rows.
    """
    conn = _get_conn(db)
    if not _table_exists(conn, "gui_decisions"):
        return base_registry

    gui_rows = list_gui_decisions(db, mode="snooze")
    if not gui_rows:
        return base_registry

    combined: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()
    if base_registry is not None and getattr(base_registry, "entries", None):
        for entry in base_registry.entries:
            combined.append(_decision_entry_to_dict(entry))
            seen_ids.add(entry.id)

    for row in gui_rows:
        did = str(row["decision_id"]).strip()
        if not did or did in seen_ids:
            continue
        status = str(row.get("status") or "accepted").strip().lower()
        if status not in ("accepted", "deferred", "mitigated"):
            continue
        dec_dict: Dict[str, Any] = {
            "id": did,
            "cve_or_rule_id": str(row["cve_or_rule_id"]).strip(),
            "status": status,
            "rationale": str(row["rationale"]).strip(),
            "owner": str(row["owner"]).strip(),
            "created_at": _iso_date_prefix(row.get("created_at_utc"))
            or datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "assumptions": dict(row.get("assumptions") or {}),
        }
        if row.get("asset_id"):
            dec_dict["asset_id"] = str(row["asset_id"]).strip()
        if row.get("asset_pattern"):
            dec_dict["asset_pattern"] = str(row["asset_pattern"]).strip()
        if row.get("expires_at_utc"):
            dec_dict["expires_at"] = _iso_date_prefix(row.get("expires_at_utc"))
        combined.append(dec_dict)
        seen_ids.add(did)

    if not combined:
        return base_registry
    return DecisionsRegistry(combined)


def build_merged_vex_registry_with_gui(
    db: Any,
    run_id: Optional[str] = None,
    base_vex: Optional[VexRegistry] = None,
) -> Optional[VexRegistry]:
    """
    Merge existing non-GUI VEX statements (from ``base_vex`` or DuckDB ``vex_statements``)
    with workspace-scoped ``mode='vex_dismiss'`` rows from ``gui_decisions``.
    """
    all_stmts: List[VexStatement] = []
    seen_ids: set[str] = set()

    if base_vex is None and run_id is not None and str(run_id).strip():
        # Delegate directly to canonical core.vex.load_vex_registry_from_db() so
        # _evaluate_suppression_validity() and document metadata/hashes are preserved.
        base_vex = load_vex_registry_from_db(db, str(run_id).strip())

    if base_vex is not None:
        for stmt in base_vex.statements:
            if stmt.source_format == "gui_openvex":
                continue
            if stmt.statement_id in seen_ids:
                continue
            all_stmts.append(stmt)
            seen_ids.add(stmt.statement_id)

    conn = _get_conn(db)
    gui_vex_rows = list_gui_decisions(db, mode="vex_dismiss") if _table_exists(conn, "gui_decisions") else []

    # Short-circuit: when 0 GUI VEX rows exist and base_vex has no stale gui_openvex statements/docs,
    # return base_vex completely untouched so runs.vex_sha256 is never perturbed!
    if not gui_vex_rows:
        if base_vex is None:
            return None
        has_gui = any(s.source_format == "gui_openvex" for s in base_vex.statements) or any(
            str(d.get("source_format") or "") == "gui_openvex" for d in base_vex.documents
        )
        if not has_gui:
            return base_vex if len(base_vex) > 0 else None

    for row in gui_vex_rows:
        did = str(row["decision_id"]).strip()
        if not did or did in seen_ids:
            continue
        vuln_id = str(row.get("cve_or_rule_id") or "").strip().upper()
        if not vuln_id:
            continue
        rationale = str(row.get("rationale") or "").strip()
        just = str(row.get("vex_justification") or "").strip()
        owner = str(row.get("owner") or "").strip()
        created_at = _ts_to_iso(row.get("created_at_utc"))
        purl = str(row.get("package_purl") or "").strip() or None
        asset_pat = str(row.get("asset_pattern") or "").strip() or None
        asset_id = str(row.get("asset_id") or "").strip() or None

        doc_hash = hashlib.sha256(
            json.dumps(
                {
                    "decision_id": did,
                    "vuln_id": vuln_id,
                    "justification": just,
                    "rationale": rationale,
                    "owner": owner,
                    "asset_pattern": asset_pat,
                    "asset_id": asset_id,
                    "package_purl": purl,
                },
                sort_keys=True,
                ensure_ascii=True,
                allow_nan=False,
            ).encode("utf-8")
        ).hexdigest()

        selectors = tuple(dict.fromkeys(x for x in (asset_pat, asset_id) if x))
        valid_supp = bool(just in VALID_VEX_JUSTIFICATIONS and rationale)
        all_stmts.append(
            VexStatement(
                statement_id=did,
                source_format="gui_openvex",
                document_id="gui://workspace/gui_decisions",
                document_sha256=doc_hash,
                source_file="gui_decisions",
                vuln_id=vuln_id,
                status="not_affected",
                justification=just or None,
                impact_statement=rationale or None,
                action_statement=None,
                timestamp=created_at,
                product_purls=(purl,) if purl else (),
                product_refs=(),
                asset_selectors=selectors,
                author=owner or None,
                valid_for_suppression=valid_supp,
                validation_note=None,
                requires_subcomponent_purl=bool(purl),
            )
        )
        seen_ids.add(did)

    if not all_stmts:
        return None

    # Filter out any stale gui_openvex document metadata before merging active GUI docs
    non_gui_docs = tuple(
        d
        for d in (tuple(base_vex.documents) if base_vex is not None else ())
        if str(d.get("source_format") or "") != "gui_openvex"
    )
    gui_stmts = [s for s in all_stmts if s.source_format == "gui_openvex"]
    if not gui_stmts:
        # Only external non-GUI VEX statements remain: compute canonical digest matching core/vex.py
        agg_hash = _compute_aggregate_sha256(non_gui_docs) if non_gui_docs else ""
        return VexRegistry(statements=tuple(all_stmts), documents=non_gui_docs, aggregate_sha256=agg_hash)

    gui_doc_hash = hashlib.sha256(
        json.dumps(
            sorted((s.statement_id, s.document_sha256) for s in gui_stmts),
            ensure_ascii=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()
    gui_doc_meta: Dict[str, Any] = {
        "source_format": "gui_openvex",
        "document_id": "gui://workspace/gui_decisions",
        "document_sha256": gui_doc_hash,
        "source_file": "gui_decisions",
        "statement_count": len(gui_stmts),
    }
    merged_docs = (*non_gui_docs, gui_doc_meta)
    agg_hash = _compute_aggregate_sha256(merged_docs)
    return VexRegistry(statements=tuple(all_stmts), documents=merged_docs, aggregate_sha256=agg_hash)


def serialize_gui_decisions_yaml(decisions: Sequence[Mapping[str, Any]]) -> str:
    """
    Serialize snooze/deferral GUI decisions as schema-validated GitOps ``decisions.d/`` v2 YAML.

    Round-trips through ``DecisionsRegistry.from_yaml_text()`` before returning (fail-closed).
    """
    sanitized_entries: List[Dict[str, Any]] = []
    for d in decisions:
        mode = str(d.get("mode") or "").strip().lower()
        status_raw = str(d.get("status") or "").strip().lower()
        if mode == "vex_dismiss" or status_raw == "not_affected":
            continue
        if status_raw not in ("accepted", "deferred", "mitigated"):
            raise ValueError(f"Corrupt snooze decision row: invalid status {status_raw!r}.")

        raw_id = d.get("decision_id") if d.get("decision_id") is not None else d.get("id")
        clean_id = sanitize_terminal_text(str(raw_id or ""), max_chars=128, multiline=False).strip()
        clean_cve = sanitize_terminal_text(
            str(d.get("cve_or_rule_id") or ""), max_chars=128, multiline=False
        ).strip()
        clean_rat = sanitize_terminal_text(
            str(d.get("rationale") or ""), max_chars=4096, multiline=True
        ).strip()
        clean_owner = sanitize_terminal_text(
            str(d.get("owner") or ""), max_chars=256, multiline=False
        ).strip()
        clean_pat = (
            sanitize_terminal_text(str(d.get("asset_pattern") or ""), max_chars=1024, multiline=False).strip()
            or None
        )
        clean_aid = (
            sanitize_terminal_text(str(d.get("asset_id") or ""), max_chars=128, multiline=False).strip()
            or None
        )
        if not clean_id or not clean_cve or not clean_rat or (not clean_pat and not clean_aid):
            raise ValueError(
                f"Corrupt snooze decision row '{clean_id or 'unknown'}': missing required fields."
            )

        assumptions = _parse_assumptions_dict(
            d["assumptions"] if "assumptions" in d else d.get("assumptions_json")
        )
        created_str = _iso_date_prefix(d.get("created_at_utc") or d.get("created_at")) or datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%d")
        expires_str = _iso_date_prefix(d.get("expires_at_utc") or d.get("expires_at"))

        entry: Dict[str, Any] = {
            "id": clean_id,
            "cve_or_rule_id": clean_cve,
            "status": status_raw,
            "rationale": clean_rat,
            "created_at": created_str,
            "assumptions": assumptions,
        }
        if clean_aid:
            entry["asset_id"] = clean_aid
        if clean_pat:
            entry["asset_pattern"] = clean_pat
        if clean_owner:
            entry["owner"] = clean_owner
        if expires_str:
            entry["expires_at"] = expires_str
        sanitized_entries.append(entry)

    payload: Dict[str, Any] = {"version": "v2", "decisions": sanitized_entries}
    _validate_against_schema(payload, "decisions.schema.json", "GUI decisions export")

    yaml = YAML(typ="safe", pure=True)
    yaml.default_flow_style = False
    buf = io.StringIO()
    yaml.dump(payload, buf)
    yaml_text = buf.getvalue()

    round_tripped = DecisionsRegistry.from_yaml_text(yaml_text)
    if len(round_tripped.entries) != len(sanitized_entries):
        raise ValueError(
            f"YAML export round-trip entry count mismatch ({len(round_tripped.entries)} != {len(sanitized_entries)})."
        )
    for exp_e, rt_e in zip(sanitized_entries, round_tripped.entries):
        if rt_e.id != exp_e["id"] or rt_e.status != exp_e["status"]:
            raise ValueError(
                f"YAML export round-trip field mismatch for decision '{exp_e['id']}'."
            )
    return yaml_text


def serialize_gui_decisions_openvex(decisions: Sequence[Mapping[str, Any]]) -> str:
    """
    Serialize VEX dismissal GUI decisions as OpenVEX v0.2.0 JSON.

    Preserves both asset scope and subcomponent package PURL (never widening single-host
    dismissals to fleet-wide suppressions), sanitizes all text fields, and round-trip
    validates 1:1 parity via ``parse_vex_json_bytes()`` before returning.
    """
    statements: List[Dict[str, Any]] = []
    expected_specs: List[Tuple[str, Optional[str], Optional[str]]] = []
    for d in decisions:
        mode = str(d.get("mode") or "").strip().lower()
        status_raw = str(d.get("status") or "").strip().lower()
        if mode != "vex_dismiss" and status_raw != "not_affected":
            continue
        vuln_id = sanitize_terminal_text(
            str(d.get("cve_or_rule_id") or ""), max_chars=128, multiline=False
        ).strip().upper()
        just = sanitize_terminal_text(
            str(d.get("vex_justification") or ""), max_chars=128, multiline=False
        ).strip()
        rationale = sanitize_terminal_text(
            str(d.get("rationale") or ""), max_chars=4096, multiline=True
        ).strip()
        purl = (
            sanitize_terminal_text(str(d.get("package_purl") or ""), max_chars=1024, multiline=False).strip()
            or None
        )
        asset_pat = (
            sanitize_terminal_text(str(d.get("asset_pattern") or ""), max_chars=1024, multiline=False).strip()
            or None
        )
        asset_id = (
            sanitize_terminal_text(str(d.get("asset_id") or ""), max_chars=128, multiline=False).strip()
            or None
        )
        created_at = _ts_to_iso(d.get("created_at_utc") or d.get("created_at")) or datetime.now(
            timezone.utc
        ).isoformat().replace("+00:00", "Z")

        if not vuln_id or just not in VALID_VEX_JUSTIFICATIONS or not rationale:
            raise ValueError(
                f"Corrupt VEX dismissal row for '{vuln_id or 'unknown'}': invalid justification or empty rationale."
            )

        asset_sel = asset_pat or asset_id
        effective_expect_asset: Optional[str] = asset_sel
        if asset_sel and purl and asset_sel.lower() != purl.lower():
            # OpenVEX v0.2.0 parent product + subcomponent preserves BOTH asset scope AND package PURL!
            parent_ids: Dict[str, str] = (
                {"purl": asset_sel} if asset_sel.lower().startswith("pkg:") else {"asset": asset_sel}
            )
            product_obj: Dict[str, Any] = {
                "@id": asset_sel,
                "identifiers": parent_ids,
                "subcomponents": [
                    {
                        "@id": purl,
                        "identifiers": {"purl": purl},
                    }
                ],
            }
        elif purl:
            product_obj = {"@id": purl, "identifiers": {"purl": purl}}
            effective_expect_asset = None
        elif asset_sel:
            if asset_sel.lower().startswith("pkg:"):
                product_obj = {"@id": asset_sel, "identifiers": {"purl": asset_sel}}
                effective_expect_asset = None
            else:
                product_obj = {
                    "@id": asset_sel,
                    "identifiers": {"asset": asset_sel},
                }
        else:
            product_obj = {"@id": "urn:vpp:asset:unspecified"}
            effective_expect_asset = None

        stmt_obj: Dict[str, Any] = {
            "vulnerability": {"name": vuln_id},
            "products": [product_obj],
            "status": "not_affected",
            "justification": just,
            "impact_statement": rationale,
            "timestamp": created_at,
        }
        statements.append(stmt_obj)
        expected_specs.append((vuln_id, effective_expect_asset, purl))

    doc: Dict[str, Any] = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://vulnparse-pin.local/openvex/gui-decisions",
        "author": "VulnParse-Pin GUI",
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "version": 1,
        "statements": statements,
    }
    json_text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
    rt_stmts, _rt_meta = parse_vex_json_bytes(
        json_text.encode("utf-8"),
        source_name="gui_decisions.openvex.json",
    )
    if len(rt_stmts) != len(statements):
        raise ValueError(
            f"OpenVEX export round-trip count mismatch ({len(rt_stmts)} != {len(statements)})."
        )
    for (exp_vuln, exp_asset, exp_purl), rt_s in zip(expected_specs, rt_stmts):
        if rt_s.vuln_id != exp_vuln:
            raise ValueError(f"OpenVEX round-trip vuln_id mismatch: {rt_s.vuln_id} != {exp_vuln}")
        if exp_asset and not rt_s.asset_selectors:
            raise ValueError(f"OpenVEX round-trip lost asset scope for {exp_vuln}")
        if exp_purl and not rt_s.product_purls:
            raise ValueError(f"OpenVEX round-trip lost package_purl for {exp_vuln}")
    return json_text
