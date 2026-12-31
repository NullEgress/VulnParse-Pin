# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Canonical print-ready offline HTML renderer for Overlay #6 (Auditor & Exec Packet Export)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.integrations.jira.validators import build_safe_jira_browse_url
from vulnparse_pin.reporting.renderer import (
    _coerce_diff_report,
    _html_escape_clean,
    _load_run_context,
)
from vulnparse_pin.storage.repositories import _get_conn, _table_columns, _table_exists

__all__ = ["render_audit_packet_html"]

_OFFLINE_CSP_META = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none'; object-src 'none'"
)


def _fmt_score(val: Any) -> str:
    if val is None:
        return "N/A"
    try:
        return f"{float(val):.2f}"
    except (TypeError, ValueError):
        return str(val)


def _fmt_pct(val: Any) -> str:
    if val is None:
        return "0.0%"
    try:
        return f"{float(val) * 100.0:.1f}%"
    except (TypeError, ValueError):
        return str(val)


def _fmt_ts(val: Any) -> str:
    if val is None:
        return "N/A"
    if isinstance(val, datetime):
        return val.isoformat()
    text = str(val).strip()
    return text or "N/A"


def _render_kv_table(
    rows: Sequence[Dict[str, Any]],
    columns: Sequence[Tuple[str, str]],
    *,
    max_rows: int = 100,
    empty_msg: str = "No records found for this run.",
) -> str:
    if not rows:
        return f"<p class='muted'>{_html_escape_clean(empty_msg)}</p>"
    display_rows = rows[:max_rows]
    extra = len(rows) - len(display_rows)
    parts: List[str] = ["<table class='data-table'><thead><tr>"]
    for _key, label in columns:
        parts.append(f"<th>{_html_escape_clean(label)}</th>")
    parts.append("</tr></thead><tbody>")
    for row in display_rows:
        parts.append("<tr>")
        for key, _label in columns:
            val = row.get(key)
            if val is None or val == "":
                parts.append("<td>-</td>")
            elif isinstance(val, bool):
                parts.append(f"<td>{'Yes' if val else 'No'}</td>")
            elif isinstance(val, (list, dict)):
                parts.append(
                    f"<td><code>{_html_escape_clean(json.dumps(val, ensure_ascii=True, sort_keys=True))}</code></td>"
                )
            else:
                parts.append(f"<td>{_html_escape_clean(val)}</td>")
        parts.append("</tr>")
    parts.append("</tbody></table>")
    if extra > 0:
        parts.append(f"<p class='table-footer'>+{extra} additional rows omitted from inline packet.</p>")
    return "\n".join(parts)


def _render_jira_receipts_table(
    receipts: Sequence[Dict[str, Any]],
    base_url: Optional[str],
    *,
    allow_private_jira: bool = False,
) -> str:
    if not receipts:
        return "<p class='muted'>No Jira sync receipts recorded for this run.</p>"
    parts: List[str] = [
        "<table class='data-table'><thead><tr>"
        "<th>Jira Key</th><th>Project</th><th>Action</th><th>VPP ID</th>"
        "<th>Remediation Action</th><th>Payload Hash</th><th>Detail</th><th>Synced At</th>"
        "</tr></thead><tbody>"
    ]
    for r in receipts[:200]:
        jira_key = str(r.get("jira_key") or "").strip()
        key_html = "-"
        if jira_key:
            safe_url: Optional[str] = None
            if base_url:
                try:
                    safe_url = build_safe_jira_browse_url(
                        base_url,
                        jira_key,
                        allow_private_jira=allow_private_jira,
                    )
                except (ValueError, VppError):
                    safe_url = None
            if safe_url:
                key_html = (
                    f"<a href='{_html_escape_clean(safe_url)}' "
                    f"rel='noopener noreferrer' target='_blank'>{_html_escape_clean(jira_key)}</a>"
                )
            else:
                key_html = f"<code>{_html_escape_clean(jira_key)}</code>"

        action_str = str(r.get("action") or "")
        badge_cls = "badge-neutral"
        if action_str in ("CREATE", "UPDATE"):
            badge_cls = "badge-info"
        elif action_str == "CLOSE":
            badge_cls = "badge-ok"
        elif action_str in ("REOPEN", "ERROR"):
            badge_cls = "badge-conflict"

        parts.append(
            "<tr>"
            f"<td>{key_html}</td>"
            f"<td>{_html_escape_clean(r.get('jira_project') or '-')}</td>"
            f"<td><span class='badge {badge_cls}'>{_html_escape_clean(action_str)}</span></td>"
            f"<td><code>{_html_escape_clean(r.get('vpp_id') or '-')}</code></td>"
            f"<td><code>{_html_escape_clean(r.get('remediation_action_key') or '-')}</code></td>"
            f"<td><code>{_html_escape_clean(r.get('payload_hash') or '-')}</code></td>"
            f"<td>{_html_escape_clean(r.get('detail') or '')}</td>"
            f"<td>{_html_escape_clean(_fmt_ts(r.get('synced_at')))}</td>"
            "</tr>"
        )
    parts.append("</tbody></table>")
    if len(receipts) > 200:
        parts.append(f"<p class='table-footer'>+{len(receipts) - 200} additional receipts omitted.</p>")
    return "\n".join(parts)


def render_audit_packet_html(
    db: Any,
    run_id: str,
    *,
    diff_report: Any = None,
    allow_private_jira: bool = False,
) -> str:
    """
    Render a single self-contained, print-ready offline HTML5 Auditor & Executive Packet.

    Zero external URLs, zero scripts, 100% HTML-escaped, read-only legacy-DB safe.
    """
    conn = _get_conn(db)
    rid = str(run_id)
    run_ctx = _load_run_context(conn, rid)
    diff_data = _coerce_diff_report(diff_report) if diff_report is not None else None

    has_td = _table_exists(conn, "triage_decisions")
    has_scores = _table_exists(conn, "scores")
    has_enrich = _table_exists(conn, "enrichment_snapshots")
    has_assets = _table_exists(conn, "assets")
    has_findings = _table_exists(conn, "findings")
    has_rem = _table_exists(conn, "remediation_actions")
    has_vex = _table_exists(conn, "vex_statements")
    has_gui_dec = _table_exists(conn, "gui_decisions")
    has_jira_rec = _table_exists(conn, "jira_sync_receipts")
    has_jira_cfg = _table_exists(conn, "jira_config")
    has_ledger = _table_exists(conn, "ledger_events")

    td_cols = _table_columns(conn, "triage_decisions") if has_td else set()
    has_td_vex = "vex_status" in td_cols and "vex_rationale" in td_cols

    total_findings = 0
    if has_findings:
        row = conn.execute("SELECT COUNT(*) FROM findings WHERE run_id = ?", [rid]).fetchone()
        total_findings = int(row[0] or 0) if row else 0

    tier_counts: Dict[str, int] = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    sla_3d_count = 0
    active_waivers = 0
    invalidated_waivers = 0
    vex_conflict_count = 0

    if has_td:
        for tier_val, cnt in conn.execute(
            "SELECT UPPER(COALESCE(priority_tier, '')), COUNT(*) FROM triage_decisions WHERE run_id = ? GROUP BY 1",
            [rid],
        ).fetchall():
            if tier_val.startswith("P1"):
                tier_counts["P1"] += int(cnt or 0)
            elif tier_val in tier_counts:
                tier_counts[tier_val] += int(cnt or 0)

        row_3d = conn.execute(
            "SELECT COUNT(*) FROM triage_decisions WHERE run_id = ? AND (sla_days <= 3 OR LOWER(COALESCE(sla_bucket, '')) LIKE '%3-day%' OR LOWER(COALESCE(sla_bucket, '')) LIKE '%3d%')",
            [rid],
        ).fetchone()
        sla_3d_count = int(row_3d[0] or 0) if row_3d else 0

        for dstat, cnt in conn.execute(
            "SELECT LOWER(COALESCE(decision_status, '')), COUNT(*) FROM triage_decisions WHERE run_id = ? GROUP BY 1",
            [rid],
        ).fetchall():
            if dstat in ("deferred", "deferred_valid", "accepted", "accepted_valid", "mitigated", "vex_not_affected"):
                active_waivers += int(cnt or 0)
            elif "invalidated" in dstat:
                invalidated_waivers += int(cnt or 0)

        if has_td_vex:
            row_vc = conn.execute(
                "SELECT COUNT(*) FROM triage_decisions WHERE run_id = ? AND (UPPER(COALESCE(vex_status, '')) LIKE '%CONFLICT%' OR UPPER(COALESCE(vex_rationale, '')) LIKE '%VEX_CONFLICT_OVERRIDE%')",
                [rid],
            ).fetchone()
            vex_conflict_count = int(row_vc[0] or 0) if row_vc else 0

    kev_count = 0
    if has_findings and has_enrich:
        if _table_exists(conn, "finding_cves"):
            row_kev = conn.execute(
                """
                SELECT COUNT(DISTINCT f.finding_id)
                FROM findings f
                WHERE f.run_id = ?
                  AND (
                    EXISTS (
                        SELECT 1 FROM enrichment_snapshots e
                        WHERE e.run_id = f.run_id
                          AND UPPER(e.cve_id) = UPPER(COALESCE(f.primary_cve, ''))
                          AND COALESCE(e.in_kev, FALSE) = TRUE
                    )
                    OR EXISTS (
                        SELECT 1 FROM finding_cves fc
                        JOIN enrichment_snapshots e2
                          ON e2.run_id = fc.run_id AND UPPER(e2.cve_id) = UPPER(fc.cve_id)
                        WHERE fc.run_id = f.run_id
                          AND fc.finding_id = f.finding_id
                          AND COALESCE(e2.in_kev, FALSE) = TRUE
                    )
                  )
                """,
                [rid],
            ).fetchone()
        else:
            row_kev = conn.execute(
                """
                SELECT COUNT(DISTINCT f.finding_id)
                FROM findings f
                JOIN enrichment_snapshots e ON e.run_id = f.run_id AND UPPER(e.cve_id) = UPPER(COALESCE(f.primary_cve, ''))
                WHERE f.run_id = ? AND COALESCE(e.in_kev, FALSE) = TRUE
                """,
                [rid],
            ).fetchone()
        kev_count = int(row_kev[0] or 0) if row_kev else 0

    total_assets = 0
    shadow_assets = 0
    if has_assets:
        row_a = conn.execute(
            "SELECT COUNT(*), SUM(CASE WHEN matched_rule_id IS NULL THEN 1 ELSE 0 END) FROM assets WHERE run_id = ?",
            [rid],
        ).fetchone()
        if row_a:
            total_assets = int(row_a[0] or 0)
            shadow_assets = int(row_a[1] or 0)

    vex_statements_count = 0
    if has_vex:
        row_vx = conn.execute("SELECT COUNT(*) FROM vex_statements WHERE run_id = ?", [rid]).fetchone()
        vex_statements_count = int(row_vx[0] or 0) if row_vx else 0

    # Top Remediation Patch Groups (Section 1)
    remediation_rows: List[Dict[str, Any]] = []
    if has_rem:
        cur = conn.execute(
            """
            SELECT rank, action_id, action_type, title, finding_count, asset_count,
                   kev_count, p1_count, operational_risk_reduced, cumulative_risk_share
            FROM remediation_actions
            WHERE run_id = ?
            ORDER BY rank ASC
            LIMIT 15
            """,
            [rid],
        )
        for r in cur.fetchall():
            remediation_rows.append(
                {
                    "rank": r[0],
                    "action_id": r[1],
                    "action_type": r[2],
                    "title": r[3],
                    "finding_count": r[4],
                    "asset_count": r[5],
                    "kev_count": r[6],
                    "p1_count": r[7],
                    "operational_risk_reduced": _fmt_score(r[8]),
                    "cumulative_risk_share": _fmt_pct(r[9]),
                }
            )

    # Section 2: BOD 26-04 SSVC Decision Traces (top 100)
    finding_rows: List[Dict[str, Any]] = []
    if has_findings and has_scores and has_td:
        vex_sel = "td.vex_status, td.vex_rationale" if has_td_vex else "NULL AS vex_status, NULL AS vex_rationale"
        cur = conn.execute(
            f"""
            SELECT
                f.finding_id,
                COALESCE(NULLIF(f.primary_cve, ''), f.title) AS vuln_label,
                COALESCE(a.hostname, a.ip_address, a.canonical_key, f.asset_id) AS asset_label,
                s.scoring_track,
                td.priority_tier,
                td.ssvc_action,
                td.sla_bucket,
                s.operational_score,
                td.decision_status,
                td.rationale_summary,
                {vex_sel}
            FROM findings f
            JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
            JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
            LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
            WHERE f.run_id = ?
            ORDER BY s.operational_score DESC, f.finding_id ASC
            LIMIT 100
            """,
            [rid],
        )
        for r in cur.fetchall():
            finding_rows.append(
                {
                    "finding_id": r[0],
                    "vuln_label": r[1],
                    "asset_label": r[2],
                    "scoring_track": r[3],
                    "priority_tier": r[4],
                    "ssvc_action": r[5] or "-",
                    "sla_bucket": r[6] or "-",
                    "operational_score": _fmt_score(r[7]),
                    "decision_status": r[8] or "active",
                    "rationale_summary": r[9] or r[11] or "-",
                }
            )

    # Section 3: VEX Justifications, GUI Decisions & Active/Invalidated Deferrals
    vex_rows: List[Dict[str, Any]] = []
    if has_vex:
        cur = conn.execute(
            """
            SELECT statement_id, vuln_id, source_format, status, justification,
                   impact_statement, valid_for_suppression, timestamp
            FROM vex_statements
            WHERE run_id = ?
            ORDER BY statement_id ASC
            LIMIT 200
            """,
            [rid],
        )
        for r in cur.fetchall():
            vex_rows.append(
                {
                    "statement_id": r[0],
                    "vuln_id": r[1],
                    "source_format": r[2],
                    "status": r[3],
                    "justification": r[4] or "-",
                    "impact_statement": r[5] or "-",
                    "valid_for_suppression": bool(r[6]),
                    "timestamp": _fmt_ts(r[7]),
                }
            )

    gui_dec_rows: List[Dict[str, Any]] = []
    if has_gui_dec:
        cur = conn.execute(
            """
            SELECT decision_id, mode, cve_or_rule_id, asset_pattern, status,
                   vex_justification, expires_at_utc, owner, rationale,
                   conflict_override, conflict_reason
            FROM gui_decisions
            ORDER BY created_at_utc DESC, decision_id ASC
            LIMIT 200
            """
        )
        for r in cur.fetchall():
            gui_dec_rows.append(
                {
                    "decision_id": r[0],
                    "mode": r[1],
                    "cve_or_rule_id": r[2],
                    "asset_pattern": r[3],
                    "status": r[4],
                    "detail_param": r[5] or (f"expires {r[6]}" if r[6] else "-"),
                    "owner": r[7],
                    "rationale": r[8],
                    "conflict": (
                        (
                            f"VEX_CONFLICT_OVERRIDE: {r[10] or 'active evidence'}"
                            if str(r[1] or "").strip().lower() == "vex_dismiss"
                            else f"Snooze Invalidated: {r[10] or 'assumption or BOD 26-04 3-day check failed'}"
                        )
                        if bool(r[9])
                        else "None"
                    ),
                }
            )

    deferral_rows: List[Dict[str, Any]] = []
    if has_td:
        vex_col = "td.vex_status, td.vex_rationale" if has_td_vex else "NULL, NULL"
        cur = conn.execute(
            f"""
            SELECT td.finding_id, td.decision_id, td.decision_status, td.priority_tier,
                   td.rationale_summary, {vex_col}
            FROM triage_decisions td
            WHERE td.run_id = ?
              AND (
                    LOWER(COALESCE(td.decision_status, 'active')) <> 'active'
                 OR UPPER(COALESCE({ 'td.vex_status' if has_td_vex else "''" }, '')) LIKE '%CONFLICT%'
                 OR LOWER(COALESCE({ 'td.vex_status' if has_td_vex else "''" }, '')) = 'not_affected'
              )
            ORDER BY td.finding_id ASC
            LIMIT 200
            """,
            [rid],
        )
        for r in cur.fetchall():
            is_conflict = (
                "CONFLICT" in str(r[5] or "").upper()
                or "VEX_CONFLICT_OVERRIDE" in str(r[6] or "").upper()
            )
            deferral_rows.append(
                {
                    "finding_id": r[0],
                    "decision_id": r[1] or "-",
                    "decision_status": r[2] or "active",
                    "priority_tier": r[3] or "-",
                    "vex_flag": "VEX_CONFLICT_OVERRIDE" if is_conflict else (r[5] or "-"),
                    "rationale": r[6] or r[4] or "-",
                }
            )

    # Section 4: Jira Sync Receipts
    jira_receipts: List[Dict[str, Any]] = []
    jira_base_url: Optional[str] = None
    if has_jira_rec:
        cur = conn.execute(
            """
            SELECT receipt_id, run_id, handoff_sha256, vpp_id,
                   remediation_action_key, jira_project, jira_key,
                   action, payload_hash, detail, synced_at
            FROM jira_sync_receipts
            WHERE run_id = ?
            ORDER BY synced_at DESC, receipt_id DESC
            LIMIT 200
            """,
            [rid],
        )
        cols = [d[0] for d in cur.description]
        jira_receipts = [dict(zip(cols, r)) for r in cur.fetchall()]

    if has_jira_cfg:
        row_jc = conn.execute("SELECT base_url FROM jira_config WHERE id = 1 LIMIT 1").fetchone()
        if row_jc and row_jc[0]:
            jira_base_url = str(row_jc[0]).strip()

    # Section 5: RunManifest & Cryptographic Provenance
    ledger_count = 0
    latest_seq: Optional[int] = None
    latest_entry_hash: Optional[str] = None
    if has_ledger:
        row_lc = conn.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = ?", [rid]
        ).fetchone()
        ledger_count = int(row_lc[0] or 0) if row_lc else 0
        row_last = conn.execute(
            "SELECT seq, entry_hash FROM ledger_events WHERE run_id = ? ORDER BY seq DESC LIMIT 1",
            [rid],
        ).fetchone()
        if row_last:
            latest_seq = int(row_last[0]) if row_last[0] is not None else None
            latest_entry_hash = str(row_last[1]) if row_last[1] is not None else None

    diff_summary_html = "<p class='muted'>No baseline scan diff attached for this run.</p>"
    if isinstance(diff_data, dict) and diff_data:
        summary_map = diff_data.get("summary") if isinstance(diff_data.get("summary"), dict) else diff_data
        diff_items = [
            ("Base Run", diff_data.get("base_run_id") or summary_map.get("base_run_id") or "-"),
            ("Target Run", diff_data.get("target_run_id") or summary_map.get("target_run_id") or rid),
            ("Newly Introduced High-Risk", summary_map.get("newly_introduced_high_risk", len(diff_data.get("newly_introduced_high_risk") or []))),
            ("Escalated", summary_map.get("threat_intel_escalated", len(diff_data.get("threat_intel_escalated") or []))),
            ("Remediated", summary_map.get("verified_remediated", summary_map.get("remediated", len(diff_data.get("verified_remediated") or diff_data.get("remediated") or [])))),
            ("Invalidated Assumptions", summary_map.get("invalidated_assumptions", len(diff_data.get("invalidated_assumptions") or []))),
        ]
        diff_summary_html = (
            "<table class='data-table'><tbody>"
            + "".join(
                f"<tr><th>{_html_escape_clean(k)}</th><td>{_html_escape_clean(v)}</td></tr>"
                for k, v in diff_items
            )
            + "</tbody></table>"
        )

    generated_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    html_parts: List[str] = [
        "<!DOCTYPE html>",
        "<html lang='en'>",
        "<head>",
        "<meta charset='UTF-8'>",
        f"<meta http-equiv='Content-Security-Policy' content=\"{_OFFLINE_CSP_META}\">",
        f"<title>VulnParse-Pin Auditor &amp; Executive Packet — {_html_escape_clean(rid)}</title>",
        "<style>",
        "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:24px;color:#0f172a;background:#fff;line-height:1.45;}",
        "h1{font-size:22px;margin:0 0 6px;color:#0f172a;border-bottom:2px solid #0f172a;padding-bottom:6px;}",
        "h2{font-size:16px;margin:18px 0 8px;color:#1e293b;border-bottom:1px solid #cbd5e1;padding-bottom:4px;}",
        "h3{font-size:14px;margin:14px 0 6px;color:#334155;}",
        ".meta-bar{font-size:12px;color:#475569;margin-bottom:14px;}",
        ".kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(115px,1fr));gap:8px;margin:10px 0 16px;}",
        ".kpi-tile{padding:10px;border:1px solid #cbd5e1;border-radius:6px;background:#f8fafc;text-align:center;}",
        ".kpi-tile .val{font-size:20px;font-weight:700;color:#0f172a;}",
        ".kpi-tile .lbl{font-size:11px;color:#475569;text-transform:uppercase;letter-spacing:.03em;}",
        ".data-table{border-collapse:collapse;width:100%;margin:8px 0 14px;font-size:12px;}",
        ".data-table th,.data-table td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-word;}",
        ".data-table th{background:#f1f5f9;font-weight:600;color:#1e293b;}",
        ".muted,.table-footer{color:#64748b;font-size:12px;font-style:italic;}",
        ".badge{display:inline-block;padding:2px 6px;border-radius:4px;font-size:11px;font-weight:600;}",
        ".badge-conflict{background:#fee2e2;color:#991b1b;border:1px solid #fca5a5;}",
        ".badge-ok{background:#dcfce7;color:#166534;border:1px solid #86efac;}",
        ".badge-info{background:#e0f2fe;color:#075985;border:1px solid #7dd3fc;}",
        ".badge-neutral{background:#f1f5f9;color:#334155;border:1px solid #cbd5e1;}",
        "code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;background:#f1f5f9;padding:1px 4px;border-radius:3px;}",
        "@media print{.page-break{page-break-after:always;break-after:page;}body{margin:10mm;font-size:9.5pt;}.data-table{font-size:8.5pt;}}",
        "</style>",
        "</head>",
        "<body>",
        # Section 1: 1-page Executive Summary
        "<section class='exec-summary page-break'>",
        f"<h1>VulnParse-Pin Auditor &amp; Executive Packet</h1>",
        (
            f"<div class='meta-bar'>"
            f"<strong>Run ID:</strong> <code>{_html_escape_clean(rid)}</code> &middot; "
            f"<strong>Profile:</strong> {_html_escape_clean(run_ctx.get('profile') or 'default')} &middot; "
            f"<strong>Version:</strong> {_html_escape_clean(run_ctx.get('vpp_version') or 'unknown')} &middot; "
            f"<strong>Run Created:</strong> {_html_escape_clean(_fmt_ts(run_ctx.get('created_at_utc')))} &middot; "
            f"<strong>Packet Generated:</strong> {_html_escape_clean(generated_utc)}"
            f"</div>"
        ),
        "<div class='kpi-grid'>",
        f"<div class='kpi-tile'><div class='val'>{total_findings}</div><div class='lbl'>Total Findings</div></div>",
        f"<div class='kpi-tile'><div class='val'>{tier_counts['P1']}</div><div class='lbl'>P1 Priority</div></div>",
        f"<div class='kpi-tile'><div class='val'>{tier_counts['P2']}</div><div class='lbl'>P2 Priority</div></div>",
        f"<div class='kpi-tile'><div class='val'>{tier_counts['P3'] + tier_counts['P4']}</div><div class='lbl'>P3 / P4</div></div>",
        f"<div class='kpi-tile'><div class='val'>{kev_count}</div><div class='lbl'>CISA KEV</div></div>",
        f"<div class='kpi-tile'><div class='val'>{sla_3d_count}</div><div class='lbl'>3-Day SLA</div></div>",
        f"<div class='kpi-tile'><div class='val'>{shadow_assets} / {total_assets}</div><div class='lbl'>Shadow-IT Assets</div></div>",
        f"<div class='kpi-tile'><div class='val'>{active_waivers}</div><div class='lbl'>Active Waivers</div></div>",
        f"<div class='kpi-tile'><div class='val'>{invalidated_waivers}</div><div class='lbl'>Invalidated</div></div>",
        f"<div class='kpi-tile'><div class='val'>{vex_statements_count}</div><div class='lbl'>VEX Statements</div></div>",
        f"<div class='kpi-tile'><div class='val'>{vex_conflict_count}</div><div class='lbl'>VEX Conflicts</div></div>",
        "</div>",
        "<h2>1. Executive Risk Burn-Down &amp; Top Patch Groups</h2>",
        _render_kv_table(
            remediation_rows,
            [
                ("rank", "#"),
                ("title", "Patch Action"),
                ("action_type", "Type"),
                ("finding_count", "Findings"),
                ("asset_count", "Assets"),
                ("kev_count", "KEVs"),
                ("p1_count", "P1s"),
                ("operational_risk_reduced", "Risk Reduced"),
                ("cumulative_risk_share", "Cum. Share"),
            ],
            max_rows=15,
            empty_msg="No remediation patch groups recorded for this run.",
        ),
        "<h3>Scan-over-Scan Diff Summary</h3>",
        diff_summary_html,
        "</section>",
        # Section 2: BOD 26-04 SSVC Decision Traces
        "<section class='page-break'>",
        "<h2>2. BOD 26-04 SSVC Decision Traces</h2>",
        _render_kv_table(
            finding_rows,
            [
                ("vuln_label", "CVE / Vulnerability"),
                ("asset_label", "Asset"),
                ("scoring_track", "Track"),
                ("priority_tier", "Tier"),
                ("ssvc_action", "SSVC"),
                ("sla_bucket", "SLA"),
                ("operational_score", "Score"),
                ("decision_status", "Status"),
                ("rationale_summary", "Decision Trace"),
            ],
            max_rows=100,
            empty_msg="No scored findings recorded for this run.",
        ),
        "</section>",
        # Section 3: VEX Justifications & Deferrals
        "<section class='page-break'>",
        "<h2>3. VEX Justifications &amp; Active / Invalidated Deferrals</h2>",
        "<h3>VEX Statements</h3>",
        _render_kv_table(
            vex_rows,
            [
                ("statement_id", "Statement ID"),
                ("vuln_id", "CVE"),
                ("source_format", "Source"),
                ("status", "Status"),
                ("justification", "Justification"),
                ("impact_statement", "Impact Statement"),
                ("valid_for_suppression", "Valid"),
                ("timestamp", "Timestamp"),
            ],
            max_rows=200,
            empty_msg="No VEX statements recorded for this run.",
        ),
        "<h3>Workspace GUI Dismiss / Snooze Decisions</h3>",
        _render_kv_table(
            gui_dec_rows,
            [
                ("decision_id", "Decision ID"),
                ("mode", "Mode"),
                ("cve_or_rule_id", "CVE / Rule"),
                ("asset_pattern", "Asset"),
                ("status", "Status"),
                ("detail_param", "Justification / Expiry"),
                ("owner", "Owner"),
                ("rationale", "Rationale"),
                ("conflict", "Conflict Override"),
            ],
            max_rows=200,
            empty_msg="No GUI dismiss or snooze decisions recorded in workspace.",
        ),
        "<h3>Finding Waiver &amp; VEX Conflict Statuses</h3>",
        _render_kv_table(
            deferral_rows,
            [
                ("finding_id", "Finding ID"),
                ("decision_id", "Decision ID"),
                ("decision_status", "Decision Status"),
                ("priority_tier", "Priority Tier"),
                ("vex_flag", "VEX Status / Override"),
                ("rationale", "Rationale"),
            ],
            max_rows=200,
            empty_msg="No deferred, waived, or VEX-conflicted findings in this run.",
        ),
        "</section>",
        # Section 4: Jira Sync Receipts
        "<section class='page-break'>",
        "<h2>4. Jira Sync Receipts &amp; Ticket Traceability</h2>",
        _render_jira_receipts_table(
            jira_receipts,
            jira_base_url,
            allow_private_jira=allow_private_jira,
        ),
        "</section>",
        # Section 5: RunManifest & Cryptographic Provenance
        "<section>",
        "<h2>5. Embedded SHA-256 RunManifest &amp; Cryptographic Provenance</h2>",
        "<table class='data-table'><tbody>",
        f"<tr><th>Run ID</th><td><code>{_html_escape_clean(rid)}</code></td></tr>",
        f"<tr><th>Manifest Digest</th><td><code>{_html_escape_clean(run_ctx.get('manifest_digest') or 'Not finalized / modified by live workflow')}</code></td></tr>",
        f"<tr><th>Config SHA-256</th><td><code>{_html_escape_clean(run_ctx.get('config_sha256') or '-')}</code></td></tr>",
        f"<tr><th>Assets SHA-256</th><td><code>{_html_escape_clean(run_ctx.get('assets_sha256') or '-')}</code></td></tr>",
        f"<tr><th>Decisions SHA-256</th><td><code>{_html_escape_clean(run_ctx.get('decisions_sha256') or '-')}</code></td></tr>",
        f"<tr><th>VEX SHA-256</th><td><code>{_html_escape_clean(run_ctx.get('vex_sha256') or '-')}</code></td></tr>",
        f"<tr><th>Input Files</th><td><code>{_html_escape_clean(json.dumps(run_ctx.get('input_files') or [], ensure_ascii=True))}</code></td></tr>",
        f"<tr><th>Ledger Events Count</th><td>{ledger_count}</td></tr>",
        f"<tr><th>Latest Ledger Seq / Hash</th><td><code>{_html_escape_clean(latest_seq if latest_seq is not None else '-')}</code> / <code>{_html_escape_clean(latest_entry_hash or '-')}</code></td></tr>",
        "<tr><th>Independent Verification</th><td><code>vpp verify runmanifest.json</code></td></tr>",
        "</tbody></table>",
        "</section>",
        "</body></html>",
    ]
    return "\n".join(html_parts) + "\n"
