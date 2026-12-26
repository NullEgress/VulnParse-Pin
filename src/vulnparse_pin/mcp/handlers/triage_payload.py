# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Read-only BOD 26-04 3-day forensic triage readiness payload builder for MCP handlers."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.storage.repositories import _table_exists, list_triage_runs
from vulnparse_pin.triage import VERDICT_CLEAN, VERDICT_SUSPICIOUS

_FORENSIC_SHA256_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")


def compute_triage_runs_payload(db: Any, run_id: str, *, limit: int = 50) -> Dict[str, Any]:
    """Compute bounded 3-day forensic triage readiness KPIs and run list from a read-only DB."""
    conn = getattr(db, "conn", db)
    rid = str(run_id)
    table_exists_fn = _tools_attr("_table_exists", _table_exists)
    list_tr_fn = _tools_attr("list_triage_runs", list_triage_runs)

    three_day_asset_by_fid: Dict[str, str] = {}
    if table_exists_fn(conn, "triage_decisions"):
        td_rows = conn.execute(
            """
            SELECT finding_id, asset_id
            FROM triage_decisions
            WHERE run_id = ?
              AND LOWER(TRIM(COALESCE(sla_bucket, ''))) LIKE '3-day%'
            """,
            [rid],
        ).fetchall()
        for td_fid, td_aid in td_rows:
            fid_s = str(td_fid or "").strip()
            if fid_s:
                three_day_asset_by_fid[fid_s] = str(td_aid or "").strip()
    three_day_total = len(three_day_asset_by_fid)

    if not table_exists_fn(conn, "triage_runs"):
        return {
            "run_id": rid,
            "three_day_total": three_day_total,
            "covered_3day_findings": 0,
            "verified_clean_3day_findings": 0,
            "suspicious_3day_findings": 0,
            "unverified_3day_findings": three_day_total,
            "triage_run_count": 0,
            "returned_triage_run_count": 0,
            "truncated": False,
            "triage_runs": [],
        }

    bounded_limit = max(1, min(int(limit), 200))
    raw_runs = list_tr_fn(db, run_id=rid, limit=bounded_limit)

    summarized_runs: List[Dict[str, Any]] = []
    for tr in raw_runs:
        fids = [str(f).strip() for f in (tr.get("target_finding_ids") or []) if str(f or "").strip()]
        aids = [str(a).strip() for a in (tr.get("target_asset_ids") or []) if str(a or "").strip()]
        pbs = [str(p).strip() for p in (tr.get("playbook_ids") or []) if str(p or "").strip()]
        verdict = str(tr.get("verdict") or "").strip() or None
        summarized_runs.append(
            {
                "triage_id": str(tr.get("triage_id") or ""),
                "run_id": str(tr.get("run_id") or rid),
                "handoff_id": tr.get("handoff_id"),
                "status": str(tr.get("status") or "PLANNED"),
                "verdict": verdict,
                "playbook_ids": pbs,
                "target_asset_ids": aids,
                "target_finding_ids": fids,
                "target_asset_count": len(aids),
                "target_finding_count": len(fids),
                "ioc_hit_count": int(tr.get("ioc_hit_count") or 0),
                "plan_sha256": tr.get("plan_sha256"),
                "manifest_sha256": tr.get("manifest_sha256"),
                "bundle_path": tr.get("bundle_path"),
                "created_at_utc": tr.get("created_at_utc"),
                "updated_at_utc": tr.get("updated_at_utc"),
            }
        )

    # Compute KPI aggregates across ALL triage_runs for `rid` (never truncated by `limit`),
    # requiring each 3-day finding's `asset_id` to be covered in `target_asset_ids_json`.
    all_tr_rows = conn.execute(
        """
        SELECT target_asset_ids_json, target_finding_ids_json, verdict, status, updated_at_utc, manifest_sha256
        FROM triage_runs
        WHERE run_id = ?
        """,
        [rid],
    ).fetchall()
    total_triage_runs = len(all_tr_rows)
    clean_fids: List[str] = []
    seen_all: set[str] = set()
    seen_clean: set[str] = set()
    seen_susp: set[str] = set()
    clean_empty_ts_fids: set[str] = set()
    non_clean_empty_ts_fids: set[str] = set()
    latest_clean_ts: Dict[str, str] = {}
    latest_non_clean_ts: Dict[str, str] = {}

    for aids_json, fids_json, raw_verdict, raw_status, raw_updated, raw_manifest_sha in all_tr_rows:
        try:
            parsed_aids = json.loads(aids_json) if isinstance(aids_json, str) else []
        except (ValueError, TypeError):
            parsed_aids = []
        if not isinstance(parsed_aids, list):
            parsed_aids = []
        aids_set = {str(a).strip() for a in parsed_aids if str(a or "").strip()}
        try:
            parsed_fids = json.loads(fids_json) if isinstance(fids_json, str) else []
        except (ValueError, TypeError):
            parsed_fids = []
        if not isinstance(parsed_fids, list):
            parsed_fids = []
        fids = [str(f).strip() for f in parsed_fids if str(f or "").strip()]
        verdict = str(raw_verdict or "").strip()
        status_u = str(raw_status or "").strip().upper()
        ts = str(raw_updated or "").strip()
        has_valid_sha = isinstance(raw_manifest_sha, str) and bool(
            _FORENSIC_SHA256_RE.fullmatch(raw_manifest_sha.strip())
        )
        for fid in fids:
            expected_aid = three_day_asset_by_fid.get(fid, "")
            if not expected_aid or expected_aid not in aids_set:
                continue
            seen_all.add(fid)
            if verdict == VERDICT_SUSPICIOUS:
                seen_susp.add(fid)
            elif status_u in ("PACKED", "VERIFIED"):
                if verdict == VERDICT_CLEAN:
                    if has_valid_sha:
                        if fid not in seen_clean:
                            seen_clean.add(fid)
                            clean_fids.append(fid)
                        if not ts:
                            clean_empty_ts_fids.add(fid)
                        elif ts > latest_clean_ts.get(fid, ""):
                            latest_clean_ts[fid] = ts
                else:
                    if not ts:
                        non_clean_empty_ts_fids.add(fid)
                    elif ts >= latest_non_clean_ts.get(fid, ""):
                        latest_non_clean_ts[fid] = ts

    clean_only_fids = [
        fid
        for fid in clean_fids
        if fid not in seen_susp
        and fid not in non_clean_empty_ts_fids
        and not (
            fid in latest_non_clean_ts
            and (fid in clean_empty_ts_fids or latest_non_clean_ts[fid] >= latest_clean_ts.get(fid, ""))
        )
    ]

    covered_3day = len(seen_all)
    verified_clean_3day = len(clean_only_fids)
    suspicious_3day = len(seen_susp)
    unverified_3day = max(0, three_day_total - verified_clean_3day)

    return {
        "run_id": rid,
        "three_day_total": three_day_total,
        "covered_3day_findings": covered_3day,
        "verified_clean_3day_findings": verified_clean_3day,
        "suspicious_3day_findings": suspicious_3day,
        "unverified_3day_findings": unverified_3day,
        "triage_run_count": total_triage_runs,
        "returned_triage_run_count": len(summarized_runs),
        "truncated": total_triage_runs > len(summarized_runs),
        "triage_runs": summarized_runs,
    }


__all__ = [
    "_FORENSIC_SHA256_RE",
    "compute_triage_runs_payload",
]
