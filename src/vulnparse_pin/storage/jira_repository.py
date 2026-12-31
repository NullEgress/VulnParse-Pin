# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""DuckDB repository helpers for jira_config, owner_routing, and jira_sync_receipts."""

from __future__ import annotations

from datetime import datetime
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence

from vulnparse_pin.storage.repositories import _db_transaction, _get_conn, _table_exists

__all__ = [
    "get_jira_config",
    "upsert_jira_config",
    "list_owner_routing_rules",
    "upsert_owner_routing_rules",
    "update_owner_account_id",
    "insert_jira_sync_receipts",
    "list_jira_sync_receipts",
    "get_latest_jira_status_by_action",
]


def _ts_to_iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def get_jira_config(db: Any) -> Optional[Dict[str, Any]]:
    """Return the single jira_config row (id=1) as a JSON-safe dict, or None."""
    conn = _get_conn(db)
    if not _table_exists(conn, "jira_config"):
        return None
    cur = conn.execute(
        """
        SELECT
            id, base_url, user_email, auth_mode,
            default_project, default_issue_type,
            reopen_status, close_status,
            max_create, auto_reopen, auto_close, updated_at
        FROM jira_config
        WHERE id = 1
        LIMIT 1
        """
    )
    row = cur.fetchone()
    if row is None:
        return None
    keys = [desc[0] for desc in cur.description]
    data = dict(zip(keys, row))
    data["updated_at"] = _ts_to_iso(data.get("updated_at"))
    return data


def upsert_jira_config(
    db: Any,
    *,
    base_url: str,
    user_email: str,
    auth_mode: str = "keyring",
    default_project: str,
    default_issue_type: str = "Task",
    reopen_status: str = "To Do",
    close_status: str = "Done",
    max_create: int = 25,
    auto_reopen: bool = True,
    auto_close: bool = True,
) -> Dict[str, Any]:
    """Insert or replace the single jira_config row (id=1). Clears cached accountIds if base_url changes."""
    with _db_transaction(db) as conn:
        prev_row = conn.execute(
            "SELECT base_url FROM jira_config WHERE id = 1 LIMIT 1"
        ).fetchone()
        prev_base_url = str(prev_row[0]).strip().rstrip("/") if prev_row and prev_row[0] else None
        new_base_url = str(base_url).strip().rstrip("/")
        if prev_base_url and prev_base_url != new_base_url and _table_exists(conn, "owner_routing"):
            conn.execute(
                "UPDATE owner_routing SET owner_account_id = NULL, updated_at = CURRENT_TIMESTAMP"
            )
        conn.execute("DELETE FROM jira_config WHERE id = 1")
        conn.execute(
            """
            INSERT INTO jira_config (
                id, base_url, user_email, auth_mode,
                default_project, default_issue_type,
                reopen_status, close_status,
                max_create, auto_reopen, auto_close, updated_at
            ) VALUES (
                1, ?, ?, ?,
                ?, ?,
                ?, ?,
                ?, ?, ?, CURRENT_TIMESTAMP
            )
            """,
            [
                base_url,
                user_email,
                auth_mode,
                default_project,
                default_issue_type,
                reopen_status,
                close_status,
                int(max_create),
                bool(auto_reopen),
                bool(auto_close),
            ],
        )
    cfg = get_jira_config(db)
    assert cfg is not None
    return cfg


def list_owner_routing_rules(
    db: Any,
    *,
    source: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return owner_routing rules ordered by specificity DESC, source precedence, rule_id ASC."""
    conn = _get_conn(db)
    if not _table_exists(conn, "owner_routing"):
        return []
    query = """
        SELECT
            rule_id, source, match_type, match_pattern,
            jira_project, owner_email, owner_account_id,
            issue_type, components_json, labels_json,
            specificity, updated_at
        FROM owner_routing
    """
    params: List[Any] = []
    if source is not None:
        query += " WHERE source = ?"
        params.append(source)
    query += """
        ORDER BY
            specificity DESC,
            CASE source
                WHEN 'gui_memory' THEN 1
                WHEN 'assets_d' THEN 2
                WHEN 'owners_csv' THEN 3
                ELSE 4
            END,
            rule_id ASC
    """
    cur = conn.execute(query, params)
    rows = cur.fetchall()
    keys = [desc[0] for desc in cur.description]
    result: List[Dict[str, Any]] = []
    for row in rows:
        d = dict(zip(keys, row))
        d["updated_at"] = _ts_to_iso(d.get("updated_at"))
        for json_col, list_col in (("components_json", "components"), ("labels_json", "labels")):
            raw_val = d.get(json_col)
            if isinstance(raw_val, str):
                try:
                    parsed = json.loads(raw_val)
                    d[list_col] = parsed if isinstance(parsed, list) else []
                except (json.JSONDecodeError, TypeError):
                    d[list_col] = []
            else:
                d[list_col] = []
        result.append(d)
    return result


def upsert_owner_routing_rules(
    db: Any,
    rules: Sequence[Mapping[str, Any]],
    *,
    replace_source: Optional[str] = None,
) -> int:
    """Upsert owner_routing rules. If replace_source is set, replace only that source's rows."""
    with _db_transaction(db) as conn:
        prev_by_rule: Dict[str, tuple[str, str]] = {}
        if replace_source is not None:
            for pr in conn.execute(
                "SELECT rule_id, owner_email, owner_account_id FROM owner_routing WHERE source = ?",
                [replace_source],
            ).fetchall():
                if pr[1] and pr[2]:
                    prev_by_rule[str(pr[0])] = (str(pr[1]).strip().lower(), str(pr[2]))
            conn.execute(
                "DELETE FROM owner_routing WHERE source = ?",
                [replace_source],
            )
        count = 0
        for rule in rules:
            components_json = json.dumps(list(rule.get("components") or []), ensure_ascii=True)
            labels_json = json.dumps(list(rule.get("labels") or []), ensure_ascii=True)
            incoming_email = str(rule.get("owner_email") or "").strip().lower()
            acct_id = rule.get("owner_account_id")
            if not acct_id:
                if incoming_email:
                    prev_pair = prev_by_rule.get(str(rule["rule_id"]))
                    if prev_pair is not None:
                        if prev_pair[0] == incoming_email:
                            acct_id = prev_pair[1]
                    else:
                        prev = conn.execute(
                            "SELECT owner_email, owner_account_id FROM owner_routing WHERE rule_id = ?",
                            [rule["rule_id"]],
                        ).fetchone()
                        if (
                            prev
                            and prev[1]
                            and str(prev[0] or "").strip().lower() == incoming_email
                        ):
                            acct_id = prev[1]
                else:
                    acct_id = None
            conn.execute(
                "DELETE FROM owner_routing WHERE rule_id = ?",
                [rule["rule_id"]],
            )
            conn.execute(
                """
                INSERT INTO owner_routing (
                    rule_id, source, match_type, match_pattern,
                    jira_project, owner_email, owner_account_id,
                    issue_type, components_json, labels_json,
                    specificity, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                """,
                [
                    rule["rule_id"],
                    rule["source"],
                    rule["match_type"],
                    rule["match_pattern"],
                    rule["jira_project"],
                    rule.get("owner_email"),
                    acct_id,
                    rule.get("issue_type"),
                    components_json,
                    labels_json,
                    int(rule["specificity"]),
                ],
            )
            count += 1
        return count


def update_owner_account_id(
    db: Any,
    *,
    owner_email: str,
    owner_account_id: str,
) -> int:
    """Update cached owner_account_id for matching case-insensitive owner_email rows."""
    conn = _get_conn(db)
    if not _table_exists(conn, "owner_routing"):
        return 0
    with _db_transaction(db) as tx_conn:
        cnt_row = tx_conn.execute(
            "SELECT COUNT(*) FROM owner_routing WHERE LOWER(owner_email) = LOWER(?)",
            [owner_email],
        ).fetchone()
        matched = int(cnt_row[0]) if cnt_row else 0
        if matched > 0:
            tx_conn.execute(
                """
                UPDATE owner_routing
                SET owner_account_id = ?, updated_at = CURRENT_TIMESTAMP
                WHERE LOWER(owner_email) = LOWER(?)
                """,
                [owner_account_id, owner_email],
            )
        return matched


def insert_jira_sync_receipts(
    db: Any,
    receipts: Sequence[Mapping[str, Any]],
) -> int:
    """Insert jira_sync_receipts rows atomically."""
    if not receipts:
        return 0
    rows_params = [
        [
            r["receipt_id"],
            r["run_id"],
            r["handoff_sha256"],
            r["vpp_id"],
            r["remediation_action_key"],
            r["jira_project"],
            r.get("jira_key"),
            r["action"],
            r["payload_hash"],
            r.get("detail"),
        ]
        for r in receipts
    ]
    with _db_transaction(db) as conn:
        conn.executemany(
            """
            INSERT INTO jira_sync_receipts (
                receipt_id, run_id, handoff_sha256, vpp_id,
                remediation_action_key, jira_project, jira_key,
                action, payload_hash, detail, synced_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            """,
            rows_params,
        )
        return len(rows_params)


def list_jira_sync_receipts(
    db: Any,
    *,
    run_id: Optional[str] = None,
    limit: int = 500,
) -> List[Dict[str, Any]]:
    """Return jira_sync_receipts rows ordered newest-first."""
    conn = _get_conn(db)
    if not _table_exists(conn, "jira_sync_receipts"):
        return []
    query = """
        SELECT
            receipt_id, run_id, handoff_sha256, vpp_id,
            remediation_action_key, jira_project, jira_key,
            action, payload_hash, detail, synced_at
        FROM jira_sync_receipts
    """
    params: List[Any] = []
    if run_id is not None:
        query += " WHERE run_id = ?"
        params.append(run_id)
    query += " ORDER BY synced_at DESC, receipt_id DESC LIMIT ?"
    params.append(max(1, int(limit)))
    cur = conn.execute(query, params)
    rows = cur.fetchall()
    keys = [desc[0] for desc in cur.description]
    out: List[Dict[str, Any]] = []
    for row in rows:
        d = dict(zip(keys, row))
        d["synced_at"] = _ts_to_iso(d.get("synced_at"))
        out.append(d)
    return out


def get_latest_jira_status_by_action(
    db: Any,
    *,
    run_id: Optional[str] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    """Return mapping of remediation_action_key -> latest per-project receipt dicts for GUI badges."""
    conn = _get_conn(db)
    if not _table_exists(conn, "jira_sync_receipts"):
        return {}
    query = """
        SELECT
            remediation_action_key,
            jira_project,
            jira_key,
            action,
            vpp_id,
            payload_hash,
            synced_at,
            detail
        FROM jira_sync_receipts
        WHERE action != 'ERROR'
    """
    params: List[Any] = []
    if run_id is not None:
        query += " AND run_id = ?"
        params.append(run_id)
    query += """
        ORDER BY
            remediation_action_key ASC,
            jira_project ASC,
            synced_at DESC,
            receipt_id DESC
    """
    cur = conn.execute(query, params)
    rows = cur.fetchall()
    keys = [desc[0] for desc in cur.description]
    seen: set[tuple[str, str]] = set()
    result: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        d = dict(zip(keys, row))
        d["synced_at"] = _ts_to_iso(d.get("synced_at"))
        pair = (str(d["remediation_action_key"]), str(d["jira_project"]))
        if pair in seen:
            continue
        seen.add(pair)
        result.setdefault(pair[0], []).append(d)
    return result
