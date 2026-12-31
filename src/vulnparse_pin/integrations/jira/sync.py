# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Deterministic 3-phase stateless Jira REST API v3 sync planner and executor."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import secrets as _secrets
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from vulnparse_pin.integrations.jira.adf import (
    build_close_comment_adf,
    build_issue_adf_description,
    build_reopen_comment_adf,
    build_update_delta_comment_adf,
)
from vulnparse_pin.integrations.jira.client import JiraClient
from vulnparse_pin.integrations.jira.routing import (
    AssetDescriptor,
    ResolvedRoute,
    load_effective_routing_rules,
    route_patch_group_assets,
)
from vulnparse_pin.integrations.jira.validators import (
    DEFAULT_MAX_CREATE,
    JiraApiError,
    JiraCircuitBreakerError,
    JiraNotConfiguredError,
    build_safe_jira_browse_url,
    validate_issue_key,
    validate_jira_label,
    validate_max_create,
    validate_project_key,
    validate_vpp_id,
)
from vulnparse_pin.storage.jira_repository import (
    get_jira_config,
    insert_jira_sync_receipts,
    update_owner_account_id,
)
from vulnparse_pin.storage.repositories import (
    _get_conn,
    _table_exists,
    list_remediation_handoffs,
    list_runs,
    query_remediation_actions,
)
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

VPP_MANAGED_LABEL = "vpp-managed"
VPP_ID_LABEL_PREFIX = "vpp-id:"
VPP_HANDOFF_PROPERTY_KEY = "vpp.handoff"
MAX_HANDOFF_PROPERTY_ASSETS = 100
MAX_HANDOFF_PROPERTY_CVES = 200
MAX_HANDOFF_PROPERTY_BYTES = 30000


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def compute_vpp_id(project_key: str, remediation_action_key: str) -> str:
    """Compute deterministic 12-char SHA-256 idempotency key for (project_key, action_key)."""
    proj = validate_project_key(project_key)
    action_key = str(remediation_action_key or "").strip()
    if not action_key:
        raise ValueError("remediation_action_key must be non-empty.")
    return hashlib.sha256(f"{proj}|{action_key}".encode("utf-8")).hexdigest()[:12]


def compute_payload_hash(
    *,
    assets: Sequence[str],
    cves: Sequence[str],
    ssvc_decision: str,
    fix_action: str,
) -> str:
    """Compute deterministic 16-char SHA-256 state hash for UPDATE vs NOOP detection."""
    canon = {
        "assets": sorted({str(a).strip() for a in assets if str(a).strip()}),
        "cves": sorted({str(c).strip() for c in cves if str(c).strip()}),
        "ssvc_decision": str(ssvc_decision or "").strip(),
        "fix_action": str(fix_action or "").strip(),
    }
    return hashlib.sha256(_canonical_json_bytes(canon)).hexdigest()[:16]


def _derive_ssvc_decision(action: Mapping[str, Any], db_ssvc: Optional[str] = None) -> str:
    if db_ssvc:
        norm = db_ssvc.strip()
        if norm:
            return norm
    if int(action.get("kev_count") or 0) > 0 or int(action.get("p1_count") or 0) > 0:
        return "Act"
    if int(action.get("p2_count") or 0) > 0 or int(action.get("pre_kev_count") or 0) > 0:
        return "Attend"
    return "Track"


def _is_jira_issue_done(issue: Mapping[str, Any]) -> bool:
    fields = issue.get("fields") or {}
    status = fields.get("status") or {}
    cat = status.get("statusCategory") or {}
    cat_key = str(cat.get("key") or "").strip().lower()
    cat_name = str(cat.get("name") or "").strip().lower()
    if cat_key == "done" or cat_name == "done":
        return True
    return str(status.get("name") or "").strip().lower() in {"done", "closed", "resolved"}


def _extract_vpp_id_from_issue(issue: Mapping[str, Any]) -> Optional[str]:
    fields = issue.get("fields") or {}
    labels = fields.get("labels") or []
    for raw_lbl in labels:
        lbl = str(raw_lbl or "").strip().lower()
        if lbl.startswith(VPP_ID_LABEL_PREFIX):
            cand = lbl[len(VPP_ID_LABEL_PREFIX) :]
            try:
                return validate_vpp_id(cand)
            except ValueError:
                continue
    props = issue.get("properties") or {}
    handoff_prop = props.get(VPP_HANDOFF_PROPERTY_KEY)
    if isinstance(handoff_prop, Mapping) and handoff_prop.get("vpp_id"):
        try:
            return validate_vpp_id(str(handoff_prop["vpp_id"]))
        except ValueError:
            return None
    return None


@dataclass(frozen=True)
class ActionVerificationState:
    """Closed-loop verification status for a single remediation action."""

    verified_closed: bool = False
    still_active: bool = False
    asset_missing: bool = False
    remaining_assets: Tuple[str, ...] = ()
    remaining_finding_ids: Tuple[str, ...] = ()
    closed_finding_count: int = 0
    target_run_id: Optional[str] = None
    verifying_manifest_sha256: Optional[str] = None
    detail: Optional[str] = None


@dataclass
class PlannedJiraSyncItem:
    """Single deterministic Jira sync operation produced by the read-only planner."""

    action: str  # CREATE | UPDATE | REOPEN | CLOSE | NOOP
    vpp_id: str
    remediation_action_key: str
    jira_project: str
    jira_key: Optional[str]
    owner_email: Optional[str]
    owner_account_id: Optional[str]
    issue_type: str
    components: Tuple[str, ...]
    extra_labels: Tuple[str, ...]
    summary: str
    fix_action: str
    action_title: str
    action_summary: str
    ssvc_decision: str
    sla_bucket: Optional[str]
    kev_count: int
    p1_count: int
    p2_count: int
    pre_kev_count: int
    max_epss: Optional[float]
    assets: Tuple[str, ...]
    cves: Tuple[str, ...]
    payload_hash: str
    handoff_id: str
    handoff_sha256: str
    run_id: str
    existing_property: Dict[str, Any] = field(default_factory=dict)
    verification: ActionVerificationState = field(default_factory=ActionVerificationState)
    detail: str = ""
    asset_descriptors: Tuple[AssetDescriptor, ...] = ()

    def to_preview_dict(self, *, base_url: str, allow_private_jira: bool = False) -> Dict[str, Any]:
        browse_url = None
        if self.jira_key:
            try:
                browse_url = build_safe_jira_browse_url(
                    base_url,
                    self.jira_key,
                    allow_private_jira=allow_private_jira,
                )
            except Exception:
                browse_url = None
        return {
            "action": self.action,
            "vpp_id": self.vpp_id,
            "remediation_action_key": self.remediation_action_key,
            "action_title": self.action_title,
            "jira_project": self.jira_project,
            "jira_key": self.jira_key,
            "browse_url": browse_url,
            "owner_email": self.owner_email,
            "issue_type": self.issue_type,
            "ssvc_decision": self.ssvc_decision,
            "asset_count": len(self.assets),
            "cve_count": len(self.cves),
            "payload_hash": self.payload_hash,
            "detail": self.detail,
        }


@dataclass
class JiraSyncPlan:
    """Complete read-only Jira sync plan ready for preview or execution."""

    run_id: str
    handoff_id: str
    handoff_sha256: str
    max_create: int
    items: List[PlannedJiraSyncItem]

    @property
    def counts(self) -> Dict[str, int]:
        out = {"CREATE": 0, "UPDATE": 0, "REOPEN": 0, "CLOSE": 0, "NOOP": 0}
        for item in self.items:
            if item.action in out:
                out[item.action] += 1
        return out

    @property
    def planned_creates(self) -> int:
        return sum(1 for item in self.items if item.action == "CREATE")

    @property
    def circuit_breaker_tripped(self) -> bool:
        return self.planned_creates > self.max_create

    def to_preview_dict(self, *, base_url: str, allow_private_jira: bool = False) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "handoff_id": self.handoff_id,
            "handoff_sha256": self.handoff_sha256,
            "counts": self.counts,
            "planned_creates": self.planned_creates,
            "max_create": self.max_create,
            "circuit_breaker_tripped": self.circuit_breaker_tripped,
            "items": [
                item.to_preview_dict(base_url=base_url, allow_private_jira=allow_private_jira)
                for item in self.items
            ],
        }


def _load_asset_descriptors_map(db: Any, run_id: str) -> Dict[str, AssetDescriptor]:
    conn = _get_conn(db)
    if not _table_exists(conn, "assets"):
        return {}
    rows = conn.execute(
        """
        SELECT asset_id, canonical_key, hostname, ip_address, target_uri, image_or_repo, owner, env_tags_json
        FROM assets
        WHERE run_id = ?
        """,
        [run_id],
    ).fetchall()
    out: Dict[str, AssetDescriptor] = {}
    for row in rows:
        asset_id = str(row[0] or "")
        canon = str(row[1] or "")
        hostname = str(row[2]).strip() if row[2] else None
        ip_addr = str(row[3]).strip() if row[3] else None
        target_uri = str(row[4]).strip() if row[4] else None
        image_repo = str(row[5]).strip() if row[5] else None
        owner = str(row[6]).strip() if row[6] else None
        env_tags: Tuple[str, ...] = ()
        if row[7]:
            try:
                parsed = json.loads(str(row[7]))
                if isinstance(parsed, list):
                    env_tags = tuple(str(x).strip() for x in parsed if str(x).strip())
                elif isinstance(parsed, dict):
                    tags_acc: List[str] = []
                    _falsy_str_vals = frozenset({"", "false", "0", "no"})

                    def _emit_kv_tag(k_raw: Any, v_raw: Any) -> None:
                        k_s = str(k_raw).strip()
                        if not k_s or v_raw is None:
                            return
                        if isinstance(v_raw, bool):
                            if v_raw:
                                tags_acc.append(k_s)
                            tags_acc.append(f"{k_s}={'true' if v_raw else 'false'}")
                        elif isinstance(v_raw, list):
                            tags_acc.extend(
                                str(x).strip() for x in v_raw if x is not None and str(x).strip()
                            )
                        elif isinstance(v_raw, (str, int, float)):
                            v_s = str(v_raw).strip()
                            if v_s.lower() not in _falsy_str_vals:
                                tags_acc.append(k_s)
                            if v_s:
                                tags_acc.append(f"{k_s}={v_s}")

                    raw_env = parsed.get("env")
                    if isinstance(raw_env, list):
                        tags_acc.extend(
                            str(x).strip() for x in raw_env if x is not None and str(x).strip()
                        )
                    elif isinstance(raw_env, str) and raw_env.strip():
                        tags_acc.append(raw_env.strip())
                    raw_tags = parsed.get("tags")
                    if isinstance(raw_tags, dict):
                        for tk, tv in raw_tags.items():
                            _emit_kv_tag(tk, tv)
                    elif isinstance(raw_tags, list):
                        tags_acc.extend(
                            str(x).strip() for x in raw_tags if x is not None and str(x).strip()
                        )
                    for tk, tv in parsed.items():
                        if tk in ("env", "tags"):
                            continue
                        _emit_kv_tag(tk, tv)
                    env_tags = tuple(dict.fromkeys(tags_acc))
            except Exception:
                env_tags = ()
        display = hostname or image_repo or target_uri or ip_addr or canon or asset_id
        out[asset_id] = AssetDescriptor(
            asset_id=asset_id,
            display_name=display,
            hostname=hostname,
            ip_address=ip_addr,
            image_or_repo=image_repo,
            target_uri=target_uri,
            env_tags=env_tags,
            owner=owner,
        )
    return out


def _load_finding_asset_map(db: Any, run_id: str) -> Dict[str, str]:
    """Return mapping finding_id -> asset_id for a scan run from DuckDB."""
    if not run_id:
        return {}
    conn = _get_conn(db)
    if not _table_exists(conn, "findings"):
        return {}
    rows = conn.execute(
        "SELECT finding_id, asset_id FROM findings WHERE run_id = ?",
        [run_id],
    ).fetchall()
    return {str(r[0]): str(r[1]) for r in rows if r[0] and r[1]}


def _load_action_enrichment_map(db: Any, run_id: str) -> Dict[str, Tuple[Optional[str], Optional[float]]]:
    """Return mapping action_id -> (highest_ssvc_decision, max_epss) from DuckDB if available."""
    conn = _get_conn(db)
    if not (
        _table_exists(conn, "remediation_action_findings")
        and _table_exists(conn, "triage_decisions")
    ):
        return {}
    has_enrich = _table_exists(conn, "enrichment_snapshots") and _table_exists(conn, "findings")
    if has_enrich:
        sql = """
            SELECT
                raf.action_id,
                td.ssvc_action,
                td.priority_tier,
                MAX(e.epss_score) AS max_epss
            FROM remediation_action_findings raf
            LEFT JOIN triage_decisions td ON td.run_id = raf.run_id AND td.finding_id = raf.finding_id
            LEFT JOIN findings f ON f.run_id = raf.run_id AND f.finding_id = raf.finding_id
            LEFT JOIN enrichment_snapshots e ON e.run_id = raf.run_id AND e.cve_id = f.primary_cve
            WHERE raf.run_id = ?
            GROUP BY raf.action_id, td.ssvc_action, td.priority_tier
        """
    else:
        sql = """
            SELECT raf.action_id, td.ssvc_action, td.priority_tier, NULL AS max_epss
            FROM remediation_action_findings raf
            LEFT JOIN triage_decisions td ON td.run_id = raf.run_id AND td.finding_id = raf.finding_id
            WHERE raf.run_id = ?
            GROUP BY raf.action_id, td.ssvc_action, td.priority_tier
        """
    try:
        rows = conn.execute(sql, [run_id]).fetchall()
    except Exception:
        return {}

    rank_map = {"Act": 4, "Attend": 3, "Track*": 2, "Track": 1}
    prio_to_ssvc = {
        "ACT": "Act",
        "P1": "Act",
        "ATTEND": "Attend",
        "P2": "Attend",
        "TRACK*": "Track*",
        "TRACK": "Track",
        "P3": "Track",
        "P4": "Track",
    }
    best_ssvc: Dict[str, str] = {}
    best_epss: Dict[str, float] = {}
    for row in rows:
        aid = str(row[0] or "")
        raw_ssvc = str(row[1] or "").strip().upper()
        raw_tier = str(row[2] or "").strip().upper()
        ssvc = prio_to_ssvc.get(raw_ssvc) or prio_to_ssvc.get(raw_tier)
        if ssvc:
            prev = best_ssvc.get(aid)
            if prev is None or rank_map.get(ssvc, 0) > rank_map.get(prev, 0):
                best_ssvc[aid] = ssvc
        if row[3] is not None:
            try:
                epss = float(row[3])
                if epss == epss and (aid not in best_epss or epss > best_epss[aid]):
                    best_epss[aid] = epss
            except (TypeError, ValueError):
                pass
    all_keys = set(best_ssvc.keys()) | set(best_epss.keys())
    return {aid: (best_ssvc.get(aid), best_epss.get(aid)) for aid in all_keys}


def load_or_build_handoff(
    db: Any,
    *,
    run_id: Optional[str] = None,
    handoff_override: Optional[Mapping[str, Any]] = None,
    action_ids: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Resolve the target ``RemediationHandoff@1.0`` payload for Jira sync.

    Precedence:
      1. Explicit ``handoff_override`` (from ``--handoff <path>``).
      2. If explicit ``action_ids`` (e.g., GUI selected Patch Groups) are supplied, build
         a fresh deterministic handoff for those exact action IDs.
      3. Latest persisted ``remediation_handoffs`` row for the target run (or latest run).
      4. Build an in-memory ``RemediationHandoff@1.0`` across ALL ``remediation_actions`` of
         the latest run (passing explicit ``action_ids`` so it never truncates to ``top_n=3``).
    """
    if handoff_override is not None:
        return dict(handoff_override)

    target_run = run_id
    if not target_run:
        runs = list_runs(db)
        if not runs:
            raise ValueError("No scan runs found in workspace database. Run `vpp scan` first.")
        target_run = str(runs[0]["run_id"])

    from vulnparse_pin.core.handoff import build_remediation_handoff

    if action_ids is not None:
        if not action_ids:
            raise ValueError("action_ids must contain at least one patch group ID.")
        return build_remediation_handoff(db, run_id=target_run, action_ids=list(action_ids))

    saved = list_remediation_handoffs(db, run_id=target_run, limit=1)
    if saved and isinstance(saved[0].get("handoff"), Mapping):
        return dict(saved[0]["handoff"])

    all_actions = query_remediation_actions(db, run_id=target_run)
    if not all_actions:
        raise ValueError(
            f"Run '{target_run}' has no remediation actions to sync to Jira."
        )
    all_ids = [str(a["action_id"]) for a in all_actions if a.get("action_id")]
    return build_remediation_handoff(db, run_id=target_run, action_ids=all_ids)


def _lookup_run_manifest_digest(db: Any, run_id: Optional[str]) -> Optional[str]:
    if not run_id:
        return None
    conn = _get_conn(db)
    if not _table_exists(conn, "runs"):
        return None
    row = conn.execute(
        "SELECT manifest_digest FROM runs WHERE run_id = ? LIMIT 1",
        [run_id],
    ).fetchone()
    return str(row[0]) if row and row[0] else None


@dataclass(frozen=True)
class _ParsedVerifyDiff:
    target_run_id: Optional[str]
    verifying_manifest: Optional[str]
    matched_hv: Optional[Mapping[str, Any]]
    hv_status: str
    hv_closed_fids: Set[str]
    hv_remaining_fids: Set[str]
    hv_missing_assets: Set[str]
    hv_unverified_3day: Set[str]
    hv_new_p1_or_kev_fids: Set[str]
    verified_patched_fids: Set[str]
    asset_missing_fids: Set[str]
    asset_missing_asset_ids: Set[str]
    summary_asset_missing_count: int
    finding_to_asset: Dict[str, str]
    regressed_asset_ids: Set[str]
    regressed_fids: Set[str]
    unmapped_regression: bool


def _parse_verify_diff_context(
    db: Any,
    handoff: Mapping[str, Any],
    verify_diff: Mapping[str, Any],
    *,
    finding_asset_map: Optional[Mapping[str, str]] = None,
) -> _ParsedVerifyDiff:
    """Strictly validate verify_diff binding to handoff and extract verified/regressed sets."""
    summary_raw = verify_diff.get("summary")
    if summary_raw is not None and not isinstance(summary_raw, Mapping):
        raise ValueError("Verification diff 'summary' must be an object; refusing malformed verification.")
    summary_dict: Mapping[str, Any] = summary_raw or {}
    v_base = str(
        verify_diff.get("base_run_id")
        or summary_dict.get("base_run_id")
        or ""
    ).strip()
    h_run = str(handoff.get("run_id") or "").strip()
    if not v_base or not h_run or v_base != h_run:
        raise ValueError(
            f"Verification diff base_run_id ({v_base!r}) does not match handoff run_id ({h_run!r}); "
            "refusing unbound verification."
        )

    target_run_id = str(
        verify_diff.get("target_run_id")
        or summary_dict.get("target_run_id")
        or ""
    ).strip() or None
    verifying_manifest = str(
        verify_diff.get("target_manifest_digest")
        or verify_diff.get("verifying_manifest_digest")
        or _lookup_run_manifest_digest(db, target_run_id)
        or ""
    ).strip() or None

    handoff_id = str(handoff.get("handoff_id") or "").strip()
    raw_hvs_val = verify_diff.get("handoff_verifications")
    if raw_hvs_val is not None:
        if not isinstance(raw_hvs_val, list) or any(not isinstance(hv, Mapping) for hv in raw_hvs_val):
            raise ValueError(
                "Verification diff 'handoff_verifications' must be a list of objects; refusing malformed verification."
            )
        hvs: List[Mapping[str, Any]] = list(raw_hvs_val)
    else:
        hvs = []
    matched_hv: Optional[Mapping[str, Any]] = None
    if hvs:
        for hv in hvs:
            hv_id = str(hv.get("handoff_id") or "").strip()
            hv_base = str(hv.get("base_run_id") or "").strip()
            if handoff_id and hv_id == handoff_id:
                if hv_base and hv_base != h_run:
                    continue
                matched_hv = hv
                break
        if matched_hv is None:
            raise ValueError(
                f"Verification diff contains no matching handoff_verification for "
                f"handoff_id={handoff_id!r}; refusing unbound verification."
            )

    finding_to_asset: Dict[str, str] = dict(finding_asset_map or {})
    if not finding_to_asset and h_run and db is not None:
        finding_to_asset.update(_load_finding_asset_map(db, h_run))

    verified_patched_fids: Set[str] = set()
    asset_missing_fids: Set[str] = set()
    asset_missing_asset_ids: Set[str] = set()
    for vr in verify_diff.get("verified_remediated") or []:
        if not isinstance(vr, Mapping):
            continue
        fid = str(vr.get("finding_id") or "").strip()
        aid_val = str(vr.get("asset_id") or "").strip()
        if fid and aid_val:
            finding_to_asset.setdefault(fid, aid_val)
        if not fid:
            continue
        if (
            bool(vr.get("asset_still_present", False))
            and str(vr.get("remediation_status") or "") == "verified_patched"
        ):
            verified_patched_fids.add(fid)
        else:
            asset_missing_fids.add(fid)
            if aid_val:
                asset_missing_asset_ids.add(aid_val)

    hv_status = str(matched_hv.get("status") or "").strip().upper() if matched_hv else ""
    hv_closed_fids = (
        {str(x).strip() for x in (matched_hv.get("closed_finding_ids") or []) if str(x).strip()}
        if matched_hv
        else set()
    )
    hv_remaining_fids = (
        {str(x).strip() for x in (matched_hv.get("remaining_finding_ids") or []) if str(x).strip()}
        if matched_hv
        else set()
    )
    hv_missing_assets: Set[str] = set(asset_missing_asset_ids)
    if matched_hv:
        hv_missing_assets |= {
            str(x).strip()
            for x in (matched_hv.get("missing_touched_assets") or [])
            if str(x).strip()
        }
        diag_obj = matched_hv.get("diagnostic")
        if isinstance(diag_obj, Mapping):
            diag_details = diag_obj.get("details")
            if isinstance(diag_details, Mapping):
                hv_missing_assets |= {
                    str(x).strip()
                    for x in (diag_details.get("missing_assets") or [])
                    if str(x).strip()
                }
    hv_unverified_3day: Set[str] = (
        {str(x).strip() for x in (matched_hv.get("unverified_3day_finding_ids") or []) if str(x).strip()}
        if matched_hv
        else set()
    )
    hv_unverified_3day |= {
        str(x).strip() for x in (verify_diff.get("unverified_3day_finding_ids") or []) if str(x).strip()
    }
    hv_new_p1_or_kev_fids: Set[str] = (
        {str(x).strip() for x in (matched_hv.get("new_p1_or_kev_finding_ids") or []) if str(x).strip()}
        if matched_hv
        else set()
    )

    regressed_asset_ids: Set[str] = set()
    regressed_fids: Set[str] = set(hv_new_p1_or_kev_fids)
    regression_buckets = (
        "newly_introduced_high_risk",
        "threat_intel_escalated",
        "pre_kev_breakouts",
        "invalidated_assumptions",
        "regressed",
    )
    auxiliary_buckets = ("new_findings", "escalated", "persistent_findings")
    for bucket_key in (*regression_buckets, *auxiliary_buckets):
        for item in verify_diff.get(bucket_key) or []:
            if not isinstance(item, Mapping):
                continue
            fid = str(item.get("finding_id") or "").strip()
            aid_val = str(item.get("asset_id") or "").strip()
            if fid and aid_val:
                finding_to_asset.setdefault(fid, aid_val)
            if bucket_key in regression_buckets:
                if fid:
                    regressed_fids.add(fid)
                if aid_val:
                    regressed_asset_ids.add(aid_val)

    unmapped_regression = False
    for fid in hv_new_p1_or_kev_fids:
        mapped_a = finding_to_asset.get(fid)
        if mapped_a:
            regressed_asset_ids.add(mapped_a)
        else:
            unmapped_regression = True
    if hv_status == "REGRESSED_OR_NEW_EXPOSURE" and not regressed_asset_ids:
        unmapped_regression = True

    summary_obj = verify_diff.get("summary")
    summary_missing_cnt = 0
    if isinstance(summary_obj, Mapping):
        try:
            summary_missing_cnt = int(summary_obj.get("verified_remediated_asset_missing") or 0)
        except (TypeError, ValueError):
            summary_missing_cnt = 0

    return _ParsedVerifyDiff(
        target_run_id=target_run_id,
        verifying_manifest=verifying_manifest,
        matched_hv=matched_hv,
        hv_status=hv_status,
        hv_closed_fids=hv_closed_fids,
        hv_remaining_fids=hv_remaining_fids,
        hv_missing_assets=hv_missing_assets,
        hv_unverified_3day=hv_unverified_3day,
        hv_new_p1_or_kev_fids=hv_new_p1_or_kev_fids,
        verified_patched_fids=verified_patched_fids,
        asset_missing_fids=asset_missing_fids,
        asset_missing_asset_ids=asset_missing_asset_ids,
        summary_asset_missing_count=summary_missing_cnt,
        finding_to_asset=finding_to_asset,
        regressed_asset_ids=regressed_asset_ids,
        regressed_fids=regressed_fids,
        unmapped_regression=unmapped_regression,
    )


def _evaluate_partition_verification(
    act: Mapping[str, Any],
    parsed: _ParsedVerifyDiff,
    *,
    part_asset_ids: Optional[Sequence[str]] = None,
    is_split_partition: bool = False,
    asset_map: Optional[Mapping[str, AssetDescriptor]] = None,
) -> ActionVerificationState:
    """Evaluate closed-loop verification strictly scoped to an action (or project partition)."""
    all_act_fids = [str(f).strip() for f in (act.get("finding_ids") or []) if str(f).strip()]
    all_act_asset_ids = [str(a).strip() for a in (act.get("asset_ids") or []) if str(a).strip()]

    if part_asset_ids is not None and is_split_partition:
        scoped_asset_set = {str(a).strip() for a in part_asset_ids if str(a).strip()}
        scoped_asset_ids = sorted(scoped_asset_set)
        scoped_fids: List[str] = []
        for fid in all_act_fids:
            mapped_asset = parsed.finding_to_asset.get(fid)
            # Fail closed: if a finding's asset cannot be mapped, include it so we never falsely close.
            if mapped_asset is None or mapped_asset in scoped_asset_set:
                scoped_fids.append(fid)
    else:
        scoped_asset_ids = (
            [str(a).strip() for a in part_asset_ids if str(a).strip()]
            if part_asset_ids is not None
            else all_act_asset_ids
        )
        scoped_asset_set = set(scoped_asset_ids)
        scoped_fids = all_act_fids

    part_missing_assets = [a for a in scoped_asset_ids if a in parsed.hv_missing_assets]

    # Partition expected findings into mutually disjoint sets:
    # (1) missing-asset findings (attributable to unscanned/missing baseline assets),
    # (2) closed findings (confirmed remediated on a present asset),
    # (3) remaining findings (confirmed still active or unaccounted fail-closed).
    def _is_missing_asset_finding(fid: str) -> bool:
        if fid in parsed.asset_missing_fids:
            return True
        mapped_aid = parsed.finding_to_asset.get(fid)
        return bool(mapped_aid) and (mapped_aid in parsed.hv_missing_assets)

    part_missing_fids = [f for f in scoped_fids if _is_missing_asset_finding(f)]
    part_missing_fid_set = set(part_missing_fids)

    part_closed_fids = [
        f
        for f in scoped_fids
        if f not in part_missing_fid_set
        and (
            (f in parsed.verified_patched_fids)
            or (
                parsed.matched_hv is not None
                and f in parsed.hv_closed_fids
                and (
                    parsed.hv_status != "UNVERIFIED_ASSET_MISSING"
                    or bool(parsed.hv_missing_assets or parsed.asset_missing_fids)
                )
            )
        )
    ]
    part_closed_set = set(part_closed_fids)

    if parsed.matched_hv is not None:
        part_remaining_fids = [
            f
            for f in scoped_fids
            if f in parsed.hv_remaining_fids and f not in part_missing_fid_set
        ]
        # Any expected finding neither closed nor accounted for as missing stays active fail-closed
        for f in scoped_fids:
            if (
                f not in part_closed_set
                and f not in part_missing_fid_set
                and f not in part_remaining_fids
            ):
                part_remaining_fids.append(f)
    else:
        part_remaining_fids = [
            f
            for f in scoped_fids
            if f not in part_closed_set and f not in part_missing_fid_set
        ]

    has_unverified_3day = any(f in parsed.hv_unverified_3day for f in scoped_fids)
    unattributed_missing = (
        parsed.hv_status == "UNVERIFIED_ASSET_MISSING"
        and not parsed.hv_missing_assets
        and not parsed.asset_missing_fids
    ) or (
        parsed.matched_hv is None
        and parsed.summary_asset_missing_count > 0
        and not parsed.asset_missing_fids
        and not parsed.asset_missing_asset_ids
    )
    is_asset_missing = bool(
        part_missing_assets
        or part_missing_fids
        or unattributed_missing
        or (not is_split_partition and parsed.hv_status == "UNVERIFIED_ASSET_MISSING")
    )

    is_regressed = bool(
        parsed.unmapped_regression
        or bool(scoped_asset_set & parsed.regressed_asset_ids)
        or any(f in parsed.regressed_fids for f in scoped_fids)
    )
    is_still_active = bool(part_remaining_fids) or (
        parsed.hv_status in ("PARTIALLY_CLOSED", "UNRESOLVED")
        and len(part_closed_fids) < len(scoped_fids)
        and not is_asset_missing
    )
    is_verified_closed = (
        bool(scoped_fids)
        and not is_asset_missing
        and not is_regressed
        and not is_still_active
        and not has_unverified_3day
        and len(part_closed_fids) == len(scoped_fids)
    )

    rem_asset_names: List[str] = []
    for fid in part_remaining_fids:
        rem_aid = parsed.finding_to_asset.get(fid)
        if rem_aid and (not scoped_asset_set or rem_aid in scoped_asset_set):
            desc = (asset_map or {}).get(rem_aid)
            rem_asset_names.append(desc.display_name if desc else rem_aid)
    if not rem_asset_names and is_still_active:
        for a_id in scoped_asset_ids:
            desc = (asset_map or {}).get(a_id)
            rem_asset_names.append(desc.display_name if desc else a_id)

    detail_msg = ""
    if is_still_active and is_asset_missing:
        detail_msg = (
            f"Verification shows {len(part_remaining_fids) or (len(scoped_fids) - len(part_closed_fids))} "
            "finding(s) confirmed still active (plus touched asset(s) absent from follow-up scan)."
        )
    elif is_asset_missing:
        detail_msg = "UNVERIFIED_ASSET_MISSING: touched asset absent from follow-up scan; auto-close blocked."
    elif has_unverified_3day:
        detail_msg = "BOD 26-04 3-day forensic triage unverified; auto-close blocked until CLEAN_NO_IOC_DETECTED attestation exists."
    elif is_regressed:
        detail_msg = "REGRESSED_OR_NEW_EXPOSURE: new high-risk or escalated exposure detected on touched asset(s); auto-close blocked."
    elif is_verified_closed:
        detail_msg = f"VERIFIED_CLOSED: {len(scoped_fids)}/{len(scoped_fids)} finding(s) confirmed remediated."
    elif is_still_active:
        detail_msg = f"Verification shows {len(part_remaining_fids) or (len(scoped_fids) - len(part_closed_fids))} finding(s) still active."

    return ActionVerificationState(
        verified_closed=is_verified_closed,
        still_active=is_still_active,
        asset_missing=is_asset_missing,
        remaining_assets=tuple(sorted(set(rem_asset_names))),
        remaining_finding_ids=tuple(sorted(set(part_remaining_fids))),
        closed_finding_count=len(part_closed_fids),
        target_run_id=parsed.target_run_id,
        verifying_manifest_sha256=parsed.verifying_manifest,
        detail=detail_msg,
    )


def evaluate_action_verifications(
    db: Any,
    handoff: Mapping[str, Any],
    *,
    verify_diff: Optional[Mapping[str, Any]] = None,
    asset_map: Optional[Mapping[str, AssetDescriptor]] = None,
    finding_asset_map: Optional[Mapping[str, str]] = None,
) -> Dict[str, ActionVerificationState]:
    """
    Evaluate per-action closed-loop verification state strictly fail-closed.

    CRITICAL INVARIANT:
      - ``verify_diff["base_run_id"]`` and ``handoff_verifications`` MUST match ``handoff``
        (never falls back to an unrelated ``hvs[0]`` entry).
      - ``verified_closed=True`` ONLY when EVERY expected finding of the action is explicitly
        confirmed closed AND ZERO touched assets are missing (``UNVERIFIED_ASSET_MISSING``
        NEVER closes).
      - ``REGRESSED_OR_NEW_EXPOSURE``, new high-risk findings on touched assets, and
        ``unverified_3day_finding_ids`` ALWAYS block close.
    """
    if not verify_diff:
        return {}

    parsed = _parse_verify_diff_context(
        db,
        handoff,
        verify_diff,
        finding_asset_map=finding_asset_map,
    )
    out: Dict[str, ActionVerificationState] = {}
    for act in handoff.get("actions") or []:
        if not isinstance(act, Mapping):
            continue
        aid = str(act.get("action_id") or "").strip()
        if not aid:
            continue
        out[aid] = _evaluate_partition_verification(
            act,
            parsed,
            part_asset_ids=None,
            is_split_partition=False,
            asset_map=asset_map,
        )
    return out


@dataclass(frozen=True)
class JiraSyncSnapshot:
    """In-memory DB snapshot allowing Jira planning (HTTP) to run with zero DuckDB handles open."""

    jira_config: Dict[str, Any]
    handoff: Dict[str, Any]
    verify_diff: Optional[Dict[str, Any]]
    routing_rules: List[Dict[str, Any]]
    asset_map: Dict[str, AssetDescriptor]
    enrich_map: Dict[str, Tuple[Optional[str], Optional[float]]]
    finding_asset_map: Dict[str, str]
    effective_run_id: str = ""
    extra_active_handoff: Optional[Dict[str, Any]] = None
    extra_asset_map: Dict[str, AssetDescriptor] = field(default_factory=dict)
    extra_enrich_map: Dict[str, Tuple[Optional[str], Optional[float]]] = field(default_factory=dict)
    extra_finding_asset_map: Dict[str, str] = field(default_factory=dict)


def _find_baseline_handoff_for_verification(
    db: Any,
    verify_diff: Mapping[str, Any],
) -> Optional[Dict[str, Any]]:
    """Resolve the verified baseline handoff referenced by a verification diff."""
    base_run = str(
        verify_diff.get("base_run_id")
        or (verify_diff.get("summary") or {}).get("base_run_id")
        or ""
    ).strip()
    hvs = [hv for hv in (verify_diff.get("handoff_verifications") or []) if isinstance(hv, Mapping)]
    wanted_hv_ids = [str(hv.get("handoff_id") or "").strip() for hv in hvs if str(hv.get("handoff_id") or "").strip()]

    if wanted_hv_ids:
        saved_rows = list_remediation_handoffs(db, run_id=base_run or None, limit=50)
        for row in saved_rows:
            h_obj = row.get("handoff")
            if isinstance(h_obj, Mapping) and str(h_obj.get("handoff_id") or "").strip() in wanted_hv_ids:
                return dict(h_obj)

    if base_run:
        saved_rows = list_remediation_handoffs(db, run_id=base_run, limit=1)
        if saved_rows and isinstance(saved_rows[0].get("handoff"), Mapping):
            return dict(saved_rows[0]["handoff"])
        base_actions = query_remediation_actions(db, run_id=base_run)
        if base_actions:
            from vulnparse_pin.core.handoff import build_remediation_handoff

            base_ids = [str(a["action_id"]) for a in base_actions if a.get("action_id")]
            return build_remediation_handoff(db, run_id=base_run, action_ids=base_ids)
    return None


def prepare_sync_snapshot(
    db: Any,
    *,
    jira_config: Optional[Mapping[str, Any]] = None,
    run_id: Optional[str] = None,
    handoff_override: Optional[Mapping[str, Any]] = None,
    action_ids: Optional[Sequence[str]] = None,
    verify_diff: Optional[Mapping[str, Any]] = None,
    routing_rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> JiraSyncSnapshot:
    """
    Execute 100% of DuckDB reads for Jira sync planning without performing any network calls.

    Supports zero-flag Day-2 reconciliation: when ``handoff_override`` and ``action_ids`` are
    omitted and a verification diff targets the latest run, the verified baseline handoff is
    reconciled for auto-close/reopen alongside any active actions remaining in the latest run
    (even if the latest run has zero open actions left).
    """
    cfg = dict(jira_config) if jira_config is not None else require_jira_config(db)
    rules = list(routing_rules) if routing_rules is not None else load_effective_routing_rules(db)

    latest_run = run_id
    if not latest_run and handoff_override is None:
        runs = list_runs(db)
        if not runs:
            raise ValueError("No scan runs found in workspace database. Run `vpp scan` first.")
        latest_run = str(runs[0]["run_id"])

    eff_verify_diff: Optional[Dict[str, Any]] = dict(verify_diff) if verify_diff is not None else None
    extra_active_handoff: Optional[Dict[str, Any]] = None
    effective_run_id = latest_run or ""

    if handoff_override is not None or action_ids is not None:
        handoff = load_or_build_handoff(
            db,
            run_id=latest_run,
            handoff_override=handoff_override,
            action_ids=action_ids,
        )
        effective_run_id = str(handoff.get("run_id") or latest_run or "")
        if eff_verify_diff is None:
            candidate_vd = load_latest_verification_diff(
                db,
                handoff_id=str(handoff.get("handoff_id") or "") or None,
            )
            if candidate_vd is not None:
                c_base = str(candidate_vd.get("base_run_id") or "").strip()
                h_run = str(handoff.get("run_id") or "").strip()
                if c_base and h_run and c_base == h_run:
                    eff_verify_diff = candidate_vd
    else:
        # Automatic workspace sync (supports zero-flag Day-2 closed-loop reconciliation)
        auto_vd = (
            eff_verify_diff
            if eff_verify_diff is not None
            else load_latest_verification_diff(db, target_run_id=latest_run)
        )
        reconciled_base: Optional[Dict[str, Any]] = None
        if auto_vd is not None:
            vd_base = str(auto_vd.get("base_run_id") or "").strip()
            vd_target = str(auto_vd.get("target_run_id") or "").strip()
            if vd_base and (
                vd_target == latest_run
                or (eff_verify_diff is not None and vd_base != latest_run)
            ):
                reconciled_base = _find_baseline_handoff_for_verification(db, auto_vd)

        if reconciled_base is not None:
            handoff = reconciled_base
            eff_verify_diff = auto_vd
            effective_run_id = str(
                (auto_vd.get("target_run_id") if auto_vd else None)
                or latest_run
                or handoff.get("run_id")
                or ""
            )
            # Also capture any remaining or newly introduced active actions in latest_run
            if latest_run and latest_run != str(handoff.get("run_id") or ""):
                latest_actions = query_remediation_actions(db, run_id=latest_run)
                if latest_actions:
                    from vulnparse_pin.core.handoff import build_remediation_handoff

                    latest_ids = [str(a["action_id"]) for a in latest_actions if a.get("action_id")]
                    extra_active_handoff = build_remediation_handoff(
                        db,
                        run_id=latest_run,
                        action_ids=latest_ids,
                    )
        else:
            handoff = load_or_build_handoff(db, run_id=latest_run)
            effective_run_id = str(handoff.get("run_id") or latest_run or "")
            if eff_verify_diff is None:
                candidate_vd = load_latest_verification_diff(
                    db,
                    handoff_id=str(handoff.get("handoff_id") or "") or None,
                )
                if candidate_vd is not None:
                    c_base = str(candidate_vd.get("base_run_id") or "").strip()
                    h_run = str(handoff.get("run_id") or "").strip()
                    if c_base and h_run and c_base == h_run:
                        eff_verify_diff = candidate_vd

    h_run_id = str(handoff.get("run_id") or "")
    asset_map = _load_asset_descriptors_map(db, h_run_id) if h_run_id else {}
    enrich_map = _load_action_enrichment_map(db, h_run_id) if h_run_id else {}
    finding_asset_map = _load_finding_asset_map(db, h_run_id) if h_run_id else {}

    extra_asset_map: Dict[str, AssetDescriptor] = {}
    extra_enrich_map: Dict[str, Tuple[Optional[str], Optional[float]]] = {}
    extra_finding_asset_map: Dict[str, str] = {}
    if extra_active_handoff is not None:
        ex_run_id = str(extra_active_handoff.get("run_id") or "")
        if ex_run_id:
            extra_asset_map = _load_asset_descriptors_map(db, ex_run_id)
            extra_enrich_map = _load_action_enrichment_map(db, ex_run_id)
            extra_finding_asset_map = _load_finding_asset_map(db, ex_run_id)

    # Pre-resolve verifying manifest digest while DB is open so plan_from_snapshot needs 0 DB queries
    if eff_verify_diff is not None and not eff_verify_diff.get("target_manifest_digest"):
        t_run = str(
            eff_verify_diff.get("target_run_id")
            or (eff_verify_diff.get("summary") or {}).get("target_run_id")
            or ""
        ).strip() or None
        manifest_digest = _lookup_run_manifest_digest(db, t_run)
        if manifest_digest:
            eff_verify_diff = dict(eff_verify_diff)
            eff_verify_diff["target_manifest_digest"] = manifest_digest

    return JiraSyncSnapshot(
        jira_config=cfg,
        handoff=handoff,
        verify_diff=eff_verify_diff,
        routing_rules=rules,
        asset_map=asset_map,
        enrich_map=enrich_map,
        finding_asset_map=finding_asset_map,
        effective_run_id=effective_run_id,
        extra_active_handoff=extra_active_handoff,
        extra_asset_map=extra_asset_map,
        extra_enrich_map=extra_enrich_map,
        extra_finding_asset_map=extra_finding_asset_map,
    )


class JiraSyncEngine:
    """Stateless 3-phase Jira sync planner and executor shared by CLI and GUI."""

    def __init__(
        self,
        *,
        client: JiraClient,
        jira_config: Mapping[str, Any],
        allow_private_jira: bool = False,
    ) -> None:
        self.client = client
        self.jira_config = dict(jira_config)
        self.allow_private_jira = bool(allow_private_jira)

    def plan_from_snapshot(
        self,
        snapshot: JiraSyncSnapshot,
        *,
        overrides: Optional[Mapping[str, Mapping[str, Any]]] = None,
        max_create: Optional[int] = None,
        auto_reopen: Optional[bool] = None,
        auto_close: Optional[bool] = None,
    ) -> JiraSyncPlan:
        """
        Phase 1 & 2 (strictly DB-free and read-only on Jira): route actions, batch-query Jira,
        evaluate per-partition closed-loop verification, and compute exact sync plan.
        """
        handoff = snapshot.handoff
        verify_diff = snapshot.verify_diff
        run_id = snapshot.effective_run_id or str(handoff.get("run_id") or "")
        handoff_id = str(handoff.get("handoff_id") or "")
        integrity = handoff.get("integrity") or {}
        handoff_sha256 = str(integrity.get("payload_sha256") or "")
        if not handoff_sha256:
            handoff_sha256 = hashlib.sha256(_canonical_json_bytes(handoff)).hexdigest()

        eff_max_create = validate_max_create(
            max_create if max_create is not None else self.jira_config.get("max_create", DEFAULT_MAX_CREATE)
        )
        eff_auto_reopen = bool(
            self.jira_config.get("auto_reopen", True) if auto_reopen is None else auto_reopen
        )
        eff_auto_close = bool(
            self.jira_config.get("auto_close", True) if auto_close is None else auto_close
        )
        default_project = validate_project_key(str(self.jira_config["default_project"]))
        default_issue_type = str(self.jira_config.get("default_issue_type") or "Task")

        rules = list(snapshot.routing_rules)
        asset_map = snapshot.asset_map
        enrich_map = snapshot.enrich_map
        parsed_vdiff: Optional[_ParsedVerifyDiff] = (
            _parse_verify_diff_context(
                None,
                handoff,
                verify_diff,
                finding_asset_map=snapshot.finding_asset_map,
            )
            if verify_diff
            else None
        )

        # Map extra active actions from target_run (if Day-2 reconciled)
        extra_actions_by_id: Dict[str, Mapping[str, Any]] = {}
        extra_handoff = snapshot.extra_active_handoff
        if extra_handoff is not None:
            for ex_act in extra_handoff.get("actions") or []:
                if isinstance(ex_act, Mapping) and ex_act.get("action_id"):
                    extra_actions_by_id[str(ex_act["action_id"]).strip()] = ex_act

        # Phase 1: Route each action & compute per-partition verification + payload hash
        desired_entries: List[
            Tuple[
                ResolvedRoute,
                Mapping[str, Any],
                List[AssetDescriptor],
                str,
                str,
                str,
                Optional[float],
                ActionVerificationState,
                bool,
            ]
        ] = []
        target_projects: Set[str] = set()
        seen_vpp_ids: Set[str] = set()

        for act in handoff.get("actions") or []:
            if not isinstance(act, Mapping):
                continue
            aid = str(act.get("action_id") or "").strip()
            if not aid:
                continue
            act_assets = [
                asset_map.get(str(a_id))
                or AssetDescriptor(asset_id=str(a_id), display_name=str(a_id))
                for a_id in (act.get("asset_ids") or [])
                if str(a_id).strip()
            ]
            override = (overrides or {}).get(aid)
            partitions = route_patch_group_assets(
                act_assets,
                rules,
                default_project=default_project,
                default_issue_type=default_issue_type,
                override=override,
            )
            is_split = len(partitions) > 1
            db_ssvc, max_epss = enrich_map.get(aid, (None, None))
            ssvc = _derive_ssvc_decision(act, db_ssvc)

            # Pre-route target_run active partitions for this action_id so newly exposed hosts in
            # the same project NEVER allow baseline verified_closed to falsely CLOSE an active ticket.
            ex_by_proj: Dict[str, Tuple[Mapping[str, Any], List[AssetDescriptor], str, Optional[float]]] = {}
            if aid in extra_actions_by_id:
                ex_act = extra_actions_by_id[aid]
                ex_assets = [
                    snapshot.extra_asset_map.get(str(a_id))
                    or asset_map.get(str(a_id))
                    or AssetDescriptor(asset_id=str(a_id), display_name=str(a_id))
                    for a_id in (ex_act.get("asset_ids") or [])
                    if str(a_id).strip()
                ]
                ex_parts = route_patch_group_assets(
                    ex_assets,
                    rules,
                    default_project=default_project,
                    default_issue_type=default_issue_type,
                    override=override,
                )
                ex_db_ssvc, ex_epss = snapshot.extra_enrich_map.get(aid, (None, None))
                ex_ssvc_val = _derive_ssvc_decision(ex_act, ex_db_ssvc)
                for ex_route, ex_part_assets in ex_parts:
                    ex_by_proj[ex_route.jira_project] = (ex_act, ex_part_assets, ex_ssvc_val, ex_epss)

            for route, part_assets in partitions:
                target_projects.add(route.jira_project)
                vpp_id = compute_vpp_id(route.jira_project, aid)
                seen_vpp_ids.add(vpp_id)
                part_asset_ids = [a.asset_id for a in part_assets]
                verif = (
                    _evaluate_partition_verification(
                        act,
                        parsed_vdiff,
                        part_asset_ids=part_asset_ids,
                        is_split_partition=is_split,
                        asset_map=asset_map,
                    )
                    if parsed_vdiff is not None
                    else ActionVerificationState()
                )

                eff_act = act
                eff_part_assets = part_assets
                eff_ssvc = ssvc
                eff_max_epss = max_epss
                if route.jira_project in ex_by_proj:
                    ex_act, ex_part_assets, ex_ssvc_val, ex_epss = ex_by_proj[route.jira_project]
                    eff_act = ex_act
                    eff_part_assets = ex_part_assets
                    eff_ssvc = ex_ssvc_val
                    eff_max_epss = ex_epss
                    ex_part_asset_ids = {a.asset_id for a in ex_part_assets}
                    ex_fids: List[str] = []
                    for efid in ex_act.get("finding_ids") or []:
                        efid_s = str(efid).strip()
                        if not efid_s:
                            continue
                        mapped_a = snapshot.extra_finding_asset_map.get(efid_s)
                        if mapped_a is None or mapped_a in ex_part_asset_ids:
                            ex_fids.append(efid_s)
                    merged_rem_assets = tuple(
                        sorted(set(verif.remaining_assets) | {a.display_name for a in ex_part_assets})
                    )
                    merged_rem_fids = tuple(sorted(set(verif.remaining_finding_ids) | set(ex_fids)))
                    verif = ActionVerificationState(
                        verified_closed=False,
                        still_active=True,
                        asset_missing=verif.asset_missing,
                        remaining_assets=merged_rem_assets,
                        remaining_finding_ids=merged_rem_fids,
                        closed_finding_count=verif.closed_finding_count,
                        target_run_id=verif.target_run_id,
                        verifying_manifest_sha256=verif.verifying_manifest_sha256,
                        detail="Action remains active on target-run assets in this project; auto-close blocked.",
                    )

                fix_action = sanitize_terminal_text(
                    str(eff_act.get("title") or eff_act.get("target_key") or aid),
                    max_chars=240,
                    multiline=False,
                ).strip()
                asset_names = sorted({a.display_name for a in eff_part_assets})
                cves = sorted({str(c).strip() for c in (eff_act.get("cves") or []) if str(c).strip()})
                phash = compute_payload_hash(
                    assets=asset_names,
                    cves=cves,
                    ssvc_decision=eff_ssvc,
                    fix_action=fix_action,
                )
                desired_entries.append(
                    (
                        route,
                        eff_act,
                        eff_part_assets,
                        vpp_id,
                        phash,
                        eff_ssvc,
                        eff_max_epss,
                        verif,
                        parsed_vdiff is not None,
                    )
                )

        # Include newly introduced active actions OR newly impacted project partitions from target_run
        # (deduplicated strictly by per-partition vpp_id so existing action_ids hitting new projects are never dropped!)
        if extra_handoff is not None:
            for ex_act in extra_handoff.get("actions") or []:
                if not isinstance(ex_act, Mapping):
                    continue
                aid = str(ex_act.get("action_id") or "").strip()
                if not aid:
                    continue
                ex_assets = [
                    snapshot.extra_asset_map.get(str(a_id))
                    or AssetDescriptor(asset_id=str(a_id), display_name=str(a_id))
                    for a_id in (ex_act.get("asset_ids") or [])
                    if str(a_id).strip()
                ]
                override = (overrides or {}).get(aid)
                ex_parts = route_patch_group_assets(
                    ex_assets,
                    rules,
                    default_project=default_project,
                    default_issue_type=default_issue_type,
                    override=override,
                )
                ex_db_ssvc, ex_max_epss = snapshot.extra_enrich_map.get(aid, (None, None))
                ex_ssvc = _derive_ssvc_decision(ex_act, ex_db_ssvc)
                ex_fix = sanitize_terminal_text(
                    str(ex_act.get("title") or ex_act.get("target_key") or aid),
                    max_chars=240,
                    multiline=False,
                ).strip()
                for ex_route, ex_part_assets in ex_parts:
                    vpp_id = compute_vpp_id(ex_route.jira_project, aid)
                    if vpp_id in seen_vpp_ids:
                        continue
                    seen_vpp_ids.add(vpp_id)
                    target_projects.add(ex_route.jira_project)
                    asset_names = sorted({a.display_name for a in ex_part_assets})
                    cves = sorted({str(c).strip() for c in (ex_act.get("cves") or []) if str(c).strip()})
                    phash = compute_payload_hash(
                        assets=asset_names,
                        cves=cves,
                        ssvc_decision=ex_ssvc,
                        fix_action=ex_fix,
                    )
                    desired_entries.append(
                        (
                            ex_route,
                            ex_act,
                            ex_part_assets,
                            vpp_id,
                            phash,
                            ex_ssvc,
                            ex_max_epss,
                            ActionVerificationState(),
                            False,
                        )
                    )

        # Phase 2: Batch read existing managed issues from Jira (0 DB locks held)
        existing_issues = self.client.search_managed_issues(sorted(target_projects)) if target_projects else []
        existing_by_vpp_id: Dict[str, Dict[str, Any]] = {}
        for issue in existing_issues:
            vid = _extract_vpp_id_from_issue(issue)
            if vid and vid not in existing_by_vpp_id:
                existing_by_vpp_id[vid] = issue

        planned_items: List[PlannedJiraSyncItem] = []
        for (
            route,
            act,
            part_assets,
            vpp_id,
            phash,
            ssvc,
            max_epss,
            verif,
            has_verification,
        ) in desired_entries:
            aid = str(act["action_id"])
            title = sanitize_terminal_text(str(act.get("title") or aid), max_chars=220, multiline=False).strip()
            fix_action = title
            summary = f"[VPP][{ssvc}] {title}"[:250]
            asset_names = tuple(sorted({a.display_name for a in part_assets}))
            cves = tuple(sorted({str(c).strip() for c in (act.get("cves") or []) if str(c).strip()}))

            existing = existing_by_vpp_id.get(vpp_id)
            existing_key = str(existing.get("key")) if existing and existing.get("key") else None
            existing_prop = (
                dict((existing.get("properties") or {}).get(VPP_HANDOFF_PROPERTY_KEY) or {})
                if existing
                else {}
            )
            stored_hash = str(existing_prop.get("payload_hash") or "").strip().lower()

            if existing is not None:
                is_done = _is_jira_issue_done(existing)
                if is_done:
                    if verif.verified_closed:
                        planned_action = "NOOP"
                        detail = "Already closed and verified remediated."
                    elif eff_auto_reopen and (verif.still_active or not has_verification):
                        planned_action = "REOPEN"
                        detail = verif.detail or "Jira ticket is Done while finding remains active in latest scan."
                    elif verif.asset_missing:
                        planned_action = "NOOP"
                        detail = verif.detail or "Jira ticket is Done; touched asset missing from follow-up scan."
                    else:
                        planned_action = "NOOP"
                        detail = verif.detail or "Jira ticket is Done (auto_reopen disabled or no active findings in partition)."
                else:
                    if verif.verified_closed and eff_auto_close:
                        planned_action = "CLOSE"
                        detail = verif.detail or "Verified remediated by follow-up scan."
                    elif verif.asset_missing:
                        if stored_hash != phash:
                            planned_action = "UPDATE"
                            detail = "Payload changed; auto-close blocked (UNVERIFIED_ASSET_MISSING)."
                        else:
                            planned_action = "NOOP"
                            detail = verif.detail or "Auto-close blocked (UNVERIFIED_ASSET_MISSING)."
                    elif stored_hash != phash:
                        planned_action = "UPDATE"
                        detail = f"State changed (stored={stored_hash or 'none'} -> incoming={phash})."
                    else:
                        planned_action = "NOOP"
                        detail = verif.detail or "Up to date (payload_hash unchanged)."
            else:
                if verif.verified_closed:
                    planned_action = "NOOP"
                    detail = "Already verified closed; skipping ticket creation."
                else:
                    planned_action = "CREATE"
                    detail = f"New managed Jira issue in {route.jira_project}."

            planned_items.append(
                PlannedJiraSyncItem(
                    action=planned_action,
                    vpp_id=vpp_id,
                    remediation_action_key=aid,
                    jira_project=route.jira_project,
                    jira_key=existing_key,
                    owner_email=route.owner_email,
                    owner_account_id=route.owner_account_id,
                    issue_type=route.issue_type,
                    components=route.components,
                    extra_labels=route.labels,
                    summary=summary,
                    fix_action=fix_action,
                    action_title=title,
                    action_summary=str(act.get("summary") or ""),
                    ssvc_decision=ssvc,
                    sla_bucket=act.get("sla_bucket"),
                    kev_count=int(act.get("kev_count") or 0),
                    p1_count=int(act.get("p1_count") or 0),
                    p2_count=int(act.get("p2_count") or 0),
                    pre_kev_count=int(act.get("pre_kev_count") or 0),
                    max_epss=max_epss,
                    assets=asset_names,
                    cves=cves,
                    payload_hash=phash,
                    handoff_id=handoff_id,
                    handoff_sha256=handoff_sha256,
                    run_id=run_id,
                    existing_property=existing_prop,
                    verification=verif,
                    detail=detail,
                    asset_descriptors=tuple(part_assets),
                )
            )

        return JiraSyncPlan(
            run_id=run_id,
            handoff_id=handoff_id,
            handoff_sha256=handoff_sha256,
            max_create=eff_max_create,
            items=planned_items,
        )

    def plan(
        self,
        db: Any,
        *,
        handoff: Mapping[str, Any],
        verify_diff: Optional[Mapping[str, Any]] = None,
        overrides: Optional[Mapping[str, Mapping[str, Any]]] = None,
        max_create: Optional[int] = None,
        auto_reopen: Optional[bool] = None,
        auto_close: Optional[bool] = None,
        routing_rules: Optional[Sequence[Mapping[str, Any]]] = None,
    ) -> JiraSyncPlan:
        """
        Phase 1 & 2 convenience wrapper: snapshot DuckDB state, then plan via Jira read-only API.
        """
        snapshot = prepare_sync_snapshot(
            db,
            jira_config=self.jira_config,
            handoff_override=handoff,
            verify_diff=verify_diff,
            routing_rules=routing_rules,
        )
        return self.plan_from_snapshot(
            snapshot,
            overrides=overrides,
            max_create=max_create,
            auto_reopen=auto_reopen,
            auto_close=auto_close,
        )

    def _resolve_assignee_account_id(
        self,
        item: PlannedJiraSyncItem,
        user_cache: Dict[str, List[Dict[str, Any]]],
        resolved_account_updates: Dict[str, str],
    ) -> Optional[str]:
        if item.owner_account_id:
            return item.owner_account_id
        if not item.owner_email:
            return None
        email_low = item.owner_email.strip().lower()
        if email_low in resolved_account_updates:
            return resolved_account_updates[email_low]
        if item.jira_project not in user_cache:
            try:
                user_cache[item.jira_project] = self.client.search_assignable_users(item.jira_project)
            except JiraApiError:
                user_cache[item.jira_project] = []
        for u in user_cache[item.jira_project]:
            if str(u.get("emailAddress") or "").strip().lower() == email_low and u.get("accountId"):
                acct_id = str(u["accountId"])
                resolved_account_updates[email_low] = acct_id
                return acct_id
        return None

    def _find_transition_id(self, issue_key: str, target_status_name: str) -> Optional[str]:
        transitions = self.client.get_transitions(issue_key)
        wanted = target_status_name.strip().lower()
        for tr in transitions:
            to_name = str((tr.get("to") or {}).get("name") or "").strip().lower()
            tr_name = str(tr.get("name") or "").strip().lower()
            if to_name == wanted or tr_name == wanted:
                return str(tr.get("id") or "") or None
        return None

    def _build_handoff_property(self, item: PlannedJiraSyncItem) -> Dict[str, Any]:
        assets_all = list(item.assets)
        cves_all = list(item.cves)
        assets_slice = assets_all[:MAX_HANDOFF_PROPERTY_ASSETS]
        cves_slice = cves_all[:MAX_HANDOFF_PROPERTY_CVES]
        prop: Dict[str, Any] = {
            "schema_version": "vpp.jira.handoff@1.0",
            "vpp_id": item.vpp_id,
            "remediation_action_key": item.remediation_action_key,
            "payload_hash": item.payload_hash,
            "handoff_id": item.handoff_id,
            "handoff_sha256": item.handoff_sha256,
            "run_id": item.run_id,
            "ssvc_decision": item.ssvc_decision,
            "assets": assets_slice,
            "assets_total": len(assets_all),
            "cves": cves_slice,
            "cves_total": len(cves_all),
        }
        while len(_canonical_json_bytes(prop)) > MAX_HANDOFF_PROPERTY_BYTES and (
            prop["assets"] or prop["cves"]
        ):
            if len(prop["assets"]) >= len(prop["cves"]) and prop["assets"]:
                prop["assets"] = prop["assets"][: max(0, len(prop["assets"]) // 2)]
            elif prop["cves"]:
                prop["cves"] = prop["cves"][: max(0, len(prop["cves"]) // 2)]
        return prop

    def execute_http_sync(
        self,
        plan: JiraSyncPlan,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
        """
        Phase 3a (strictly network-only, zero DB locks held): enforce circuit breaker and execute Jira mutations.

        Returns ``(receipt_rows, resolved_email_to_account_id_map)``.
        """
        if plan.circuit_breaker_tripped:
            raise JiraCircuitBreakerError(plan.planned_creates, plan.max_create)

        reopen_status = str(self.jira_config.get("reopen_status") or "To Do")
        close_status = str(self.jira_config.get("close_status") or "Done")
        user_cache: Dict[str, List[Dict[str, Any]]] = {}
        resolved_accounts: Dict[str, str] = {}
        receipts: List[Dict[str, Any]] = []

        for item in plan.items:
            receipt_id = f"jsr_{_secrets.token_hex(8)}"
            if item.action == "NOOP":
                receipts.append(
                    {
                        "receipt_id": receipt_id,
                        "run_id": item.run_id,
                        "handoff_sha256": item.handoff_sha256,
                        "vpp_id": item.vpp_id,
                        "remediation_action_key": item.remediation_action_key,
                        "jira_project": item.jira_project,
                        "jira_key": item.jira_key,
                        "action": "NOOP",
                        "payload_hash": item.payload_hash,
                        "detail": item.detail,
                    }
                )
                continue

            try:
                adf_desc = build_issue_adf_description(
                    action_title=item.action_title,
                    action_summary=item.action_summary,
                    fix_action=item.fix_action,
                    ssvc_decision=item.ssvc_decision,
                    sla_bucket=item.sla_bucket,
                    kev_count=item.kev_count,
                    p1_count=item.p1_count,
                    p2_count=item.p2_count,
                    pre_kev_count=item.pre_kev_count,
                    max_epss=item.max_epss,
                    assets=item.assets,
                    cves=item.cves,
                    handoff_id=item.handoff_id,
                    handoff_sha256=item.handoff_sha256,
                    run_id=item.run_id,
                    vpp_id=item.vpp_id,
                    payload_hash=item.payload_hash,
                )
                prop_payload = self._build_handoff_property(item)
                labels = list(
                    dict.fromkeys(
                        [
                            VPP_MANAGED_LABEL,
                            f"{VPP_ID_LABEL_PREFIX}{item.vpp_id}",
                            *(validate_jira_label(lbl) for lbl in item.extra_labels),
                        ]
                    )
                )

                if item.action == "CREATE":
                    fields: Dict[str, Any] = {
                        "project": {"key": item.jira_project},
                        "issuetype": {"name": item.issue_type},
                        "summary": item.summary,
                        "description": adf_desc,
                        "labels": labels,
                    }
                    if item.components:
                        fields["components"] = [{"name": c} for c in item.components]
                    acct_id = self._resolve_assignee_account_id(item, user_cache, resolved_accounts)
                    if acct_id:
                        fields["assignee"] = {"accountId": acct_id}
                    created = self.client.create_issue(fields)
                    issue_key = validate_issue_key(str(created["key"]))
                    self.client.set_issue_property(issue_key, VPP_HANDOFF_PROPERTY_KEY, prop_payload)
                    receipts.append(
                        {
                            "receipt_id": receipt_id,
                            "run_id": item.run_id,
                            "handoff_sha256": item.handoff_sha256,
                            "vpp_id": item.vpp_id,
                            "remediation_action_key": item.remediation_action_key,
                            "jira_project": item.jira_project,
                            "jira_key": issue_key,
                            "action": "CREATE",
                            "payload_hash": item.payload_hash,
                            "detail": "Created managed Jira issue and persisted vpp.handoff property.",
                        }
                    )

                elif item.action == "UPDATE":
                    issue_key = validate_issue_key(str(item.jira_key))
                    prev_assets = set(item.existing_property.get("assets") or [])
                    cur_assets = set(item.assets)
                    prev_cves = set(item.existing_property.get("cves") or [])
                    cur_cves = set(item.cves)
                    prev_ssvc = item.existing_property.get("ssvc_decision")
                    fields = {
                        "summary": item.summary,
                        "description": adf_desc,
                        "labels": labels,
                    }
                    acct_id = self._resolve_assignee_account_id(item, user_cache, resolved_accounts)
                    if acct_id:
                        fields["assignee"] = {"accountId": acct_id}
                    self.client.update_issue(issue_key, fields)
                    delta_adf = build_update_delta_comment_adf(
                        added_assets=sorted(cur_assets - prev_assets),
                        removed_assets=sorted(prev_assets - cur_assets),
                        added_cves=sorted(cur_cves - prev_cves),
                        previous_ssvc=str(prev_ssvc) if prev_ssvc else None,
                        new_ssvc=item.ssvc_decision,
                        handoff_sha256=item.handoff_sha256,
                        payload_hash=item.payload_hash,
                    )
                    self.client.add_comment(issue_key, delta_adf)
                    self.client.set_issue_property(issue_key, VPP_HANDOFF_PROPERTY_KEY, prop_payload)
                    receipts.append(
                        {
                            "receipt_id": receipt_id,
                            "run_id": item.run_id,
                            "handoff_sha256": item.handoff_sha256,
                            "vpp_id": item.vpp_id,
                            "remediation_action_key": item.remediation_action_key,
                            "jira_project": item.jira_project,
                            "jira_key": issue_key,
                            "action": "UPDATE",
                            "payload_hash": item.payload_hash,
                            "detail": "Updated Jira issue, posted delta comment, and refreshed vpp.handoff.",
                        }
                    )

                elif item.action == "REOPEN":
                    issue_key = validate_issue_key(str(item.jira_key))
                    tid = self._find_transition_id(issue_key, reopen_status)
                    if not tid:
                        raise JiraApiError(
                            f"No Jira transition found to reopen {issue_key} into status '{reopen_status}'."
                        )
                    self.client.transition_issue(issue_key, tid)
                    reopen_fields: Dict[str, Any] = {
                        "summary": item.summary,
                        "description": adf_desc,
                        "labels": labels,
                    }
                    acct_id = self._resolve_assignee_account_id(item, user_cache, resolved_accounts)
                    if acct_id:
                        reopen_fields["assignee"] = {"accountId": acct_id}
                    self.client.update_issue(issue_key, reopen_fields)
                    reopen_adf = build_reopen_comment_adf(
                        remaining_assets=item.verification.remaining_assets or item.assets,
                        remaining_finding_ids=item.verification.remaining_finding_ids,
                        target_run_id=item.verification.target_run_id or item.run_id,
                        verifying_manifest_sha256=item.verification.verifying_manifest_sha256,
                        detail=item.verification.detail or item.detail,
                    )
                    self.client.add_comment(issue_key, reopen_adf)
                    self.client.set_issue_property(issue_key, VPP_HANDOFF_PROPERTY_KEY, prop_payload)
                    receipts.append(
                        {
                            "receipt_id": receipt_id,
                            "run_id": item.run_id,
                            "handoff_sha256": item.handoff_sha256,
                            "vpp_id": item.vpp_id,
                            "remediation_action_key": item.remediation_action_key,
                            "jira_project": item.jira_project,
                            "jira_key": issue_key,
                            "action": "REOPEN",
                            "payload_hash": item.payload_hash,
                            "detail": f"Reopened ticket to '{reopen_status}', refreshed issue fields, and posted remaining host evidence.",
                        }
                    )

                elif item.action == "CLOSE":
                    issue_key = validate_issue_key(str(item.jira_key))
                    tid = self._find_transition_id(issue_key, close_status)
                    if not tid:
                        raise JiraApiError(
                            f"No Jira transition found to close {issue_key} into status '{close_status}'."
                        )
                    self.client.transition_issue(issue_key, tid)
                    close_adf = build_close_comment_adf(
                        closed_finding_count=item.verification.closed_finding_count,
                        target_run_id=item.verification.target_run_id or item.run_id,
                        verifying_manifest_sha256=item.verification.verifying_manifest_sha256,
                        handoff_sha256=item.handoff_sha256,
                    )
                    self.client.add_comment(issue_key, close_adf)
                    self.client.set_issue_property(issue_key, VPP_HANDOFF_PROPERTY_KEY, prop_payload)
                    receipts.append(
                        {
                            "receipt_id": receipt_id,
                            "run_id": item.run_id,
                            "handoff_sha256": item.handoff_sha256,
                            "vpp_id": item.vpp_id,
                            "remediation_action_key": item.remediation_action_key,
                            "jira_project": item.jira_project,
                            "jira_key": issue_key,
                            "action": "CLOSE",
                            "payload_hash": item.payload_hash,
                            "detail": f"Closed ticket to '{close_status}' after verified remediation.",
                        }
                    )
            except Exception as exc:
                receipts.append(
                    {
                        "receipt_id": receipt_id,
                        "run_id": item.run_id,
                        "handoff_sha256": item.handoff_sha256,
                        "vpp_id": item.vpp_id,
                        "remediation_action_key": item.remediation_action_key,
                        "jira_project": item.jira_project,
                        "jira_key": item.jira_key,
                        "action": "ERROR",
                        "payload_hash": item.payload_hash,
                        "detail": self.client._redact(str(exc)),
                    }
                )

        return receipts, resolved_accounts

    def persist_sync_results(
        self,
        db: Any,
        plan: JiraSyncPlan,
        receipts: Sequence[Mapping[str, Any]],
        resolved_accounts: Mapping[str, str],
    ) -> Dict[str, Any]:
        """Phase 3b (short DB transaction): persist receipts, cached accountIds, and ledger event."""
        insert_jira_sync_receipts(db, receipts)
        for email_low, acct_id in resolved_accounts.items():
            update_owner_account_id(db, owner_email=email_low, owner_account_id=acct_id)

        # Append hash-chained ledger event if run exists
        if plan.run_id:
            try:
                from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
                from vulnparse_pin.core.classes.execution_manifest import LedgerService

                conn = _get_conn(db)
                if _table_exists(conn, "runs") and _table_exists(conn, "ledger_events"):
                    run_exists = conn.execute(
                        "SELECT 1 FROM runs WHERE run_id = ? LIMIT 1",
                        [plan.run_id],
                    ).fetchone()
                    if run_exists:
                        ledger = LedgerService()
                        counts_out: Dict[str, int] = {}
                        for r in receipts:
                            act = str(r.get("action") or "ERROR")
                            counts_out[act] = counts_out.get(act, 0) + 1
                        ledger.append_event(
                            component="JiraSync",
                            event_type="jira_handoff_sync",
                            subject_ref=f"handoff:{plan.handoff_id or plan.run_id}",
                            reason_code="JIRA_HANDOFF_SYNCED",
                            reason_text="Executed stateless Jira REST API v3 handoff sync.",
                            evidence={
                                "handoff_sha256": plan.handoff_sha256,
                                "counts": counts_out,
                                "jira_keys": sorted(
                                    {str(r["jira_key"]) for r in receipts if r.get("jira_key")}
                                ),
                            },
                        )

                        class _MiniCtx:
                            class _Services:
                                def __init__(self, lgr: Any) -> None:
                                    self.ledger = lgr

                            def __init__(self, lgr: Any) -> None:
                                self.services = self._Services(lgr)

                        _append_rechained_ledger_events_to_db(db, plan.run_id, _MiniCtx(ledger))
            except Exception:
                # Non-fatal if standalone handoff run_id is external to this DuckDB
                pass

        counts: Dict[str, int] = {"CREATE": 0, "UPDATE": 0, "REOPEN": 0, "CLOSE": 0, "NOOP": 0, "ERROR": 0}
        enriched_receipts: List[Dict[str, Any]] = []
        base_url = str(self.jira_config.get("base_url") or "")
        for r in receipts:
            act = str(r.get("action") or "ERROR")
            counts[act] = counts.get(act, 0) + 1
            entry = dict(r)
            if entry.get("jira_key") and base_url:
                try:
                    entry["browse_url"] = build_safe_jira_browse_url(
                        base_url,
                        str(entry["jira_key"]),
                        allow_private_jira=self.allow_private_jira,
                    )
                except Exception:
                    entry["browse_url"] = None
            else:
                entry["browse_url"] = None
            enriched_receipts.append(entry)

        return {
            "run_id": plan.run_id,
            "handoff_id": plan.handoff_id,
            "handoff_sha256": plan.handoff_sha256,
            "counts": counts,
            "receipts": enriched_receipts,
        }

    def execute(self, db: Any, plan: JiraSyncPlan) -> Dict[str, Any]:
        """Convenience wrapper executing HTTP mutations and persisting receipts to DuckDB."""
        receipts, resolved_accounts = self.execute_http_sync(plan)
        return self.persist_sync_results(db, plan, receipts, resolved_accounts)


def load_latest_verification_diff(
    db: Any,
    *,
    handoff_id: Optional[str] = None,
    target_run_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Reconstruct a verification diff payload from persisted DuckDB ``diff_events``
    for zero-flag ``vpp jira push`` (including regressions and verified_remediated rows).
    """
    conn = _get_conn(db)
    if not _table_exists(conn, "diff_events"):
        return None
    has_runs = _table_exists(conn, "runs")
    if has_runs:
        base_select = """
            SELECT de.diff_id, de.base_run_id, de.target_run_id, de.details_json
            FROM diff_events de
            LEFT JOIN runs tr ON tr.run_id = de.target_run_id
            LEFT JOIN runs br ON br.run_id = de.base_run_id
        """
        order_clause = (
            "ORDER BY COALESCE(CAST(tr.created_at_utc AS VARCHAR), '') DESC, "
            "de.rowid DESC, COALESCE(CAST(br.created_at_utc AS VARCHAR), '') DESC, "
            "de.diff_id DESC LIMIT 1"
        )
    else:
        base_select = """
            SELECT de.diff_id, de.base_run_id, de.target_run_id, de.details_json
            FROM diff_events de
        """
        order_clause = "ORDER BY de.rowid DESC, de.diff_id DESC LIMIT 1"

    if handoff_id:
        row = conn.execute(
            f"{base_select} WHERE de.category = 'handoff_verification' AND de.finding_id = ? {order_clause}",
            [handoff_id],
        ).fetchone()
    elif target_run_id:
        row = conn.execute(
            f"{base_select} WHERE de.category = 'handoff_verification' AND de.target_run_id = ? {order_clause}",
            [target_run_id],
        ).fetchone()
    else:
        row = conn.execute(
            f"{base_select} WHERE de.category = 'handoff_verification' {order_clause}"
        ).fetchone()
    if row is None:
        return None
    diff_id, base_run_id, resolved_target_run, _details_raw = row
    hv_rows = conn.execute(
        """
        SELECT details_json
        FROM diff_events
        WHERE diff_id = ? AND category = 'handoff_verification'
        ORDER BY rowid ASC
        """,
        [diff_id],
    ).fetchall()
    handoff_verifications: List[Dict[str, Any]] = []
    for (hv_raw,) in hv_rows:
        try:
            obj = json.loads(str(hv_raw)) if hv_raw else None
            if isinstance(obj, dict):
                handoff_verifications.append(obj)
        except Exception:
            continue
    if not handoff_verifications:
        return None

    categories_to_load = (
        "verified_remediated",
        "newly_introduced_high_risk",
        "threat_intel_escalated",
        "pre_kev_breakouts",
        "invalidated_assumptions",
    )
    buckets: Dict[str, List[Dict[str, Any]]] = {c: [] for c in categories_to_load}
    ev_rows = conn.execute(
        """
        SELECT category, details_json
        FROM diff_events
        WHERE diff_id = ? AND category IN (
            'verified_remediated',
            'newly_introduced_high_risk',
            'threat_intel_escalated',
            'pre_kev_breakouts',
            'invalidated_assumptions'
        )
        """,
        [diff_id],
    ).fetchall()
    for cat, raw_json in ev_rows:
        cat_str = str(cat or "")
        if cat_str not in buckets:
            continue
        try:
            obj = json.loads(str(raw_json)) if raw_json else None
            if isinstance(obj, dict):
                buckets[cat_str].append(obj)
        except Exception:
            continue

    return {
        "diff_id": str(diff_id),
        "base_run_id": str(base_run_id),
        "target_run_id": str(resolved_target_run),
        "target_manifest_digest": _lookup_run_manifest_digest(db, str(resolved_target_run)),
        "handoff_verifications": handoff_verifications,
        "verified_remediated": buckets["verified_remediated"],
        "newly_introduced_high_risk": buckets["newly_introduced_high_risk"],
        "threat_intel_escalated": buckets["threat_intel_escalated"],
        "pre_kev_breakouts": buckets["pre_kev_breakouts"],
        "invalidated_assumptions": buckets["invalidated_assumptions"],
    }


def require_jira_config(db: Any) -> Dict[str, Any]:
    """Load jira_config from DuckDB or raise JiraNotConfiguredError."""
    cfg = get_jira_config(db)
    if not cfg:
        raise JiraNotConfiguredError()
    return cfg


__all__ = [
    "ActionVerificationState",
    "JiraSyncEngine",
    "JiraSyncPlan",
    "JiraSyncSnapshot",
    "PlannedJiraSyncItem",
    "VPP_HANDOFF_PROPERTY_KEY",
    "VPP_ID_LABEL_PREFIX",
    "VPP_MANAGED_LABEL",
    "compute_payload_hash",
    "compute_vpp_id",
    "evaluate_action_verifications",
    "load_latest_verification_diff",
    "load_or_build_handoff",
    "prepare_sync_snapshot",
    "require_jira_config",
]
