# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Atlassian Document Format (ADF v1) builders for Jira issue descriptions and comments."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Sequence

from vulnparse_pin.utils.prompt_sanitization import (
    sanitize_terminal_text,
    sanitize_untrusted_text,
)

MAX_INLINE_ASSETS = 15
MAX_INLINE_CVES = 25


def _adf_doc(content: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {"version": 1, "type": "doc", "content": content}


def _adf_heading(level: int, text: str) -> Dict[str, Any]:
    return {
        "type": "heading",
        "attrs": {"level": int(level)},
        "content": [{"type": "text", "text": text}],
    }


def _adf_paragraph(nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {"type": "paragraph", "content": nodes}


def _adf_text(text: str, marks: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    val = str(text or "")
    if not val:
        val = "-"
    node: Dict[str, Any] = {"type": "text", "text": val}
    if marks:
        node["marks"] = marks
    return node


def _adf_bullet_list(items: List[str]) -> Dict[str, Any]:
    return {
        "type": "bulletList",
        "content": [
            {
                "type": "listItem",
                "content": [_adf_paragraph([_adf_text(item)])],
            }
            for item in items
        ],
    }


def _clean_inline(text: Optional[str], *, max_chars: int = 512) -> str:
    # Run terminal state-machine sanitizer FIRST so unterminated OSC/DCS/CSI payloads are swallowed cleanly.
    term_clean = sanitize_terminal_text(text or "", max_chars=max_chars, multiline=False)
    untrusted, _ = sanitize_untrusted_text(term_clean, max_chars=max_chars)
    return sanitize_terminal_text(untrusted, max_chars=max_chars, multiline=False).strip()


def build_issue_adf_description(
    *,
    action_title: str,
    action_summary: str,
    fix_action: str,
    ssvc_decision: str,
    sla_bucket: Optional[str],
    kev_count: int,
    p1_count: int,
    p2_count: int,
    pre_kev_count: int,
    max_epss: Optional[float],
    assets: Sequence[str],
    cves: Sequence[str],
    handoff_id: str,
    handoff_sha256: str,
    run_id: str,
    vpp_id: str,
    payload_hash: str,
) -> Dict[str, Any]:
    """Build an action-first ADF v1 issue description with strict sanitization and asset caps."""
    content: List[Dict[str, Any]] = []

    # 1. Lead with single Patch Action
    clean_fix = _clean_inline(fix_action or action_title, max_chars=512) or "Apply remediation action"
    clean_title = _clean_inline(action_title, max_chars=256)
    clean_summary = _clean_inline(action_summary, max_chars=1024)
    content.append(_adf_heading(2, "Patch Action"))
    content.append(_adf_paragraph([_adf_text(clean_fix, marks=[{"type": "strong"}])]))
    if clean_title and clean_title != clean_fix:
        content.append(_adf_paragraph([_adf_text(f"Action Group: {clean_title}")]))
    if clean_summary:
        content.append(_adf_paragraph([_adf_text(clean_summary)]))

    # 2. BOD 26-04 SSVC Decision + KEV/EPSS rationale
    content.append(_adf_heading(3, "BOD 26-04 SSVC Decision & Threat Rationale"))
    rationale_items: List[str] = [
        f"SSVC Decision: {_clean_inline(ssvc_decision, max_chars=64) or 'Track'}",
    ]
    if sla_bucket:
        rationale_items.append(f"SLA Bucket: {_clean_inline(sla_bucket, max_chars=64)}")
    rationale_items.append(
        f"Impact Counts: KEV={int(kev_count)} | P1={int(p1_count)} | P2={int(p2_count)} | Pre-KEV={int(pre_kev_count)}"
    )
    if max_epss is not None and not isinstance(max_epss, bool):
        try:
            epss_f = float(max_epss)
        except (TypeError, ValueError):
            epss_f = float("nan")
        if math.isfinite(epss_f):
            rationale_items.append(f"Max EPSS Probability: {epss_f:.4f}")
    content.append(_adf_bullet_list(rationale_items))

    # 3. Affected Assets (capped at 15 inline + manifest SHA-256 overflow ref)
    sorted_assets = sorted({_clean_inline(a, max_chars=256) for a in assets if _clean_inline(a, max_chars=256)})
    content.append(_adf_heading(3, f"Affected Assets ({len(sorted_assets)})"))
    if sorted_assets:
        inline_assets = sorted_assets[:MAX_INLINE_ASSETS]
        if len(sorted_assets) > MAX_INLINE_ASSETS:
            overflow = len(sorted_assets) - MAX_INLINE_ASSETS
            inline_assets.append(
                f"... and {overflow} more asset(s) — see RemediationHandoff manifest SHA-256: {_clean_inline(handoff_sha256, max_chars=128)}"
            )
        content.append(_adf_bullet_list(inline_assets))
    else:
        content.append(_adf_paragraph([_adf_text("No individual hostnames enumerated; see handoff manifest.")]))

    # 4. Resolved CVEs (capped at 25 inline)
    sorted_cves = sorted({_clean_inline(c, max_chars=64) for c in cves if _clean_inline(c, max_chars=64)})
    content.append(_adf_heading(3, f"Resolved CVEs ({len(sorted_cves)})"))
    if sorted_cves:
        inline_cves = sorted_cves[:MAX_INLINE_CVES]
        cve_line = ", ".join(inline_cves)
        if len(sorted_cves) > MAX_INLINE_CVES:
            cve_line += f" (+{len(sorted_cves) - MAX_INLINE_CVES} more in handoff manifest)"
        content.append(_adf_paragraph([_adf_text(cve_line)]))
    else:
        content.append(_adf_paragraph([_adf_text("No CVE identifiers attached (exposure/weakness finding).")]))

    # 5. Provenance footer
    content.append(_adf_heading(3, "VulnParse-Pin Provenance"))
    prov = (
        f"handoff_id={_clean_inline(handoff_id, max_chars=64)} | "
        f"handoff_sha256={_clean_inline(handoff_sha256, max_chars=128)} | "
        f"run_id={_clean_inline(run_id, max_chars=64)} | "
        f"vpp_id={_clean_inline(vpp_id, max_chars=32)} | "
        f"payload_hash={_clean_inline(payload_hash, max_chars=32)}"
    )
    content.append(_adf_paragraph([_adf_text(prov, marks=[{"type": "code"}])]))

    return _adf_doc(content)


def build_update_delta_comment_adf(
    *,
    added_assets: Sequence[str],
    removed_assets: Sequence[str],
    added_cves: Sequence[str],
    previous_ssvc: Optional[str],
    new_ssvc: str,
    handoff_sha256: str,
    payload_hash: str,
) -> Dict[str, Any]:
    """Build a concise ADF delta comment when an existing Jira ticket changes."""
    content: List[Dict[str, Any]] = [
        _adf_heading(3, "VulnParse-Pin Scan Delta Update"),
    ]
    bullets: List[str] = []
    if previous_ssvc and previous_ssvc != new_ssvc:
        bullets.append(
            f"SSVC Decision Escalated/Changed: {_clean_inline(previous_ssvc, max_chars=64)} -> {_clean_inline(new_ssvc, max_chars=64)}"
        )
    else:
        bullets.append(f"Current SSVC Decision: {_clean_inline(new_ssvc, max_chars=64)}")

    clean_added_assets = sorted({_clean_inline(a, max_chars=256) for a in added_assets if _clean_inline(a, max_chars=256)})
    if clean_added_assets:
        sample = ", ".join(clean_added_assets[:MAX_INLINE_ASSETS])
        if len(clean_added_assets) > MAX_INLINE_ASSETS:
            sample += f" (+{len(clean_added_assets) - MAX_INLINE_ASSETS} more)"
        bullets.append(f"Added Assets ({len(clean_added_assets)}): {sample}")

    clean_removed_assets = sorted({_clean_inline(a, max_chars=256) for a in removed_assets if _clean_inline(a, max_chars=256)})
    if clean_removed_assets:
        sample = ", ".join(clean_removed_assets[:MAX_INLINE_ASSETS])
        if len(clean_removed_assets) > MAX_INLINE_ASSETS:
            sample += f" (+{len(clean_removed_assets) - MAX_INLINE_ASSETS} more)"
        bullets.append(f"Removed Assets ({len(clean_removed_assets)}): {sample}")

    clean_added_cves = sorted({_clean_inline(c, max_chars=64) for c in added_cves if _clean_inline(c, max_chars=64)})
    if clean_added_cves:
        sample = ", ".join(clean_added_cves[:MAX_INLINE_CVES])
        if len(clean_added_cves) > MAX_INLINE_CVES:
            sample += f" (+{len(clean_added_cves) - MAX_INLINE_CVES} more)"
        bullets.append(f"Added CVEs ({len(clean_added_cves)}): {sample}")

    bullets.append(
        f"Handoff SHA-256: {_clean_inline(handoff_sha256, max_chars=128)} | Payload Hash: {_clean_inline(payload_hash, max_chars=32)}"
    )
    content.append(_adf_bullet_list(bullets))
    return _adf_doc(content)


def build_reopen_comment_adf(
    *,
    remaining_assets: Sequence[str],
    remaining_finding_ids: Sequence[str],
    target_run_id: str,
    verifying_manifest_sha256: Optional[str],
    detail: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an ADF comment explaining why a Done Jira ticket was reopened with scan evidence."""
    content: List[Dict[str, Any]] = [
        _adf_heading(3, "VulnParse-Pin Verification Failed — Ticket Reopened"),
    ]
    clean_detail = _clean_inline(detail, max_chars=512) if detail else ""
    if clean_detail:
        content.append(_adf_paragraph([_adf_text(clean_detail)]))

    clean_assets = sorted({_clean_inline(a, max_chars=256) for a in remaining_assets if _clean_inline(a, max_chars=256)})
    if clean_assets:
        shown = clean_assets[:MAX_INLINE_ASSETS]
        if len(clean_assets) > MAX_INLINE_ASSETS:
            shown.append(f"... and {len(clean_assets) - MAX_INLINE_ASSETS} more remaining host(s)")
        content.append(_adf_paragraph([_adf_text("Remaining affected host(s):", marks=[{"type": "strong"}])]))
        content.append(_adf_bullet_list(shown))

    clean_fids = sorted({_clean_inline(f, max_chars=96) for f in remaining_finding_ids if _clean_inline(f, max_chars=96)})
    meta = f"Verifying Run: {_clean_inline(target_run_id, max_chars=64)} | Active Findings Remaining: {len(clean_fids)}"
    if verifying_manifest_sha256:
        meta += f" | Verifying Manifest SHA-256: {_clean_inline(verifying_manifest_sha256, max_chars=128)}"
    content.append(_adf_paragraph([_adf_text(meta, marks=[{"type": "code"}])]))
    return _adf_doc(content)


def build_close_comment_adf(
    *,
    closed_finding_count: int,
    target_run_id: str,
    verifying_manifest_sha256: Optional[str],
    handoff_sha256: str,
) -> Dict[str, Any]:
    """Build an ADF comment proving closed-loop remediation with verifying scan manifest SHA-256."""
    content: List[Dict[str, Any]] = [
        _adf_heading(3, "VulnParse-Pin Closed-Loop Verification Passed"),
        _adf_paragraph(
            [
                _adf_text(
                    f"Confirmed {int(closed_finding_count)} expected finding(s) remediated across scanned target assets."
                )
            ]
        ),
    ]
    meta = (
        f"Verifying Run: {_clean_inline(target_run_id, max_chars=64)} | "
        f"Verifying Scan Manifest SHA-256: {_clean_inline(verifying_manifest_sha256 or 'unavailable', max_chars=128)} | "
        f"Handoff SHA-256: {_clean_inline(handoff_sha256, max_chars=128)}"
    )
    content.append(_adf_paragraph([_adf_text(meta, marks=[{"type": "code"}])]))
    return _adf_doc(content)


__all__ = [
    "MAX_INLINE_ASSETS",
    "MAX_INLINE_CVES",
    "build_close_comment_adf",
    "build_issue_adf_description",
    "build_reopen_comment_adf",
    "build_update_delta_comment_adf",
]
