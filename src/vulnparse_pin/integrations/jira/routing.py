# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Deterministic asset-to-owner routing compiler and precedence resolver for Jira handoff."""

from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import hashlib
import ipaddress
import json
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from vulnparse_pin.integrations.jira.validators import (
    MATCH_TYPE_SPECIFICITY,
    SOURCE_PRECEDENCE,
    WILDCARD_MATCH_TOKEN,
    validate_jira_label,
    validate_owner_email,
    validate_project_key,
    validate_short_text_field,
)
from vulnparse_pin.storage.jira_repository import (
    list_owner_routing_rules,
    upsert_owner_routing_rules,
)
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text


@dataclass(frozen=True)
class AssetDescriptor:
    """Normalized asset attributes used to evaluate owner_routing rules."""

    asset_id: str
    display_name: str
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    image_or_repo: Optional[str] = None
    target_uri: Optional[str] = None
    env_tags: Tuple[str, ...] = ()
    owner: Optional[str] = None


@dataclass(frozen=True)
class ResolvedRoute:
    """Deterministic Jira destination for an asset or patch-group partition."""

    jira_project: str
    owner_email: Optional[str]
    owner_account_id: Optional[str]
    issue_type: str
    components: Tuple[str, ...]
    labels: Tuple[str, ...]
    matched_rule_id: Optional[str]
    matched_source: str
    specificity: int


def _rule_sort_key(rule: Mapping[str, Any]) -> Tuple[int, int, str]:
    spec = int(rule.get("specificity") or MATCH_TYPE_SPECIFICITY.get(str(rule.get("match_type") or ""), 0))
    src_rank = SOURCE_PRECEDENCE.get(str(rule.get("source") or ""), 0)
    rule_id = str(rule.get("rule_id") or "")
    return (-spec, -src_rank, rule_id)


def _match_glob_ci(value: Optional[str], pattern: str) -> bool:
    if not value:
        return False
    val = value.strip().lower()
    pat = pattern.strip().lower()
    if not val or not pat:
        return False
    if WILDCARD_MATCH_TOKEN in pat or "?" in pat or "[" in pat:
        return fnmatch.fnmatchcase(val, pat)
    return val == pat


def _rule_matches_asset(rule: Mapping[str, Any], asset: AssetDescriptor) -> bool:
    mtype = str(rule.get("match_type") or "").strip().lower()
    pattern = str(rule.get("match_pattern") or "").strip()
    if not pattern:
        return False

    if mtype == "wildcard":
        return pattern == WILDCARD_MATCH_TOKEN

    if mtype == "host":
        candidates = [
            asset.hostname,
            asset.display_name,
            asset.asset_id,
            asset.ip_address,
        ]
        return any(_match_glob_ci(cand, pattern) for cand in candidates)

    if mtype == "repo":
        candidates = [
            asset.image_or_repo,
            asset.target_uri,
            asset.display_name,
            asset.hostname,
        ]
        return any(_match_glob_ci(cand, pattern) for cand in candidates)

    if mtype == "cidr":
        if not asset.ip_address:
            return False
        try:
            net = ipaddress.ip_network(pattern, strict=False)
            ip_obj = ipaddress.ip_address(asset.ip_address.split("%", 1)[0].strip())
        except ValueError:
            return False
        return ip_obj.version == net.version and ip_obj in net

    if mtype == "tag":
        pat_low = pattern.lower()
        return any(str(t).strip().lower() == pat_low for t in asset.env_tags)

    return False


def _decode_str_tuple(raw: Any) -> Tuple[str, ...]:
    if isinstance(raw, (list, tuple)):
        items = raw
    elif isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            items = parsed if isinstance(parsed, list) else []
        except Exception:
            items = []
    else:
        items = []
    out: List[str] = []
    for item in items:
        s = sanitize_terminal_text(str(item or ""), max_chars=128, multiline=False).strip()
        if s and s not in out:
            out.append(s)
    return tuple(out)


def resolve_asset_route(
    asset: AssetDescriptor,
    rules: Sequence[Mapping[str, Any]],
    *,
    default_project: str,
    default_issue_type: str = "Task",
) -> ResolvedRoute:
    """
    Evaluate all routing rules deterministically for ``asset``.

    Precedence:
      1. Highest specificity: host / repo (300) > cidr / tag (200) > wildcard (100).
      2. Tie-breaker by source: gui_memory > assets_d > owners_csv > jira_config.default_project.
      3. Final tie-breaker: rule_id ascending.
    """
    ordered = sorted(rules, key=_rule_sort_key)
    for rule in ordered:
        if _rule_matches_asset(rule, asset):
            proj = validate_project_key(str(rule.get("jira_project") or default_project))
            owner_email = validate_owner_email(rule.get("owner_email"), required=False)
            owner_account_id = (
                str(rule["owner_account_id"]).strip()
                if rule.get("owner_account_id")
                else None
            )
            issue_type = (
                str(rule["issue_type"]).strip()
                if rule.get("issue_type")
                else default_issue_type
            )
            return ResolvedRoute(
                jira_project=proj,
                owner_email=owner_email,
                owner_account_id=owner_account_id,
                issue_type=issue_type,
                components=_decode_str_tuple(rule.get("components") or rule.get("components_json")),
                labels=_decode_str_tuple(rule.get("labels") or rule.get("labels_json")),
                matched_rule_id=str(rule.get("rule_id") or ""),
                matched_source=str(rule.get("source") or "owners_csv"),
                specificity=int(rule.get("specificity") or 0),
            )

    fallback_owner = None
    if asset.owner:
        try:
            fallback_owner = validate_owner_email(asset.owner, required=False)
        except ValueError:
            fallback_owner = None

    return ResolvedRoute(
        jira_project=validate_project_key(default_project),
        owner_email=fallback_owner,
        owner_account_id=None,
        issue_type=default_issue_type,
        components=(),
        labels=(),
        matched_rule_id=None,
        matched_source="default_project",
        specificity=0,
    )


def route_patch_group_assets(
    assets: Sequence[AssetDescriptor],
    rules: Sequence[Mapping[str, Any]],
    *,
    default_project: str,
    default_issue_type: str = "Task",
    override: Optional[Mapping[str, Any]] = None,
) -> List[Tuple[ResolvedRoute, List[AssetDescriptor]]]:
    """
    Partition a patch group's affected assets by deterministic resolved Jira project.

    If ``override`` specifies ``project`` (and optional ``owner_email`` / ``issue_type``),
    all assets in the patch group route cleanly to that single explicit destination.
    """
    has_project_ov = bool(override and override.get("project"))
    has_owner_ov = bool(override and ("owner_email" in override))
    has_type_ov = bool(override and override.get("issue_type"))

    if has_project_ov:
        assert override is not None
        base_route = (
            resolve_asset_route(
                assets[0],
                rules,
                default_project=default_project,
                default_issue_type=default_issue_type,
            )
            if assets
            else ResolvedRoute(
                jira_project=validate_project_key(default_project),
                owner_email=None,
                owner_account_id=None,
                issue_type=default_issue_type,
                components=(),
                labels=(),
                matched_rule_id=None,
                matched_source="override",
                specificity=400,
            )
        )
        proj = validate_project_key(str(override["project"]))
        owner_email = (
            validate_owner_email(override.get("owner_email"), required=False)
            if has_owner_ov
            else base_route.owner_email
        )
        issue_type = (
            validate_short_text_field(str(override["issue_type"]), field_name="issue_type")
            if has_type_ov
            else base_route.issue_type
        )
        route = ResolvedRoute(
            jira_project=proj,
            owner_email=owner_email,
            owner_account_id=None if has_owner_ov else base_route.owner_account_id,
            issue_type=issue_type,
            components=base_route.components,
            labels=base_route.labels,
            matched_rule_id=base_route.matched_rule_id,
            matched_source="gui_override",
            specificity=400,
        )
        return [(route, list(assets))]

    if not assets:
        return [
            (
                ResolvedRoute(
                    jira_project=validate_project_key(default_project),
                    owner_email=None,
                    owner_account_id=None,
                    issue_type=default_issue_type,
                    components=(),
                    labels=(),
                    matched_rule_id=None,
                    matched_source="default_project",
                    specificity=0,
                ),
                [],
            )
        ]

    by_project: Dict[str, Tuple[ResolvedRoute, List[AssetDescriptor]]] = {}
    for asset in assets:
        resolved = resolve_asset_route(
            asset,
            rules,
            default_project=default_project,
            default_issue_type=default_issue_type,
        )
        existing = by_project.get(resolved.jira_project)
        if existing is None:
            by_project[resolved.jira_project] = (resolved, [asset])
        else:
            prev_route, bucket = existing
            bucket.append(asset)
            # Keep the higher-specificity / higher-source-precedence representative route
            prev_key = (
                -prev_route.specificity,
                -SOURCE_PRECEDENCE.get(prev_route.matched_source, 0),
                prev_route.matched_rule_id or "",
            )
            cur_key = (
                -resolved.specificity,
                -SOURCE_PRECEDENCE.get(resolved.matched_source, 0),
                resolved.matched_rule_id or "",
            )
            merged_comps = tuple(dict.fromkeys((*prev_route.components, *resolved.components)))
            merged_labels = tuple(dict.fromkeys((*prev_route.labels, *resolved.labels)))
            winner = resolved if cur_key < prev_key else prev_route
            by_project[resolved.jira_project] = (
                ResolvedRoute(
                    jira_project=winner.jira_project,
                    owner_email=winner.owner_email or prev_route.owner_email or resolved.owner_email,
                    owner_account_id=winner.owner_account_id or prev_route.owner_account_id,
                    issue_type=winner.issue_type,
                    components=merged_comps,
                    labels=merged_labels,
                    matched_rule_id=winner.matched_rule_id,
                    matched_source=winner.matched_source,
                    specificity=winner.specificity,
                ),
                bucket,
            )

    partitions_out = [by_project[pk] for pk in sorted(by_project.keys())]
    if has_owner_ov or has_type_ov:
        assert override is not None
        ov_owner = (
            validate_owner_email(override.get("owner_email"), required=False)
            if has_owner_ov
            else None
        )
        ov_type = (
            validate_short_text_field(str(override["issue_type"]), field_name="issue_type")
            if has_type_ov
            else None
        )
        updated: List[Tuple[ResolvedRoute, List[AssetDescriptor]]] = []
        for rt, bucket in partitions_out:
            updated.append(
                (
                    ResolvedRoute(
                        jira_project=rt.jira_project,
                        owner_email=ov_owner if has_owner_ov else rt.owner_email,
                        owner_account_id=None if has_owner_ov else rt.owner_account_id,
                        issue_type=ov_type if has_type_ov else rt.issue_type,
                        components=rt.components,
                        labels=rt.labels,
                        matched_rule_id=rt.matched_rule_id,
                        matched_source="gui_override",
                        specificity=400,
                    ),
                    bucket,
                )
            )
        return updated
    return partitions_out


def compile_assets_d_routing_rules(assets_registry: Any) -> List[Dict[str, Any]]:
    """
    Project ``AssetContextRegistry`` rules carrying a ``tags.jira_project`` tag into
    ``owner_routing`` rows with ``source='assets_d'``.
    """
    if assets_registry is None:
        return []
    raw_rules = getattr(assets_registry, "rules", None) or ()
    compiled: List[Dict[str, Any]] = []
    for rule in raw_rules:
        tags = getattr(rule, "tags", None) or {}
        raw_proj = tags.get("jira_project") or tags.get("jira_project_key")
        if not raw_proj:
            continue
        try:
            proj = validate_project_key(str(raw_proj))
        except ValueError:
            continue
        owner_email = None
        for cand in (tags.get("jira_owner_email"), getattr(rule, "owner", None)):
            if cand:
                try:
                    owner_email = validate_owner_email(str(cand), required=False)
                    if owner_email:
                        break
                except ValueError:
                    continue
        issue_type = str(tags.get("jira_issue_type") or "").strip() or None
        components = [
            c.strip()
            for c in str(tags.get("jira_components") or "").split(";")
            if c.strip()
        ]
        labels: List[str] = []
        for lbl in str(tags.get("jira_labels") or "").split(";"):
            if lbl.strip():
                try:
                    labels.append(validate_jira_label(lbl.strip()))
                except ValueError:
                    continue

        patterns: List[Tuple[str, str, int]] = []
        raw_hosts: List[Any] = list(getattr(rule, "hostnames", ()) or ())
        if getattr(rule, "asset_id", None):
            raw_hosts.append(getattr(rule, "asset_id"))
        raw_hosts.extend(getattr(rule, "aliases", ()) or ())
        for h in raw_hosts:
            h_clean = str(h).strip().lower()
            if not h_clean:
                continue
            if all(ch in (WILDCARD_MATCH_TOKEN, "/") for ch in h_clean) and WILDCARD_MATCH_TOKEN in h_clean:
                patterns.append(("wildcard", WILDCARD_MATCH_TOKEN, MATCH_TYPE_SPECIFICITY["wildcard"]))
            else:
                spec = 250 if any(ch in h_clean for ch in (WILDCARD_MATCH_TOKEN, "?", "[")) else MATCH_TYPE_SPECIFICITY["host"]
                patterns.append(("host", h_clean, spec))
        raw_repos: List[Any] = [
            *(getattr(rule, "repos", ()) or ()),
            *(getattr(rule, "images", ()) or ()),
            *(getattr(rule, "uris", ()) or ()),
        ]
        for r in raw_repos:
            r_clean = str(r).strip()
            if not r_clean:
                continue
            if all(ch in (WILDCARD_MATCH_TOKEN, "/") for ch in r_clean) and WILDCARD_MATCH_TOKEN in r_clean:
                patterns.append(("wildcard", WILDCARD_MATCH_TOKEN, MATCH_TYPE_SPECIFICITY["wildcard"]))
            else:
                spec = 250 if any(ch in r_clean for ch in (WILDCARD_MATCH_TOKEN, "?", "[")) else MATCH_TYPE_SPECIFICITY["repo"]
                patterns.append(("repo", r_clean, spec))
        for c in getattr(rule, "cidrs", ()) or ():
            c_clean = str(c).strip()
            if c_clean:
                patterns.append(("cidr", c_clean, MATCH_TYPE_SPECIFICITY["cidr"]))
        # Only project env_tags as global tag matchers when the rule has zero identity/network selectors
        # (prevents host/CIDR/repo rules carrying env: [prod] metadata from hijacking unrelated prod assets).
        if not patterns:
            for t in getattr(rule, "env_tags", ()) or ():
                t_clean = str(t).strip()
                if t_clean:
                    patterns.append(("tag", t_clean, MATCH_TYPE_SPECIFICITY["tag"]))

        for mtype, pat, spec in patterns:
            digest = hashlib.sha256(f"assets_d|{mtype}|{pat}".encode("utf-8")).hexdigest()[:16]
            compiled.append(
                {
                    "rule_id": f"assets_d:{mtype}:{digest}",
                    "source": "assets_d",
                    "match_type": mtype,
                    "match_pattern": pat,
                    "jira_project": proj,
                    "owner_email": owner_email,
                    "owner_account_id": None,
                    "issue_type": issue_type,
                    "components": components,
                    "labels": labels,
                    "specificity": spec,
                }
            )
    return compiled


def overlay_in_memory_assets_rules(
    db_rules: Sequence[Mapping[str, Any]],
    assets_registry: Any,
) -> List[Dict[str, Any]]:
    """
    Overlay freshly compiled ``assets_d`` rules over DB routing rules in memory (zero DB writes),
    sorted deterministically via the canonical ``_rule_sort_key``.
    """
    compiled_assets = compile_assets_d_routing_rules(assets_registry)
    merged: List[Dict[str, Any]] = [
        dict(r) for r in db_rules if str(r.get("source") or "") != "assets_d"
    ]
    merged.extend(compiled_assets)
    merged.sort(key=_rule_sort_key)
    return merged


def sync_assets_d_rules_to_db(db: Any, assets_registry: Any) -> int:
    """Replace only ``source='assets_d'`` rows in ``owner_routing`` without touching GUI or CSV rules."""
    rules = compile_assets_d_routing_rules(assets_registry)
    return upsert_owner_routing_rules(db, rules, replace_source="assets_d")


def persist_gui_memory_overrides(
    db: Any,
    asset_overrides: Iterable[Tuple[AssetDescriptor, str, Optional[str], Optional[str]]],
) -> int:
    """
    Persist analyst 'Remember owner assignments for future scans' choices as ``source='gui_memory'``.

    Each item is ``(asset, jira_project, owner_email, owner_account_id)``.
    """
    rows: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()
    for asset, raw_proj, raw_email, owner_account_id in asset_overrides:
        proj = validate_project_key(raw_proj)
        owner_email = validate_owner_email(raw_email, required=False)
        if asset.image_or_repo and "/" in asset.image_or_repo:
            mtype = "repo"
            pattern = asset.image_or_repo.strip()
        elif asset.hostname:
            mtype = "host"
            pattern = asset.hostname.strip().lower()
        elif asset.display_name and asset.display_name != WILDCARD_MATCH_TOKEN:
            mtype = "host"
            pattern = asset.display_name.strip().lower()
        else:
            continue
        # Never persist untrusted asset names containing glob metacharacters into gui_memory
        if any(ch in pattern for ch in (WILDCARD_MATCH_TOKEN, "?", "[")):
            continue
        digest = hashlib.sha256(f"gui_memory|{mtype}|{pattern}".encode("utf-8")).hexdigest()[:16]
        rid = f"gui_memory:{mtype}:{digest}"
        if rid in seen_ids:
            continue
        seen_ids.add(rid)
        rows.append(
            {
                "rule_id": rid,
                "source": "gui_memory",
                "match_type": mtype,
                "match_pattern": pattern,
                "jira_project": proj,
                "owner_email": owner_email,
                "owner_account_id": str(owner_account_id).strip() if owner_account_id else None,
                "issue_type": None,
                "components": [],
                "labels": [],
                "specificity": MATCH_TYPE_SPECIFICITY[mtype],
            }
        )
    if not rows:
        return 0
    return upsert_owner_routing_rules(db, rows, replace_source=None)


def load_effective_routing_rules(db: Any) -> List[Dict[str, Any]]:
    """Return all routing rules from DuckDB ordered deterministically by precedence."""
    return sorted(list_owner_routing_rules(db), key=_rule_sort_key)


__all__ = [
    "AssetDescriptor",
    "ResolvedRoute",
    "compile_assets_d_routing_rules",
    "load_effective_routing_rules",
    "overlay_in_memory_assets_rules",
    "persist_gui_memory_overrides",
    "resolve_asset_route",
    "route_patch_group_assets",
    "sync_assets_d_rules_to_db",
]
