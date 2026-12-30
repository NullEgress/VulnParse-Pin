# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Plain 3/5-column owners.csv importer and CSV / assets.d YAML exporter."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import os
from pathlib import Path
import stat
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from ruamel.yaml import YAML

from vulnparse_pin.integrations.jira.validators import (
    MATCH_TYPE_SPECIFICITY,
    WILDCARD_MATCH_TOKEN,
    validate_jira_label,
    validate_owner_email,
    validate_project_key,
    validate_short_text_field,
)
from vulnparse_pin.storage.db import (
    _check_no_symlinks_or_loops,
    _dir_fd_supported,
    open_dir_pinned_nofollow,
)
from vulnparse_pin.storage.jira_repository import upsert_owner_routing_rules
from vulnparse_pin.utils.csv_exporter import _sanitize_csv_cell
from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

MAX_OWNERS_CSV_BYTES = 10 * 1024 * 1024  # 10 MiB


def _is_pure_wildcard_pattern(pattern: str) -> bool:
    stripped = pattern.strip()
    if not stripped:
        return False
    return all(ch in (WILDCARD_MATCH_TOKEN, "/") for ch in stripped) and WILDCARD_MATCH_TOKEN in stripped


def _has_glob_meta(pattern: str) -> bool:
    return any(ch in pattern for ch in (WILDCARD_MATCH_TOKEN, "?", "["))


def classify_owner_target(target: str) -> Tuple[str, str, int]:
    """
    Deterministically auto-classify an owners.csv ``target`` string.

    Rules:
      - 'tag:<value>'                           -> ('tag', '<value>', 200)
      - Pure wildcard (asterisks/slashes only)  -> ('wildcard', WILDCARD_MATCH_TOKEN, 100)
      - Valid IPv4/IPv6 CIDR (contains '/')     -> ('cidr', canonical_cidr, 200)
      - Contains '/' without valid CIDR     -> ('repo', pattern, 250 if glob else 300)
      - Otherwise                           -> ('host', lowercased_host, 250 if glob else 300)
    """
    raw = str(target or "")
    cleaned = sanitize_terminal_text(raw, max_chars=256, multiline=False).strip()
    if not cleaned:
        raise ValueError("Target pattern must be non-empty.")
    if cleaned != raw.strip():
        raise ValueError(f"Target pattern {raw!r} contains forbidden control or BiDi characters.")

    if cleaned.lower().startswith("tag:"):
        tag_val = cleaned[4:].strip()
        if not tag_val:
            raise ValueError("Tag target 'tag:' must specify a non-empty tag value.")
        return "tag", tag_val, MATCH_TYPE_SPECIFICITY["tag"]

    if _is_pure_wildcard_pattern(cleaned):
        return "wildcard", WILDCARD_MATCH_TOKEN, MATCH_TYPE_SPECIFICITY["wildcard"]

    if "/" in cleaned:
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError:
            spec = 250 if _has_glob_meta(cleaned) else MATCH_TYPE_SPECIFICITY["repo"]
            return "repo", cleaned, spec
        return "cidr", str(net), MATCH_TYPE_SPECIFICITY["cidr"]

    spec = 250 if _has_glob_meta(cleaned) else MATCH_TYPE_SPECIFICITY["host"]
    return "host", cleaned.lower(), spec


def make_owner_rule_id(source: str, match_type: str, match_pattern: str) -> str:
    """Return a deterministic collision-free rule_id for ``owner_routing``."""
    digest = hashlib.sha256(f"{source}|{match_type}|{match_pattern}".encode("utf-8")).hexdigest()[:16]
    return f"{source}:{match_type}:{digest}"


def parse_owners_csv_text(
    csv_text: str,
    *,
    source: str = "owners_csv",
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse 3-column (or 5/6-column) owners CSV into validated routing rows + errors."""
    if not isinstance(csv_text, str):
        raise ValueError("owners CSV input must be text.")
    raw_bytes = csv_text.encode("utf-8")
    if len(raw_bytes) > MAX_OWNERS_CSV_BYTES:
        raise ValueError(f"owners CSV exceeds maximum allowed size ({MAX_OWNERS_CSV_BYTES} bytes).")

    cleaned_text = csv_text.lstrip("\ufeff")
    lines = [
        line
        for line in cleaned_text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not lines:
        raise ValueError("owners CSV is empty.")

    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if not reader.fieldnames:
        raise ValueError("owners CSV is missing a header row.")

    norm_headers = {str(h or "").strip().lower() for h in reader.fieldnames}
    required_headers = {"target", "jira_project", "owner_email"}
    missing = sorted(required_headers - norm_headers)
    if missing:
        raise ValueError(
            f"owners CSV missing required column(s): {', '.join(missing)}. "
            "Required headers: target,jira_project,owner_email (optional: components,labels,issue_type)."
        )

    rules: List[Dict[str, Any]] = []
    errors: List[str] = []
    for row_num, raw_row in enumerate(reader, start=2):
        extra_cols = raw_row.get(None)
        if extra_cols and any(str(x or "").strip() for x in extra_cols):
            errors.append(
                f"Row {row_num}: unexpected extra column(s); quote fields containing commas."
            )
            continue
        row = {
            str(k).strip().lower(): ("" if v is None else str(v).strip())
            for k, v in raw_row.items()
            if k is not None
        }
        if not any(row.values()):
            continue
        try:
            target = row.get("target", "")
            jira_project = validate_project_key(row.get("jira_project", ""))
            owner_email = validate_owner_email(row.get("owner_email", ""), required=True)
            match_type, match_pattern, specificity = classify_owner_target(target)

            components_raw = row.get("components", "")
            components = [
                validate_short_text_field(c, field_name="component", max_chars=128)
                for c in components_raw.split(";")
                if c.strip()
            ]
            labels_raw = row.get("labels", "")
            labels = [
                validate_jira_label(lbl)
                for lbl in labels_raw.split(";")
                if lbl.strip()
            ]
            issue_type_raw = row.get("issue_type", "")
            issue_type = (
                validate_short_text_field(issue_type_raw, field_name="issue_type", max_chars=64)
                if issue_type_raw
                else None
            )

            rules.append(
                {
                    "rule_id": make_owner_rule_id(source, match_type, match_pattern),
                    "source": source,
                    "match_type": match_type,
                    "match_pattern": match_pattern,
                    "jira_project": jira_project,
                    "owner_email": owner_email,
                    "owner_account_id": None,
                    "issue_type": issue_type,
                    "components": components,
                    "labels": labels,
                    "specificity": specificity,
                }
            )
        except ValueError as exc:
            errors.append(f"Row {row_num}: {exc}")

    return rules, errors


def read_owners_csv_file(path: Union[str, Path]) -> str:
    """Safely read an owners.csv file via pinned dir_fd + O_NOFOLLOW + fstat + bounded read."""
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = Path(os.getcwd()) / p
    _check_no_symlinks_or_loops(p, label="owners.csv")

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    dir_fd: Optional[int] = None
    fd: Optional[int] = None
    try:
        if os.name == "posix" and _dir_fd_supported(os.open):
            dir_fd = open_dir_pinned_nofollow(p.parent, label="owners.csv parent")
            fd = os.open(p.name, open_flags, dir_fd=dir_fd)
        else:
            fd = os.open(str(p), open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"owners.csv must be a regular non-symlink file: {p.name}")
        if st.st_size > MAX_OWNERS_CSV_BYTES:
            raise ValueError(
                f"owners.csv exceeds maximum allowed size ({MAX_OWNERS_CSV_BYTES} bytes): {p.name}"
            )
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = None
            raw = fh.read(MAX_OWNERS_CSV_BYTES + 1)
        if len(raw) > MAX_OWNERS_CSV_BYTES:
            raise ValueError(
                f"owners.csv exceeds maximum allowed size ({MAX_OWNERS_CSV_BYTES} bytes): {p.name}"
            )
        return raw.decode("utf-8-sig")
    except ValueError:
        raise
    except OSError as exc:
        raise ValueError(f"Failed to read owners.csv '{p.name}': {exc.strerror or exc}") from exc
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def import_owners_csv_text(
    db: Any,
    csv_text: str,
    *,
    strict: bool = True,
) -> Dict[str, Any]:
    """
    Validate and non-destructively upsert ``owners.csv`` rows into ``owner_routing``.

    Never clobbers ``gui_memory`` or ``assets_d`` routing rules.
    """
    rules, errors = parse_owners_csv_text(csv_text, source="owners_csv")
    if strict and errors:
        raise ValueError("owners.csv validation failed: " + "; ".join(errors[:10]))
    if not rules:
        raise ValueError("owners.csv contained zero valid owner routing rows.")

    imported = upsert_owner_routing_rules(db, rules, replace_source=None)
    by_match_type: Dict[str, int] = {}
    for rule in rules:
        mt = str(rule["match_type"])
        by_match_type[mt] = by_match_type.get(mt, 0) + 1

    return {
        "imported": imported,
        "by_match_type": by_match_type,
        "errors": errors,
    }


def import_owners_csv_file(
    db: Any,
    path: Union[str, Path],
    *,
    strict: bool = True,
) -> Dict[str, Any]:
    """Read, validate, and upsert an ``owners.csv`` file into DuckDB."""
    return import_owners_csv_text(db, read_owners_csv_file(path), strict=strict)


def _export_safe_csv_cell(raw: Any) -> str:
    """Strip invisible/control/BiDi/BOM prefixes before applying canonical CSV formula sanitization."""
    cleaned = sanitize_terminal_text(str(raw or ""), multiline=False).strip()
    return _sanitize_csv_cell(cleaned)


def export_owners_csv_text(rules: Sequence[Mapping[str, Any]]) -> str:
    """Export unified ``owner_routing`` rules to CSV with formula-injection neutralization."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["target", "jira_project", "owner_email", "components", "labels"])
    for rule in rules:
        mtype = str(rule.get("match_type") or "host")
        pattern = str(rule.get("match_pattern") or "")
        target = f"tag:{pattern}" if mtype == "tag" and not pattern.startswith("tag:") else pattern
        comps = ";".join(str(c) for c in (rule.get("components") or []))
        labels = ";".join(str(lbl) for lbl in (rule.get("labels") or []))
        writer.writerow(
            [
                _export_safe_csv_cell(target),
                _export_safe_csv_cell(rule.get("jira_project") or ""),
                _export_safe_csv_cell(rule.get("owner_email") or ""),
                _export_safe_csv_cell(comps),
                _export_safe_csv_cell(labels),
            ]
        )
    return out.getvalue()


def export_owners_yaml_text(rules: Sequence[Mapping[str, Any]]) -> str:
    """Export unified ``owner_routing`` rules as ``assets.d/``-compatible YAML."""
    yaml_rules: List[Dict[str, Any]] = []
    for idx, rule in enumerate(rules, start=1):
        mtype = str(rule.get("match_type") or "host")
        pattern = str(rule.get("match_pattern") or "")
        entry: Dict[str, Any] = {
            "id": str(rule.get("rule_id") or f"jira-owner-{idx}"),
        }
        if mtype == "cidr":
            entry["cidrs"] = [pattern]
        elif mtype == "repo":
            entry["repos"] = [pattern]
        elif mtype == "tag":
            entry["env"] = [pattern]
        elif mtype == "wildcard":
            entry["hostnames"] = [WILDCARD_MATCH_TOKEN]
        else:
            entry["hostnames"] = [pattern]

        if rule.get("owner_email"):
            entry["owner"] = str(rule["owner_email"])

        tags: Dict[str, str] = {
            "jira_project": str(rule.get("jira_project") or ""),
            "jira_source": str(rule.get("source") or "owners_csv"),
        }
        if rule.get("components"):
            tags["jira_components"] = ";".join(str(c) for c in rule["components"])
        if rule.get("labels"):
            tags["jira_labels"] = ";".join(str(lbl) for lbl in rule["labels"])
        if rule.get("issue_type"):
            tags["jira_issue_type"] = str(rule["issue_type"])
        entry["tags"] = tags
        yaml_rules.append(entry)

    payload = {
        "version": "v2",
        "rules": yaml_rules,
    }
    y = YAML(typ="safe", pure=True)
    y.default_flow_style = False
    y.sort_base_mapping_type_on_output = False
    y.allow_unicode = False
    buf = io.StringIO()
    y.dump(payload, buf)
    return buf.getvalue()


__all__ = [
    "MAX_OWNERS_CSV_BYTES",
    "classify_owner_target",
    "export_owners_csv_text",
    "export_owners_yaml_text",
    "import_owners_csv_file",
    "import_owners_csv_text",
    "make_owner_rule_id",
    "parse_owners_csv_text",
    "read_owners_csv_file",
]
