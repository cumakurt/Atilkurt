"""Bounded declarative organization checks. No expressions or code in rule files."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from copy import deepcopy
from importlib import metadata

from analysis.directory_governance import COLLECTIONS, enabled, identity
from core.ad_security import as_text
from core.evidence_signing import canonical_json
from core.exceptions import ValidationError

COMMON = {"distinguishedName", "whenCreated", "whenChanged"}
FIELDS = {
    "users": COMMON | {"sAMAccountName", "mail", "department", "title", "displayName", "isDisabled", "accountExpires"},
    "computers": COMMON | {"name", "dNSHostName", "operatingSystem", "operatingSystemVersion", "managedBy"},
    "groups": COMMON | {"name", "sAMAccountName", "groupType"},
    "gpos": COMMON | {"name", "displayName", "flags", "versionNumber", "linkedOUsAssessed"},
}
MAX_RULES = 200
MAX_MATCHES = 10000


def validate_rules(rules):
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise ValidationError("Expected up to 200 organization rules")
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {"id", "version", "title", "severity", "collection", "all"}:
            raise ValidationError("Rule requires id, version, title, severity, collection and all")
        for field in ("id", "version", "title", "severity", "collection"):
            if not isinstance(rule[field], str) or not rule[field].strip() or len(rule[field]) > 160:
                raise ValidationError(f"Invalid rule {field}")
        key = rule["id"].casefold()
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", key) or key in seen:
            raise ValidationError("Invalid or duplicate rule ID")
        seen.add(key)
        if rule["collection"] not in FIELDS or rule["severity"] not in ("low", "medium", "high", "critical"):
            raise ValidationError("Unsupported collection or severity")
        if not isinstance(rule["all"], list) or not 1 <= len(rule["all"]) <= 10:
            raise ValidationError("Each rule requires 1 to 10 conditions")
        for condition in rule["all"]:
            if (
                not isinstance(condition, dict)
                or not isinstance(condition.get("field"), str)
                or condition["field"] not in FIELDS[rule["collection"]]
            ):
                raise ValidationError("Unsupported rule field")
            op = condition.get("op")
            if op in ("missing", "present") and set(condition) == {"field", "op"}:
                continue
            value = condition.get("value")
            if (
                op not in ("eq", "ne", "contains", "starts_with", "ends_with")
                or set(condition) != {"field", "op", "value"}
                or not isinstance(value, (str, int, bool))
                or not str(value).strip()
                or len(str(value)) > 256
            ):
                raise ValidationError("Invalid rule operation or value")
    return rules


def _test(row, condition):
    field, op = condition["field"], condition["op"]
    if field == "isDisabled":
        state = enabled(row)
        if state is None or type(row.get(field)) is not bool or row[field] == state:
            return None
    if field not in row:
        return None  # Attribute absent from this snapshot's schema.
    text = as_text(row[field]).casefold()
    if op == "missing":
        return not text
    if op == "present":
        return bool(text)
    if not text:
        return None
    value = str(condition["value"]).strip().casefold()
    return {
        "eq": text == value,
        "ne": text != value,
        "contains": value in text,
        "starts_with": text.startswith(value),
        "ends_with": text.endswith(value),
    }[op]


def evaluate_rules(data, rules):
    findings, results = [], []
    for rule in validate_rules(rules):
        collection = rule["collection"]
        digest = hashlib.sha256(canonical_json(rule)).hexdigest()
        counts = Counter()
        for row in data.get(collection, []):
            tests = [_test(row, condition) for condition in rule["all"]]
            if False in tests:
                counts["unmatched"] += 1
                continue
            target = identity(row, collection)
            if None in tests or not target:
                counts["unknown"] += 1
                continue
            if len(findings) >= MAX_MATCHES:
                raise ValidationError("More than 10000 rule matches. Narrow the rules or inventory.")
            counts["matched"] += 1
            fields = {item["field"]: as_text(row.get(item["field"])) for item in rule["all"]}
            findings.append(
                {
                    "type": "org_rule_" + rule["id"].lower(),
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "affected_object": target,
                    "object_type": COLLECTIONS[collection],
                    "target_object": as_text(row.get("distinguishedName")) or target,
                    "object_dn": as_text(row.get("distinguishedName")),
                    "description": "The recorded attributes match an organization rule. Verify the source before scoring.",
                    "mitigation": "Review the matching record with the directory owner.",
                    "evidence": {
                        "source": "organization_rules",
                        "rule_id": rule["id"],
                        "version": rule["version"],
                        "rule_digest": digest,
                        "collection": collection,
                        "fields": fields,
                        "conditions": rule["all"],
                        "requires_runtime_validation": True,
                    },
                }
            )
        results.append(
            {
                "id": rule["id"],
                "version": rule["version"],
                "title": rule["title"],
                **{name: counts[name] for name in ("matched", "unmatched", "unknown")},
            }
        )
    return findings, results


def load_plugins(names):
    """Only explicitly selected, locally installed entry points may execute."""
    if not names:
        return {}
    if len(names) > 20 or len(set(names)) != len(names):
        raise ValidationError("Select up to 20 distinct audit plugins")
    entries = metadata.entry_points()
    group = "atilkurt.audit"
    available = list(entries.select(group=group) if hasattr(entries, "select") else entries.get(group, []))
    plugins = {}
    for name in names:
        selected = [entry for entry in available if entry.name == name]
        if len(selected) != 1:
            raise ValidationError(f"Unknown or ambiguous audit plugin: {name}")
        try:
            plugins[name] = selected[0].load()
        except Exception as exc:
            raise ValidationError(f"Cannot load audit plugin: {name}") from exc
    return plugins


def run_plugins(plugins, data):
    if not plugins:
        return [], []
    inventory = {
        key: [{field: row[field] for field in fields if field in row} for row in data.get(key, [])]
        for key, fields in FIELDS.items()
    }
    rules, reports = [], []
    for name, callback in plugins.items():
        try:
            result = callback(deepcopy(inventory))
        except Exception as exc:
            raise ValidationError(f"Audit plugin failed: {name}") from exc
        if not isinstance(result, dict) or set(result) - {"rules", "reports"}:
            raise ValidationError("Plugin must return rules or reports")
        rules.extend(validate_rules(result.get("rules", [])))
        tables = result.get("reports", [])
        try:
            size = len(canonical_json(tables))
        except (ValueError, TypeError, RecursionError) as exc:
            raise ValidationError("Plugin tables require JSON-compatible values") from exc
        if not isinstance(tables, list) or len(tables) > 10 or size > 1024 * 1024:
            raise ValidationError("Plugin reports exceed limits")
        for table in tables:
            if not isinstance(table, dict) or set(table) != {"title", "columns", "rows"}:
                raise ValidationError("Plugin report requires title, columns and rows")
            columns, rows = table["columns"], table["rows"]
            if (
                not isinstance(columns, list)
                or not 1 <= len(columns) <= 12
                or not isinstance(rows, list)
                or len(rows) > 10000
                or any(not isinstance(v, str) or not v.strip() for v in [table["title"], *columns])
                or any(
                    not isinstance(row, list)
                    or len(row) != len(columns)
                    or any(not isinstance(cell, (int, str, float, bool, type(None))) for cell in row)
                    for row in rows
                )
            ):
                raise ValidationError("Invalid plugin table")
            reports.append({"plugin": name, **table})
    return rules, reports
