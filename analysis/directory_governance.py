"""Offline checks on inventory records, organizational structure and ownership."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone

from ldap3.utils.dn import parse_dn
from ldap3.core.exceptions import LDAPInvalidDnError

from core.ad_security import as_int, as_text, directory_time_utc
from core.control_evidence import evidence_time
from core.exceptions import ValidationError
from core.finding_evidence import is_score_excluded

COLLECTIONS = {"users": "user", "computers": "computer", "groups": "group", "gpos": "gpo"}


def identity(row, collection):
    field = "sAMAccountName" if collection == "users" else "name"
    return as_text(row.get(field)) or as_text(row.get("distinguishedName"))


def _dn_parts(value):
    try:
        return parse_dn(value) if value else []
    except (LDAPInvalidDnError, ValueError, IndexError):
        return []


def inventory_quality(data):
    """Count affected records once, even when a record fails multiple checks."""
    issues = []
    affected = set()
    seen = {}
    total = 0
    for collection in COLLECTIONS:
        for index, row in enumerate(data.get(collection) or [], 1):
            total += 1
            target = identity(row, collection) or f"#{index}"
            key = (collection, index, target)
            name = "sAMAccountName" if collection == "users" else "name"
            fields = [name, "distinguishedName"]
            if collection in ("users", "computers"):
                fields.append("mail" if collection == "users" else "dNSHostName")
            if collection in ("users", "groups", "computers"):
                fields.append("objectSid")
                if name != "sAMAccountName":
                    fields.append("sAMAccountName")
            for field in fields:
                value = as_text(row.get(field))
                if not value:
                    if field in (name, "distinguishedName"):
                        issues.append((*key, "missing", field))
                    continue
                if field == "distinguishedName" and not _dn_parts(value):
                    issues.append((*key, "invalid", field))
                    continue
                if field == "mail" and not re.fullmatch(r"[^\s@]+@[^\s@]+", value):
                    issues.append((*key, "invalid", field))
                    continue
                # Common names can legitimately recur under different parents.
                if field == "name" and collection != "gpos":
                    continue
                unique = (field, value.casefold())
                if unique in seen:
                    first = seen[unique]
                    if first:
                        issues.append((*first, "duplicate", field))
                        seen[unique] = None
                    issues.append((*key, "duplicate", field))
                else:
                    seen[unique] = key
            created = directory_time_utc(row.get("whenCreated"))
            changed = directory_time_utc(row.get("whenChanged"))
            if created and changed and changed < created:
                issues.append((*key, "inconsistent", "whenChanged"))
            uac = as_int(row.get("userAccountControl"))
            if "userAccountControl" in row and (uac is None or uac <= 0):
                issues.append((*key, "invalid", "userAccountControl"))
            elif uac is not None and type(row.get("isDisabled")) is bool and bool(uac & 2) != row["isDisabled"]:
                issues.append((*key, "inconsistent", "isDisabled"))
    affected.update((row[0], row[1]) for row in issues)
    return {
        "records": total,
        "affected": len(affected),
        "counts": dict(Counter(row[3] for row in issues)),
        "issues": [dict(zip(("collection", "index", "target", "issue", "field"), row)) for row in issues],
    }


def validate_hr(document, domain):
    if (
        document.get("schema_version") != 1
        or str(document.get("domain")).casefold().strip(".") != domain.casefold().strip(".")
        or not evidence_time(document.get("collected_at"))
    ):
        raise ValidationError("HR input requires schema_version 1, matching domain and timezone-aware collected_at")
    rows = document.get("employees")
    if not isinstance(rows, list) or len(rows) > 100000:
        raise ValidationError("HR input requires at most 100000 employees")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) - {"account", "start", "end", "department", "title"}:
            raise ValidationError("Unsupported HR record fields")
        for value in row.values():
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise ValidationError("HR record values must be nonempty strings")
        account = row.get("account", "").strip().casefold()
        if not account or account in seen:
            raise ValidationError("HR accounts must be present and unique")
        seen.add(account)
        try:
            start = date.fromisoformat(row["start"])
            end = date.fromisoformat(row["end"]) if "end" in row else None
            if end and end < start:
                raise ValueError()
        except (ValueError, KeyError) as exc:
            raise ValidationError("HR start and optional end require ordered ISO dates") from exc
    return document


def account_lifecycle(data, hr, max_age_days):
    collected = evidence_time((data.get("scan_context") or {}).get("collected_at"))
    users = defaultdict(list)
    issues = []
    for user in data.get("users", []):
        account = as_text(user.get("sAMAccountName"))
        if account:
            users[account.casefold()].append(user)
        expires = directory_time_utc(user.get("accountExpires"))
        if expires and collected and expires <= collected and enabled(user) is True:
            issues.append({"account": account, "issue": "expired_enabled", "field": "accountExpires"})
    result = {"issues": issues, "hr_status": "not_supplied", "matched": 0}
    if not hr:
        return result
    stamp = evidence_time(hr["collected_at"])
    result["hr_collected_at"] = stamp.isoformat()
    if not collected or abs((collected - stamp).total_seconds()) > max_age_days * 86400:
        result["hr_status"] = "time_gap"
        return result
    result["hr_status"] = "compared"
    today = collected.date()
    for employee in hr["employees"]:
        account = employee["account"].strip()
        matches = users.get(account.casefold(), [])
        start = date.fromisoformat(employee["start"])
        ended = "end" in employee and date.fromisoformat(employee["end"]) <= today
        active = start <= today and not ended
        if len(matches) != 1:
            if active or matches:
                issues.append(
                    {"account": account, "issue": "ambiguous" if matches else "not_observed", "field": "account"}
                )
            continue
        result["matched"] += 1
        row = matches[0]
        state = enabled(row)
        if state is None:
            issues.append({"account": account, "issue": "unknown", "field": "userAccountControl"})
        elif state != active:
            issue = "departed_enabled" if ended else "active_disabled" if active else "early_enabled"
            issues.append({"account": account, "issue": issue, "field": "userAccountControl"})
        if active:
            for field in ("department", "title"):
                if field in employee:
                    actual = as_text(row.get(field))
                    if actual.casefold() != employee[field].strip().casefold():
                        issues.append(
                            {"account": account, "issue": "role_mismatch" if actual else "unknown", "field": field}
                        )
    return result


def enabled(user):
    uac = as_int(user.get("userAccountControl"))
    if uac is not None and uac > 0:
        return not bool(uac & 2)
    if "userAccountControl" not in user and type(user.get("isDisabled")) is bool:
        return not user["isDisabled"]
    return None


def gpo_consistency(gpos, effective, *, now=None):
    now = now or datetime.now(timezone.utc)
    issues = []
    for gpo in gpos:
        name = as_text(gpo.get("displayName") or gpo.get("name"))
        if gpo.get("linkedOUsAssessed") is True and gpo.get("linkedOUs") == []:
            issues.append({"target": name, "issue": "no_ou_link"})
        if as_int(gpo.get("flags")) == 3:
            issues.append({"target": name, "issue": "disabled_gpo"})
    for target in effective.get("targets", []):
        for overlap in target.get("overlaps", []):
            issues.append({"target": target["target"], **overlap})
        comparison = target.get("comparison") or {}
        stamp = evidence_time(comparison.get("collected_at"))
        if (
            comparison.get("status") == "observed"
            and target.get("metadata_complete")
            and stamp
            and now - timedelta(days=30) <= stamp <= now + timedelta(minutes=5)
        ):
            predicted = {
                p["gpo_id"]
                for p in target["policies"]
                if p["status"] == "predicted" and comparison.get("inventory_observed")
            }
            for policy in sorted(predicted.intersection(comparison.get("only_predicted", []))):
                issues.append({"target": target["target"], "issue": "not_applied", "gpo": policy})
            for key, item in target.get("setting_comparison", {}).items():
                if item.get("matches") is False and target["settings"][key]["status"] == "predicted":
                    issues.append({"target": target["target"], "issue": "rsop_mismatch", "field": key})
    return {"issues": issues, "targets": len(effective.get("targets", []))}


def organization(data, risks):
    """Assign supported findings only when the affected identity is unambiguous."""
    units, lookup = {}, {}
    for collection in ("users", "computers"):
        for row in data.get(collection, []):
            parts = _dn_parts(as_text(row.get("distinguishedName")))
            path = tuple(value for kind, value, _ in reversed(parts) if kind.lower() == "ou")
            department = as_text(row.get("department"))
            key = (path or (("[root]" if parts else "[unknown]"),), department)
            unit = units.setdefault(
                key,
                {
                    "ou": " / ".join(key[0]),
                    "path": list(key[0]),
                    "department": department,
                    "users": 0,
                    "computers": 0,
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "unknown": 0,
                },
            )
            unit[collection] += 1
            for alias in {
                as_text(row.get(field)).casefold()
                for field in ("sAMAccountName", "name", "distinguishedName", "dNSHostName", "objectSid")
            } - {""}:
                lookup[alias] = key if alias not in lookup else None
    flows = Counter()
    unmapped = 0
    for risk in risks:
        if is_score_excluded(risk):
            continue
        key = lookup.get(as_text(risk.get("affected_object")).casefold())
        if not key:
            unmapped += 1
        else:
            severity = str(risk.get("severity") or "").lower()
            units[key][severity if severity in ("critical", "high", "medium", "low") else "unknown"] += 1
        flows[
            (str(risk.get("category") or risk.get("type") or "unknown"), str(risk.get("affected_object") or "unknown"))
        ] += 1
    return {
        "units": sorted(units.values(), key=lambda row: (row["ou"], row["department"])),
        "unmapped": unmapped,
        "flows": [{"category": k[0], "target": k[1], "count": count} for k, count in flows.most_common()],
    }
