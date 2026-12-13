"""Explain each finding and aggregate adjudicated outcomes without changing scores."""

from __future__ import annotations

from collections import Counter, defaultdict

from analysis.directory_governance import account_lifecycle, gpo_consistency, inventory_quality, organization
from analysis.scan_coverage import evidence_by_control
from core.ad_security import as_text
from core.control_evidence import evidence_time
from core.directory_redaction import SECRET_KEYS, redact_credential_text
from core.finding_evidence import is_score_excluded
from core.finding_review import RULE_VERSION
from core.governance_workflow import domain_summary


# Attribute references for legacy rules that do not emit a structured evidence object.
DIRECTORY_FIELDS = {
    "user_password_never_expires": ("userAccountControl",),
    "password_not_required": ("userAccountControl",),
    "inactive_privileged_account": ("lastLogonTimestamp", "memberOf"),
    "locked_user_account": ("isLocked", "lockoutTime"),
    "recently_created_account": ("whenCreated",),
    "recently_modified_group_membership": ("whenChanged",),
    "eol_operating_system": ("operatingSystem", "operatingSystemVersion"),
    "inactive_computer": ("lastLogonTimestamp",),
    "never_used_computer": ("whenCreated", "lastLogonTimestamp"),
}


def _record_index(data):
    index = {}
    for collection, field in (("users", "sAMAccountName"), ("computers", "name")):
        for row in data.get(collection, []):
            key = (collection[:-1], as_text(row.get(field)).casefold())
            if key[1]:
                index[key] = row if key not in index else None
    return index


def rule_identity(risk):
    kind = str(risk.get("type") or "unknown")
    evidence = risk.get("evidence")
    if kind.startswith("org_rule_") and isinstance(evidence, dict):
        return str(evidence.get("rule_id") or kind), str(evidence.get("version") or RULE_VERSION)
    return kind, str(risk.get("rule_version") or RULE_VERSION)


def valid_decisions(risks):
    """Use only decisions accepted by FindingReviewManager after evidence validation."""
    return [
        {
            "id": risk["finding_id"],
            "rule": rule_identity(risk)[0],
            "version": rule_identity(risk)[1],
            "outcome": risk["review_status"],
        }
        for risk in risks
        if risk.get("finding_id")
        and risk.get("review_status") in ("confirmed", "false_positive")
        and risk.get("finding_status") == risk["review_status"]
    ]


def feedback(domain, risks, audit):
    latest, changes = {}, defaultdict(list)
    for entry in audit:
        body = entry["body"]
        if body["domain"] != domain.casefold().strip("."):
            continue
        details = body["details"]
        if body["action"].startswith("finding.") and details.get("finding_id"):
            changes[details["finding_id"]].append({"at": body["created_at"], "state": details["state"]})
        if body["action"] == "scan.recorded":
            for row in details.get("validated_reviews", []):
                latest[row["rule"], row["version"], row["id"]] = row["outcome"]
    for row in valid_decisions(risks):
        latest[row["rule"], row["version"], row["id"]] = row["outcome"]
    counts = defaultdict(Counter)
    for (rule, version, _), outcome in latest.items():
        counts[rule, version][outcome] += 1
    rows = []
    for (rule, version), outcomes in counts.items():
        fp = outcomes["false_positive"]
        total = fp + outcomes["confirmed"]
        rows.append(
            {
                "rule": rule,
                "version": version,
                "reviewed": total,
                "false_positive": fp,
                "share": round(100 * fp / total, 1),
                "flag": total >= 3 and fp * 2 >= total,
            }
        )
    return sorted(rows, key=lambda row: (not row["flag"], -row["share"], row["rule"])), changes


def _card(risk, review, context, history, source, record):
    evidence = risk.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    rule, version = rule_identity(risk)
    fields = sorted(
        str(k)
        for k in evidence
        if not SECRET_KEYS.search(str(k))
        and k not in {"validation_review", "vulnerability_confirmed", "requires_runtime_validation"}
    )
    facts = {key: value for key, value in evidence.items() if key in fields and type(value) in (int, float, bool)}
    for field in DIRECTORY_FIELDS.get(rule, ()):
        if field not in fields:
            fields.append(field)
        if record and field != "memberOf" and field in record and record[field] is not None:
            facts[field] = redact_credential_text(as_text(record[field]))[:256]
    if str(risk.get("type")).startswith("org_rule_") and isinstance(evidence.get("fields"), dict):
        facts = {
            key: redact_credential_text(str(value))[:256]
            for key, value in evidence["fields"].items()
            if not SECRET_KEYS.search(str(key))
        }
        fields = sorted(facts)
    accepted = risk.get("review_status") in ("confirmed", "false_positive")
    checks = (review.get("checks") or []) if accepted else []
    required = risk.get("required_checks") or []
    measured = {c["name"] for c in checks if c.get("result") in ("pass", "fail")}
    missing = [key for key in required if key not in measured]
    conflict = (
        risk.get("review_status") in ("conflicting_reviews", "conflicting_checks")
        or risk.get("exception_status") == "conflicting_exceptions"
        or evidence.get("control_state") == "conflicting"
    )
    observations = evidence.get("posture_values") or evidence.get("observations") or []
    times = [evidence_time(evidence.get("collected_at"))]
    if isinstance(observations, list):
        times.extend(evidence_time(row.get("collected_at")) for row in observations if isinstance(row, dict))
    # Use the oldest supporting observation and distinguish a scan timestamp from a measurement.
    stamp = min((stamp for stamp in times if stamp), default=None)
    quality = risk.get("confidence_level", "unknown")
    if conflict:
        quality = "low"
    return {
        "id": risk.get("finding_id"),
        "rule": rule,
        "version": version,
        "fingerprint": risk.get("evidence_fingerprint"),
        "quality": quality,
        "source": redact_credential_text(str(evidence.get("source") or risk.get("source") or source))[:200],
        "fields": fields,
        "facts": facts,
        "chain": [step.get("source") for step in risk.get("evidence_chain") or [] if isinstance(step, dict)],
        "collected_at": stamp.isoformat() if stamp else context.get("collected_at"),
        "time_basis": "observation" if stamp else "scan",
        "conflict": conflict,
        "verified": len(required) - len(missing),
        "required": len(required),
        "missing": missing,
        "history": history[-20:],
        "reviewed_at": review.get("reviewed_at") if accepted else None,
        "severity": str(
            (risk.get("potential_severity") if is_score_excluded(risk) else None) or risk.get("severity") or "unknown"
        ).lower(),
        "supported": not is_score_excluded(risk),
    }


def build_governance(domain, data, analysis, scoring, audit):
    from analysis.registry import CONSOLIDATION_RISK_KEYS

    risks = scoring["scored_risks"]
    center = scoring.get("review_center") or {}
    saved = analysis.get("governance") or {}
    quality = saved.get("quality") or inventory_quality(data)
    context = data.get("scan_context") or {}
    current = domain_summary(domain, data, risks, scoring.get("domain_score"), quality)
    outcomes, changes = feedback(domain, risks, audit)
    reviews = {row.get("finding_id"): row for row in (center.get("document") or {}).get("reviews", [])}
    sources = {
        r.get("type"): key for key in CONSOLIDATION_RISK_KEYS for r in analysis.get(key) or [] if isinstance(r, dict)
    }
    records = _record_index(data)
    cards = []
    for risk in risks:
        # Direct HTML generation can build the review center on a separate copy.
        if not risk.get("finding_id") and len(cards) < len(center.get("findings", [])):
            risk = {**risk, **center["findings"][len(cards)]}
        identifier = risk.get("finding_id")
        cards.append(
            _card(
                risk,
                reviews.get(identifier, {}),
                context,
                changes.get(identifier, []),
                sources.get(risk.get("type"), "snapshot"),
                records.get((risk.get("object_type"), as_text(risk.get("affected_object")).casefold())),
            )
        )
    return {
        "schema_version": 1,
        "quality": quality,
        "controls": evidence_by_control((scoring.get("scan_coverage") or {}).get("target_controls") or []),
        "lifecycle": saved.get("lifecycle") or account_lifecycle(data, None, 30),
        "gpo": saved.get("gpo") or gpo_consistency(data.get("gpos", []), {}),
        "organization": organization(data, risks),
        "feedback": outcomes,
        "rules": saved.get("rules", []),
        "reports": saved.get("reports", []),
        "saved_rules": saved.get("saved_rules", False),
        "domains": [current, *saved.get("comparisons", [])],
        "cards": cards,
    }
