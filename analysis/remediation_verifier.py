"""Compare selected findings against a fresh, sufficiently covered assessment."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from typing import Any

from analysis.posture_evidence_analyzer import POLICY_FINDINGS, PostureEvidenceAnalyzer
from analysis.registry import get_analysis_step_keys
from core.control_evidence import evidence_time
from core.exceptions import ValidationError
from core.finding_evidence import is_disproved, requires_validation
from core.finding_review import FindingReviewManager, RULE_VERSION


def _unobserved_attributes(health):
    """Include partially missing attributes as well as wholly unobserved ones."""
    missing = set()
    for query in health.get("queries", []):
        missing.update(str(name).casefold() for name in query.get("unobserved_attributes", []))
        missing.update(str(name).casefold() for name, count in query.get("unobserved_attribute_counts", {}).items()
                       if count > 0)
    return missing


def _control_index(coverage):
    index = {}
    for check in coverage.get("target_controls", []):
        key = (str(check.get("target") or "").casefold(), check.get("control"), check.get("policy"))
        # Ambiguous duplicates must never be resolved by list order.
        index[key] = None if key in index else check
    return index


def _controls_retested(old, controls, now):
    """Require a later secure observation for every previously affected target and policy."""
    evidence = old.get("evidence")
    if not isinstance(evidence, dict):
        return False
    kind = old["type"].casefold()
    posture = kind.startswith("posture_")
    if posture:
        spec = POLICY_FINDINGS.get(kind)
        if not spec:
            return False
        control = spec.control
        rows = evidence.get("posture_values")
        pending = evidence.get("unverified_previous_observations", [])
        if not isinstance(rows, list) or not isinstance(pending, list):
            return False
        rows = rows + pending
    else:
        control = kind.removeprefix("security_control_")
        rows = evidence.get("observations")
    if not isinstance(rows, list) or not rows:
        return False
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("target"), str):
            return False
        target = row["target"].casefold()
        if posture:
            policy = row.get("policy")
            if policy not in PostureEvidenceAnalyzer.CONTROL_ALIASES[control]:
                return False
        else:
            policy = None
            if target != str(old.get("affected_object")).casefold() or row.get("name") != control:
                return False
        if not target or not control:
            return False
        check = controls.get((target, control, policy))
        if not check or check.get("status") != "secure":
            return False
        if type(check.get("source_count")) is not int or check["source_count"] < 1:
            return False
        before = evidence_time(row.get("collected_at"))
        after = evidence_time(check.get("collected_at"))
        if before is None or after is None or not before < after <= now + timedelta(minutes=5):
            return False
    return True


def verify_remediation(
    previous: dict[str, Any],
    risks: list[dict[str, Any]],
    data: dict[str, Any],
    coverage: dict[str, Any],
    domain: str,
    selected_ids: list[str] | None = None,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    if str(previous.get("domain") or "").casefold().strip(".") != domain.casefold().strip("."):
        raise ValidationError("Retest snapshot belongs to a different domain")
    older = deepcopy(previous.get("risks") or [])
    if not isinstance(older, list) or any(not isinstance(risk, dict) for risk in older):
        raise ValidationError("Retest snapshot has invalid findings")
    for old in older:
        if old.get('review_basis') is not None and not isinstance(old['review_basis'], dict):
            raise ValidationError('Retest finding review_basis must be an object')
        old["_saved_rule_version"] = old.get("rule_version")
        old["_saved_disproved"] = is_disproved(old)
        old["_saved_pending"] = requires_validation(old)
        old["_requires_independent_retest"] = bool((old.get("review_basis") or {}).get("requires_validation"))
    old_data = {key: previous.get(key) or [] for key in ("users", "groups", "computers", "gpos")}
    FindingReviewManager().apply(older, old_data, domain)
    requested = set(selected_ids or [risk["finding_id"] for risk in older])
    known = {risk["finding_id"] for risk in older}
    if requested - known:
        raise ValidationError("Retest selection contains an unknown finding ID")
    current = {risk["finding_id"]: risk for risk in risks}
    context = data.get("scan_context") or {}
    health = data.get("collection_health") or {}
    now = now or datetime.now(timezone.utc)
    collected = evidence_time(context.get("collected_at"))
    fresh = collected is not None and now - timedelta(hours=24) <= collected <= now + timedelta(minutes=5)
    steps = coverage.get("analysis_steps") or []
    full = {step.get("key") for step in steps} == set(get_analysis_step_keys()) and all(
        step.get("status") == "completed" for step in steps
    )
    sufficient = (context.get("fresh_ldap") is True and fresh and health.get("status") == "completed" and full
                  and (data.get('engagement_scope') or {}).get('coverage', 'domain') == 'domain')
    missing = _unobserved_attributes(health)
    controls = _control_index(coverage)
    policy_attributes = {"minpwdlength", "maxpwdage", "minpwdage", "pwdhistorylength", "pwdproperties",
                         "lockoutthreshold", "lockoutduration", "lockoutobservationwindow"}
    results = []
    for old in older:
        identifier = old["finding_id"]
        if identifier not in requested:
            continue
        present = current.get(identifier)
        old_rule = old.get("_saved_rule_version")
        # Binding restores current IDs; the saved rule version is checked below
        # using the original snapshot metadata rather than overwritten values.
        saved_version = (previous.get("review_center") or {}).get("rule_version")
        status, reason = "insufficient_evidence", "Fresh full collection and analysis are required"
        expected_version = (present or old).get("rule_version", RULE_VERSION)
        if (saved_version and saved_version != RULE_VERSION) or old_rule != expected_version:
            reason = "Rule version changed; an absence cannot prove remediation"
        elif old["_saved_disproved"]:
            reason = "A disproved finding is not a remediation baseline"
        elif present and not requires_validation(present) and not is_disproved(present):
            status, reason = "still_present", "The current assessment contains this finding"
        elif sufficient and present is None:
            kind = str(old.get("type") or "").casefold()
            if (old["_saved_pending"] or old["_requires_independent_retest"]
                    or kind.startswith(("protocol_", "sysvol_", "event_", "snapshot_", "org_rule_"))
                    or old.get('source') in {'protocol_verification', 'sysvol_read_only'}):
                reason = "This condition needs independent validation; LDAP absence cannot prove remediation"
            elif kind.startswith(("security_control_", "posture_")):
                if _controls_retested(old, controls, now):
                    status, reason = "resolved", "Newer evidence confirms every affected control is secure"
                else:
                    reason = "Newer secure evidence is required for every affected target and policy"
            elif "ntsecuritydescriptor" in missing and any(word in kind for word in ("acl", "dcsync", "replication", "path", "gpo")):
                reason = "Security descriptor visibility is incomplete; absence cannot prove remediation"
            elif "password_policy" in kind and missing & policy_attributes:
                reason = "Password policy visibility is incomplete; absence cannot prove remediation"
            else:
                status, reason = "resolved", "The finding is absent after fresh collection and full analysis"
        elif present:
            reason = "Current finding requires validation or has a review decision"
        results.append(
            {
                "finding_id": identifier,
                "title": old.get("title"),
                "affected_object": old.get("affected_object"),
                "status": status,
                "reason": reason,
                "current_fingerprint": present.get("evidence_fingerprint") if present else None,
            }
        )
    return {
        "schema_version": 1,
        "findings": results,
        "summary": {
            status: sum(row["status"] == status for row in results)
            for status in ("resolved", "still_present", "insufficient_evidence")
        },
        "limitation": "LDAP-backed absence is accepted only with fresh full collection and complete analysis. Runtime or ownership conditions need independent retesting. Offline rebuilding, skipped checks and read failures cannot close a finding.",
    }
