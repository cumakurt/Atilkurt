"""Regression tests for offline control evidence, retest decisions and report metadata."""

import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from analysis.posture_evidence_analyzer import PostureEvidenceAnalyzer, refresh_posture_findings
from analysis.registry import get_analysis_step_keys
from analysis.remediation_verifier import verify_remediation
from analysis.scan_coverage import build_scan_coverage
from analysis.security_controls_analyzer import analyze_security_controls
from core.finding_evidence import requires_validation
from core.finding_review import FindingReviewManager
from reporting.html_report import HTMLReportGenerator

DOMAIN = "example.com"
HOST = "dc1.example.com"
SECOND = "dc2.example.com"
NOW = datetime(2026, 11, 1, 12, tzinfo=timezone.utc)
BEFORE = NOW - timedelta(days=2)


def observation(name, value, target=HOST, stamp=NOW):
    return {"name": name, "value": value, "target": target, "source": "inventory", "collected_at": stamp.isoformat()}


def security(*rows):
    document = {"schema_version": 1, "domain": DOMAIN, "observations": list(rows)}
    return analyze_security_controls([document], DOMAIN, now=NOW)


def posture(*rows, expected_targets=None):
    return PostureEvidenceAnalyzer().analyze([], list(rows), domain=DOMAIN, now=NOW, expected_targets=expected_targets)


def retest(old, checks, *, queries=None, fresh=True):
    FindingReviewManager().apply([old], {}, DOMAIN, now=NOW)
    data = {
        "scan_context": {"fresh_ldap": fresh, "collected_at": NOW.isoformat()},
        "collection_health": {"status": "completed", "queries": queries or []},
    }
    analysis = {"analysis_execution": {"completed_steps": get_analysis_step_keys()},
                "engagement": {"security_controls": {"checks": checks}}}
    coverage = build_scan_coverage(analysis, [], {}, data["collection_health"])
    previous = {"domain": DOMAIN, "risks": [old]}
    return verify_remediation(previous, [], data, coverage, DOMAIN, now=NOW)["findings"][0]


def test_retest_only_accepts_newer_secure_evidence_for_the_same_control_and_host():
    old = security(observation("wdigest", 1, stamp=BEFORE))["risks"][0]
    current = security(observation("wdigest", 0, HOST.upper()))["checks"]
    result = retest(old, current)
    assert result["status"] == "resolved"
    assert "Newer evidence" in result["reason"]
    assert retest(old, current, fresh=False)["status"] == "insufficient_evidence"
    for checks in (
        [],
        current * 2,
        security(observation("wdigest", 0, SECOND))["checks"],
        security(observation("credential_guard", {"running": True}))["checks"],
        security(observation("wdigest", 0, stamp=BEFORE))["checks"],
        security(observation("wdigest", 0, stamp=BEFORE - timedelta(hours=1)))["checks"],
        security(observation("wdigest", 0), observation("wdigest", 1))["checks"],
        security(observation("wdigest", 0, stamp=NOW + timedelta(hours=1)))["checks"],
        [{**current[0], "status": "not_applicable"}],
        [{**current[0], "collected_at": None}],
    ):
        assert retest(old, checks)["status"] == "insufficient_evidence"


def test_retest_requires_the_same_policy_on_every_previously_affected_target():
    old = posture(observation("RestrictSendingNTLMTraffic", 1, stamp=BEFORE),
                  observation("RestrictSendingNTLMTraffic", 1, SECOND, BEFORE))["risks"][0]
    partial = posture(observation("RestrictSendingNTLMTraffic", 2), observation("RestrictReceivingNTLMTraffic", 2, SECOND))
    assert retest(old, partial["checks"])["status"] == "insufficient_evidence"
    full = posture(observation("RestrictSendingNTLMTraffic", 2), observation("RestrictSendingNTLMTraffic", 2, SECOND))
    assert retest(old, full["checks"])["status"] == "resolved"


def test_unverified_targets_survive_successive_partial_rebuilds():
    old = posture(observation("LDAPServerIntegrity", 1, stamp=BEFORE),
                  observation("LDAPServerIntegrity", 1, SECOND, BEFORE))
    partial = refresh_posture_findings(old["risks"], posture(observation("LDAPServerIntegrity", 1)))
    latest = refresh_posture_findings(partial, posture(observation("LDAPServerIntegrity", 2)))
    retained = next(r for r in latest if r["type"] == "posture_ldap_signing_weak")
    assert requires_validation(retained)
    assert [row["target"] for row in retained["evidence"]["posture_values"]] == [SECOND]


def test_one_fully_measured_host_cannot_mask_an_unobserved_host():
    settings = {"LDAPServerIntegrity": 2, "LdapEnforceChannelBinding": 2, "RestrictNTLMInDomain": 7,
                "RequireSecuritySignature": 1, "DefaultDomainSupportedEncTypes": 24, "CertificateMappingMethods": 24}
    rows = [observation(key, value) for key, value in settings.items()]
    result = posture(*rows, expected_targets=[HOST, HOST.upper(), SECOND, SECOND.upper()])
    assert len(result["checks"]) == 12
    assert result["summary"]["missing_controls"] == []
    assert len(result["summary"]["incomplete_controls"]) == 6
    assert result["risks"][0]["type"] == "posture_evidence_incomplete"
    assert requires_validation(result["risks"][0])
    summary = build_scan_coverage({"posture_evidence": result}, [], {})["summary"]
    assert summary["target_count"] == 2
    assert summary["targets_with_gaps"] == 1
    assert summary["target_control_states"]["unknown"] == 6
    assert summary["assurance_status"] == "incomplete"


def test_expired_observations_are_gaps_not_fresh_conflicts():
    recent = observation("RequireSecuritySignature", 1)
    expired = observation("RequireSecuritySignature", 0, stamp=NOW - timedelta(days=35))
    check = posture(recent, expired)["checks"][0]
    assert check["status"] == "unknown"
    assert check["collected_at"] == NOW.isoformat()
    assert check["source_count"] == 2


@pytest.mark.parametrize("kind", ["event_sensitive_directory_change", "snapshot_privilege_change"])
def test_missing_offline_inputs_are_not_evidence_of_remediation(kind):
    assert retest({"type": kind, "affected_object": HOST}, [])["status"] == "insufficient_evidence"


def test_partial_policy_visibility_blocks_closure_with_count_only_diagnostics():
    old = {"type": "password_policy_weak", "affected_object": DOMAIN}
    queries = [{"unobserved_attribute_counts": {"lockoutDuration": 1}}]
    assert retest(old, [], queries=queries)["status"] == "insufficient_evidence"
    queries[0]["unobserved_attribute_counts"]["lockoutDuration"] = 0
    assert retest(old, [], queries=queries)["status"] == "resolved"


@pytest.mark.parametrize("control,fields,time_key", [
    ("recovery_backup", {"system_state": True, "max_age_days": 7}, "last_success"),
    ("recovery_restore_test", {"successful": True, "isolated": True}, "tested_at"),
    ("recovery_plan", {"owner": "Team", "domain": DOMAIN, "procedures_verified": True}, "reviewed_at"),
])
def test_recovery_event_must_be_dated_and_cannot_postdate_collection(control, fields, time_key):
    for timestamp in [None, "invalid", "2026-11-01", NOW.isoformat(), (NOW + timedelta(days=1)).isoformat()]:
        result = security(observation(control, {**fields, time_key: timestamp}, stamp=BEFORE))
        assert result["checks"][0]["status"] == "unknown"
        assert not result["risks"]
    valid = security(observation(control, {**fields, time_key: BEFORE.isoformat()}))
    assert valid["checks"][0]["status"] == "secure"
    expired = security(observation(control, {**fields, time_key: (NOW - timedelta(days=181)).isoformat()}))
    assert expired["checks"][0]["status"] == "insecure"


@pytest.mark.parametrize("language,button", [("tr", "Eşleşenleri JSON olarak indir"), ("en", "Export matches as JSON")])
def test_coverage_workspace_keeps_all_rows_and_only_display_metadata(language, button):
    malicious = "</script><script>window.pwned=1</script>"
    checks = [{"target": f"dc{i}.example.com", "status": "unknown", "control": "wdigest",
               "source_count": 0, "reason": malicious, "sources": ["private-source"]} for i in range(512)]
    analysis = {"engagement": {"security_controls": {"checks": checks}}}
    coverage = build_scan_coverage(analysis, [], {})
    report = HTMLReportGenerator(language)._generate_html(
        [], [], [], [], [], [], 100, None, domain=DOMAIN, scan_coverage=coverage, inline_assets=False,
    )
    assert malicious not in report and "private-source" not in report
    assert button in report and 'id="view-coverage"' in report
    embedded = re.search(r'<script type="application/json" id="assessment-workspace-data">(.*?)</script>', report, re.S)
    rows = json.loads(embedded.group(1))["coverage"]
    assert len(rows) == 512
    assert rows[-1]["source_count"] == 0
    assert rows[-1]["reason"] == malicious


def test_an_inapplicable_policy_cannot_hide_a_missing_legacy_policy():
    result = posture(
        observation("LDAPServerEnforceIntegrity", 1),
        observation("operating_system", {"caption": "Windows Server 2022", "build": 20348}),
        expected_targets=[HOST],
    )
    signing = [check for check in result["checks"] if check["control"] == "ldap_signing"]
    assert {check["status"] for check in signing} == {"unknown", "not_applicable"}
    assert len(result["summary"]["incomplete_controls"]) == 6


def test_effective_signing_state_and_retest_use_the_override_time():
    old = posture(observation("LDAPServerIntegrity", 1, stamp=BEFORE))["risks"][0]
    result = posture(
        observation("LDAPServerIntegrity", 1, stamp=BEFORE),
        observation("LDAPServerEnforceIntegrity", 1),
        observation("operating_system", {"caption": "Windows Server 2025", "build": 26100}),
    )
    legacy = next(row for row in result["evidence"]["ldap_signing"] if row["policy"] == "ldapserverintegrity")
    assert legacy["configured_status"] == "insecure"
    assert legacy["policy_status"] == "secure"
    assert retest(old, result["checks"])["status"] == "resolved"


def test_evidence_summary_distinguishes_stale_missing_and_future_observations():
    from analysis.scan_coverage import evidence_by_control

    result = posture(
        observation("LDAPServerIntegrity", 2, stamp=NOW - timedelta(days=31)),
        observation("LDAPServerIntegrity", 2, SECOND, NOW + timedelta(hours=1)),
        expected_targets=[HOST, SECOND, "dc3.example.com"],
    )
    checks = [r for r in result["checks"] if r["control"] == "ldap_signing"]
    assert {r["reason"] for r in checks} == {
        "Evidence is stale", "Evidence is future-dated", "No fresh policy evidence for this assessed domain controller"
    }
    assert evidence_by_control(checks) == [{
        "control": "ldap_signing", "secure": 0, "insecure": 0, "stale": 1, "missing": 1, "unknown": 3,
        "conflicting": 0, "not_applicable": 0
    }]
