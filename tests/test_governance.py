"""Inventory, evidence, review learning, extensions and publication across offline rebuilds."""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from AtilKurt import (
    build_parser,
    generate_offline_report,
    load_workflow_inputs,
    validate_cli_arguments,
    validate_output_paths,
)
from analysis.directory_governance import (
    account_lifecycle,
    gpo_consistency,
    inventory_quality,
    organization,
    validate_hr,
)
from analysis.effective_gpo_analyzer import analyze_effective_gpo
from analysis.finding_assurance import feedback
from analysis.organization_rules import evaluate_rules, run_plugins, validate_rules
from core.evidence_signing import generate_keys, unwrap_document
from core.exceptions import ValidationError
from core.finding_review import FindingReviewManager

DOMAIN = "example.com"
NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "DC=example,DC=com"
RULE = {
    "id": "HR-17",
    "version": "1.2",
    "title": "Mail missing",
    "severity": "medium",
    "collection": "users",
    "all": [{"field": "mail", "op": "missing"}],
}


def snapshot():
    return {
        "schema_version": 2,
        "domain": DOMAIN,
        "scan_context": {"collected_at": NOW.isoformat()},
        "collection_health": {"status": "completed", "queries": []},
        "computers": [],
        "gpos": [],
        "groups": [],
        "domain_score": 90,
        "risks": [],
        "users": [
            {
                "sAMAccountName": name,
                "department": "Sales",
                "userAccountControl": 512,
                "mail": None,
                "distinguishedName": f"CN={name},OU=Sales,OU=Office,{BASE}",
            }
            for name in ("alpha", "beta", "gamma")
        ],
    }


def hr(**changes):
    return {
        "schema_version": 1,
        "domain": DOMAIN,
        "collected_at": NOW.isoformat(),
        "employees": [
            {"account": "ALPHA", "start": "2000-01-01", "end": "2010-02-02"},
            {"account": "beta", "start": "2099-01-01"},
            {"account": "gamma", "start": "2001-02-03", "department": "Audit"},
        ],
        **changes,
    }


def test_inventory_quality_counts_records_once_and_keeps_both_duplicates():
    data = snapshot()
    data["users"][0].update(mail="a@test.example", whenCreated="2026-11-02", whenChanged="2026-11-01")
    data["users"][1].update(mail="A@test.example", distinguishedName="bad", isDisabled=True)
    data["users"].append({})
    result = inventory_quality(data)
    assert result["records"] == 4 and result["affected"] == 3
    assert result["counts"] == {"duplicate": 2, "invalid": 1, "inconsistent": 2, "missing": 2}


def test_organizational_totals_exclude_unverified_and_ambiguous_targets():
    data = snapshot()
    data["computers"].append({"name": "alpha", "distinguishedName": f"CN=alpha,OU=Sales,{BASE}"})
    risks = [{"affected_object": name, "type": "example", "severity": "high"} for name in ["alpha", "BETA", "gamma"]]
    risks[2]["finding_status"] = "needs_validation"
    result = organization(data, risks)
    assert result["unmapped"] == 1
    assert sum(u["high"] for u in result["units"]) == 1
    assert sum(row["count"] for row in result["flows"]) == 2
    assert result["units"][0]["path"] == ["Office", "Sales"]


def test_hr_observations_require_unique_domain_bound_evidence_and_valid_time():
    data = snapshot()
    result = account_lifecycle(data, validate_hr(hr(), DOMAIN), 30)
    assert {row["issue"] for row in result["issues"]} == {"departed_enabled", "early_enabled", "role_mismatch"}
    assert not account_lifecycle(data, None, 30)["issues"]
    old = hr(collected_at=(NOW - timedelta(days=31)).isoformat())
    assert account_lifecycle(data, old, 30)["hr_status"] == "time_gap"
    data["users"][0]["userAccountControl"] = 0
    assert account_lifecycle(data, hr(), 30)["issues"][0]["issue"] == "unknown"
    for document in (
        hr(domain="other.org"),
        hr(employees=hr()["employees"] * 2),
        hr(employees=[{"account": "a", "start": "bad"}]),
    ):
        with pytest.raises(ValidationError):
            validate_hr(document, DOMAIN)


def test_policy_overlap_exclusions_and_fresh_observation():
    target = {
        "dn": "CN=pc," + BASE,
        "token_complete": True,
        "security_groups": ["audited"],
        "rsop": {"collected_at": NOW.isoformat(), "applied_gpos": ["earlier"]},
    }
    policy = {"flags": 0, "security_filter": {"read": ["audited"], "apply": ["audited"]}}
    doc = {
        "schema_version": 1,
        "targets": [target],
        "containers": [
            {"dn": BASE, "gpOptions": 0, "links": [{"id": "earlier", "order": 2}, {"id": "later", "order": 1}]}
        ],
        "gpos": [
            {**policy, "id": "earlier", "settings": {"theme": 1, "color": 2}},
            {**policy, "id": "later", "settings": {"theme": 2, "color": 2}},
        ],
    }
    result = gpo_consistency([{"linkedOUsAssessed": False, "linkedOUs": []}], analyze_effective_gpo(doc, now=NOW))
    assert {row["issue"] for row in result["issues"]} == {"conflict", "redundant", "not_applied"}
    saved = analyze_effective_gpo(doc, now=NOW)
    expired = gpo_consistency([], saved, now=NOW + timedelta(days=31))
    assert "not_applied" not in {r["issue"] for r in expired["issues"]}
    target["rsop"] = {"collected_at": NOW.isoformat(), "settings": {"theme": 3}}
    partial = analyze_effective_gpo(doc, now=NOW)
    assert partial["targets"][0]["comparison"]["only_predicted"] == []
    assert {r["issue"] for r in gpo_consistency([], partial)["issues"]} == {"conflict", "redundant", "rsop_mismatch"}
    target["rsop"] = {"applied_gpos": "not a list"}
    with pytest.raises(ValidationError):
        analyze_effective_gpo(doc, now=NOW)
    target["rsop"] = {"collected_at": (NOW - timedelta(days=31)).isoformat(), "applied_gpos": []}
    assert "not_applied" not in {r["issue"] for r in gpo_consistency([], analyze_effective_gpo(doc, now=NOW))["issues"]}
    doc["gpos"][1]["flags"] = 2
    assert gpo_consistency([], analyze_effective_gpo(doc))["issues"] == []


@pytest.mark.parametrize(
    "change",
    [
        {"all": []},
        {"id": "../x"},
        {"collection": "password_hashes"},
        {"all": [{"field": "mail", "op": "eval"}]},
        {"all": [{"field": "ntlm", "op": "present"}]},
    ],
)
def test_rules_reject_unknown_unsafe_and_duplicate_definitions(change):
    with pytest.raises(ValidationError):
        validate_rules([{**RULE, **change}])
    with pytest.raises(ValidationError):
        validate_rules([RULE, {**RULE, "id": "hr-17"}])


def test_custom_rule_unknown_input_and_changed_definition_invalidate_review():
    data = snapshot()
    del data["users"][0]["mail"]
    first, counts = evaluate_rules(data, [RULE])
    assert counts[0]["unknown"] == 1 and len(first) == 2
    second, _ = evaluate_rules(data, [{**RULE, "version": "2.0"}])
    for items in [first, second]:
        FindingReviewManager().apply(items, data, DOMAIN)
    assert first[0]["rule_version"] == "1.2" and second[0]["rule_version"] == "2.0"
    assert first[0]["finding_id"] == second[0]["finding_id"]
    assert first[0]["evidence_fingerprint"] != second[0]["evidence_fingerprint"]
    assert first[0]["finding_status"] == "needs_validation"


def test_rules_reject_inconsistent_account_state_as_unknown():
    data = snapshot()
    for row, uac in zip(data["users"], (0, 514, 512)):
        row.update(isDisabled=False, userAccountControl=uac)
    rule = {**RULE, "all": [{"field": "isDisabled", "op": "eq", "value": False}]}
    findings, counts = evaluate_rules(data, [rule])
    assert counts[0]["unknown"] == 2 and findings[0]["affected_object"] == "gamma"
    assert inventory_quality(data)["counts"] == {"invalid": 1, "inconsistent": 1}


def test_plugins_are_isolated_and_must_return_bounded_structured_tables():
    data = snapshot()
    data["users"][0]["secret"] = "never_pass"

    def plugin(rows):
        assert "secret" not in rows["users"][0]
        rows["users"].clear()
        return {"reports": [{"title": "Demo", "columns": ["label"], "rows": [["example"]]}]}

    assert run_plugins({"demo": plugin}, data)[1][0]["plugin"] == "demo"
    assert len(data["users"]) == 3
    with pytest.raises(ValidationError):
        run_plugins({"bad": lambda _: {"html": "<script>"}}, data)


def save(tmp_path, name, obj):
    path = tmp_path / name
    path.write_text(json.dumps(obj), encoding="utf-8")
    return str(path)


def rebuild(tmp_path, name, source, *options):
    parser = build_parser()
    args = parser.parse_args(
        [
            "-d",
            DOMAIN,
            "--offline-snapshot",
            source,
            "--lan",
            "tr",
            "--output",
            str(tmp_path / (name + ".html")),
            "--json-export",
            str(tmp_path / (name + ".json")),
            *options,
        ]
    )
    validate_cli_arguments(parser, args)
    validate_output_paths(args)
    assert generate_offline_report(args, *load_workflow_inputs(args)) == 0
    return json.loads((tmp_path / (name + ".json")).read_text(encoding="utf-8"))


def test_governance_end_to_end_and_isolated_sharing(tmp_path, monkeypatch):
    data = snapshot()
    sentinel = "SecretText_Q1"
    data["users"][0]["description"] = sentinel
    data["risks"] = [
        {
            "type": "password_policy_weak",
            "title": "Policy",
            "affected_object": DOMAIN,
            "severity": "high",
            "evidence": {"password": sentinel, "minPwdLength": 6},
        }
    ]
    other = snapshot()
    other.update(domain="remote.example", users=[{"sAMAccountName": "private_other_account"}])
    rule_file = save(tmp_path, "rules.json", {"schema_version": 1, "rules": [RULE]})
    plugin = SimpleNamespace(
        name="demo",
        load=lambda: (
            lambda _: {
                "reports": [{"title": "Example", "columns": ["row"], "rows": [["</script><script>EXAMPLE</script>"]]}]
            }
        ),
    )
    monkeypatch.setattr("analysis.organization_rules.metadata.entry_points", lambda: {"atilkurt.audit": [plugin]})
    result = rebuild(
        tmp_path,
        "full",
        save(tmp_path, "source.json", data),
        "--rule-file",
        rule_file,
        "--hr-file",
        save(tmp_path, "hr.json", hr()),
        "--audit-plugin",
        "demo",
        "--compare-domain",
        save(tmp_path, "remote.json", other),
        "--anonymous-report",
        str(tmp_path / "share.html"),
        "--evidence-pack",
        str(tmp_path / "pack.zip"),
    )
    info = result["product_workspace"]["governance"]
    assert len(info["cards"]) == len(result["risks"]) == 4
    assert info["rules"][0]["matched"] == 3
    assert info["domains"][1]["affected"] == 1 and info["lifecycle"]["matched"] == 3
    assert "private_other_account" not in json.dumps(result)
    assert {card["id"] for card in info["cards"]} == {risk["finding_id"] for risk in result["risks"]}
    private = (tmp_path / "full.html").read_text(encoding="utf-8")
    assert 'id="governance-tab"' in private and "Dizin denetimi" in private
    assert "</script><script>EXAMPLE" not in private
    assert "data-governance-" in private
    embedded = re.search(r'id="governance-data">(.*?)</script>', private, re.S)
    assert json.loads(embedded.group(1))["reports"][0]["plugin"] == "demo"
    shared = (tmp_path / "share.html").read_text(encoding="utf-8")
    assert all(
        value not in shared for value in [DOMAIN, "alpha", "Sales", "Mail missing", sentinel, "<script", "HR-17"]
    )
    with ZipFile(tmp_path / "pack.zip") as pack:
        manifest = json.loads(pack.read("manifest.json"))
        assert set(manifest["files"]) == {
            "findings.json",
            "inventory.json",
            "iso27001.json",
            "kvkk.json",
            "internal.json",
        }
        for file, digest in manifest["files"].items():
            assert hashlib.sha256(pack.read(file)).hexdigest() == digest
            assert sentinel.encode() not in pack.read(file)
        assert json.loads(pack.read("iso27001.json"))["references"][0]["reference"] == "A.9.4.3"
    again = rebuild(tmp_path, "again", str(tmp_path / "full.json"))
    assert again["governance"]["saved_rules"] and again["governance"]["lifecycle"]["hr_status"] == "saved"
    assert len(again["risks"]) == 4
    refreshed = rebuild(tmp_path, "refresh", str(tmp_path / "full.json"), "--rule-file", rule_file)
    assert len(refreshed["risks"]) == 4


def test_history_learning_deduplicates_replays_and_ignores_rejected_reviews(tmp_path):
    source = save(tmp_path, "inventory.json", snapshot())
    rules = save(tmp_path, "rules.json", {"schema_version": 1, "rules": [RULE]})
    options = ["--rule-file", rules, "--history-db", str(tmp_path / "history.db")]
    before = rebuild(tmp_path, "before", source, *options)
    reviews = []
    for risk in before["risks"]:
        reviews.append(
            {
                "finding_id": risk["finding_id"],
                "rule_version": risk["rule_version"],
                "evidence_fingerprint": risk["evidence_fingerprint"],
                "status": "false_positive",
                "reviewed_at": NOW.isoformat(),
                "expires_at": (NOW + timedelta(days=1)).isoformat(),
                "reason": "Documented exception to the rule",
                "reviewer": "test",
                "checks": [
                    {
                        "target": risk["affected_object"],
                        "result": "fail",
                        "source": "inventory",
                        "collected_at": NOW.isoformat(),
                        "name": risk["required_checks"][0],
                    }
                ],
            }
        )
    document = {"domain": DOMAIN, "schema_version": 1, "reviews": reviews}
    invalid = deepcopy(document)
    invalid["reviews"][0]["evidence_fingerprint"] = "wrong"
    partial = rebuild(tmp_path, "partial", source, *options, "--review-file", save(tmp_path, "bad.json", invalid))
    assert partial["product_workspace"]["governance"]["feedback"][0]["reviewed"] == 2
    options.extend(["--review-file", save(tmp_path, "reviews.json", document)])
    for i in range(2):
        reviewed = rebuild(tmp_path, f"reviewed{i}", source, *options)["product_workspace"]["governance"]
        assert reviewed["feedback"][0]["flag"] and reviewed["feedback"][0]["reviewed"] == 3
        assert reviewed["cards"][0]["history"][-1]["state"] == "false_positive"
    assert feedback("different.example", [], [dict(body={"domain": DOMAIN})])[0] == []


def test_signature_policy_and_path_protection_for_new_files(tmp_path):
    private, public = str(tmp_path / "key.pem"), str(tmp_path / "public.pem")
    generate_keys(private, public)
    source = save(tmp_path, "inventory.json", snapshot())
    parser = build_parser()
    args = parser.parse_args(["-d", DOMAIN, "--offline-snapshot", source, "--anonymous-report", source])
    with pytest.raises(SystemExit):
        validate_output_paths(args)
    with pytest.raises(ValidationError, match="Unsigned"):
        rebuild(
            tmp_path,
            "unsigned",
            source,
            "--require-signed-evidence",
            "--trusted-key",
            public,
            "--hr-file",
            save(tmp_path, "hr.json", hr()),
        )
    rebuild(tmp_path, "signed", source, "--signing-key", private, "--evidence-pack", str(tmp_path / "signed.zip"))
    with ZipFile(tmp_path / "signed.zip") as archive:
        manifest, state = unwrap_document(json.loads(archive.read("manifest.json")), [public], True)
        assert state["status"] == "verified" and "internal.json" in manifest["files"]


def test_evidence_summary_survives_offline_replay_and_export(tmp_path):
    observed = {
        "name": "LDAPServerIntegrity",
        "target": "dc.example.com",
        "source": "test",
        "collected_at": (NOW - timedelta(days=35)).isoformat(),
        "value": 2,
    }
    policy = {"schema_version": 1, "domain": DOMAIN, "observations": [observed]}
    first = rebuild(
        tmp_path,
        "initial",
        save(tmp_path, "snapshot.json", snapshot()),
        "--posture-file",
        save(tmp_path, "observed.json", policy),
    )
    groups = first["product_workspace"]["governance"]["controls"]
    assert groups[0]["stale"] == groups[0]["unknown"] == 1 and groups[0]["secure"] == 0
    again = rebuild(tmp_path, "again", str(tmp_path / "initial.json"), "--evidence-pack", str(tmp_path / "review.zip"))
    assert groups == again["product_workspace"]["governance"]["controls"]
    with ZipFile(tmp_path / "review.zip") as archive:
        assert json.loads(archive.read("inventory.json"))["controls"] == groups
    private = (tmp_path / "again.html").read_text(encoding="utf-8")
    assert "LDAP ve AD kanıtları" in private and "https://msrc.microsoft.com/update-guide/" in private
