"""Preflight and orchestration for inventory-only and offline governance inputs."""

from __future__ import annotations

from analysis.directory_governance import (
    COLLECTIONS,
    account_lifecycle,
    gpo_consistency,
    inventory_quality,
    validate_hr,
)
from analysis.organization_rules import evaluate_rules, load_plugins, run_plugins, validate_rules
from core.exceptions import ValidationError
from core.finding_evidence import is_score_excluded
from core.validators import validate_domain


def add_arguments(parser):
    section = parser.add_argument_group("Directory governance")
    section.add_argument("--rule-file", help="Organization rules JSON, schema version 1")
    section.add_argument("--hr-file", help="Domain-bound HR lifecycle snapshot JSON")
    section.add_argument(
        "--compare-domain",
        action="append",
        default=[],
        metavar="FILE",
        help="Compare an additional domain JSON export without merging inventories (repeatable)",
    )
    section.add_argument(
        "--audit-plugin",
        action="append",
        default=[],
        metavar="NAME",
        help="Run a trusted installed atilkurt.audit entry point (repeatable)",
    )
    section.add_argument("--evidence-pack", help="Write a private ZIP with audit evidence and checksums")
    section.add_argument("--anonymous-report", help="Write a separate aggregate-only HTML report for sharing")


def domain_summary(domain, data, risks, score, quality):
    supported = [risk for risk in risks if not is_score_excluded(risk)]
    return {
        "domain": domain,
        "score": score,
        "supported": len(supported),
        "critical": sum(str(r.get("severity")).lower() == "critical" for r in supported),
        "records": quality["records"],
        "affected": quality["affected"],
        "collection": (data.get("collection_health") or {}).get("status", "unknown"),
        "collected_at": (data.get("scan_context") or {}).get("collected_at"),
        "scope": (data.get("engagement_scope") or {}).get("coverage", "unknown"),
    }


def prepare_inputs(args):
    from core.product_workflow import load_workflow_document

    rules = []
    if getattr(args, "rule_file", None):
        config = load_workflow_document(args.rule_file, args)
        if config.get("schema_version") != 1 or not config.get("rules") or set(config) != {"schema_version", "rules"}:
            raise ValidationError("Expected schema_version 1 and nonempty rules")
        rules = validate_rules(config["rules"])
    hr = None
    if getattr(args, "hr_file", None):
        hr = validate_hr(load_workflow_document(args.hr_file, args), args.domain)
    domains = []
    seen = {args.domain.lower().strip(".")}
    for path in getattr(args, "compare_domain", []):
        snapshot = load_workflow_document(path, args)
        domain = validate_domain(snapshot.get("domain")).lower().strip(".")
        if domain in seen:
            raise ValidationError("Comparison requires distinct domains")
        seen.add(domain)
        for key in (*COLLECTIONS, "risks"):
            if not isinstance(snapshot.get(key), list) or any(not isinstance(row, dict) for row in snapshot[key]):
                raise ValidationError("Comparison requires an assessment export with directory collections and risks")
        score = snapshot.get("domain_score")
        if score is not None and (type(score) not in (int, float) or not 0 <= score <= 100):
            raise ValidationError("Invalid comparison score")
        for key in ("scan_context", "collection_health", "engagement_scope"):
            if snapshot.get(key) is not None and not isinstance(snapshot[key], dict):
                raise ValidationError("Invalid comparison metadata")
        domains.append(domain_summary(domain, snapshot, snapshot["risks"], score, inventory_quality(snapshot)))
    args._governance = (rules, hr, domains, load_plugins(getattr(args, "audit_plugin", [])))


def apply_governance(args, data, analysis):
    rules, hr, domains, plugins = getattr(args, "_governance", ([], None, [], {}))
    previous = analysis.get("governance") or {}
    if not isinstance(previous, dict) or not isinstance(previous.get("lifecycle", {}), dict):
        raise ValidationError("Invalid saved governance assessment")
    for key in ("rules", "reports", "comparisons"):
        rows = previous.get(key, [])
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ValidationError(f"Invalid saved governance {key}")
    plugin_rules, reports = run_plugins(plugins, data)
    if rules or plugins:
        findings, results = evaluate_rules(data, rules + plugin_rules)
        analysis["organization_risks"] = findings
    else:
        results = previous.get("rules", [])
        reports = previous.get("reports", [])
    lifecycle = account_lifecycle(data, hr, getattr(args, "evidence_max_age_days", 30))
    if not hr and (previous.get("lifecycle") or {}).get("hr_collected_at"):
        lifecycle = {**previous["lifecycle"], "hr_status": "saved"}
    analysis["governance"] = {
        "quality": inventory_quality(data),
        "lifecycle": lifecycle,
        "gpo": gpo_consistency(data.get("gpos", []), (analysis.get("engagement") or {}).get("effective_gpo") or {}),
        "rules": results,
        "reports": reports,
        "saved_rules": bool((results or reports) and not (rules or plugins)),
        "comparisons": domains or previous.get("comparisons", []),
    }
