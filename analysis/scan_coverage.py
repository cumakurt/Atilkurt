"""Separate analysis execution from independently verified endpoint controls."""

from __future__ import annotations

from typing import Any

from analysis.registry import ANALYSIS_STEP_REGISTRY
from analysis.posture_evidence_analyzer import PostureEvidenceAnalyzer
from core.finding_evidence import requires_validation

CONTROL_STATES = ("insecure", "conflicting", "unknown", "secure", "not_applicable")


def control_state(row: dict[str, Any]) -> str:
    state = row.get("status")
    if not str(row.get("target") or "").strip() or state not in CONTROL_STATES:
        return "unknown"
    return state


def summarize_target_controls(checks: list[dict[str, Any]]) -> dict[str, Any]:
    """Count policy checks separately from the distinct targets they describe."""
    counts = dict.fromkeys(CONTROL_STATES, 0)
    targets = set()
    gaps = set()
    for row in checks:
        target = str(row.get("target") or "").strip().casefold()
        state = control_state(row)
        counts[state] += 1
        if target and target != "unknown":
            targets.add(target)
            if state in ("unknown", "conflicting"):
                gaps.add(target)
    return {
        "target_control_states": counts,
        "target_count": len(targets),
        "targets_with_gaps": len(gaps),
        "assurance_status": "incomplete" if not checks or counts["unknown"] or counts["conflicting"]
                            else "measured_targets_only",
    }


def evidence_by_control(checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate existing policy decisions, retaining the reason for unavailable evidence."""
    results = {}
    for row in checks:
        key = str(row.get("control") or "unknown")
        if key not in results:
            results[key] = {"control": key, **dict.fromkeys(CONTROL_STATES, 0), "stale": 0, "missing": 0}
        group = results[key]
        state = control_state(row)
        group[state] += 1
        if state == "unknown":
            if row.get("reason") == "Evidence is stale":
                group["stale"] += 1
            elif row.get("source_count") == 0:
                group["missing"] += 1
    return [results[key] for key in sorted(results)]


def build_scan_coverage(
    analysis: dict[str, Any],
    risks: list[dict[str, Any]],
    review_center: dict[str, Any],
    collection_health: dict[str, Any] | None = None,
) -> dict[str, Any]:
    execution = analysis.get("analysis_execution") or {}
    known = {key for key, _, _ in ANALYSIS_STEP_REGISTRY}
    ran = set(execution.get("completed_steps") or []) & known
    skipped = execution.get("skipped_steps") or {}
    partial = set(execution.get("partial_steps") or {}) & ran
    completed = ran - partial
    steps = [
        {
            "key": key,
            "description": description,
            "status": "partial" if key in partial else "completed" if key in ran else "skipped" if key in skipped else "unknown",
            "reason": "ldap_query_failed" if key in partial else skipped.get(key, "execution_not_recorded" if key not in ran else ""),
        }
        for key, description, _ in ANALYSIS_STEP_REGISTRY
    ]
    total = len(steps)
    observations = (review_center.get("document") or {}).get("observations") or []
    posture = analysis.get("posture_evidence") or {}
    controls = []
    for control in PostureEvidenceAnalyzer.CONTROL_ALIASES:
        evidence = (posture.get("evidence") or {}).get(control) or []
        controls.append(
            {
                "control": control,
                "status": "evidence_imported" if evidence else "not_verified",
                "source_count": len(evidence),
            }
        )
    pending = sum(requires_validation(risk) for risk in risks)
    target_controls = list(posture.get('checks') or [])
    target_controls.extend(((analysis.get('engagement') or {}).get('security_controls') or {}).get('checks') or [])
    return {
        "analysis_steps": steps,
        "controls": controls,
        "target_controls": target_controls,
        "summary": {
            "completed_steps": len(completed),
            "partial_steps": len(partial),
            "total_steps": total,
            "execution_percent": round(100 * len(completed) / total, 1) if total and execution else None,
            "skipped_steps": sum(step["status"] == "skipped" for step in steps),
            "unknown_steps": sum(step["status"] == "unknown" for step in steps),
            "verified_findings": sum(risk.get("review_status") == "confirmed" for risk in risks),
            "validation_required": pending,
            "endpoint_observations": len(observations),
            "posture_controls_with_evidence": sum(row["source_count"] > 0 for row in controls),
            "total_posture_controls": len(controls),
            **summarize_target_controls(target_controls),
            "collection_status": (collection_health or {}).get("status") or "unknown",
        },
        "score_scope": "The security score describes supported findings. Completed analysis does not prove that every control or host was verified.",
    }
