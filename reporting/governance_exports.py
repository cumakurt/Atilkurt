"""Publish separate, purpose-limited views without copying a private HTML report."""

from __future__ import annotations

import hashlib
import os
import tempfile
from collections import Counter
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from core.evidence_signing import canonical_json, sign_document
from core.secure_file import atomic_write_text
from reporting.compliance_reporter import ComplianceReporter


def anonymous_html(governance, language):
    """Only static labels and computed counts cross the sharing boundary."""
    tr = language == "tr"
    cards = governance["cards"]
    counts = Counter(card["severity"] for card in cards if card["supported"])
    metrics = [
        ("Dizin kaydı", "Directory records", governance["quality"]["records"]),
        ("Veri kalitesi sorunu olan kayıt", "Records with data issues", governance["quality"]["affected"]),
        ("Toplam bulgu", "Total findings", len(cards)),
        ("Puanlama dışında", "Excluded from scoring", sum(not card["supported"] for card in cards)),
        ("Kritik", "Critical", counts["critical"]),
        ("Yüksek", "High", counts["high"]),
        ("Orta", "Medium", counts["medium"]),
        ("Düşük", "Low", counts["low"]),
    ]
    title = "Anonim değerlendirme özeti" if tr else "Anonymous assessment summary"
    note = (
        "Önem düzeyleri puanlamaya dahil edilen bulguları gösterir. Eksik kapsam sonuçları etkileyebilir."
        if tr
        else "Severity counts cover scored findings. Incomplete coverage can affect the results."
    )
    tiles = "".join(
        f"<article>{turkish if tr else english}<strong>{int(count)}</strong></article>"
        for turkish, english, count in metrics
    )
    return f"""<!doctype html><html lang="{"tr" if tr else "en"}"><meta charset="utf-8">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
    <meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title>
    <style>body{{background:#10151c;color:#f2f5fa;margin:8vw auto;padding:0 5%;max-width:960px;font:16px system-ui}}
    main{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px}}
    article{{background:#1b2531;padding:22px;border-radius:14px}}strong{{display:block;font-size:40px;color:#ff9951}}</style>
    <body>AtilKurt<h1>{title}</h1><main>{tiles}</main><p>{note}</p></body></html>"""


def _pack_files(domain, governance, scoring):
    index, iso = [], []
    for risk, card in zip(scoring["scored_risks"], governance["cards"]):
        record = {
            key: card[key]
            for key in (
                "id",
                "rule",
                "version",
                "fingerprint",
                "fields",
                "collected_at",
                "time_basis",
                "quality",
                "verified",
                "required",
                "conflict",
                "supported",
                "missing",
                "chain",
                "reviewed_at",
                "source",
            )
        }
        record["status"] = risk.get("finding_status")
        index.append(record)
        control = ComplianceReporter.ISO_27001_MAPPINGS.get(risk.get("type"))
        if control:
            iso.append({"reference": control, "finding_id": record["id"], "status": record["status"]})
    coverage = scoring["scan_coverage"]
    quality = governance["quality"]
    return {
        "inventory.json": {
            "domain": domain,
            "assessment": governance["domains"][0],
            "coverage": coverage["summary"],
            "controls": governance["controls"],
            "analysis_steps": coverage["analysis_steps"],
        },
        "findings.json": index,
        "iso27001.json": {
            "basis": "Existing AtilKurt ISO mapping. Verify the applicable edition and scope.",
            "references": iso,
        },
        "kvkk.json": {
            "basis": "Technical review material for the data protection owner. No legal conclusion.",
            "record_quality": quality["counts"],
            "hr_status": governance["lifecycle"]["hr_status"],
            "lifecycle": dict(Counter(item["issue"] for item in governance["lifecycle"]["issues"])),
            "access_review": [
                record["id"]
                for record in index
                if record["rule"] in {"disabled_domain_admin", "password_policy_weak", "password_not_required"}
            ],
            "control_states": coverage["summary"].get("target_control_states", {}),
        },
        "internal.json": {
            "rule_feedback": governance["feedback"],
            "organization_rules": governance["rules"],
            "gpo": dict(Counter(item["issue"] for item in governance["gpo"]["issues"])),
            "retest": scoring["product_workspace"]["verification"]["summary"],
        },
    }


def write_pack(path, domain, governance, scoring, signing_key=None):
    files = _pack_files(domain, governance, scoring)
    manifest = {
        "schema_version": 1,
        "algorithm": "SHA-256",
        "files": {},
        "limitation": "Evidence for review only. Missing findings do not establish compliance.",
    }
    target = Path(path)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
        temporary = Path(stream.name)
    try:
        with ZipFile(temporary, "w", compression=ZIP_DEFLATED) as archive:
            for name, document in files.items():
                body = canonical_json(document)
                archive.writestr(name, body)
                manifest["files"][name] = hashlib.sha256(body).hexdigest()
            archive.writestr(
                "manifest.json", canonical_json(sign_document(manifest, signing_key) if signing_key else manifest)
            )
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


def export_governance(args, workspace, scoring):
    if getattr(args, "anonymous_report", None):
        atomic_write_text(args.anonymous_report, anonymous_html(workspace["governance"], args.language))
    if getattr(args, "evidence_pack", None):
        write_pack(
            args.evidence_pack, args.domain, workspace["governance"], scoring, getattr(args, "signing_key", None)
        )
