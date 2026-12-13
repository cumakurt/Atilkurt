"""Offline DC/GPO posture evidence collector and verifier."""

from __future__ import annotations

import json
import logging
from pathlib import Path
import re
from typing import Any, NamedTuple
import xml.etree.ElementTree as ET

from core.constants import MITRETechniques, RiskTypes, Severity
from core.control_evidence import evidence_status, latest_observation, observation_document
from core.evidence_signing import read_json, unwrap_document

logger = logging.getLogger(__name__)


def refresh_posture_findings(previous, result):
    """Keep previously observed weaknesses visible when their evidence expires."""
    from core.finding_evidence import invalidate_finding_evidence

    risks = list(result['risks'])
    states = {(str(row['target']).casefold(), row.get('policy')): row['status'] for row in result['checks']}
    for original in previous:
        if original.get('type') == RiskTypes.POSTURE_EVIDENCE_INCOMPLETE:
            continue
        basis = original.get('review_basis') or original
        unresolved = []
        evidence = basis.get('evidence') or {}
        for row in [*evidence.get('posture_values', []), *evidence.get('unverified_previous_observations', [])]:
            policy = row.get('policy') or PostureEvidenceAnalyzer._normalize_key(row.get('name') or '')
            state = states.get((str(row.get('target') or '').casefold(), policy), 'unknown')
            if state not in ('secure', 'insecure', 'not_applicable'):
                unresolved.append(row)
        if not unresolved:
            continue
        current = next((risk for risk in risks if risk.get('type') == original.get('type')), None)
        if current:
            current['evidence']['unverified_previous_observations'] = unresolved
        else:
            retained = invalidate_finding_evidence(original, 'unknown')
            retained['evidence']['posture_values'] = unresolved
            retained['evidence'].pop('unverified_previous_observations', None)
            risks.append(retained)
    return risks


class PolicyFinding(NamedTuple):
    control: str
    severity: str
    title: str
    description: str
    affected: str


# Keep the condition title and affected object stable across snapshot rebuilds.
POLICY_FINDINGS = {
    RiskTypes.POSTURE_LDAP_SIGNING_WEAK: PolicyFinding(
        "ldap_signing", Severity.HIGH, "LDAP signing is not required",
        "The observed signing policy does not require LDAP signing.", "ldap_signing",
    ),
    RiskTypes.POSTURE_CHANNEL_BINDING_WEAK: PolicyFinding(
        "channel_binding", Severity.HIGH, "LDAP channel binding is not fully enforced",
        "The observed channel binding policy does not enforce binding for all connections.", "channel_binding",
    ),
    RiskTypes.POSTURE_NTLM_RESTRICTION_WEAK: PolicyFinding(
        "ntlm_restriction", Severity.MEDIUM, "NTLM restrictions are permissive",
        "At least one domain, incoming or outgoing NTLM policy falls short of its specific restriction requirement.",
        "ntlm_restriction",
    ),
    RiskTypes.POSTURE_SMB_SIGNING_WEAK: PolicyFinding(
        "smb_signing", Severity.HIGH, "SMB signing is not required",
        "The observed policy does not require SMB signing.", "smb_signing",
    ),
    RiskTypes.POSTURE_KERBEROS_RC4_ALLOWED: PolicyFinding(
        "kerberos_encryption", Severity.HIGH, "Domain-controller Kerberos policy still permits RC4",
        "The supplied supported-encryption policy includes RC4 or omits both AES types.", "Kerberos KDC posture",
    ),
    RiskTypes.POSTURE_CERTIFICATE_MAPPING_WEAK: PolicyFinding(
        "certificate_mapping", Severity.HIGH, "Schannel weak certificate mapping methods are enabled",
        "CertificateMappingMethods enables one or more weak Subject/Issuer, Issuer, or UPN mapping bits.",
        "Schannel posture",
    ),
}


class PostureEvidenceAnalyzer:
    """Verify controls that LDAP attributes alone cannot prove."""

    MAX_FILE_BYTES = 64 * 1024 * 1024
    CONTROL_ALIASES = {
        "ldap_signing": ("ldapserverintegrity", "ldapserverenforceintegrity"),
        "channel_binding": ("ldapenforcechannelbinding",),
        "ntlm_restriction": (
            "restrictntlmindomain", "restrictreceivingntlmtraffic", "restrictsendingntlmtraffic",
        ),
        "smb_signing": ("requiresecuritysignature",),
        "kerberos_encryption": ("defaultdomainsupportedenctypes", "supportedencryptiontypes"),
        "certificate_mapping": ("certificatemappingmethods",),
    }

    def analyze(self, paths: list[str], observations: list[dict[str, Any]] | None = None,
                *, domain=None, targets=None, now=None, max_age_days=30,
                trusted_keys=None, require_signed=False, expected_targets=None) -> dict[str, Any]:
        values: dict[str, list[dict[str, Any]]] = {}
        errors: list[dict[str, str]] = []
        for raw_path in paths:
            path = Path(raw_path)
            try:
                if path.suffix.casefold() == '.json':
                    document, signature = unwrap_document(read_json(str(path)), trusted_keys, require_signed)
                    expected_domain = domain or document.get('domain')
                    if not expected_domain:
                        raise ValueError('Posture evidence requires domain and target-bound observations')
                    rows = observation_document(document, expected_domain, now=now, max_age_days=max_age_days, targets=targets)
                    for row in rows:
                        row['signature_status'] = signature['status']
                        values.setdefault(self._normalize_key(row.get('name') or ''), []).append(row)
                else:
                    # Unbound exports are never authoritative endpoint observations.
                    if require_signed:
                        raise ValueError('Raw posture exports cannot satisfy signed-evidence policy')
                    for key, value in self._load(path).items():
                        values.setdefault(self._normalize_key(key), []).append(
                            {'value': value, 'source': str(path), 'status': 'unknown',
                             'reason': 'Raw export lacks target, domain and collection time'})
            except Exception as exc:
                if require_signed:
                    raise
                logger.warning("Could not parse posture evidence %s: %s", path, exc)
                errors.append({"path": str(path), "error": str(exc)})

        for observation in observations or []:
            row = dict(observation)
            # Reviewed collector documents have already checked domain binding.
            row.setdefault('domain', domain)
            reason = evidence_status(row, domain, now=now, max_age_days=max_age_days, targets=targets)
            row.update(status='unknown' if reason else 'available', reason=reason)
            values.setdefault(self._normalize_key(row.get('name') or ''), []).append(row)
        resolved: dict[str, list[dict[str, Any]]] = {}
        checks = []
        server2025 = set()
        older_servers = set()
        for record in values.get('operatingsystem', []):
            value = record.get('value')
            if record.get('status') == 'available' and isinstance(value, dict) and 'server' in str(value.get('caption', '')).casefold():
                build = self._int(value.get('build'))
                if build is not None:
                    (server2025 if build >= 26100 else older_servers).add(str(record.get('target') or '').casefold())
        for control, aliases in self.CONTROL_ALIASES.items():
            grouped = {}
            for key, records in values.items():
                policy = next((alias for alias in aliases if key.endswith(alias)), None)
                if policy is None:
                    continue
                for record in records:
                    target = str(record.get('target') or 'unknown').casefold()
                    grouped.setdefault((target, policy), []).append({**record, 'policy': policy})
            for (target, policy), records in grouped.items():
                state, reason = self._evaluate_records(policy, records, target in older_servers, target in server2025)
                checks.append({'target': target, 'control': control, 'policy': policy, 'status': state,
                               'collected_at': latest_observation(records), 'source_count': len(records), 'reason': reason})
                if state in ('secure', 'insecure'):
                    resolved.setdefault(control, []).extend({**record, 'policy_status': state} for record in records)

        # An inapplicable policy cannot stand in for a missing applicable policy.
        observed = {(row['target'], row['control']) for row in checks if row['status'] != 'not_applicable'}
        for target in sorted({name.casefold() for name in expected_targets or [] if name}):
            for control in self.CONTROL_ALIASES:
                if (target, control) not in observed:
                    checks.append({'target': target, 'control': control, 'status': 'unknown', 'source_count': 0,
                                   'reason': 'No fresh policy evidence for this assessed domain controller'})
        # Server 2025 enforcement takes precedence over the legacy signing setting.
        enforcing = {row['target']: row['collected_at'] for row in checks
                     if row.get('policy') == 'ldapserverenforceintegrity' and row['status'] == 'secure'}
        for check in checks:
            if check['control'] == 'ldap_signing' and check['target'] in enforcing and check['status'] == 'insecure':
                check.update(status='secure', configured_status='insecure', effective_policy='LDAPServerEnforceIntegrity',
                             collected_at=enforcing[check['target']],
                             reason='Server signing enforcement policy overrides the legacy setting')

        for row in resolved.get('ldap_signing', []):
            if row['target'].casefold() in enforcing and row['policy_status'] == 'insecure':
                row.update(policy_status='secure', configured_status='insecure', effective_policy='LDAPServerEnforceIntegrity')

        risks = []
        for risk_type, spec in POLICY_FINDINGS.items():
            weak = [row for row in resolved.get(spec.control, []) if row['policy_status'] == 'insecure']
            if weak:
                risks.append(self._risk(risk_type, spec.severity, spec.title, spec.description, spec.affected, weak))
        missing = sorted(set(self.CONTROL_ALIASES) - set(resolved))
        gaps = [row for row in checks if row['status'] in ('unknown', 'conflicting')]
        incomplete = sorted(set(missing).union(row['control'] for row in gaps))
        if (paths or observations) and incomplete:
            risks.append({
                "type": RiskTypes.POSTURE_EVIDENCE_INCOMPLETE,
                "severity": Severity.LOW,
                "title": f"Posture evidence is incomplete for {len(incomplete)} controls",
                "description": "One or more policy checks lack usable evidence or have conflicting observations.",
                "affected_object": ", ".join(incomplete),
                "object_type": "configuration",
                "impact": "Uncollected endpoint controls remain unknown rather than verified secure.",
                "attack_scenario": "A permissive DC policy remains hidden because the relevant exported setting was absent.",
                "mitigation": "Export the missing GPO/registry settings from every domain controller and repeat the assessment.",
                "evidence": {"missing_controls": missing, "incomplete_controls": incomplete,
                             "gap_count": len(gaps), "source_files": paths, "requires_runtime_validation": True},
            })
        return {
            "risks": risks,
            "summary": {
                "input_files": len(paths), "parsed_values": sum(len(items) for items in values.values()),
                "covered_controls": sorted(resolved),
                "missing_controls": missing, "incomplete_controls": incomplete, "gap_count": len(gaps),
                "parse_errors": errors, "finding_count": len(risks),
            },
            "evidence": resolved,
            "observations": [{**row, 'name': row.get('name') or name}
                             for name, records in values.items() for row in records],
            "checks": checks,
        }

    @classmethod
    def _evaluate_records(cls, policy, records, older_server, server2025):
        if policy == 'ldapserverenforceintegrity':
            if older_server and server2025:
                return 'conflicting', 'Conflicting server versions'
            if older_server:
                return 'not_applicable', 'Policy does not apply to this server version'
            if not server2025:
                return 'unknown', 'Server version not verified'
        available = [record for record in records if record.get('status') == 'available']
        if len({cls._int(record.get('value')) for record in available}) > 1:
            return 'conflicting', 'Conflicting values'
        if len(available) != len(records):
            reason = next((row['reason'] for row in records if row.get('reason')), None)
            return 'unknown', reason or 'Evidence was not successfully collected'
        state = cls._policy_state(policy, available[0].get('value'))
        return state, 'Invalid or unsupported policy value' if state == 'unknown' else None

    @classmethod
    def _policy_state(cls, policy, raw):
        value = cls._int(raw)
        enums = {'ldapserverintegrity': {0, 1, 2}, 'ldapserverenforceintegrity': {0, 1},
                 'ldapenforcechannelbinding': {0, 1, 2}, 'requiresecuritysignature': {0, 1},
                 'restrictntlmindomain': {0, 1, 2, 4, 7}, 'restrictreceivingntlmtraffic': {0, 1, 2},
                 'restrictsendingntlmtraffic': {0, 1, 2}}
        if policy in enums and value not in enums[policy]:
            return 'unknown'
        if value is None or value < 0:
            return 'unknown'
        if policy in ('defaultdomainsupportedenctypes', 'supportedencryptiontypes'):
            return 'unknown' if value & ~0x3ff else 'insecure' if value & 4 or not value & 0x18 else 'secure'
        if policy == 'certificatemappingmethods':
            return 'unknown' if value & ~0x1f else 'insecure' if value & 7 else 'secure'
        # Incoming value 1 denies domain accounts; outgoing value 1 is audit only.
        required = {'restrictntlmindomain': 7, 'restrictreceivingntlmtraffic': 1,
                    'restrictsendingntlmtraffic': 2, 'ldapserverintegrity': 2,
                    'ldapserverenforceintegrity': 1, 'ldapenforcechannelbinding': 2,
                    'requiresecuritysignature': 1}
        if policy == 'ldapserverenforceintegrity' and value == 0:
            return 'unknown'  # Disabled enforcement delegates to the legacy setting.
        return 'secure' if value >= required[policy] else 'insecure'

    def _load(self, path: Path) -> dict[str, Any]:
        if not path.is_file():
            raise ValueError("posture evidence path is not a regular file")
        if path.stat().st_size > self.MAX_FILE_BYTES:
            raise ValueError("posture evidence file exceeds the 64 MiB safety limit")
        text = path.read_text(encoding="utf-8-sig")
        if path.suffix.casefold() == ".json" or text.lstrip().startswith(("{", "[")):
            payload = json.loads(text)
            flattened: dict[str, Any] = {}
            self._flatten_json(payload, flattened)
            return flattened
        if path.suffix.casefold() == ".xml" or text.lstrip().startswith("<"):
            return self._load_xml(text)
        values: dict[str, Any] = {}
        for line in text.splitlines():
            match = re.match(r"\s*([^#;][^=:\r\n]+?)\s*(?:=|:)\s*(.*?)\s*$", line)
            if match:
                values[match.group(1)] = match.group(2)
        return values

    @classmethod
    def _flatten_json(cls, value: Any, out: dict[str, Any], prefix: str = "") -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                child_key = f"{prefix}.{key}" if prefix else str(key)
                cls._flatten_json(child, out, child_key)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                cls._flatten_json(child, out, f"{prefix}.{index}")
        else:
            out[prefix] = value

    @staticmethod
    def _load_xml(text: str) -> dict[str, Any]:
        root = ET.fromstring(text)
        values: dict[str, Any] = {}
        for element in root.iter():
            tag = element.tag.rsplit("}", 1)[-1]
            name = element.attrib.get("Name") or element.attrib.get("name")
            if name and (element.text or "").strip():
                values[f"{tag}.{name}"] = element.text.strip()
            for key, value in element.attrib.items():
                values[f"{tag}.{key}"] = value
        return values

    @staticmethod
    def _normalize_key(value: str) -> str:
        return re.sub(r"[^a-z0-9]", "", str(value).casefold())

    @staticmethod
    def _int(value: Any) -> int | None:
        if isinstance(value, bool):
            return int(value)
        text = str(value).strip()
        aliases = {"enabled": 1, "true": 1, "disabled": 0, "false": 0}
        if text.casefold() in aliases:
            return aliases[text.casefold()]
        try:
            return int(text, 0)
        except ValueError:
            return None

    @staticmethod
    def _risk(risk_type: str, severity: str, title: str, description: str,
              affected: str, records: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "type": risk_type, "severity": severity, "title": title, "description": description,
            "affected_object": affected, "object_type": "configuration",
            "impact": "A verified permissive domain-controller policy can enable relay, downgrade, or weak authentication paths.",
            "attack_scenario": "An attacker uses a protocol that the endpoint policy should have required, restricted, or disabled.",
            "mitigation": "Apply the hardened GPO value to every domain controller and verify resultant policy with fresh evidence.",
            "mitre_attack": MITRETechniques.LATERAL_MOVEMENT,
            "evidence": {"posture_values": records, "source": "offline_posture_import"},
        }
