"""
Analysis Registry Module
Single source of truth for analysis steps and risk keys.
Enables adding new analyzers without editing the main entry point.
"""

import time
from typing import Any, Callable, Optional

from core.exceptions import AnalysisError, LDAPConnectionError, LDAPSearchError

# ---------------------------------------------------------------------------
# Risk keys: single source for consolidation and export
# ---------------------------------------------------------------------------

# Keys in analysis results that are lists of risks (for consolidated risk list).
# Order matters for consistency; shadow_admin_risks and acl_escalation_risks
# are built in score_and_consolidate from shadow_admins and acl_escalation_paths.
CONSOLIDATION_RISK_KEYS: tuple[str, ...] = (
    "user_risks",
    "computer_risks",
    "group_risks",
    "identity_protection_risks",
    "kerberos_risks",
    "kerberos_account_security_risks",
    "escalation_paths",
    "acl_risks",
    "comprehensive_acl_risks",
    "legacy_os_risks",
    "kerberoasting_targets",
    "asrep_targets",
    "service_risks",
    "gpo_abuse_risks",
    "dcsync_risks",
    "password_policy_risks",
    "fine_grained_password_policy_risks",
    "trust_risks",
    "certificate_risks",
    "gpp_risks",
    "laps_risks",
    "zerologon_risks",
    "printnightmare_risks",
    "petitpotam_risks",
    "shadow_cred_risks",
    "nopac_risks",
    "domain_security_risks",
    "extended_ldap_risks",
    "password_spray_risks",
    "golden_gmsa_risks",
    "honeypot_risks",
    "stale_objects_risks",
    "adcs_extended_risks",
    "audit_policy_risks",
    "backup_operator_risks",
    "coercion_risks",
    "gmsa_risks",
    "krbtgt_risks",
    "lateral_movement_risks",
    "machine_quota_risks",
    "replication_risks",
    "ldap_directory_exposure_risks",
    "hidden_privilege_risks",
    "hybrid_identity_risks",
    "rodc_attack_surface_risks",
    "delegated_msa_risks",
    "sccm_attack_surface_risks",
    "authentication_policy_risks",
    "key_credential_forensic_risks",
    "windows_laps_v2_risks",
    "certificate_mapping_risks",
    "kerberos_rc4_readiness_risks",
    "adminsdholder_drift_risks",
    "gmsa_reader_graph_risks",
    "adcs_control_plane_risks",
    "trust_security_v2_risks",
    "ad_dns_security_risks",
    "hybrid_identity_v2_risks",
    "attack_graph_v2_risks",
    "event_correlation_risks",
    "posture_evidence_risks",
    "security_control_risks",
    "snapshot_delta_risks",
    "protocol_verification_risks",
    "shared_file_risks",
    "organization_risks",
)

# Mapping: export_data key -> analysis key (for JSON export).
# Covers all analysis-derived keys in the JSON export; renames use different export key.
EXPORT_KEY_TO_ANALYSIS_KEY: dict[str, str] = {
    "protocol_verification_risks": "protocol_verification_risks",
    "shared_file_risks": "shared_file_risks",
    "organization_risks": "organization_risks",
    "governance": "governance",
    "user_risks": "user_risks",
    "computer_risks": "computer_risks",
    "group_risks": "group_risks",
    "kerberos_risks": "kerberos_risks",
    "escalation_paths": "escalation_paths",
    "acl_risks": "acl_risks",
    "comprehensive_acl_risks": "comprehensive_acl_risks",
    "misconfig_findings": "misconfig_findings",
    "kerberoasting_targets": "kerberoasting_targets",
    "asrep_targets": "asrep_targets",
    "service_risks": "service_risks",
    "gpo_abuse_risks": "gpo_abuse_risks",
    "dcsync_risks": "dcsync_risks",
    "password_policy_risks": "password_policy_risks",
    "identity_protection_risks": "identity_protection_risks",
    "kerberos_account_security_risks": "kerberos_account_security_risks",
    "fine_grained_password_policy_risks": "fine_grained_password_policy_risks",
    "trust_risks": "trust_risks",
    "certificate_risks": "certificate_risks",
    "gpp_risks": "gpp_risks",
    "laps_risks": "laps_risks",
    "zerologon_risks": "zerologon_risks",
    "printnightmare_risks": "printnightmare_risks",
    "petitpotam_risks": "petitpotam_risks",
    "shadow_credentials_risks": "shadow_cred_risks",
    "nopac_risks": "nopac_risks",
    "domain_security_risks": "domain_security_risks",
    "extended_ldap_risks": "extended_ldap_risks",
    "legacy_os_data": "legacy_os_results",
    "acl_security_data": "acl_security_results",
    "shadow_admins": "shadow_admins",
    "acl_escalation_paths": "acl_escalation_paths",
    "tier_data": "tier_data",
    "password_spray_risks": "password_spray_risks",
    "golden_gmsa_risks": "golden_gmsa_risks",
    "honeypot_risks": "honeypot_risks",
    "stale_objects_risks": "stale_objects_risks",
    "adcs_extended_risks": "adcs_extended_risks",
    "audit_policy_risks": "audit_policy_risks",
    "backup_operator_risks": "backup_operator_risks",
    "coercion_risks": "coercion_risks",
    "gmsa_risks": "gmsa_risks",
    "krbtgt_risks": "krbtgt_risks",
    "lateral_movement_risks": "lateral_movement_risks",
    "machine_quota_risks": "machine_quota_risks",
    "replication_risks": "replication_risks",
    "ldap_directory_exposure_risks": "ldap_directory_exposure_risks",
    "hidden_privilege_risks": "hidden_privilege_risks",
    "hybrid_identity_risks": "hybrid_identity_risks",
    "rodc_attack_surface_risks": "rodc_attack_surface_risks",
    "delegated_msa_risks": "delegated_msa_risks",
    "sccm_attack_surface_risks": "sccm_attack_surface_risks",
    "authentication_policy_risks": "authentication_policy_risks",
    "key_credential_forensic_risks": "key_credential_forensic_risks",
    "windows_laps_v2_risks": "windows_laps_v2_risks",
    "certificate_mapping_risks": "certificate_mapping_risks",
    "kerberos_rc4_readiness_risks": "kerberos_rc4_readiness_risks",
    "adminsdholder_drift_risks": "adminsdholder_drift_risks",
    "gmsa_reader_graph_risks": "gmsa_reader_graph_risks",
    "gmsa_reader_graph": "gmsa_reader_graph",
    "adcs_control_plane_risks": "adcs_control_plane_risks",
    "adcs_control_plane_graph": "adcs_control_plane_graph",
    "trust_security_v2_risks": "trust_security_v2_risks",
    "trust_security_v2_graph": "trust_security_v2_graph",
    "ad_dns_security_risks": "ad_dns_security_risks",
    "ad_dns_security_graph": "ad_dns_security_graph",
    "hybrid_identity_v2_risks": "hybrid_identity_v2_risks",
    "hybrid_identity_v2_graph": "hybrid_identity_v2_graph",
    "attack_graph_v2_risks": "attack_graph_v2_risks",
    "attack_graph_v2": "attack_graph_v2",
    "event_correlation_risks": "event_correlation_risks",
    "event_correlation": "event_correlation",
    "posture_evidence_risks": "posture_evidence_risks",
    "posture_evidence": "posture_evidence",
    "security_control_risks": "security_control_risks",
    "security_control_observations": "security_control_observations",
    "security_control_targets": "security_control_targets",
    "snapshot_delta_risks": "snapshot_delta_risks",
    "snapshot_delta": "snapshot_delta",
    "domain_admin_takeover": "domain_admin_takeover",
}


def get_consolidated_risk_lists(analysis: dict[str, Any]) -> list[Any]:
    """Return risk lists from analysis in registry order for consolidation."""
    return [analysis.get(k, []) for k in CONSOLIDATION_RISK_KEYS]


def _risk_fingerprint(risk: dict[str, Any]) -> tuple[str, str, str]:
    """Stable identity for a finding without serializing the full evidence blob."""
    return (
        str(risk.get("type") or ""),
        str(risk.get("affected_object") or ""),
        str(risk.get("trustee") or risk.get("object_dn") or ""),
    )


def deduplicate_risks(risks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Remove duplicate findings, duplicate EOL rows, and overlapping SPN reports."""
    unique_risks: list[dict[str, Any]] = []
    exact_fingerprints: set[tuple[str, str, str]] = set()
    eol_objects: set[tuple[Any, Any]] = set()
    kerberoast_objects = {
        (risk.get("object_type"), risk.get("affected_object"))
        for risk in risks
        if risk.get("type") == "kerberoasting_target"
    }
    asrep_objects = {
        risk.get("affected_object")
        for risk in risks
        if risk.get("type") == "asrep_roasting_target"
    }
    unconstrained_computers = {
        risk.get("affected_object")
        for risk in risks
        if risk.get("type") == "unconstrained_delegation"
    }
    dcsync_names: set[str] = set()
    dcsync_sids: set[str] = set()
    for risk in risks:
        if risk.get("type") != "dcsync_rights":
            continue
        name = str(risk.get("affected_object") or "").casefold()
        if name:
            dcsync_names.add(name)
        sid = str((risk.get("evidence") or {}).get("trustee_sid") or "").casefold()
        if sid:
            dcsync_sids.add(sid)
    broad_constrained = {
        (str(item.get("object_type") or "").casefold(), str(item.get("affected_object") or "").casefold())
        for item in risks
        if item.get("type") == "computer_broad_constrained_delegation"
    }

    for risk in risks:
        fingerprint = _risk_fingerprint(risk)
        if fingerprint in exact_fingerprints:
            continue

        if risk.get("type") == "eol_operating_system":
            eol_key = (risk.get("object_type"), risk.get("affected_object"))
            if eol_key in eol_objects:
                continue
            eol_objects.add(eol_key)

        if (
            risk.get("type") == "user_with_spn"
            and (risk.get("object_type"), risk.get("affected_object")) in kerberoast_objects
        ):
            continue
        if (
            risk.get("type") == "spn_privilege_escalation"
            and (risk.get("object_type"), risk.get("affected_object")) in kerberoast_objects
        ):
            continue
        if risk.get("type") == "kerberos_preauth_disabled" and risk.get("affected_object") in asrep_objects:
            continue
        if (
            risk.get("type") == "computer_unconstrained_delegation"
            and risk.get("affected_object") in unconstrained_computers
        ):
            continue
        if risk.get("type") == "constrained_delegation":
            constrained_key = (
                str(risk.get("object_type") or "").casefold(),
                str(risk.get("affected_object") or "").casefold(),
            )
            if constrained_key in broad_constrained:
                continue
        if risk.get("type") in {
            "acl_ds_replication_get_changes",
            "acl_ds_replication_get_changes_all",
        } and (risk.get("evidence") or {}).get("dcsync_pair_complete"):
            trustee = str(risk.get("trustee") or "").casefold()
            display = str(risk.get("trustee_display_name") or "").casefold()
            if trustee in dcsync_sids or display in dcsync_names:
                continue

        exact_fingerprints.add(fingerprint)
        unique_risks.append(risk)

    return unique_risks


def build_export_analysis_slice(analysis: dict[str, Any]) -> dict[str, Any]:
    """Build the analysis portion of JSON export from analysis dict."""
    out: dict[str, Any] = {}
    dict_only_keys = {
        "legacy_os_data", "acl_security_data", "tier_data", "domain_admin_takeover",
        "gmsa_reader_graph", "adcs_control_plane_graph", "trust_security_v2_graph",
        "ad_dns_security_graph", "hybrid_identity_v2_graph", "attack_graph_v2",
        "event_correlation", "posture_evidence", "snapshot_delta", "governance",
    }
    for export_key, analysis_key in EXPORT_KEY_TO_ANALYSIS_KEY.items():
        default: Any = None if export_key in dict_only_keys else []
        out[export_key] = analysis.get(analysis_key, default)
    return out


# ---------------------------------------------------------------------------
# Analysis step: (description, runner)
# Runner: (ldap_conn, data) -> dict to merge into results
# ---------------------------------------------------------------------------

def _run_user_risks(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.user_risks import UserRiskAnalyzer
    users = data["users"]
    analyzer = UserRiskAnalyzer()
    return {"user_risks": analyzer.analyze(users, data.get("groups") or [])}


def _run_computer_risks(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.computer_risks import ComputerRiskAnalyzer
    analyzer = ComputerRiskAnalyzer()
    return {"computer_risks": analyzer.analyze(data["computers"])}


def _run_legacy_os(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.legacy_os_analyzer import LegacyOSAnalyzer
    analyzer = LegacyOSAnalyzer()
    res = analyzer.analyze(data["computers"])
    return {"legacy_os_results": res, "legacy_os_risks": res.get("risks", [])}


def _run_group_risks(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.group_risks import GroupRiskAnalyzer
    analyzer = GroupRiskAnalyzer()
    return {"group_risks": analyzer.analyze(data["groups"], data["users"])}


def _run_identity_protection(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.identity_protection_analyzer import IdentityProtectionAnalyzer
    analyzer = IdentityProtectionAnalyzer()
    return {"identity_protection_risks": analyzer.analyze(data["users"])}


def _run_kerberos(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.kerberos_delegation import KerberosDelegationAnalyzer
    analyzer = KerberosDelegationAnalyzer()
    risks = analyzer.analyze(data["users"], data["computers"])
    return {"kerberos_risks": risks}


def _run_kerberos_account_security(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.kerberos_account_security_analyzer import KerberosAccountSecurityAnalyzer
    analyzer = KerberosAccountSecurityAnalyzer()
    return {
        "kerberos_account_security_risks": analyzer.analyze(
            data["users"], data["computers"]
        )
    }


def _run_escalation(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.privilege_escalation import PrivilegeEscalationAnalyzer
    analyzer = PrivilegeEscalationAnalyzer()
    return {"escalation_paths": analyzer.analyze(data["users"], data["groups"], data["computers"])}


def _run_acl_legacy(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from core.collectors.acl_collector import ACLCollector
    collector = ACLCollector(ldap_conn)
    risks = collector.collect_acl_risks(data["users"], data["groups"], data["computers"])
    return {"acl_risks": risks}


def _run_acl_security(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.acl_security_analyzer import ACLSecurityAnalyzer
    analyzer = ACLSecurityAnalyzer(ldap_conn)
    res = analyzer.analyze(data["users"], data["groups"], data["computers"])
    return {
        "acl_security_results": res,
        "comprehensive_acl_risks": res.get("acl_risks", []),
        "shadow_admins": res.get("shadow_admins", []),
        "acl_escalation_paths": res.get("privilege_escalation_paths", []),
        "inheritance_risks": res.get("inheritance_risks", []),
    }


def _run_misconfig(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.misconfiguration_checklist import MisconfigurationChecker
    checker = MisconfigurationChecker()
    return {"misconfig_findings": checker.check(
        data["users"], data["groups"], data["computers"], data["gpos"]
    )}


def _run_kerberoasting(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.kerberoasting_detector import KerberoastingDetector
    detector = KerberoastingDetector()
    return {
        "kerberoasting_targets": detector.detect_kerberoasting_targets(data["users"]),
        "asrep_targets": detector.detect_asrep_roasting_targets(data["users"]),
    }


def _run_service_accounts(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.service_account_analyzer import ServiceAccountAnalyzer
    analyzer = ServiceAccountAnalyzer()
    return {"service_risks": analyzer.analyze_service_accounts(data["users"])}


def _run_gpo_abuse(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.gpo_abuse_analyzer import GPOAbuseAnalyzer
    analyzer = GPOAbuseAnalyzer()
    return {"gpo_abuse_risks": analyzer.analyze_gpo_risks(data["gpos"], data["users"], data["groups"])}


def _run_dcsync(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.dcsync_analyzer import DCSyncAnalyzer
    analyzer = DCSyncAnalyzer(ldap_conn)
    return {"dcsync_risks": analyzer.analyze_dcsync_rights(data["users"], data["groups"])}


def _run_password_policy(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.password_policy_analyzer import PasswordPolicyAnalyzer
    analyzer = PasswordPolicyAnalyzer(ldap_conn)
    return {"password_policy_risks": analyzer.analyze_password_policy()}


def _run_fine_grained_password_policy(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.fine_grained_password_policy_analyzer import FineGrainedPasswordPolicyAnalyzer
    analyzer = FineGrainedPasswordPolicyAnalyzer(ldap_conn)
    return {"fine_grained_password_policy_risks": analyzer.analyze()}


def _run_trust(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.trust_analyzer import TrustAnalyzer
    analyzer = TrustAnalyzer(ldap_conn)
    return {"trust_risks": analyzer.analyze_trusts()}


def _run_certificate(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.certificate_analyzer import CertificateAnalyzer
    analyzer = CertificateAnalyzer(ldap_conn, data.get("users") or [], data.get("groups") or [])
    return {"certificate_risks": analyzer.analyze_certificate_services()}


def _run_gpp(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.gpp_password_extractor import GPPPasswordExtractor
    extractor = GPPPasswordExtractor(ldap_conn)
    return {"gpp_risks": extractor.analyze_gpp_passwords(data["gpos"])}


def _run_laps(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.laps_analyzer import LAPSAnalyzer
    analyzer = LAPSAnalyzer(ldap_conn)
    return {"laps_risks": analyzer.analyze_laps(data["computers"], data["users"], data["groups"])}


def _run_vulnerability(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.vulnerability_scanner import VulnerabilityScanner
    scanner = VulnerabilityScanner(ldap_conn)
    return {
        "zerologon_risks": scanner.scan_zerologon(data["computers"]),
        "printnightmare_risks": scanner.scan_printnightmare(data["computers"]),
        "petitpotam_risks": scanner.scan_petitpotam(data["computers"]),
        "shadow_cred_risks": scanner.scan_shadow_credentials(data["users"]),
        "nopac_risks": scanner.scan_nopac(data["computers"]),
    }


def _run_domain_security(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.domain_security_analyzer import DomainSecurityAnalyzer
    analyzer = DomainSecurityAnalyzer(ldap_conn)
    return {"domain_security_risks": analyzer.analyze_domain_security(gpos=data["gpos"])}


def _run_extended_ldap(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.extended_ldap_analyzer import ExtendedLDAPAnalyzer
    analyzer = ExtendedLDAPAnalyzer(ldap_conn)
    return {"extended_ldap_risks": analyzer.analyze_all(
        data["users"], data["computers"], data["groups"], data["gpos"]
    )}


def _run_tier(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.tier_analyzer import TierAnalyzer
    analyzer = TierAnalyzer()
    return {"tier_data": analyzer.analyze_tiers(data["users"], data["computers"], data["groups"])}


def _run_password_spray(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.password_spray_risk_analyzer import PasswordSprayRiskAnalyzer
    analyzer = PasswordSprayRiskAnalyzer(ldap_conn)
    return {"password_spray_risks": analyzer.analyze(data["users"])}


def _run_golden_gmsa(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.golden_gmsa_analyzer import GoldenGMSAAnalyzer
    analyzer = GoldenGMSAAnalyzer(ldap_conn)
    return {"golden_gmsa_risks": analyzer.analyze()}


def _run_honeypot(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.honeypot_detector import HoneypotDetector
    detector = HoneypotDetector()
    return {"honeypot_risks": detector.analyze(data["users"], data["groups"])}


def _run_stale_objects(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.stale_objects_analyzer import StaleObjectsAnalyzer
    analyzer = StaleObjectsAnalyzer(ldap_conn)
    return {"stale_objects_risks": analyzer.analyze(data["users"], data["computers"], data["groups"])}


def _run_adcs_extended(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.ad_cs_extended_analyzer import ADCSExtendedAnalyzer
    analyzer = ADCSExtendedAnalyzer(ldap_conn)
    return {"adcs_extended_risks": analyzer.analyze(data.get("users") or [], data.get("groups") or [])}


def _run_audit_policy(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.audit_policy_analyzer import AuditPolicyAnalyzer
    analyzer = AuditPolicyAnalyzer(ldap_conn)
    return {"audit_policy_risks": analyzer.analyze(data["groups"])}


def _run_backup_operator(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.backup_operator_analyzer import BackupOperatorAnalyzer
    analyzer = BackupOperatorAnalyzer()
    return {"backup_operator_risks": analyzer.analyze(data["users"], data["groups"])}


def _run_coerce(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.coerce_attack_analyzer import CoerceAttackAnalyzer
    analyzer = CoerceAttackAnalyzer(ldap_conn)
    return {"coercion_risks": analyzer.analyze(data["computers"])}


def _run_gmsa(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.gmsa_analyzer import GMSAAnalyzer
    analyzer = GMSAAnalyzer(ldap_conn)
    return {"gmsa_risks": analyzer.analyze(data["users"])}


def _run_krbtgt(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.krbtgt_health_analyzer import KRBTGTHealthAnalyzer
    analyzer = KRBTGTHealthAnalyzer(ldap_conn)
    return {"krbtgt_risks": analyzer.analyze()}


def _run_lateral_movement(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.lateral_movement_analyzer import LateralMovementAnalyzer
    analyzer = LateralMovementAnalyzer()
    return {"lateral_movement_risks": analyzer.analyze(data["users"], data["computers"], data["groups"])}


def _run_machine_quota(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.machine_quota_analyzer import MachineQuotaAnalyzer
    analyzer = MachineQuotaAnalyzer(ldap_conn)
    return {"machine_quota_risks": analyzer.analyze()}


def _run_replication(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.replication_metadata_analyzer import ReplicationMetadataAnalyzer
    analyzer = ReplicationMetadataAnalyzer(ldap_conn)
    return {"replication_risks": analyzer.analyze(data["users"], data["groups"])}


def _run_ldap_directory_exposure(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.ldap_directory_exposure_analyzer import LDAPDirectoryExposureAnalyzer
    analyzer = LDAPDirectoryExposureAnalyzer(ldap_conn)
    return {"ldap_directory_exposure_risks": analyzer.analyze(data.get("users") or [])}


def _run_hidden_privilege(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.hidden_privilege_analyzer import HiddenPrivilegeAnalyzer
    analyzer = HiddenPrivilegeAnalyzer()
    return {
        "hidden_privilege_risks": analyzer.analyze(data["users"], data["computers"], data["groups"])
    }


def _run_hybrid_identity(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.hybrid_identity_analyzer import HybridIdentityAnalyzer
    analyzer = HybridIdentityAnalyzer(ldap_conn)
    return {"hybrid_identity_risks": analyzer.analyze(data["users"], data["computers"])}


def _run_rodc_attack_surface(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.rodc_attack_surface_analyzer import RODCAttackSurfaceAnalyzer
    analyzer = RODCAttackSurfaceAnalyzer(ldap_conn)
    return {"rodc_attack_surface_risks": analyzer.analyze(data["computers"], data["groups"])}


def _run_delegated_msa(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.delegated_msa_analyzer import DelegatedMSAAnalyzer
    analyzer = DelegatedMSAAnalyzer(ldap_conn)
    return {"delegated_msa_risks": analyzer.analyze()}


def _run_sccm_attack_surface(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.sccm_attack_surface_analyzer import SCCMAttackSurfaceAnalyzer
    analyzer = SCCMAttackSurfaceAnalyzer(ldap_conn)
    return {"sccm_attack_surface_risks": analyzer.analyze()}


def _run_authentication_policy(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.authentication_policy_analyzer import AuthenticationPolicyAnalyzer
    analyzer = AuthenticationPolicyAnalyzer(ldap_conn)
    return {"authentication_policy_risks": analyzer.analyze(data["users"])}


def _run_key_credential_forensics(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.key_credential_analyzer import KeyCredentialAnalyzer
    analyzer = KeyCredentialAnalyzer(ldap_conn)
    return {"key_credential_forensic_risks": analyzer.analyze()}


def _run_windows_laps_v2(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.laps_v2_analyzer import WindowsLAPSV2Analyzer
    analyzer = WindowsLAPSV2Analyzer(ldap_conn)
    return {"windows_laps_v2_risks": analyzer.analyze(data["computers"])}


def _run_certificate_mapping(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.certificate_mapping_analyzer import CertificateMappingAnalyzer
    analyzer = CertificateMappingAnalyzer(ldap_conn)
    return {"certificate_mapping_risks": analyzer.analyze()}


def _run_kerberos_rc4_readiness(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.kerberos_rc4_analyzer import KerberosRC4ReadinessAnalyzer
    analyzer = KerberosRC4ReadinessAnalyzer(ldap_conn)
    return {
        "kerberos_rc4_readiness_risks": analyzer.analyze(
            data["users"], data["computers"]
        )
    }


def _run_adminsdholder_drift(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.adminsdholder_analyzer import AdminSDHolderAnalyzer
    analyzer = AdminSDHolderAnalyzer(ldap_conn)
    return {
        "adminsdholder_drift_risks": analyzer.analyze(
            data["users"], data["groups"]
        )
    }


def _run_gmsa_reader_graph(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.gmsa_reader_graph_analyzer import GMSAReaderGraphAnalyzer
    result = GMSAReaderGraphAnalyzer(ldap_conn).analyze(
        data["users"], data["groups"], data["computers"]
    )
    return {"gmsa_reader_graph_risks": result["risks"], "gmsa_reader_graph": result["graph"]}


def _run_adcs_control_plane(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.adcs_control_plane_analyzer import ADCSControlPlaneAnalyzer
    result = ADCSControlPlaneAnalyzer(ldap_conn).analyze(data["users"], data["groups"])
    return {"adcs_control_plane_risks": result["risks"], "adcs_control_plane_graph": result["graph"]}


def _run_trust_security_v2(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.trust_security_v2_analyzer import TrustSecurityV2Analyzer
    result = TrustSecurityV2Analyzer(ldap_conn).analyze()
    return {"trust_security_v2_risks": result["risks"], "trust_security_v2_graph": result["graph"]}


def _run_ad_dns_security(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.ad_dns_security_analyzer import ADDNSSecurityAnalyzer
    result = ADDNSSecurityAnalyzer(ldap_conn).analyze()
    return {"ad_dns_security_risks": result["risks"], "ad_dns_security_graph": result["graph"]}


def _run_hybrid_identity_v2(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.hybrid_identity_v2_analyzer import HybridIdentityV2Analyzer
    result = HybridIdentityV2Analyzer(ldap_conn).analyze(data["users"], data["computers"])
    return {"hybrid_identity_v2_risks": result["risks"], "hybrid_identity_v2_graph": result["graph"]}


def _run_attack_graph_v2(ldap_conn: Any, data: dict[str, Any]) -> dict[str, Any]:
    from analysis.attack_graph_v2_analyzer import AttackGraphV2Analyzer
    result = AttackGraphV2Analyzer().analyze(
        data["users"], data["groups"], data["computers"], data.get("_analysis_results") or {}
    )
    return {"attack_graph_v2_risks": result["risks"], "attack_graph_v2": result["graph"]}


# (key, description, runner) for each analysis step.
ANALYSIS_STEP_REGISTRY: list[tuple[str, str, Callable[[Any, dict[str, Any]], dict[str, Any]]]] = [
    ("user_risks", "User risk analysis", _run_user_risks),
    ("computer_risks", "Computer risk analysis", _run_computer_risks),
    ("legacy_os", "Legacy OS analysis", _run_legacy_os),
    ("group_risks", "Group risk analysis", _run_group_risks),
    ("identity_protection", "Privileged identity protection analysis", _run_identity_protection),
    ("kerberos_delegation", "Kerberos delegation analysis", _run_kerberos),
    (
        "kerberos_account_security",
        "Kerberos account encryption and delegation protection analysis",
        _run_kerberos_account_security,
    ),
    ("privilege_escalation", "Privilege escalation analysis", _run_escalation),
    ("acl_legacy", "ACL analysis (legacy)", _run_acl_legacy),
    ("acl_security", "Comprehensive ACL security analysis", _run_acl_security),
    ("misconfiguration", "Misconfiguration checklist", _run_misconfig),
    ("kerberoasting", "Kerberoasting and AS-REP roasting detection", _run_kerberoasting),
    ("service_accounts", "Service account analysis", _run_service_accounts),
    ("gpo_abuse", "GPO abuse analysis", _run_gpo_abuse),
    ("dcsync", "DCSync rights analysis", _run_dcsync),
    ("password_policy", "Password policy analysis", _run_password_policy),
    (
        "fine_grained_password_policy",
        "Fine-grained password policy override analysis",
        _run_fine_grained_password_policy,
    ),
    ("trusts", "Trust relationship analysis", _run_trust),
    ("certificate_services", "AD Certificate Services analysis", _run_certificate),
    ("gpp_passwords", "GPP password extraction", _run_gpp),
    ("laps", "LAPS analysis", _run_laps),
    ("vulnerability_scan", "Vulnerability scanning", _run_vulnerability),
    ("domain_security", "Domain security analysis", _run_domain_security),
    ("extended_ldap", "Extended LDAP analysis", _run_extended_ldap),
    ("tier_model", "TIER model assessment", _run_tier),
    ("password_spray", "Password spray risk analysis", _run_password_spray),
    ("golden_gmsa", "Golden gMSA analysis", _run_golden_gmsa),
    ("honeypot", "Honeypot/deception detection", _run_honeypot),
    ("stale_objects", "Stale objects analysis", _run_stale_objects),
    ("adcs_extended", "Extended AD CS analysis (ESC5-14)", _run_adcs_extended),
    ("audit_policy", "Audit policy analysis", _run_audit_policy),
    ("backup_operators", "Backup Operators and sensitive groups", _run_backup_operator),
    ("coercion", "Coercion attack surface analysis", _run_coerce),
    ("gmsa", "gMSA configuration analysis", _run_gmsa),
    ("krbtgt", "KRBTGT health analysis", _run_krbtgt),
    ("lateral_movement", "Lateral movement analysis", _run_lateral_movement),
    ("machine_quota", "Machine account quota analysis", _run_machine_quota),
    ("replication_metadata", "Replication metadata analysis", _run_replication),
    ("ldap_directory_exposure", "LDAP directory exposure and anonymous enumeration", _run_ldap_directory_exposure),
    ("hidden_privilege", "Hidden privilege and primary-group analysis", _run_hidden_privilege),
    ("hybrid_identity", "Hybrid identity (Entra Connect, Seamless SSO, ADFS)", _run_hybrid_identity),
    ("rodc_attack_surface", "RODC password-replication attack surface", _run_rodc_attack_surface),
    ("delegated_msa", "Delegated MSA / BadSuccessor analysis", _run_delegated_msa),
    ("sccm_attack_surface", "SCCM System Management attack surface", _run_sccm_attack_surface),
    ("authentication_policy", "Authentication Policy and Silo analysis", _run_authentication_policy),
    ("key_credential_forensics", "KeyCredentialLink forensic analysis", _run_key_credential_forensics),
    ("windows_laps_v2", "Windows LAPS encryption and recovery analysis", _run_windows_laps_v2),
    ("certificate_mapping", "Strong certificate mapping analysis", _run_certificate_mapping),
    ("kerberos_rc4_readiness", "Kerberos RC4 retirement readiness analysis", _run_kerberos_rc4_readiness),
    ("adminsdholder_drift", "AdminSDHolder and SDProp drift analysis", _run_adminsdholder_drift),
    ("gmsa_reader_graph", "gMSA effective password-reader graph", _run_gmsa_reader_graph),
    ("adcs_control_plane", "AD CS control-plane ACL graph", _run_adcs_control_plane),
    ("trust_security_v2", "Trust Security v2 analysis", _run_trust_security_v2),
    ("ad_dns_security", "AD-integrated DNS security analysis", _run_ad_dns_security),
    ("hybrid_identity_v2", "Hybrid identity control-plane analysis", _run_hybrid_identity_v2),
    ("attack_graph_v2", "Evidence-based Tier-0 attack graph", _run_attack_graph_v2),
]

# Backward-compatible view used by existing tests and external imports.
ANALYSIS_STEPS: list[tuple[str, Callable[[Any, dict[str, Any]], dict[str, Any]]]] = [
    (description, runner) for _, description, runner in ANALYSIS_STEP_REGISTRY
]

ANALYSIS_STEP_DEFAULTS: dict[str, dict[str, Any]] = {
    "user_risks": {"user_risks": []},
    "computer_risks": {"computer_risks": []},
    "legacy_os": {
        "legacy_os_results": {"total_count": 0, "eol_count": 0, "risks": []},
        "legacy_os_risks": [],
    },
    "group_risks": {"group_risks": []},
    "identity_protection": {"identity_protection_risks": []},
    "kerberos_delegation": {"kerberos_risks": []},
    "kerberos_account_security": {"kerberos_account_security_risks": []},
    "privilege_escalation": {"escalation_paths": []},
    "acl_legacy": {"acl_risks": []},
    "acl_security": {
        "acl_security_results": {
            "acl_risks": [],
            "shadow_admins": [],
            "privilege_escalation_paths": [],
            "inheritance_risks": [],
            "total_risks": 0,
            "critical_risks": 0,
            "high_risks": 0,
        },
        "comprehensive_acl_risks": [],
        "shadow_admins": [],
        "acl_escalation_paths": [],
        "inheritance_risks": [],
    },
    "misconfiguration": {"misconfig_findings": []},
    "kerberoasting": {"kerberoasting_targets": [], "asrep_targets": []},
    "service_accounts": {"service_risks": []},
    "gpo_abuse": {"gpo_abuse_risks": []},
    "dcsync": {"dcsync_risks": []},
    "password_policy": {"password_policy_risks": []},
    "fine_grained_password_policy": {"fine_grained_password_policy_risks": []},
    "trusts": {"trust_risks": []},
    "certificate_services": {"certificate_risks": []},
    "gpp_passwords": {"gpp_risks": []},
    "laps": {"laps_risks": []},
    "vulnerability_scan": {
        "zerologon_risks": [],
        "printnightmare_risks": [],
        "petitpotam_risks": [],
        "shadow_cred_risks": [],
        "nopac_risks": [],
    },
    "domain_security": {"domain_security_risks": []},
    "extended_ldap": {"extended_ldap_risks": []},
    "tier_model": {"tier_data": {}},
    "password_spray": {"password_spray_risks": []},
    "golden_gmsa": {"golden_gmsa_risks": []},
    "honeypot": {"honeypot_risks": []},
    "stale_objects": {"stale_objects_risks": []},
    "adcs_extended": {"adcs_extended_risks": []},
    "audit_policy": {"audit_policy_risks": []},
    "backup_operators": {"backup_operator_risks": []},
    "coercion": {"coercion_risks": []},
    "gmsa": {"gmsa_risks": []},
    "krbtgt": {"krbtgt_risks": []},
    "lateral_movement": {"lateral_movement_risks": []},
    "machine_quota": {"machine_quota_risks": []},
    "replication_metadata": {"replication_risks": []},
    "ldap_directory_exposure": {"ldap_directory_exposure_risks": []},
    "hidden_privilege": {"hidden_privilege_risks": []},
    "hybrid_identity": {"hybrid_identity_risks": []},
    "rodc_attack_surface": {"rodc_attack_surface_risks": []},
    "delegated_msa": {"delegated_msa_risks": []},
    "sccm_attack_surface": {"sccm_attack_surface_risks": []},
    "authentication_policy": {"authentication_policy_risks": []},
    "key_credential_forensics": {"key_credential_forensic_risks": []},
    "windows_laps_v2": {"windows_laps_v2_risks": []},
    "certificate_mapping": {"certificate_mapping_risks": []},
    "kerberos_rc4_readiness": {"kerberos_rc4_readiness_risks": []},
    "adminsdholder_drift": {"adminsdholder_drift_risks": []},
    "gmsa_reader_graph": {"gmsa_reader_graph_risks": [], "gmsa_reader_graph": {}},
    "adcs_control_plane": {"adcs_control_plane_risks": [], "adcs_control_plane_graph": {}},
    "trust_security_v2": {"trust_security_v2_risks": [], "trust_security_v2_graph": {}},
    "ad_dns_security": {"ad_dns_security_risks": [], "ad_dns_security_graph": {}},
    "hybrid_identity_v2": {"hybrid_identity_v2_risks": [], "hybrid_identity_v2_graph": {}},
    "attack_graph_v2": {"attack_graph_v2_risks": [], "attack_graph_v2": {}},
}

FAST_PROFILE_EXCLUDED: set[str] = {
    "acl_legacy",
    "acl_security",
    "extended_ldap",
    "adcs_extended",
    "coercion",
    "replication_metadata",
    "adminsdholder_drift",
    "adcs_control_plane",
    "ad_dns_security",
    "attack_graph_v2",
}


def get_analysis_step_keys() -> tuple[str, ...]:
    """Return valid analysis step keys for CLI validation."""
    return tuple(key for key, _, _ in ANALYSIS_STEP_REGISTRY)


def _selected_analysis_steps(
    profile: str,
    skip_keys: Optional[list[str]],
) -> list[tuple[str, str, Callable[[Any, dict[str, Any]], dict[str, Any]]]]:
    """Return analysis steps selected by profile and explicit skip keys."""
    skip_set = set(skip_keys or [])
    if profile == "fast":
        skip_set.update(FAST_PROFILE_EXCLUDED)
    selected = [
        (key, description, runner)
        for key, description, runner in ANALYSIS_STEP_REGISTRY
        if key not in skip_set
    ]
    selected_keys = {key for key, _, _ in selected}
    if "acl_security" in selected_keys:
        selected = [step for step in selected if step[0] != "acl_legacy"]
    return selected


def _defaults_for_skipped_steps(
    selected_keys: set[str],
) -> dict[str, Any]:
    """Return empty result values for skipped analysis steps."""
    defaults: dict[str, Any] = {}
    for key, _, _ in ANALYSIS_STEP_REGISTRY:
        if key not in selected_keys:
            defaults.update(ANALYSIS_STEP_DEFAULTS.get(key, {}))
    return defaults


def run_all_analyses(
    ldap_conn: Any,
    data: dict[str, Any],
    *,
    progress_callback: Optional[Callable[[str, dict[str, Any], Optional[float]], None]] = None,
    status_callback: Optional[Callable[[str], None]] = None,
    profile: str = "full",
    skip_keys: Optional[list[str]] = None,
) -> dict[str, Any]:
    """
    Run all registered analysis steps and return merged results.
    Optionally call progress_callback(description, step_result) after each step.
    """
    selected_steps = _selected_analysis_steps(profile, skip_keys)
    selected_keys = {key for key, _, _ in selected_steps}
    results: dict[str, Any] = _defaults_for_skipped_steps(selected_keys)
    explicit_skip = set(skip_keys or [])
    skipped_steps: dict[str, str] = {}
    for key, _, _ in ANALYSIS_STEP_REGISTRY:
        if key in selected_keys:
            continue
        if key in explicit_skip:
            skipped_steps[key] = "explicit_skip"
        elif profile == "fast" and key in FAST_PROFILE_EXCLUDED:
            skipped_steps[key] = "fast_profile"
        elif key == "acl_legacy" and "acl_security" in selected_keys:
            skipped_steps[key] = "superseded_by_acl_security"
        else:
            skipped_steps[key] = "skipped"
    results['analysis_execution'] = {
        'profile': profile, 'completed_steps': [], 'partial_steps': {},
        'skipped_steps': skipped_steps,
    }

    for key, description, runner in selected_steps:
        if status_callback:
            status_callback(description)
        start_time = time.perf_counter()
        failures_before = _query_failure_count(ldap_conn)
        try:
            step_data = dict(data)
            step_data["_analysis_results"] = results
            step_result = runner(ldap_conn, step_data)
        except (KeyboardInterrupt, SystemExit):
            raise
        except (AnalysisError, LDAPSearchError, LDAPConnectionError):
            raise
        except Exception as exc:
            raise AnalysisError(
                f"Unexpected failure in analysis step {key!r} ({description}): {exc}"
            ) from exc
        duration = time.perf_counter() - start_time
        results.update(step_result)
        results['analysis_execution']['completed_steps'].append(key)
        failed_queries = _query_failure_count(ldap_conn) - failures_before
        if failed_queries > 0:
            results['analysis_execution']['partial_steps'][key] = {'failed_queries': failed_queries}
        if progress_callback:
            progress_callback(description, step_result, duration)
    return results


def _query_failure_count(ldap_conn: Any) -> int:
    """Include swallowed LDAP failures, even after the bounded ledger fills up."""
    count = getattr(ldap_conn, 'query_failure_count', None)
    if isinstance(count, int):
        return count
    records = getattr(ldap_conn, 'query_audit', None)
    return sum(row.get('status') == 'failed' for row in records) if isinstance(records, list) else 0
