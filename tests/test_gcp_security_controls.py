"""
Tests for GCP Security Controls Platform.
22 test cases covering SCC, VPC firewall, IAM, and Cloud Armor.
"""

import pytest
from datetime import datetime, timezone

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gcp_security_controls import (
    SCCFinding, FirewallRule, IAMBinding,
    SecurityCommandCenterClient, VPCFirewallAuditor,
    IAMPolicyAnalyser, CloudArmorWAFManager,
    Severity, FindingState,
)


# ────────────────────────────────────────────────
# Fixtures
# ────────────────────────────────────────────────

@pytest.fixture
def scc_client():
    return SecurityCommandCenterClient("test-project", "123456")

@pytest.fixture
def sample_finding():
    return SCCFinding(
        "f001", "PUBLIC_BUCKET_ACL", "//storage.googleapis.com/test-bucket",
        Severity.CRITICAL, FindingState.ACTIVE, "Public bucket ACL detected."
    )

@pytest.fixture
def firewall_auditor():
    return VPCFirewallAuditor("test-project")

@pytest.fixture
def iam_analyser():
    return IAMPolicyAnalyser("test-project")

@pytest.fixture
def waf_manager():
    return CloudArmorWAFManager("test-project", "test-waf-policy")


# ────────────────────────────────────────────────
# SCC Tests (6 tests)
# ────────────────────────────────────────────────

class TestSecurityCommandCenter:

    def test_ingest_finding_returns_id(self, scc_client, sample_finding):
        finding_id = scc_client.ingest_finding(sample_finding)
        assert finding_id == "f001"

    def test_list_active_findings_filters_by_severity(self, scc_client):
        scc_client.ingest_finding(SCCFinding("f1", "CAT_A", "res1", Severity.CRITICAL, FindingState.ACTIVE, ""))
        scc_client.ingest_finding(SCCFinding("f2", "CAT_B", "res2", Severity.LOW, FindingState.ACTIVE, ""))
        scc_client.ingest_finding(SCCFinding("f3", "CAT_C", "res3", Severity.HIGH, FindingState.ACTIVE, ""))

        high_plus = scc_client.list_active_findings(Severity.HIGH)
        assert len(high_plus) == 2
        assert all(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in high_plus)

    def test_inactive_findings_excluded(self, scc_client):
        scc_client.ingest_finding(SCCFinding("f1", "CAT_A", "res1", Severity.CRITICAL, FindingState.INACTIVE, ""))
        scc_client.ingest_finding(SCCFinding("f2", "CAT_B", "res2", Severity.HIGH, FindingState.ACTIVE, ""))

        active = scc_client.list_active_findings(Severity.MEDIUM)
        assert len(active) == 1
        assert active[0].finding_id == "f2"

    def test_mute_finding_sets_inactive(self, scc_client, sample_finding):
        scc_client.ingest_finding(sample_finding)
        result = scc_client.mute_finding("f001", "Known false positive")
        assert result is True

        active = scc_client.list_active_findings(Severity.INFO)
        assert len(active) == 0

    def test_mute_nonexistent_finding_returns_false(self, scc_client):
        result = scc_client.mute_finding("nonexistent", "reason")
        assert result is False

    def test_get_findings_summary_counts_correctly(self, scc_client):
        scc_client.ingest_finding(SCCFinding("f1", "A", "r1", Severity.CRITICAL, FindingState.ACTIVE, ""))
        scc_client.ingest_finding(SCCFinding("f2", "B", "r2", Severity.CRITICAL, FindingState.ACTIVE, ""))
        scc_client.ingest_finding(SCCFinding("f3", "C", "r3", Severity.HIGH, FindingState.ACTIVE, ""))

        summary = scc_client.get_findings_summary()
        assert summary["CRITICAL"] == 2
        assert summary["HIGH"] == 1
        assert summary["MEDIUM"] == 0

    def test_export_to_siem_returns_active_only(self, scc_client):
        scc_client.ingest_finding(SCCFinding("f1", "A", "r1", Severity.HIGH, FindingState.ACTIVE, ""))
        scc_client.ingest_finding(SCCFinding("f2", "B", "r2", Severity.HIGH, FindingState.INACTIVE, ""))

        exported = scc_client.export_findings_to_siem()
        assert len(exported) == 1
        assert exported[0]["finding_id"] == "f1"


# ────────────────────────────────────────────────
# Firewall Tests (7 tests)
# ────────────────────────────────────────────────

class TestVPCFirewallAuditor:

    def test_overly_permissive_rule_detected(self, firewall_auditor):
        rules = [
            FirewallRule(
                "allow-all", "default", "INGRESS", 1000, "ALLOW",
                source_ranges=["0.0.0.0/0"],
                allowed_protocols=[{"IPProtocol": "tcp", "ports": ["80"]}],
            )
        ]
        firewall_auditor.load_rules(rules)
        violations = firewall_auditor.audit_rules()
        assert len(violations["overly_permissive"]) == 1

    def test_sensitive_port_ssh_detected(self, firewall_auditor):
        rules = [
            FirewallRule(
                "allow-ssh-all", "default", "INGRESS", 1000, "ALLOW",
                source_ranges=["0.0.0.0/0"],
                allowed_protocols=[{"IPProtocol": "tcp", "ports": ["22"]}],
            )
        ]
        firewall_auditor.load_rules(rules)
        violations = firewall_auditor.audit_rules()
        assert len(violations["sensitive_ports_exposed"]) == 1

    def test_internal_only_rule_no_violation(self, firewall_auditor):
        rules = [
            FirewallRule(
                "allow-internal", "default", "INGRESS", 1000, "ALLOW",
                source_ranges=["10.0.0.0/8"],
                allowed_protocols=[{"IPProtocol": "tcp", "ports": ["22"]}],
            )
        ]
        firewall_auditor.load_rules(rules)
        violations = firewall_auditor.audit_rules()
        assert len(violations["overly_permissive"]) == 0
        assert len(violations["sensitive_ports_exposed"]) == 0

    def test_disabled_rule_skipped(self, firewall_auditor):
        rules = [
            FirewallRule(
                "allow-ssh-disabled", "default", "INGRESS", 1000, "ALLOW",
                source_ranges=["0.0.0.0/0"],
                allowed_protocols=[{"IPProtocol": "tcp", "ports": ["22"]}],
                disabled=True,
            )
        ]
        firewall_auditor.load_rules(rules)
        violations = firewall_auditor.audit_rules()
        assert len(violations["overly_permissive"]) == 0

    def test_low_priority_deny_detected(self, firewall_auditor):
        rules = [
            FirewallRule(
                "deny-egress-low", "default", "EGRESS", 65000, "DENY",
                destination_ranges=["0.0.0.0/0"],
            )
        ]
        firewall_auditor.load_rules(rules)
        violations = firewall_auditor.audit_rules()
        assert len(violations["low_priority_denies"]) == 1

    def test_is_overly_permissive_ipv6(self):
        rule = FirewallRule(
            "allow-ipv6", "default", "INGRESS", 1000, "ALLOW",
            source_ranges=["::/0"],
        )
        assert rule.is_overly_permissive() is True

    def test_remediation_plan_generated(self, firewall_auditor):
        rules = [
            FirewallRule(
                "allow-rdp", "default", "INGRESS", 1000, "ALLOW",
                source_ranges=["0.0.0.0/0"],
                allowed_protocols=[{"IPProtocol": "tcp", "ports": ["3389"]}],
            )
        ]
        firewall_auditor.load_rules(rules)
        violations = firewall_auditor.audit_rules()
        plan = firewall_auditor.generate_remediation_plan(violations)
        assert len(plan) > 0
        assert all("rule_name" in item for item in plan)


# ────────────────────────────────────────────────
# IAM Tests (5 tests)
# ────────────────────────────────────────────────

class TestIAMPolicyAnalyser:

    def test_public_access_detected(self, iam_analyser):
        bindings = [IAMBinding("roles/storage.objectViewer", ["allUsers"])]
        findings = iam_analyser.analyse_bindings(bindings)
        assert len(findings["public_access"]) == 1
        assert findings["public_access"][0]["severity"] == "CRITICAL"

    def test_primitive_owner_role_detected(self, iam_analyser):
        bindings = [IAMBinding("roles/owner", ["user:admin@bank.com"])]
        findings = iam_analyser.analyse_bindings(bindings)
        assert len(findings["primitive_roles"]) == 1

    def test_safe_predefined_role_no_finding(self, iam_analyser):
        bindings = [IAMBinding("roles/storage.objectViewer", ["user:analyst@bank.com"])]
        findings = iam_analyser.analyse_bindings(bindings)
        assert len(findings["public_access"]) == 0
        assert len(findings["primitive_roles"]) == 0

    def test_drift_detection_added_binding(self, iam_analyser):
        baseline = [IAMBinding("roles/viewer", ["user:alice@bank.com"])]
        current = [
            IAMBinding("roles/viewer", ["user:alice@bank.com"]),
            IAMBinding("roles/owner", ["user:bob@bank.com"]),
        ]
        drift = iam_analyser.detect_drift(baseline, current)
        assert len(drift["added"]) == 1
        assert drift["added"][0]["role"] == "roles/owner"
        assert drift["added"][0]["is_high_risk"] is True

    def test_drift_detection_removed_binding(self, iam_analyser):
        baseline = [
            IAMBinding("roles/viewer", ["user:alice@bank.com"]),
            IAMBinding("roles/editor", ["user:bob@bank.com"]),
        ]
        current = [IAMBinding("roles/viewer", ["user:alice@bank.com"])]
        drift = iam_analyser.detect_drift(baseline, current)
        assert len(drift["removed"]) == 1


# ────────────────────────────────────────────────
# Cloud Armor WAF Tests (4 tests)
# ────────────────────────────────────────────────

class TestCloudArmorWAFManager:

    def test_owasp_rules_added(self, waf_manager):
        rules = waf_manager.add_owasp_rules(starting_priority=1000)
        assert len(rules) == len(CloudArmorWAFManager.OWASP_RULE_SETS)
        assert all(r["action"] == "deny(403)" for r in rules)

    def test_rate_limiting_rule_added(self, waf_manager):
        rule = waf_manager.add_rate_limiting_rule(threshold_rps=50)
        assert rule["action"] == "rate_based_ban"
        assert rule["rate_limit_options"]["rate_limit_threshold"]["count"] == 50

    def test_geo_restriction_rule_added(self, waf_manager):
        rule = waf_manager.add_geo_restriction(["GB", "US"], priority=500)
        assert rule["priority"] == 500
        assert "GB" in rule["description"]
        assert "US" in rule["description"]

    def test_policy_summary(self, waf_manager):
        waf_manager.add_owasp_rules()
        waf_manager.add_rate_limiting_rule()
        summary = waf_manager.get_policy_summary()
        assert summary["policy_name"] == "test-waf-policy"
        assert summary["total_rules"] == len(CloudArmorWAFManager.OWASP_RULE_SETS) + 1
