"""
GCP Security Controls Platform for Banking Infrastructure.

Demonstrates:
- Security Command Center (SCC) findings aggregation
- Cloud Armor WAF rule management
- VPC firewall policy automation
- IAM Workload Identity Federation
- Cloud Audit Logs SIEM integration
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingState(Enum):
    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"


@dataclass
class SCCFinding:
    """Represents a Security Command Center finding."""
    finding_id: str
    category: str
    resource_name: str
    severity: Severity
    state: FindingState
    description: str
    source_properties: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "category": self.category,
            "resource_name": self.resource_name,
            "severity": self.severity.value,
            "state": self.state.value,
            "description": self.description,
            "source_properties": self.source_properties,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


@dataclass
class FirewallRule:
    """Represents a VPC firewall rule."""
    name: str
    network: str
    direction: str  # INGRESS or EGRESS
    priority: int
    action: str  # ALLOW or DENY
    source_ranges: list[str] = field(default_factory=list)
    destination_ranges: list[str] = field(default_factory=list)
    allowed_protocols: list[dict[str, Any]] = field(default_factory=list)
    denied_protocols: list[dict[str, Any]] = field(default_factory=list)
    target_tags: list[str] = field(default_factory=list)
    description: str = ""
    disabled: bool = False

    def is_overly_permissive(self) -> bool:
        """Check if a firewall rule is overly permissive (0.0.0.0/0 ingress allow)."""
        if self.direction == "INGRESS" and self.action == "ALLOW":
            if "0.0.0.0/0" in self.source_ranges or "::/0" in self.source_ranges:
                return True
        return False


@dataclass
class IAMBinding:
    """Represents an IAM policy binding."""
    role: str
    members: list[str]
    condition: dict[str, Any] | None = None

    def has_primitive_roles(self) -> bool:
        """Check if binding uses overly broad primitive roles."""
        primitive_roles = {"roles/owner", "roles/editor", "roles/viewer"}
        return self.role in primitive_roles

    def has_public_members(self) -> bool:
        """Check if binding grants access to allUsers or allAuthenticatedUsers."""
        public = {"allUsers", "allAuthenticatedUsers"}
        return bool(public.intersection(set(self.members)))


class SecurityCommandCenterClient:
    """
    Simulated GCP Security Command Center client for banking infrastructure.
    In production, this wraps google-cloud-securitycenter SDK.
    """

    def __init__(self, project_id: str, organization_id: str):
        self.project_id = project_id
        self.organization_id = organization_id
        self._findings: list[SCCFinding] = []

    def ingest_finding(self, finding: SCCFinding) -> str:
        """Ingest a new security finding into SCC."""
        self._findings.append(finding)
        logger.info(
            "SCC finding ingested: %s [%s] on %s",
            finding.category,
            finding.severity.value,
            finding.resource_name,
        )
        return finding.finding_id

    def list_active_findings(
        self, min_severity: Severity = Severity.MEDIUM
    ) -> list[SCCFinding]:
        """List active findings at or above the specified severity."""
        severity_order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        min_index = severity_order.index(min_severity)
        return [
            f for f in self._findings
            if f.state == FindingState.ACTIVE
            and severity_order.index(f.severity) >= min_index
        ]

    def mute_finding(self, finding_id: str, reason: str) -> bool:
        """Mute a finding (mark as inactive with reason)."""
        for finding in self._findings:
            if finding.finding_id == finding_id:
                finding.state = FindingState.INACTIVE
                finding.source_properties["mute_reason"] = reason
                logger.info("Muted finding %s: %s", finding_id, reason)
                return True
        return False

    def get_findings_summary(self) -> dict[str, int]:
        """Return count of active findings by severity."""
        summary: dict[str, int] = {s.value: 0 for s in Severity}
        for finding in self._findings:
            if finding.state == FindingState.ACTIVE:
                summary[finding.severity.value] += 1
        return summary

    def export_findings_to_siem(self) -> list[dict[str, Any]]:
        """Export all active findings in SIEM-compatible format."""
        active = [f for f in self._findings if f.state == FindingState.ACTIVE]
        return [f.to_dict() for f in active]


class VPCFirewallAuditor:
    """
    Audits GCP VPC firewall rules for security compliance.
    Enforces least-privilege firewall policy for banking infrastructure.
    """

    # Ports that must never be exposed to 0.0.0.0/0
    SENSITIVE_PORTS = {22, 3389, 5432, 3306, 27017, 6379, 9200, 8080, 8443}

    def __init__(self, project_id: str):
        self.project_id = project_id
        self._rules: list[FirewallRule] = []

    def load_rules(self, rules: list[FirewallRule]) -> None:
        """Load firewall rules for audit."""
        self._rules = rules
        logger.info("Loaded %d firewall rules for project %s", len(rules), self.project_id)

    def audit_rules(self) -> dict[str, list[FirewallRule]]:
        """
        Audit firewall rules and return categorised violations.
        Returns dict with 'overly_permissive', 'sensitive_ports_exposed', 'low_priority_denies'.
        """
        violations: dict[str, list[FirewallRule]] = {
            "overly_permissive": [],
            "sensitive_ports_exposed": [],
            "low_priority_denies": [],
        }

        for rule in self._rules:
            if rule.disabled:
                continue

            if rule.is_overly_permissive():
                violations["overly_permissive"].append(rule)

                # Check for sensitive port exposure
                for protocol_spec in rule.allowed_protocols:
                    ports = protocol_spec.get("ports", [])
                    for port_spec in ports:
                        port = int(port_spec) if str(port_spec).isdigit() else None
                        if port and port in self.SENSITIVE_PORTS:
                            violations["sensitive_ports_exposed"].append(rule)
                            break

            # Deny rules with very low priority (high number = low priority)
            if rule.action == "DENY" and rule.priority > 60000:
                violations["low_priority_denies"].append(rule)

        return violations

    def generate_remediation_plan(
        self, violations: dict[str, list[FirewallRule]]
    ) -> list[dict[str, Any]]:
        """Generate a remediation plan for firewall violations."""
        plan = []
        for violation_type, rules in violations.items():
            for rule in rules:
                plan.append({
                    "rule_name": rule.name,
                    "violation_type": violation_type,
                    "current_source_ranges": rule.source_ranges,
                    "recommendation": self._get_recommendation(violation_type, rule),
                    "priority": "HIGH" if violation_type == "sensitive_ports_exposed" else "MEDIUM",
                })
        return plan

    def _get_recommendation(self, violation_type: str, rule: FirewallRule) -> str:
        if violation_type == "sensitive_ports_exposed":
            return (
                f"Replace source range 0.0.0.0/0 with specific CIDR ranges. "
                f"Rule '{rule.name}' exposes sensitive ports to the internet."
            )
        elif violation_type == "overly_permissive":
            return (
                f"Restrict source ranges for rule '{rule.name}'. "
                "Use specific IP ranges or service account-based target filtering."
            )
        elif violation_type == "low_priority_denies":
            return (
                f"Increase priority of deny rule '{rule.name}' (lower number = higher priority). "
                "Low-priority deny rules may be overridden by higher-priority allow rules."
            )
        return "Review and restrict this rule."


class IAMPolicyAnalyser:
    """
    Analyses GCP IAM policies for security compliance.
    Enforces least-privilege and detects policy drift for banking workloads.
    """

    # High-risk roles that should trigger alerts
    HIGH_RISK_ROLES = {
        "roles/owner",
        "roles/editor",
        "roles/iam.securityAdmin",
        "roles/iam.serviceAccountAdmin",
        "roles/resourcemanager.projectIamAdmin",
        "roles/compute.admin",
        "roles/container.admin",
    }

    def __init__(self, project_id: str):
        self.project_id = project_id

    def analyse_bindings(
        self, bindings: list[IAMBinding]
    ) -> dict[str, list[dict[str, Any]]]:
        """
        Analyse IAM bindings for security issues.
        Returns categorised findings.
        """
        findings: dict[str, list[dict[str, Any]]] = {
            "public_access": [],
            "primitive_roles": [],
            "high_risk_roles": [],
            "service_account_key_users": [],
        }

        for binding in bindings:
            if binding.has_public_members():
                findings["public_access"].append({
                    "role": binding.role,
                    "public_members": [
                        m for m in binding.members
                        if m in {"allUsers", "allAuthenticatedUsers"}
                    ],
                    "severity": Severity.CRITICAL.value,
                })

            if binding.has_primitive_roles():
                findings["primitive_roles"].append({
                    "role": binding.role,
                    "members": binding.members,
                    "severity": Severity.HIGH.value,
                    "recommendation": "Replace primitive role with predefined or custom role.",
                })

            if binding.role in self.HIGH_RISK_ROLES:
                findings["high_risk_roles"].append({
                    "role": binding.role,
                    "members": binding.members,
                    "severity": Severity.HIGH.value,
                })

            # Check for service account key usage (sign-in-with-key pattern)
            key_users = [m for m in binding.members if "serviceAccount" in m]
            if key_users and binding.role in self.HIGH_RISK_ROLES:
                findings["service_account_key_users"].append({
                    "role": binding.role,
                    "service_accounts": key_users,
                    "severity": Severity.HIGH.value,
                    "recommendation": "Use Workload Identity Federation instead of service account keys.",
                })

        return findings

    def detect_drift(
        self,
        baseline_bindings: list[IAMBinding],
        current_bindings: list[IAMBinding],
    ) -> dict[str, list[dict[str, Any]]]:
        """
        Detect IAM policy drift between a known-good baseline and current state.
        Returns added and removed bindings.
        """
        baseline_map = {b.role: set(b.members) for b in baseline_bindings}
        current_map = {b.role: set(b.members) for b in current_bindings}

        drift: dict[str, list[dict[str, Any]]] = {"added": [], "removed": []}

        # Detect added permissions
        for role, members in current_map.items():
            baseline_members = baseline_map.get(role, set())
            new_members = members - baseline_members
            if new_members:
                drift["added"].append({
                    "role": role,
                    "new_members": list(new_members),
                    "is_high_risk": role in self.HIGH_RISK_ROLES,
                })

        # Detect removed permissions
        for role, members in baseline_map.items():
            current_members = current_map.get(role, set())
            removed_members = members - current_members
            if removed_members:
                drift["removed"].append({
                    "role": role,
                    "removed_members": list(removed_members),
                })

        return drift


class CloudArmorWAFManager:
    """
    Manages Cloud Armor WAF rules for banking API protection.
    """

    OWASP_RULE_SETS = [
        "sqli-v33-stable",
        "xss-v33-stable",
        "lfi-v33-stable",
        "rfi-v33-canary",
        "rce-v33-stable",
        "methodenforcement-v33-stable",
        "scannerdetection-v33-stable",
        "protocolattack-v33-stable",
        "php-v33-stable",
        "sessionfixation-v33-stable",
    ]

    def __init__(self, project_id: str, policy_name: str):
        self.project_id = project_id
        self.policy_name = policy_name
        self._rules: list[dict[str, Any]] = []

    def add_owasp_rules(self, starting_priority: int = 1000) -> list[dict[str, Any]]:
        """Add OWASP ModSecurity Core Rule Set rules."""
        rules = []
        for i, rule_set in enumerate(self.OWASP_RULE_SETS):
            rule = {
                "priority": starting_priority + (i * 10),
                "match": {
                    "expr": {
                        "expression": f"evaluatePreconfiguredExpr('{rule_set}')"
                    }
                },
                "action": "deny(403)",
                "description": f"OWASP CRS: {rule_set}",
            }
            rules.append(rule)
            self._rules.append(rule)

        logger.info("Added %d OWASP WAF rules to policy %s", len(rules), self.policy_name)
        return rules

    def add_rate_limiting_rule(
        self, threshold_rps: int = 100, ban_duration_seconds: int = 300
    ) -> dict[str, Any]:
        """Add rate limiting rule for DDoS protection."""
        rule = {
            "priority": 100,
            "match": {"config": {"src_ip_ranges": ["*"]}},
            "action": "rate_based_ban",
            "rate_limit_options": {
                "rate_limit_threshold": {
                    "count": threshold_rps,
                    "interval_sec": 1,
                },
                "ban_duration_sec": ban_duration_seconds,
                "conform_action": "allow",
                "exceed_action": "deny(429)",
                "enforce_on_key": "IP",
            },
            "description": f"Rate limit: {threshold_rps} RPS, ban {ban_duration_seconds}s",
        }
        self._rules.append(rule)
        logger.info("Added rate limiting rule: %d RPS threshold", threshold_rps)
        return rule

    def add_geo_restriction(
        self, allowed_countries: list[str], priority: int = 500
    ) -> dict[str, Any]:
        """Add geographic restriction rule."""
        country_expr = " || ".join(
            [f"origin.region_code == '{c}'" for c in allowed_countries]
        )
        rule = {
            "priority": priority,
            "match": {
                "expr": {
                    "expression": f"!({country_expr})"
                }
            },
            "action": "deny(403)",
            "description": f"Geo restriction: allow only {', '.join(allowed_countries)}",
        }
        self._rules.append(rule)
        logger.info("Added geo restriction: %s", ", ".join(allowed_countries))
        return rule

    def get_policy_summary(self) -> dict[str, Any]:
        """Return WAF policy summary."""
        return {
            "policy_name": self.policy_name,
            "project_id": self.project_id,
            "total_rules": len(self._rules),
            "rules": self._rules,
        }


def demo_gcp_security_platform() -> None:
    """Demonstrate the GCP security controls platform."""
    project_id = "thought-machine-banking-prod"
    org_id = "123456789"

    print("=" * 60)
    print("GCP CLOUD SECURITY PLATFORM — BANKING INFRASTRUCTURE")
    print("=" * 60)

    # --- Security Command Center ---
    print("\n[1] Security Command Center Integration")
    scc = SecurityCommandCenterClient(project_id, org_id)

    findings = [
        SCCFinding(
            "f001", "PUBLIC_BUCKET_ACL", f"//storage.googleapis.com/{project_id}/audit-logs",
            Severity.CRITICAL, FindingState.ACTIVE,
            "Cloud Storage bucket has public access enabled."
        ),
        SCCFinding(
            "f002", "OPEN_SSH_PORT", f"//compute.googleapis.com/projects/{project_id}/global/firewalls/allow-ssh",
            Severity.HIGH, FindingState.ACTIVE,
            "Firewall rule allows SSH from 0.0.0.0/0."
        ),
        SCCFinding(
            "f003", "WEAK_SSL_POLICY", f"//compute.googleapis.com/projects/{project_id}/global/sslPolicies/default",
            Severity.MEDIUM, FindingState.ACTIVE,
            "SSL policy uses TLS 1.0 which is deprecated."
        ),
    ]

    for finding in findings:
        scc.ingest_finding(finding)

    active = scc.list_active_findings(Severity.MEDIUM)
    print(f"  Active findings (MEDIUM+): {len(active)}")
    summary = scc.get_findings_summary()
    for severity, count in summary.items():
        if count > 0:
            print(f"  {severity}: {count}")

    siem_export = scc.export_findings_to_siem()
    print(f"  Exported {len(siem_export)} findings to SIEM")

    # --- VPC Firewall Audit ---
    print("\n[2] VPC Firewall Policy Audit")
    auditor = VPCFirewallAuditor(project_id)

    rules = [
        FirewallRule(
            "allow-ssh-all", "default", "INGRESS", 1000, "ALLOW",
            source_ranges=["0.0.0.0/0"],
            allowed_protocols=[{"IPProtocol": "tcp", "ports": ["22"]}],
            description="Allow SSH from anywhere — VIOLATION"
        ),
        FirewallRule(
            "allow-internal", "default", "INGRESS", 1100, "ALLOW",
            source_ranges=["10.0.0.0/8"],
            allowed_protocols=[{"IPProtocol": "tcp", "ports": ["0-65535"]}],
            description="Allow all internal traffic"
        ),
        FirewallRule(
            "deny-all-egress", "default", "EGRESS", 65000, "DENY",
            destination_ranges=["0.0.0.0/0"],
            denied_protocols=[{"IPProtocol": "all"}],
            description="Low priority deny egress"
        ),
    ]

    auditor.load_rules(rules)
    violations = auditor.audit_rules()
    remediation = auditor.generate_remediation_plan(violations)

    total_violations = sum(len(v) for v in violations.values())
    print(f"  Total violations: {total_violations}")
    for vtype, vrules in violations.items():
        if vrules:
            print(f"  {vtype}: {len(vrules)} rule(s)")
    print(f"  Remediation actions: {len(remediation)}")

    # --- IAM Policy Analysis ---
    print("\n[3] IAM Policy Analysis & Drift Detection")
    analyser = IAMPolicyAnalyser(project_id)

    current_bindings = [
        IAMBinding("roles/owner", ["user:admin@bank.com", "serviceAccount:deploy@bank.com"]),
        IAMBinding("roles/container.admin", ["serviceAccount:ci-bot@bank.com"]),
        IAMBinding("roles/storage.objectViewer", ["allUsers"]),  # Public access!
        IAMBinding("roles/bigquery.dataViewer", ["group:analysts@bank.com"]),
    ]

    iam_findings = analyser.analyse_bindings(current_bindings)
    total_iam_issues = sum(len(v) for v in iam_findings.values())
    print(f"  IAM issues found: {total_iam_issues}")
    for issue_type, issues in iam_findings.items():
        if issues:
            print(f"  {issue_type}: {len(issues)} issue(s)")

    # Drift detection
    baseline = [
        IAMBinding("roles/owner", ["user:admin@bank.com"]),
        IAMBinding("roles/bigquery.dataViewer", ["group:analysts@bank.com"]),
    ]
    drift = analyser.detect_drift(baseline, current_bindings)
    print(f"  IAM drift — added: {len(drift['added'])}, removed: {len(drift['removed'])}")

    # --- Cloud Armor WAF ---
    print("\n[4] Cloud Armor WAF Configuration")
    waf = CloudArmorWAFManager(project_id, "banking-api-waf")
    waf.add_owasp_rules(starting_priority=1000)
    waf.add_rate_limiting_rule(threshold_rps=100)
    waf.add_geo_restriction(["GB", "US", "SG", "AU"])

    policy = waf.get_policy_summary()
    print(f"  WAF policy: {policy['policy_name']}")
    print(f"  Total WAF rules: {policy['total_rules']}")

    print("\n" + "=" * 60)
    print("GCP Security Platform demo complete.")
    print("=" * 60)


if __name__ == "__main__":
    demo_gcp_security_platform()
