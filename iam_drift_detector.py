"""
IAM Policy Drift Detector for GCP/AWS Banking Infrastructure.

Demonstrates:
- Baseline IAM policy snapshot management
- Continuous drift detection against known-good state
- Automated remediation recommendations
- SIEM integration for privilege escalation alerts
- Workload Identity Federation validation
"""

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)


class DriftSeverity(Enum):
    CRITICAL = "CRITICAL"   # New privilege escalation path or public access
    HIGH = "HIGH"           # New high-risk role granted
    MEDIUM = "MEDIUM"       # Policy change requiring review
    LOW = "LOW"             # Minor / expected change
    INFO = "INFO"           # Removal of permissions (generally safe)


class CloudProvider(Enum):
    GCP = "gcp"
    AWS = "aws"


@dataclass
class IAMRole:
    """Represents a cloud IAM role definition."""
    name: str
    title: str
    permissions: list[str]
    is_primitive: bool = False
    is_custom: bool = False
    description: str = ""

    def is_overly_broad(self) -> bool:
        """Check if role grants overly broad permissions."""
        dangerous_permissions = {
            "*.*.setIamPolicy",
            "*.*.*",
            "iam.serviceAccounts.actAs",
            "resourcemanager.projects.setIamPolicy",
            "compute.instances.setServiceAccount",
        }
        return bool(dangerous_permissions.intersection(set(self.permissions)))


@dataclass
class IAMPolicyBinding:
    """Represents a single IAM policy binding."""
    role: str
    member: str
    resource: str
    condition: dict[str, Any] | None = None
    provider: CloudProvider = CloudProvider.GCP

    @property
    def member_type(self) -> str:
        """Extract member type (user, serviceAccount, group, etc.)."""
        if ":" in self.member:
            return self.member.split(":")[0]
        return self.member  # allUsers, allAuthenticatedUsers

    def is_public(self) -> bool:
        return self.member in {"allUsers", "allAuthenticatedUsers"}

    def is_service_account(self) -> bool:
        return self.member_type == "serviceAccount"

    def fingerprint(self) -> str:
        """Generate a unique fingerprint for this binding."""
        data = f"{self.role}:{self.member}:{self.resource}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]


@dataclass
class DriftEvent:
    """Represents a detected IAM drift event."""
    event_id: str
    drift_type: str  # "added", "removed", "modified"
    severity: DriftSeverity
    binding: IAMPolicyBinding
    description: str
    remediation: str
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    auto_remediable: bool = False

    def to_siem_event(self) -> dict[str, Any]:
        return {
            "event_type": "iam_drift_detected",
            "event_id": self.event_id,
            "drift_type": self.drift_type,
            "severity": self.severity.value,
            "role": self.binding.role,
            "member": self.binding.member,
            "member_type": self.binding.member_type,
            "resource": self.binding.resource,
            "description": self.description,
            "remediation": self.remediation,
            "auto_remediable": self.auto_remediable,
            "timestamp": self.detected_at.isoformat(),
        }


class PolicySnapshot:
    """Manages IAM policy snapshots for drift comparison."""

    def __init__(self, project_id: str, provider: CloudProvider):
        self.project_id = project_id
        self.provider = provider
        self._bindings: list[IAMPolicyBinding] = []
        self._snapshot_time: datetime | None = None

    def load(self, bindings: list[IAMPolicyBinding]) -> None:
        """Load bindings into this snapshot."""
        self._bindings = bindings
        self._snapshot_time = datetime.now(timezone.utc)
        logger.info(
            "Snapshot loaded: %d bindings for %s/%s",
            len(bindings), self.provider.value, self.project_id,
        )

    def get_bindings(self) -> list[IAMPolicyBinding]:
        return list(self._bindings)

    def get_fingerprint_set(self) -> set[str]:
        return {b.fingerprint() for b in self._bindings}

    def get_binding_map(self) -> dict[str, IAMPolicyBinding]:
        return {b.fingerprint(): b for b in self._bindings}

    @property
    def snapshot_time(self) -> datetime | None:
        return self._snapshot_time


class IAMDriftDetector:
    """
    Detects IAM policy drift between baseline and current state.
    Supports GCP and AWS IAM policies.
    """

    # High-risk roles that always generate HIGH/CRITICAL drift alerts
    HIGH_RISK_ROLES_GCP = {
        "roles/owner",
        "roles/editor",
        "roles/iam.securityAdmin",
        "roles/iam.serviceAccountAdmin",
        "roles/resourcemanager.projectIamAdmin",
        "roles/compute.admin",
        "roles/container.admin",
        "roles/container.clusterAdmin",
    }

    HIGH_RISK_ROLES_AWS = {
        "arn:aws:iam::aws:policy/AdministratorAccess",
        "arn:aws:iam::aws:policy/IAMFullAccess",
        "arn:aws:iam::aws:policy/PowerUserAccess",
    }

    def __init__(self, project_id: str, provider: CloudProvider = CloudProvider.GCP):
        self.project_id = project_id
        self.provider = provider
        self._drift_events: list[DriftEvent] = []
        self._event_counter = 0

    def _next_event_id(self) -> str:
        self._event_counter += 1
        ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        return f"DRIFT-{ts}-{self._event_counter:04d}"

    def _is_high_risk_role(self, role: str) -> bool:
        if self.provider == CloudProvider.GCP:
            return role in self.HIGH_RISK_ROLES_GCP
        return role in self.HIGH_RISK_ROLES_AWS

    def _classify_severity(
        self, binding: IAMPolicyBinding, drift_type: str
    ) -> DriftSeverity:
        """Classify the severity of a drift event."""
        if drift_type == "removed":
            return DriftSeverity.INFO

        if binding.is_public():
            return DriftSeverity.CRITICAL

        if self._is_high_risk_role(binding.role):
            return DriftSeverity.HIGH if drift_type == "added" else DriftSeverity.MEDIUM

        if binding.is_service_account() and binding.member_type == "serviceAccount":
            return DriftSeverity.MEDIUM

        return DriftSeverity.LOW

    def detect_drift(
        self,
        baseline: PolicySnapshot,
        current: PolicySnapshot,
    ) -> list[DriftEvent]:
        """
        Compare baseline and current snapshots, return drift events.
        """
        baseline_map = baseline.get_binding_map()
        current_map = current.get_binding_map()

        baseline_fps = set(baseline_map.keys())
        current_fps = set(current_map.keys())

        events = []

        # Added bindings
        for fp in current_fps - baseline_fps:
            binding = current_map[fp]
            severity = self._classify_severity(binding, "added")
            event = DriftEvent(
                event_id=self._next_event_id(),
                drift_type="added",
                severity=severity,
                binding=binding,
                description=(
                    f"New IAM binding added: role '{binding.role}' "
                    f"granted to '{binding.member}' on '{binding.resource}'."
                ),
                remediation=self._get_remediation(binding, "added"),
                auto_remediable=severity == DriftSeverity.CRITICAL,
            )
            events.append(event)
            self._drift_events.append(event)
            logger.warning(
                "[%s] IAM drift ADDED: %s -> %s on %s",
                severity.value, binding.role, binding.member, binding.resource,
            )

        # Removed bindings
        for fp in baseline_fps - current_fps:
            binding = baseline_map[fp]
            severity = self._classify_severity(binding, "removed")
            event = DriftEvent(
                event_id=self._next_event_id(),
                drift_type="removed",
                severity=severity,
                binding=binding,
                description=(
                    f"IAM binding removed: role '{binding.role}' "
                    f"revoked from '{binding.member}' on '{binding.resource}'."
                ),
                remediation="Verify this removal was intentional and authorised.",
                auto_remediable=False,
            )
            events.append(event)
            self._drift_events.append(event)
            logger.info(
                "[%s] IAM drift REMOVED: %s -> %s on %s",
                severity.value, binding.role, binding.member, binding.resource,
            )

        return events

    def _get_remediation(self, binding: IAMPolicyBinding, drift_type: str) -> str:
        if binding.is_public():
            return (
                f"CRITICAL: Remove public access immediately. "
                f"Role '{binding.role}' must not be granted to allUsers/allAuthenticatedUsers."
            )
        if self._is_high_risk_role(binding.role):
            return (
                f"Review and potentially revoke '{binding.role}' for '{binding.member}'. "
                "Replace with a least-privilege role scoped to required permissions only."
            )
        if binding.is_service_account():
            return (
                f"Verify service account '{binding.member}' requires role '{binding.role}'. "
                "Consider using Workload Identity Federation instead of service account key grants."
            )
        return f"Review IAM change: verify '{binding.member}' needs '{binding.role}'."

    def get_critical_events(self) -> list[DriftEvent]:
        return [e for e in self._drift_events if e.severity == DriftSeverity.CRITICAL]

    def get_high_events(self) -> list[DriftEvent]:
        return [e for e in self._drift_events if e.severity == DriftSeverity.HIGH]

    def export_to_siem(self, min_severity: DriftSeverity = DriftSeverity.MEDIUM) -> list[dict[str, Any]]:
        """Export drift events as SIEM events."""
        severity_order = [
            DriftSeverity.INFO, DriftSeverity.LOW, DriftSeverity.MEDIUM,
            DriftSeverity.HIGH, DriftSeverity.CRITICAL,
        ]
        min_idx = severity_order.index(min_severity)
        filtered = [
            e for e in self._drift_events
            if severity_order.index(e.severity) >= min_idx
        ]
        return [e.to_siem_event() for e in filtered]

    def get_summary(self) -> dict[str, Any]:
        summary: dict[str, int] = {s.value: 0 for s in DriftSeverity}
        for event in self._drift_events:
            summary[event.severity.value] += 1
        return {
            "total_drift_events": len(self._drift_events),
            "by_severity": summary,
            "auto_remediable": sum(1 for e in self._drift_events if e.auto_remediable),
            "project_id": self.project_id,
            "provider": self.provider.value,
        }


class WorkloadIdentityValidator:
    """
    Validates GCP Workload Identity Federation configuration.
    Ensures services use WIF instead of service account keys.
    """

    def __init__(self, project_id: str):
        self.project_id = project_id

    def validate_pool_config(self, pool_config: dict[str, Any]) -> list[dict[str, Any]]:
        """Validate a Workload Identity Pool configuration."""
        issues = []

        # Check pool is not disabled
        if pool_config.get("disabled", False):
            issues.append({
                "type": "pool_disabled",
                "severity": "HIGH",
                "message": f"Workload Identity Pool '{pool_config.get('name')}' is disabled.",
                "remediation": "Enable the pool or remove unused pools.",
            })

        # Check attribute conditions exist (prevents over-broad federation)
        providers = pool_config.get("providers", [])
        for provider in providers:
            if not provider.get("attributeCondition"):
                issues.append({
                    "type": "missing_attribute_condition",
                    "severity": "HIGH",
                    "message": (
                        f"WIF provider '{provider.get('name')}' has no attribute condition. "
                        "Any identity from the IdP can authenticate."
                    ),
                    "remediation": (
                        "Add attributeCondition to restrict which external identities "
                        "can authenticate. E.g., 'assertion.sub == \"system:serviceaccount:prod:my-sa\"'"
                    ),
                })

            # Check for overly permissive attribute mapping
            attribute_mapping = provider.get("attributeMapping", {})
            if "google.subject" not in attribute_mapping:
                issues.append({
                    "type": "missing_subject_mapping",
                    "severity": "MEDIUM",
                    "message": f"WIF provider '{provider.get('name')}' missing google.subject mapping.",
                    "remediation": "Ensure google.subject is mapped to a unique, non-guessable claim.",
                })

        return issues

    def check_sa_key_usage(self, service_accounts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Detect service accounts still using key-based authentication."""
        findings = []
        for sa in service_accounts:
            if sa.get("has_active_keys", False):
                findings.append({
                    "service_account": sa.get("email"),
                    "key_count": sa.get("key_count", 0),
                    "severity": "HIGH",
                    "message": (
                        f"Service account '{sa.get('email')}' has {sa.get('key_count', 0)} "
                        "active key(s). Keys are long-lived credentials and a security risk."
                    ),
                    "remediation": (
                        "Migrate to Workload Identity Federation. "
                        "Disable and delete service account keys."
                    ),
                })
        return findings


def demo_iam_drift_detector() -> None:
    """Demonstrate IAM drift detection for banking infrastructure."""
    print("=" * 60)
    print("IAM DRIFT DETECTION — BANKING INFRASTRUCTURE")
    print("=" * 60)

    project = "thought-machine-banking-prod"
    detector = IAMDriftDetector(project, CloudProvider.GCP)

    # Baseline (known-good state)
    baseline_bindings = [
        IAMPolicyBinding("roles/container.developer", "serviceAccount:deploy-bot@tm.iam.gserviceaccount.com", f"projects/{project}"),
        IAMPolicyBinding("roles/storage.objectViewer", "serviceAccount:backup-sa@tm.iam.gserviceaccount.com", f"projects/{project}"),
        IAMPolicyBinding("roles/monitoring.viewer", "group:sre-team@thoughtmachine.net", f"projects/{project}"),
        IAMPolicyBinding("roles/bigquery.dataViewer", "group:analytics@thoughtmachine.net", f"projects/{project}"),
        IAMPolicyBinding("roles/logging.viewer", "serviceAccount:audit-sa@tm.iam.gserviceaccount.com", f"projects/{project}"),
    ]

    # Current state (with drift — simulating unauthorized changes)
    current_bindings = [
        IAMPolicyBinding("roles/container.developer", "serviceAccount:deploy-bot@tm.iam.gserviceaccount.com", f"projects/{project}"),
        IAMPolicyBinding("roles/storage.objectViewer", "serviceAccount:backup-sa@tm.iam.gserviceaccount.com", f"projects/{project}"),
        IAMPolicyBinding("roles/monitoring.viewer", "group:sre-team@thoughtmachine.net", f"projects/{project}"),
        IAMPolicyBinding("roles/bigquery.dataViewer", "group:analytics@thoughtmachine.net", f"projects/{project}"),
        # DRIFT: logging.viewer removed
        # DRIFT ADDED: owner role granted to unknown service account
        IAMPolicyBinding("roles/owner", "serviceAccount:unknown-sa@external.iam.gserviceaccount.com", f"projects/{project}"),
        # DRIFT ADDED: public storage access
        IAMPolicyBinding("roles/storage.objectViewer", "allUsers", f"projects/{project}"),
        # DRIFT ADDED: container admin for CI bot
        IAMPolicyBinding("roles/container.admin", "serviceAccount:ci-bot@tm.iam.gserviceaccount.com", f"projects/{project}"),
    ]

    baseline_snap = PolicySnapshot(project, CloudProvider.GCP)
    baseline_snap.load(baseline_bindings)

    current_snap = PolicySnapshot(project, CloudProvider.GCP)
    current_snap.load(current_bindings)

    print(f"\n[1] Baseline: {len(baseline_bindings)} bindings")
    print(f"    Current:  {len(current_bindings)} bindings")

    # Detect drift
    events = detector.detect_drift(baseline_snap, current_snap)
    print(f"\n[2] Drift events detected: {len(events)}")

    critical = detector.get_critical_events()
    high = detector.get_high_events()
    print(f"    CRITICAL: {len(critical)}")
    print(f"    HIGH:     {len(high)}")

    for event in events:
        if event.severity in (DriftSeverity.CRITICAL, DriftSeverity.HIGH):
            print(f"\n    [{event.severity.value}] {event.drift_type.upper()}: {event.description[:80]}...")
            print(f"    Remediation: {event.remediation[:80]}...")

    # SIEM export
    siem_events = detector.export_to_siem(DriftSeverity.MEDIUM)
    print(f"\n[3] SIEM events exported (MEDIUM+): {len(siem_events)}")

    # Summary
    summary = detector.get_summary()
    print(f"\n[4] Drift Summary: {summary['by_severity']}")

    # Workload Identity Validation
    print("\n[5] Workload Identity Federation Validation")
    wif_validator = WorkloadIdentityValidator(project)

    pool_config = {
        "name": "k8s-workload-pool",
        "disabled": False,
        "providers": [
            {
                "name": "k8s-provider",
                "attributeMapping": {"google.subject": "assertion.sub"},
                # Missing attributeCondition — should trigger finding
            },
            {
                "name": "github-actions-provider",
                "attributeMapping": {
                    "google.subject": "assertion.sub",
                    "attribute.repository": "assertion.repository",
                },
                "attributeCondition": "assertion.repository == 'thought-machine/banking-platform'",
            },
        ],
    }

    wif_issues = wif_validator.validate_pool_config(pool_config)
    print(f"    WIF issues: {len(wif_issues)}")
    for issue in wif_issues:
        print(f"    [{issue['severity']}] {issue['type']}: {issue['message'][:70]}...")

    # SA key usage check
    service_accounts = [
        {"email": "deploy-bot@tm.iam.gserviceaccount.com", "has_active_keys": True, "key_count": 2},
        {"email": "audit-sa@tm.iam.gserviceaccount.com", "has_active_keys": False, "key_count": 0},
        {"email": "legacy-sa@tm.iam.gserviceaccount.com", "has_active_keys": True, "key_count": 3},
    ]
    key_findings = wif_validator.check_sa_key_usage(service_accounts)
    print(f"\n[6] Service accounts with active keys: {len(key_findings)}")
    for kf in key_findings:
        print(f"    [HIGH] {kf['service_account']}: {kf['key_count']} key(s) — migrate to WIF")

    print("\n" + "=" * 60)
    print("IAM drift detection demo complete.")
    print("=" * 60)


if __name__ == "__main__":
    demo_iam_drift_detector()
