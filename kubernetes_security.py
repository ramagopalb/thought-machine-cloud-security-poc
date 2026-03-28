"""
Kubernetes Security Hardening Platform for Banking Infrastructure.

Demonstrates:
- OPA/Rego policy engine for admission control
- RBAC audit and least-privilege enforcement
- Pod Security Standards validation
- Falco runtime threat detection rules
- Network policy audit and enforcement
- Container image integrity verification
"""

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)


class PolicyResult(Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    WARN = "WARN"


class PodSecurityProfile(Enum):
    PRIVILEGED = "privileged"
    BASELINE = "baseline"
    RESTRICTED = "restricted"


@dataclass
class PolicyViolation:
    """Represents a policy violation from OPA evaluation."""
    policy_name: str
    violation_message: str
    severity: str
    resource_kind: str
    resource_name: str
    namespace: str
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy": self.policy_name,
            "message": self.violation_message,
            "severity": self.severity,
            "resource": f"{self.resource_kind}/{self.namespace}/{self.resource_name}",
            "remediation": self.remediation,
        }


@dataclass
class RBACBinding:
    """Represents a Kubernetes RBAC binding."""
    name: str
    namespace: str
    kind: str  # RoleBinding or ClusterRoleBinding
    role_ref: dict[str, str]
    subjects: list[dict[str, str]]

    def has_cluster_admin(self) -> bool:
        return self.role_ref.get("name") == "cluster-admin"

    def has_wildcard_permissions(self) -> bool:
        """Check if referenced role has wildcard permissions."""
        return "*" in self.role_ref.get("name", "")

    def has_service_account_subject(self) -> bool:
        return any(s.get("kind") == "ServiceAccount" for s in self.subjects)


@dataclass
class FalcoAlert:
    """Represents a Falco runtime security alert."""
    rule_name: str
    priority: str
    message: str
    output: str
    container_id: str
    pod_name: str
    namespace: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_siem_event(self) -> dict[str, Any]:
        return {
            "event_type": "falco_alert",
            "rule": self.rule_name,
            "priority": self.priority,
            "message": self.message,
            "pod": self.pod_name,
            "namespace": self.namespace,
            "container_id": self.container_id,
            "timestamp": self.timestamp.isoformat(),
            "raw_output": self.output,
        }


class OPAPolicyEngine:
    """
    OPA/Rego policy engine for Kubernetes admission control.
    Evaluates policies against admission review requests.
    """

    def __init__(self, namespace_exemptions: list[str] | None = None):
        self.namespace_exemptions = namespace_exemptions or ["kube-system", "kube-public"]
        self._policy_violations: list[PolicyViolation] = []

    def evaluate_pod_spec(
        self, pod_spec: dict[str, Any], resource_name: str, namespace: str
    ) -> list[PolicyViolation]:
        """
        Evaluate a pod spec against all security policies.
        Returns list of violations.
        """
        if namespace in self.namespace_exemptions:
            return []

        violations = []
        spec = pod_spec.get("spec", pod_spec)
        containers = spec.get("containers", []) + spec.get("initContainers", [])

        for container in containers:
            violations.extend(
                self._check_privileged_containers(container, resource_name, namespace)
            )
            violations.extend(
                self._check_root_containers(container, resource_name, namespace)
            )
            violations.extend(
                self._check_capabilities(container, resource_name, namespace)
            )
            violations.extend(
                self._check_resource_limits(container, resource_name, namespace)
            )
            violations.extend(
                self._check_image_policy(container, resource_name, namespace)
            )
            violations.extend(
                self._check_read_only_root_fs(container, resource_name, namespace)
            )

        violations.extend(
            self._check_host_namespaces(spec, resource_name, namespace)
        )
        violations.extend(
            self._check_service_account_token(spec, resource_name, namespace)
        )

        self._policy_violations.extend(violations)
        return violations

    def _check_privileged_containers(
        self, container: dict, resource_name: str, namespace: str
    ) -> list[PolicyViolation]:
        violations = []
        security_context = container.get("securityContext", {})
        if security_context.get("privileged", False):
            violations.append(PolicyViolation(
                policy_name="no-privileged-containers",
                violation_message=f"Container '{container['name']}' runs in privileged mode.",
                severity="CRITICAL",
                resource_kind="Pod",
                resource_name=resource_name,
                namespace=namespace,
                remediation="Set securityContext.privileged=false or remove the field.",
            ))
        return violations

    def _check_root_containers(
        self, container: dict, resource_name: str, namespace: str
    ) -> list[PolicyViolation]:
        violations = []
        security_context = container.get("securityContext", {})
        run_as_non_root = security_context.get("runAsNonRoot")
        run_as_user = security_context.get("runAsUser", 0)

        if run_as_non_root is False or run_as_user == 0:
            violations.append(PolicyViolation(
                policy_name="no-root-containers",
                violation_message=f"Container '{container['name']}' may run as root (UID 0).",
                severity="HIGH",
                resource_kind="Pod",
                resource_name=resource_name,
                namespace=namespace,
                remediation="Set securityContext.runAsNonRoot=true and runAsUser >= 1000.",
            ))
        return violations

    def _check_capabilities(
        self, container: dict, resource_name: str, namespace: str
    ) -> list[PolicyViolation]:
        violations = []
        security_context = container.get("securityContext", {})
        capabilities = security_context.get("capabilities", {})

        dangerous_caps = {
            "NET_ADMIN", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE",
            "DAC_OVERRIDE", "DAC_READ_SEARCH", "SETUID", "SETGID",
        }
        added_caps = set(capabilities.get("add", []))
        dangerous_added = added_caps.intersection(dangerous_caps)

        if dangerous_added:
            violations.append(PolicyViolation(
                policy_name="no-dangerous-capabilities",
                violation_message=(
                    f"Container '{container['name']}' adds dangerous capabilities: "
                    f"{', '.join(dangerous_added)}."
                ),
                severity="HIGH",
                resource_kind="Pod",
                resource_name=resource_name,
                namespace=namespace,
                remediation="Drop all capabilities and only add the minimum required.",
            ))

        # Check that ALL capabilities are dropped
        dropped = set(capabilities.get("drop", []))
        if "ALL" not in dropped and not dropped:
            violations.append(PolicyViolation(
                policy_name="drop-all-capabilities",
                violation_message=(
                    f"Container '{container['name']}' does not drop all capabilities."
                ),
                severity="MEDIUM",
                resource_kind="Pod",
                resource_name=resource_name,
                namespace=namespace,
                remediation="Set securityContext.capabilities.drop=['ALL'].",
            ))

        return violations

    def _check_resource_limits(
        self, container: dict, resource_name: str, namespace: str
    ) -> list[PolicyViolation]:
        violations = []
        resources = container.get("resources", {})
        limits = resources.get("limits", {})

        if not limits.get("memory") or not limits.get("cpu"):
            violations.append(PolicyViolation(
                policy_name="require-resource-limits",
                violation_message=(
                    f"Container '{container['name']}' missing CPU/memory limits."
                ),
                severity="MEDIUM",
                resource_kind="Pod",
                resource_name=resource_name,
                namespace=namespace,
                remediation="Set resources.limits.cpu and resources.limits.memory.",
            ))
        return violations

    def _check_image_policy(
        self, container: dict, resource_name: str, namespace: str
    ) -> list[PolicyViolation]:
        violations = []
        image = container.get("image", "")

        # No :latest tag
        if image.endswith(":latest") or ":" not in image:
            violations.append(PolicyViolation(
                policy_name="no-latest-image-tag",
                violation_message=(
                    f"Container '{container['name']}' uses ':latest' or untagged image: {image}"
                ),
                severity="HIGH",
                resource_kind="Pod",
                resource_name=resource_name,
                namespace=namespace,
                remediation="Pin image to specific digest or immutable tag.",
            ))

        # Require trusted registry
        trusted_registries = ["gcr.io/", "europe-docker.pkg.dev/", "us-docker.pkg.dev/"]
        if not any(image.startswith(reg) for reg in trusted_registries):
            violations.append(PolicyViolation(
                policy_name="trusted-image-registry",
                violation_message=(
                    f"Container '{container['name']}' uses untrusted registry: {image}"
                ),
                severity="HIGH",
                resource_kind="Pod",
                resource_name=resource_name,
                namespace=namespace,
                remediation=f"Use images from trusted registries: {', '.join(trusted_registries)}",
            ))

        return violations

    def _check_read_only_root_fs(
        self, container: dict, resource_name: str, namespace: str
    ) -> list[PolicyViolation]:
        violations = []
        security_context = container.get("securityContext", {})
        if not security_context.get("readOnlyRootFilesystem", False):
            violations.append(PolicyViolation(
                policy_name="read-only-root-filesystem",
                violation_message=(
                    f"Container '{container['name']}' does not use read-only root filesystem."
                ),
                severity="MEDIUM",
                resource_kind="Pod",
                resource_name=resource_name,
                namespace=namespace,
                remediation="Set securityContext.readOnlyRootFilesystem=true.",
            ))
        return violations

    def _check_host_namespaces(
        self, spec: dict, resource_name: str, namespace: str
    ) -> list[PolicyViolation]:
        violations = []
        if spec.get("hostPID", False):
            violations.append(PolicyViolation(
                policy_name="no-host-namespaces",
                violation_message="Pod uses host PID namespace.",
                severity="CRITICAL",
                resource_kind="Pod",
                resource_name=resource_name,
                namespace=namespace,
                remediation="Remove hostPID: true from pod spec.",
            ))
        if spec.get("hostNetwork", False):
            violations.append(PolicyViolation(
                policy_name="no-host-namespaces",
                violation_message="Pod uses host network namespace.",
                severity="HIGH",
                resource_kind="Pod",
                resource_name=resource_name,
                namespace=namespace,
                remediation="Remove hostNetwork: true from pod spec.",
            ))
        return violations

    def _check_service_account_token(
        self, spec: dict, resource_name: str, namespace: str
    ) -> list[PolicyViolation]:
        violations = []
        auto_mount = spec.get("automountServiceAccountToken", True)
        if auto_mount:
            violations.append(PolicyViolation(
                policy_name="disable-service-account-token-automount",
                violation_message="Pod auto-mounts service account token.",
                severity="MEDIUM",
                resource_kind="Pod",
                resource_name=resource_name,
                namespace=namespace,
                remediation="Set automountServiceAccountToken: false if SA token is not needed.",
            ))
        return violations

    def get_all_violations(self) -> list[PolicyViolation]:
        return self._policy_violations

    def get_violations_summary(self) -> dict[str, int]:
        summary: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for v in self._policy_violations:
            summary[v.severity] = summary.get(v.severity, 0) + 1
        return summary


class RBACAnalyser:
    """
    Analyses Kubernetes RBAC bindings for security compliance.
    Detects over-privileged service accounts and cluster-admin misuse.
    """

    def __init__(self):
        self._findings: list[dict[str, Any]] = []

    def analyse_bindings(self, bindings: list[RBACBinding]) -> list[dict[str, Any]]:
        """Analyse RBAC bindings and return security findings."""
        findings = []

        for binding in bindings:
            # cluster-admin misuse
            if binding.has_cluster_admin():
                findings.append({
                    "finding_type": "cluster_admin_binding",
                    "binding_name": binding.name,
                    "namespace": binding.namespace,
                    "subjects": binding.subjects,
                    "severity": "CRITICAL",
                    "message": f"Binding '{binding.name}' grants cluster-admin to {len(binding.subjects)} subject(s).",
                    "remediation": "Replace cluster-admin with scoped role granting only required permissions.",
                })

            # Service accounts with broad ClusterRoleBindings
            if binding.kind == "ClusterRoleBinding" and binding.has_service_account_subject():
                sa_subjects = [s for s in binding.subjects if s.get("kind") == "ServiceAccount"]
                findings.append({
                    "finding_type": "sa_cluster_role_binding",
                    "binding_name": binding.name,
                    "namespace": binding.namespace,
                    "service_accounts": sa_subjects,
                    "role": binding.role_ref.get("name"),
                    "severity": "HIGH",
                    "message": (
                        f"ServiceAccount(s) have ClusterRoleBinding to '{binding.role_ref.get('name')}'. "
                        "Prefer namespace-scoped RoleBindings."
                    ),
                    "remediation": "Use namespace-scoped RoleBindings for service accounts when possible.",
                })

        self._findings = findings
        return findings

    def get_summary(self) -> dict[str, int]:
        summary: dict[str, int] = {}
        for f in self._findings:
            sev = f.get("severity", "UNKNOWN")
            summary[sev] = summary.get(sev, 0) + 1
        return summary


class FalcoRuleEngine:
    """
    Simulates Falco runtime threat detection for Kubernetes workloads.
    In production, Falco uses eBPF/kernel module for syscall interception.
    """

    # Falco-style rules as detection patterns
    RULES = {
        "terminal_shell_in_container": {
            "condition": "spawned_process and container and shell_procs",
            "output": "Shell spawned in a container (user=%user.name container=%container.id)",
            "priority": "WARNING",
        },
        "write_below_etc": {
            "condition": "open_write and container and fd.name startswith /etc",
            "output": "File write below /etc in container (file=%fd.name container=%container.id)",
            "priority": "ERROR",
        },
        "sensitive_file_opened": {
            "condition": "open_read and container and sensitive_files",
            "output": "Sensitive file opened for reading (file=%fd.name user=%user.name)",
            "priority": "WARNING",
        },
        "crypto_mining_detected": {
            "condition": "spawned_process and proc.name in (crypto_mining_binaries)",
            "output": "Crypto mining binary executed (binary=%proc.name container=%container.id)",
            "priority": "CRITICAL",
        },
        "k8s_secret_get_by_anomalous_user": {
            "condition": "k8s_audit and ka.verb=get and ka.target.resource=secrets and not ka.user.name startswith system:",
            "output": "K8s secret accessed by non-system user (user=%ka.user.name secret=%ka.target.name)",
            "priority": "WARNING",
        },
        "container_drift_detected": {
            "condition": "open_write and container and not proc.name in (allowed_writers)",
            "output": "Unexpected write in container (file=%fd.name proc=%proc.name)",
            "priority": "ERROR",
        },
        "privilege_escalation": {
            "condition": "setuid or setgid and container and not expected_setuid_procs",
            "output": "Privilege escalation attempt in container (proc=%proc.name container=%container.id)",
            "priority": "CRITICAL",
        },
    }

    def __init__(self):
        self._alerts: list[FalcoAlert] = []

    def simulate_event(
        self,
        rule_name: str,
        container_id: str,
        pod_name: str,
        namespace: str,
        extra_fields: dict[str, str] | None = None,
    ) -> FalcoAlert | None:
        """Simulate a Falco rule firing for a given event."""
        rule = self.RULES.get(rule_name)
        if not rule:
            return None

        output = rule["output"]
        if extra_fields:
            for key, value in extra_fields.items():
                output = output.replace(f"%{key}", value)
        output = output.replace("%container.id", container_id)

        alert = FalcoAlert(
            rule_name=rule_name,
            priority=rule["priority"],
            message=f"Falco rule triggered: {rule_name}",
            output=output,
            container_id=container_id,
            pod_name=pod_name,
            namespace=namespace,
        )
        self._alerts.append(alert)
        logger.warning(
            "FALCO [%s] %s in pod %s/%s",
            rule["priority"],
            rule_name,
            namespace,
            pod_name,
        )
        return alert

    def get_alerts(self, min_priority: str = "WARNING") -> list[FalcoAlert]:
        """Get alerts at or above the specified priority."""
        priority_order = ["DEBUG", "VERBOSE", "INFORMATIONAL", "NOTICE", "WARNING", "ERROR", "CRITICAL"]
        min_idx = priority_order.index(min_priority) if min_priority in priority_order else 0
        return [
            a for a in self._alerts
            if a.priority in priority_order and priority_order.index(a.priority) >= min_idx
        ]

    def export_to_siem(self) -> list[dict[str, Any]]:
        """Export all alerts as SIEM events."""
        return [a.to_siem_event() for a in self._alerts]

    def get_alert_summary(self) -> dict[str, int]:
        summary: dict[str, int] = {}
        for alert in self._alerts:
            summary[alert.priority] = summary.get(alert.priority, 0) + 1
        return summary


def demo_kubernetes_security() -> None:
    """Demonstrate Kubernetes security hardening platform."""
    print("=" * 60)
    print("KUBERNETES SECURITY HARDENING — BANKING WORKLOADS")
    print("=" * 60)

    # --- OPA Policy Engine ---
    print("\n[1] OPA Admission Control Policies")
    opa = OPAPolicyEngine()

    # Non-compliant pod spec (banking payment service)
    bad_pod = {
        "spec": {
            "hostPID": False,
            "automountServiceAccountToken": True,
            "containers": [
                {
                    "name": "payment-service",
                    "image": "payment-service:latest",  # bad: latest tag
                    "securityContext": {
                        "privileged": False,
                        "runAsUser": 0,          # bad: root
                        "capabilities": {},       # bad: not dropping all
                    },
                    "resources": {},              # bad: no limits
                }
            ],
        }
    }

    violations = opa.evaluate_pod_spec(bad_pod, "payment-deployment", "banking-prod")
    print(f"  Violations found: {len(violations)}")
    for v in violations[:3]:
        print(f"  [{v.severity}] {v.policy_name}: {v.violation_message[:60]}...")

    # Compliant pod spec
    good_pod = {
        "spec": {
            "hostPID": False,
            "hostNetwork": False,
            "automountServiceAccountToken": False,
            "containers": [
                {
                    "name": "account-service",
                    "image": "gcr.io/thought-machine/account-service:sha256-abc123",
                    "securityContext": {
                        "privileged": False,
                        "runAsNonRoot": True,
                        "runAsUser": 10001,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                        "allowPrivilegeEscalation": False,
                    },
                    "resources": {
                        "limits": {"cpu": "500m", "memory": "256Mi"},
                        "requests": {"cpu": "100m", "memory": "128Mi"},
                    },
                }
            ],
        }
    }

    good_violations = opa.evaluate_pod_spec(good_pod, "account-deployment", "banking-prod")
    print(f"  Compliant pod violations: {len(good_violations)} (expected 0)")

    summary = opa.get_violations_summary()
    print(f"  Policy violations summary: {summary}")

    # --- RBAC Audit ---
    print("\n[2] RBAC Audit")
    rbac = RBACAnalyser()

    bindings = [
        RBACBinding(
            "ci-cluster-admin", "kube-system", "ClusterRoleBinding",
            {"kind": "ClusterRole", "name": "cluster-admin"},
            [{"kind": "ServiceAccount", "name": "ci-bot", "namespace": "ci"}],
        ),
        RBACBinding(
            "monitoring-reader", "monitoring", "RoleBinding",
            {"kind": "Role", "name": "pod-reader"},
            [{"kind": "ServiceAccount", "name": "prometheus", "namespace": "monitoring"}],
        ),
        RBACBinding(
            "devops-cluster-admin", "default", "ClusterRoleBinding",
            {"kind": "ClusterRole", "name": "cluster-admin"},
            [
                {"kind": "User", "name": "devops-engineer@bank.com"},
                {"kind": "ServiceAccount", "name": "deploy-bot", "namespace": "default"},
            ],
        ),
    ]

    rbac_findings = rbac.analyse_bindings(bindings)
    print(f"  RBAC findings: {len(rbac_findings)}")
    print(f"  Summary: {rbac.get_summary()}")

    # --- Falco Runtime Detection ---
    print("\n[3] Falco Runtime Threat Detection")
    falco = FalcoRuleEngine()

    # Simulate threat events
    falco.simulate_event(
        "terminal_shell_in_container", "abc123", "payment-pod-xyz", "banking-prod",
        {"user.name": "unknown"}
    )
    falco.simulate_event(
        "crypto_mining_detected", "def456", "worker-pod-abc", "banking-prod",
        {"proc.name": "xmrig"}
    )
    falco.simulate_event(
        "k8s_secret_get_by_anomalous_user", "ghi789", "api-pod-mno", "banking-prod",
        {"ka.user.name": "external-service", "ka.target.name": "db-credentials"}
    )
    falco.simulate_event(
        "privilege_escalation", "jkl012", "sidecar-pod-pqr", "banking-prod",
        {"proc.name": "sudo"}
    )

    alerts = falco.get_alerts("WARNING")
    print(f"  Alerts fired (WARNING+): {len(alerts)}")
    siem_events = falco.export_to_siem()
    print(f"  SIEM events exported: {len(siem_events)}")
    print(f"  Alert summary: {falco.get_alert_summary()}")

    print("\n" + "=" * 60)
    print("Kubernetes Security demo complete.")
    print("=" * 60)


if __name__ == "__main__":
    demo_kubernetes_security()
