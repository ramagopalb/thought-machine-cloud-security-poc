"""
Tests for Kubernetes Security Hardening Platform.
25 test cases covering OPA policies, RBAC, Falco runtime detection.
"""

import pytest
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kubernetes_security import (
    OPAPolicyEngine, RBACAnalyser, FalcoRuleEngine,
    RBACBinding, FalcoAlert, PolicyViolation, PolicyResult,
)


# ────────────────────────────────────────────────
# Fixtures
# ────────────────────────────────────────────────

@pytest.fixture
def opa():
    return OPAPolicyEngine()

@pytest.fixture
def compliant_pod():
    return {
        "spec": {
            "hostPID": False,
            "hostNetwork": False,
            "automountServiceAccountToken": False,
            "containers": [{
                "name": "app",
                "image": "gcr.io/thought-machine/app:sha256-abc123def456",
                "securityContext": {
                    "privileged": False,
                    "runAsNonRoot": True,
                    "runAsUser": 10001,
                    "readOnlyRootFilesystem": True,
                    "allowPrivilegeEscalation": False,
                    "capabilities": {"drop": ["ALL"]},
                },
                "resources": {
                    "limits": {"cpu": "500m", "memory": "256Mi"},
                    "requests": {"cpu": "100m", "memory": "128Mi"},
                },
            }],
        }
    }

@pytest.fixture
def rbac_analyser():
    return RBACAnalyser()

@pytest.fixture
def falco():
    return FalcoRuleEngine()


# ────────────────────────────────────────────────
# OPA Policy Tests (14 tests)
# ────────────────────────────────────────────────

class TestOPAPolicyEngine:

    def test_compliant_pod_no_violations(self, opa, compliant_pod):
        violations = opa.evaluate_pod_spec(compliant_pod, "app-deploy", "banking-prod")
        assert len(violations) == 0

    def test_privileged_container_denied(self, opa):
        pod = {"spec": {"containers": [{
            "name": "priv-container",
            "image": "gcr.io/test/app:v1.0",
            "securityContext": {"privileged": True, "runAsNonRoot": True, "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]}},
            "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}},
        }]}}
        violations = opa.evaluate_pod_spec(pod, "test-deploy", "banking-prod")
        policy_names = [v.policy_name for v in violations]
        assert "no-privileged-containers" in policy_names

    def test_root_container_denied(self, opa):
        pod = {"spec": {"containers": [{
            "name": "root-container",
            "image": "gcr.io/test/app:v1.0",
            "securityContext": {"runAsUser": 0, "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]}},
            "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}},
        }]}}
        violations = opa.evaluate_pod_spec(pod, "test-deploy", "banking-prod")
        policy_names = [v.policy_name for v in violations]
        assert "no-root-containers" in policy_names

    def test_dangerous_capability_denied(self, opa):
        pod = {"spec": {"containers": [{
            "name": "cap-container",
            "image": "gcr.io/test/app:v1.0",
            "securityContext": {
                "runAsNonRoot": True, "runAsUser": 1000,
                "readOnlyRootFilesystem": True,
                "capabilities": {"add": ["NET_ADMIN"], "drop": ["ALL"]},
            },
            "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}},
        }]}}
        violations = opa.evaluate_pod_spec(pod, "test-deploy", "banking-prod")
        policy_names = [v.policy_name for v in violations]
        assert "no-dangerous-capabilities" in policy_names

    def test_no_resource_limits_denied(self, opa):
        pod = {"spec": {"containers": [{
            "name": "unlimited-container",
            "image": "gcr.io/test/app:v1.0",
            "securityContext": {"runAsNonRoot": True, "runAsUser": 1000,
                                "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
            "resources": {},  # No limits
        }]}}
        violations = opa.evaluate_pod_spec(pod, "test-deploy", "banking-prod")
        policy_names = [v.policy_name for v in violations]
        assert "require-resource-limits" in policy_names

    def test_latest_image_tag_denied(self, opa):
        pod = {"spec": {"containers": [{
            "name": "app",
            "image": "gcr.io/test/app:latest",
            "securityContext": {"runAsNonRoot": True, "runAsUser": 1000,
                                "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
            "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}},
        }]}}
        violations = opa.evaluate_pod_spec(pod, "test-deploy", "banking-prod")
        policy_names = [v.policy_name for v in violations]
        assert "no-latest-image-tag" in policy_names

    def test_untrusted_registry_denied(self, opa):
        pod = {"spec": {"containers": [{
            "name": "app",
            "image": "docker.io/nginx:1.25",
            "securityContext": {"runAsNonRoot": True, "runAsUser": 1000,
                                "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
            "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}},
        }]}}
        violations = opa.evaluate_pod_spec(pod, "test-deploy", "banking-prod")
        policy_names = [v.policy_name for v in violations]
        assert "trusted-image-registry" in policy_names

    def test_host_pid_namespace_denied(self, opa):
        pod = {"spec": {"hostPID": True, "containers": [{
            "name": "app",
            "image": "gcr.io/test/app:v1.0",
            "securityContext": {"runAsNonRoot": True, "runAsUser": 1000,
                                "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
            "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}},
        }]}}
        violations = opa.evaluate_pod_spec(pod, "test-deploy", "banking-prod")
        policy_names = [v.policy_name for v in violations]
        assert "no-host-namespaces" in policy_names

    def test_system_namespace_exemption(self, opa):
        """Pods in kube-system should be exempt from some policies."""
        pod = {"spec": {"containers": [{
            "name": "system-pod",
            "image": "docker.io/calico:latest",
            "securityContext": {},
            "resources": {},
        }]}}
        violations = opa.evaluate_pod_spec(pod, "system-deploy", "kube-system")
        # Should return empty due to namespace exemption
        assert len(violations) == 0

    def test_read_only_root_fs_required(self, opa):
        pod = {"spec": {"containers": [{
            "name": "app",
            "image": "gcr.io/test/app:v1.0",
            "securityContext": {"runAsNonRoot": True, "runAsUser": 1000,
                                "readOnlyRootFilesystem": False,
                                "capabilities": {"drop": ["ALL"]}},
            "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}},
        }]}}
        violations = opa.evaluate_pod_spec(pod, "test-deploy", "banking-prod")
        policy_names = [v.policy_name for v in violations]
        assert "read-only-root-filesystem" in policy_names

    def test_violations_summary_correct(self, opa):
        pod = {"spec": {"containers": [{
            "name": "bad-pod",
            "image": "docker.io/nginx:latest",
            "securityContext": {"privileged": True, "runAsUser": 0},
            "resources": {},
        }]}}
        opa.evaluate_pod_spec(pod, "bad-deploy", "banking-prod")
        summary = opa.get_violations_summary()
        assert summary.get("CRITICAL", 0) + summary.get("HIGH", 0) > 0

    def test_violation_has_remediation(self, opa):
        pod = {"spec": {"containers": [{
            "name": "app",
            "image": "docker.io/app:latest",
            "securityContext": {"runAsUser": 0},
            "resources": {},
        }]}}
        violations = opa.evaluate_pod_spec(pod, "test", "banking-prod")
        assert all(v.remediation for v in violations)

    def test_multiple_containers_all_checked(self, opa):
        pod = {"spec": {
            "containers": [
                {"name": "main", "image": "gcr.io/test/app:v1", "securityContext": {"privileged": True}, "resources": {}},
                {"name": "sidecar", "image": "gcr.io/test/sidecar:v1", "securityContext": {"privileged": True}, "resources": {}},
            ]
        }}
        violations = opa.evaluate_pod_spec(pod, "multi", "banking-prod")
        privileged_violations = [v for v in violations if v.policy_name == "no-privileged-containers"]
        assert len(privileged_violations) == 2

    def test_no_capabilities_drop_triggers_violation(self, opa):
        pod = {"spec": {"containers": [{
            "name": "app",
            "image": "gcr.io/test/app:v1.0",
            "securityContext": {"runAsNonRoot": True, "runAsUser": 1000,
                                "readOnlyRootFilesystem": True, "capabilities": {}},
            "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}},
        }]}}
        violations = opa.evaluate_pod_spec(pod, "test-deploy", "banking-prod")
        policy_names = [v.policy_name for v in violations]
        assert "drop-all-capabilities" in policy_names


# ────────────────────────────────────────────────
# RBAC Tests (6 tests)
# ────────────────────────────────────────────────

class TestRBACAnalyser:

    def test_cluster_admin_binding_detected(self, rbac_analyser):
        bindings = [
            RBACBinding("admin-bind", "default", "ClusterRoleBinding",
                        {"kind": "ClusterRole", "name": "cluster-admin"},
                        [{"kind": "User", "name": "admin@bank.com"}])
        ]
        findings = rbac_analyser.analyse_bindings(bindings)
        types = [f["finding_type"] for f in findings]
        assert "cluster_admin_binding" in types

    def test_safe_role_binding_no_finding(self, rbac_analyser):
        bindings = [
            RBACBinding("reader-bind", "banking-prod", "RoleBinding",
                        {"kind": "Role", "name": "pod-reader"},
                        [{"kind": "ServiceAccount", "name": "monitoring-sa", "namespace": "monitoring"}])
        ]
        findings = rbac_analyser.analyse_bindings(bindings)
        # No cluster-admin, no finding
        cluster_admin_findings = [f for f in findings if f["finding_type"] == "cluster_admin_binding"]
        assert len(cluster_admin_findings) == 0

    def test_sa_cluster_role_binding_detected(self, rbac_analyser):
        bindings = [
            RBACBinding("sa-cluster-bind", "default", "ClusterRoleBinding",
                        {"kind": "ClusterRole", "name": "container.admin"},
                        [{"kind": "ServiceAccount", "name": "ci-bot", "namespace": "ci"}])
        ]
        findings = rbac_analyser.analyse_bindings(bindings)
        sa_findings = [f for f in findings if f["finding_type"] == "sa_cluster_role_binding"]
        assert len(sa_findings) == 1

    def test_rbac_binding_has_cluster_admin(self):
        binding = RBACBinding("b", "ns", "ClusterRoleBinding",
                              {"name": "cluster-admin"}, [])
        assert binding.has_cluster_admin() is True

    def test_rbac_binding_no_cluster_admin(self):
        binding = RBACBinding("b", "ns", "RoleBinding",
                              {"name": "pod-reader"}, [])
        assert binding.has_cluster_admin() is False

    def test_summary_counts_correctly(self, rbac_analyser):
        bindings = [
            RBACBinding("b1", "default", "ClusterRoleBinding",
                        {"name": "cluster-admin"},
                        [{"kind": "User", "name": "user1@bank.com"}]),
            RBACBinding("b2", "default", "ClusterRoleBinding",
                        {"name": "cluster-admin"},
                        [{"kind": "User", "name": "user2@bank.com"}]),
        ]
        rbac_analyser.analyse_bindings(bindings)
        summary = rbac_analyser.get_summary()
        assert summary.get("CRITICAL", 0) == 2


# ────────────────────────────────────────────────
# Falco Tests (5 tests)
# ────────────────────────────────────────────────

class TestFalcoRuleEngine:

    def test_known_rule_fires_alert(self, falco):
        alert = falco.simulate_event(
            "terminal_shell_in_container", "abc123", "test-pod", "banking-prod"
        )
        assert alert is not None
        assert alert.rule_name == "terminal_shell_in_container"
        assert alert.priority == "WARNING"

    def test_unknown_rule_returns_none(self, falco):
        alert = falco.simulate_event("nonexistent_rule", "abc", "pod", "ns")
        assert alert is None

    def test_critical_crypto_mining_alert(self, falco):
        alert = falco.simulate_event(
            "crypto_mining_detected", "def456", "worker-pod", "banking-prod",
            {"proc.name": "xmrig"}
        )
        assert alert is not None
        assert alert.priority == "CRITICAL"

    def test_get_alerts_filters_by_priority(self, falco):
        falco.simulate_event("terminal_shell_in_container", "a", "pod-a", "ns")
        falco.simulate_event("crypto_mining_detected", "b", "pod-b", "ns")

        # Only CRITICAL should appear if we filter at CRITICAL
        # terminal_shell is WARNING, crypto_mining is CRITICAL
        all_alerts = falco.get_alerts("WARNING")
        assert len(all_alerts) == 2

    def test_siem_export_format(self, falco):
        falco.simulate_event("privilege_escalation", "abc", "pod-x", "banking-prod")
        events = falco.export_to_siem()
        assert len(events) == 1
        assert events[0]["event_type"] == "falco_alert"
        assert "timestamp" in events[0]
        assert "namespace" in events[0]
