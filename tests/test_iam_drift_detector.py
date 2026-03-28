"""
Tests for IAM Drift Detector.
18 test cases covering drift detection, WIF validation, SA key auditing.
"""

import pytest
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from iam_drift_detector import (
    IAMPolicyBinding, IAMDriftDetector, PolicySnapshot,
    WorkloadIdentityValidator, DriftSeverity, CloudProvider,
    IAMRole, DriftEvent,
)


# ────────────────────────────────────────────────
# Fixtures
# ────────────────────────────────────────────────

@pytest.fixture
def detector():
    return IAMDriftDetector("test-project", CloudProvider.GCP)

@pytest.fixture
def baseline_snap():
    snap = PolicySnapshot("test-project", CloudProvider.GCP)
    snap.load([
        IAMPolicyBinding("roles/container.developer", "serviceAccount:deploy@test.iam.gserviceaccount.com", "projects/test"),
        IAMPolicyBinding("roles/logging.viewer", "group:sre@test.com", "projects/test"),
        IAMPolicyBinding("roles/monitoring.viewer", "user:admin@test.com", "projects/test"),
    ])
    return snap

@pytest.fixture
def wif_validator():
    return WorkloadIdentityValidator("test-project")


# ────────────────────────────────────────────────
# IAMPolicyBinding Tests (4 tests)
# ────────────────────────────────────────────────

class TestIAMPolicyBinding:

    def test_public_member_detection(self):
        binding = IAMPolicyBinding("roles/viewer", "allUsers", "projects/test")
        assert binding.is_public() is True

    def test_allauthenticatedusers_is_public(self):
        binding = IAMPolicyBinding("roles/viewer", "allAuthenticatedUsers", "projects/test")
        assert binding.is_public() is True

    def test_regular_user_not_public(self):
        binding = IAMPolicyBinding("roles/viewer", "user:alice@test.com", "projects/test")
        assert binding.is_public() is False

    def test_service_account_detection(self):
        binding = IAMPolicyBinding("roles/viewer", "serviceAccount:sa@test.iam.gserviceaccount.com", "projects/test")
        assert binding.is_service_account() is True
        assert binding.member_type == "serviceAccount"


# ────────────────────────────────────────────────
# IAMDriftDetector Tests (10 tests)
# ────────────────────────────────────────────────

class TestIAMDriftDetector:

    def test_no_drift_when_identical(self, detector, baseline_snap):
        # Current == baseline, no drift
        current = PolicySnapshot("test-project", CloudProvider.GCP)
        current.load(baseline_snap.get_bindings())
        events = detector.detect_drift(baseline_snap, current)
        assert len(events) == 0

    def test_added_binding_detected(self, detector, baseline_snap):
        current_bindings = list(baseline_snap.get_bindings())
        current_bindings.append(
            IAMPolicyBinding("roles/owner", "user:new-admin@test.com", "projects/test")
        )
        current = PolicySnapshot("test-project", CloudProvider.GCP)
        current.load(current_bindings)

        events = detector.detect_drift(baseline_snap, current)
        added = [e for e in events if e.drift_type == "added"]
        assert len(added) == 1
        assert added[0].binding.role == "roles/owner"

    def test_removed_binding_detected(self, detector, baseline_snap):
        current_bindings = [b for b in baseline_snap.get_bindings()
                            if b.role != "roles/logging.viewer"]
        current = PolicySnapshot("test-project", CloudProvider.GCP)
        current.load(current_bindings)

        events = detector.detect_drift(baseline_snap, current)
        removed = [e for e in events if e.drift_type == "removed"]
        assert len(removed) == 1

    def test_public_access_classified_critical(self, detector, baseline_snap):
        current_bindings = list(baseline_snap.get_bindings())
        current_bindings.append(
            IAMPolicyBinding("roles/storage.objectViewer", "allUsers", "projects/test")
        )
        current = PolicySnapshot("test-project", CloudProvider.GCP)
        current.load(current_bindings)

        events = detector.detect_drift(baseline_snap, current)
        critical_events = [e for e in events if e.severity == DriftSeverity.CRITICAL]
        assert len(critical_events) == 1

    def test_high_risk_role_classified_high(self, detector, baseline_snap):
        current_bindings = list(baseline_snap.get_bindings())
        current_bindings.append(
            IAMPolicyBinding("roles/owner", "user:attacker@external.com", "projects/test")
        )
        current = PolicySnapshot("test-project", CloudProvider.GCP)
        current.load(current_bindings)

        events = detector.detect_drift(baseline_snap, current)
        high_events = [e for e in events if e.severity == DriftSeverity.HIGH]
        assert len(high_events) == 1

    def test_removal_classified_info(self, detector, baseline_snap):
        current_bindings = [b for b in baseline_snap.get_bindings()
                            if b.role != "roles/monitoring.viewer"]
        current = PolicySnapshot("test-project", CloudProvider.GCP)
        current.load(current_bindings)

        events = detector.detect_drift(baseline_snap, current)
        removed = [e for e in events if e.drift_type == "removed"]
        assert all(e.severity == DriftSeverity.INFO for e in removed)

    def test_critical_public_is_auto_remediable(self, detector, baseline_snap):
        current_bindings = list(baseline_snap.get_bindings())
        current_bindings.append(
            IAMPolicyBinding("roles/storage.admin", "allUsers", "projects/test")
        )
        current = PolicySnapshot("test-project", CloudProvider.GCP)
        current.load(current_bindings)

        events = detector.detect_drift(baseline_snap, current)
        critical = [e for e in events if e.severity == DriftSeverity.CRITICAL]
        assert all(e.auto_remediable for e in critical)

    def test_siem_export_filters_by_severity(self, detector, baseline_snap):
        current_bindings = list(baseline_snap.get_bindings())
        current_bindings.append(
            IAMPolicyBinding("roles/owner", "user:admin@test.com", "projects/test")
        )
        current = PolicySnapshot("test-project", CloudProvider.GCP)
        current.load(current_bindings)

        detector.detect_drift(baseline_snap, current)
        siem_events = detector.export_to_siem(DriftSeverity.HIGH)
        assert len(siem_events) >= 1
        assert all(e["severity"] in ("CRITICAL", "HIGH") for e in siem_events)

    def test_drift_summary_counts_correctly(self, detector, baseline_snap):
        current_bindings = list(baseline_snap.get_bindings())
        current_bindings.append(
            IAMPolicyBinding("roles/owner", "allUsers", "projects/test")
        )
        current = PolicySnapshot("test-project", CloudProvider.GCP)
        current.load(current_bindings)

        detector.detect_drift(baseline_snap, current)
        summary = detector.get_summary()
        assert summary["total_drift_events"] > 0
        assert "by_severity" in summary
        assert "project_id" in summary

    def test_siem_event_has_required_fields(self, detector, baseline_snap):
        current_bindings = list(baseline_snap.get_bindings())
        current_bindings.append(
            IAMPolicyBinding("roles/container.admin", "serviceAccount:ci@test.com", "projects/test")
        )
        current = PolicySnapshot("test-project", CloudProvider.GCP)
        current.load(current_bindings)

        events = detector.detect_drift(baseline_snap, current)
        assert len(events) > 0
        siem = events[0].to_siem_event()
        required_fields = ["event_type", "event_id", "drift_type", "severity", "role", "member", "timestamp"]
        for field in required_fields:
            assert field in siem, f"Missing SIEM field: {field}"


# ────────────────────────────────────────────────
# WorkloadIdentityValidator Tests (4 tests)
# ────────────────────────────────────────────────

class TestWorkloadIdentityValidator:

    def test_missing_attribute_condition_flagged(self, wif_validator):
        pool = {
            "name": "test-pool",
            "disabled": False,
            "providers": [{
                "name": "k8s-provider",
                "attributeMapping": {"google.subject": "assertion.sub"},
                # No attributeCondition
            }],
        }
        issues = wif_validator.validate_pool_config(pool)
        issue_types = [i["type"] for i in issues]
        assert "missing_attribute_condition" in issue_types

    def test_valid_wif_config_no_issues(self, wif_validator):
        pool = {
            "name": "test-pool",
            "disabled": False,
            "providers": [{
                "name": "github-provider",
                "attributeMapping": {"google.subject": "assertion.sub"},
                "attributeCondition": "assertion.repository == 'org/repo'",
            }],
        }
        issues = wif_validator.validate_pool_config(pool)
        assert len(issues) == 0

    def test_disabled_pool_flagged(self, wif_validator):
        pool = {
            "name": "disabled-pool",
            "disabled": True,
            "providers": [],
        }
        issues = wif_validator.validate_pool_config(pool)
        issue_types = [i["type"] for i in issues]
        assert "pool_disabled" in issue_types

    def test_sa_key_usage_detected(self, wif_validator):
        service_accounts = [
            {"email": "sa@test.com", "has_active_keys": True, "key_count": 2},
            {"email": "sa2@test.com", "has_active_keys": False, "key_count": 0},
        ]
        findings = wif_validator.check_sa_key_usage(service_accounts)
        assert len(findings) == 1
        assert findings[0]["service_account"] == "sa@test.com"
        assert findings[0]["severity"] == "HIGH"
