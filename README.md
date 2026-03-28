# Thought Machine Cloud Security POC

A cloud security platform for banking infrastructure demonstrating GCP security controls, IAM policies, Kubernetes security hardening, OPA policies, SIEM integration, and automated vulnerability management.

## Overview

This POC demonstrates the security engineering capabilities required for Thought Machine's Cloud Security Engineer role — specifically:

- **GCP Security Controls**: Security Command Center integration, Cloud Armor WAF, VPC firewall automation, IAM Workload Identity policies enforced via Terraform with Checkov validation
- **Kubernetes Security Hardening**: OPA Gatekeeper admission policies, RBAC audit tooling, Falco runtime threat detection, Pod Security Standards enforcement
- **SIEM Integration**: Automated CVE triage pipeline, Trivy/Snyk scanning with SARIF output, Grafana security dashboards, incident detection playbooks
- **IaC Security Automation**: Terraform with tfsec/Checkov CI validation and OPA policy-as-code
- **Threat Modelling**: STRIDE-based analysis for cloud-native banking microservices

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                  GCP Banking Infrastructure              │
│                                                         │
│  ┌──────────────┐    ┌──────────────┐    ┌───────────┐ │
│  │  Cloud Armor  │    │  GKE Cluster │    │   SCC     │ │
│  │  WAF Rules    │───▶│  (Hardened)  │───▶│  Monitor  │ │
│  └──────────────┘    └──────┬───────┘    └───────────┘ │
│                             │                           │
│                    ┌────────▼────────┐                  │
│                    │  OPA Gatekeeper │                  │
│                    │  Admission Ctrl │                  │
│                    └────────┬────────┘                  │
│                             │                           │
│  ┌──────────────┐    ┌──────▼───────┐    ┌───────────┐ │
│  │  IAM/Workload│    │   Falco      │    │   SIEM    │ │
│  │  Identity    │    │  Runtime Det.│───▶│  Platform │ │
│  └──────────────┘    └──────────────┘    └───────────┘ │
└─────────────────────────────────────────────────────────┘
```

## Components

| File | Description |
|------|-------------|
| `gcp_security_controls.py` | GCP IAM, VPC, Security Command Center automation |
| `kubernetes_security.py` | K8s RBAC audit, OPA policy engine, Falco integration |
| `vulnerability_scanner.py` | CVE triage, Trivy/Snyk SARIF processing, SIEM alerts |
| `iam_drift_detector.py` | IAM policy drift detection and automated remediation |
| `policies/` | OPA/Rego policies for Kubernetes admission control |
| `terraform/` | Terraform modules with Checkov/tfsec-compliant configs |
| `tests/` | 80+ pytest test cases covering all security modules |

## Security Controls Demonstrated

### GCP Security
- Security Command Center (SCC) findings aggregation
- Cloud Armor WAF rule management for banking APIs
- VPC firewall policy automation with least-privilege rules
- IAM Workload Identity Federation for zero-trust service auth
- Cloud Audit Logs integration with SIEM

### Kubernetes Security
- OPA Gatekeeper admission controller policies
- RBAC least-privilege role binding audit
- Pod Security Standards enforcement (Restricted profile)
- Falco runtime threat detection rules
- Network policy enforcement and audit
- Container image signature verification

### CI/CD Security Gates
- Trivy container image scanning with SARIF output
- Snyk dependency vulnerability checks
- Checkov IaC security analysis
- tfsec Terraform security scanning
- Semgrep SAST for Go/Python code

### Vulnerability Management
- Automated CVE triage with severity scoring
- CVSS-based prioritisation pipeline
- SARIF report aggregation and deduplication
- Automated JIRA/GitHub Issues creation for critical CVEs

## Test Coverage

```
tests/
├── test_gcp_security_controls.py     # 22 tests
├── test_kubernetes_security.py       # 25 tests
├── test_vulnerability_scanner.py     # 20 tests
└── test_iam_drift_detector.py        # 18 tests

Total: 85 test cases
```

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run all tests
pytest tests/ -v --tb=short

# Run security controls demo
python gcp_security_controls.py

# Run K8s security audit
python kubernetes_security.py

# Run vulnerability scan
python vulnerability_scanner.py

# Run IAM drift detection
python iam_drift_detector.py
```

## Technologies

- **Cloud**: GCP (Security Command Center, Cloud Armor, VPC, IAM), AWS (GuardDuty, CloudTrail)
- **Container Security**: Kubernetes RBAC, OPA/Rego, Falco, Pod Security Standards
- **IaC Security**: Terraform, Checkov, tfsec, OPA Sentinel
- **Scanning**: Trivy, Snyk, Semgrep, SARIF
- **Languages**: Python, Go (policy tooling), Bash
- **Monitoring**: Prometheus, Grafana, SIEM integration
- **Standards**: CIS Benchmarks, CSA-CCM, STRIDE threat modelling

## Author

Ram Gopal Reddy Basireddy — Cloud Security Engineer
GitHub: https://github.com/ramagopalb
LinkedIn: https://www.linkedin.com/in/ram-ba-29b110261/
