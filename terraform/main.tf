# Terraform configuration for Thought Machine Cloud Security Platform
# GCP security controls with Checkov/tfsec-compliant configuration
# Banking infrastructure — enforces CIS GCP Foundations Benchmark

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 5.0"
    }
  }

  backend "gcs" {
    bucket = "thought-machine-tf-state"
    prefix = "banking/security-platform"
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

# ────────────────────────────────────────────────
# Variables
# ────────────────────────────────────────────────
variable "project_id" {
  type        = string
  description = "GCP project ID for the banking security platform."
}

variable "region" {
  type        = string
  default     = "europe-west2"
  description = "GCP region for resources (London for UK banking compliance)."
}

variable "environment" {
  type        = string
  description = "Deployment environment (prod, staging, dev)."
  validation {
    condition     = contains(["prod", "staging", "dev"], var.environment)
    error_message = "Environment must be one of: prod, staging, dev."
  }
}

variable "allowed_cidrs" {
  type        = list(string)
  description = "Allowed CIDR ranges for internal access."
  default     = ["10.0.0.0/8", "172.16.0.0/12"]
}

# ────────────────────────────────────────────────
# VPC Network (CIS Compliant)
# ────────────────────────────────────────────────
resource "google_compute_network" "banking_vpc" {
  name                            = "banking-vpc-${var.environment}"
  auto_create_subnetworks         = false  # CIS 3.1: Disable auto-created subnets
  delete_default_routes_on_create = true   # CIS: Remove default internet route
  mtu                             = 1460

  description = "Banking platform VPC — CIS compliant, no default routes."
}

resource "google_compute_subnetwork" "banking_subnet" {
  name          = "banking-subnet-${var.environment}"
  ip_cidr_range = "10.10.0.0/24"
  region        = var.region
  network       = google_compute_network.banking_vpc.id

  # Enable VPC Flow Logs — CIS 3.9
  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 0.5
    metadata             = "INCLUDE_ALL_METADATA"
  }

  # Enable Private Google Access
  private_ip_google_access = true

  secondary_ip_range {
    range_name    = "pods"
    ip_cidr_range = "10.20.0.0/16"
  }

  secondary_ip_range {
    range_name    = "services"
    ip_cidr_range = "10.30.0.0/20"
  }
}

# ────────────────────────────────────────────────
# Firewall Rules (Least-Privilege)
# ────────────────────────────────────────────────

# CIS 3.6: Deny all ingress by default
resource "google_compute_firewall" "deny_all_ingress" {
  name    = "deny-all-ingress-${var.environment}"
  network = google_compute_network.banking_vpc.id

  priority  = 65534
  direction = "INGRESS"

  deny {
    protocol = "all"
  }

  source_ranges = ["0.0.0.0/0"]
  description   = "Default deny all ingress — CIS 3.6 compliance."

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# Allow internal traffic only
resource "google_compute_firewall" "allow_internal" {
  name    = "allow-internal-${var.environment}"
  network = google_compute_network.banking_vpc.id

  priority  = 1000
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["0-65535"]
  }

  allow {
    protocol = "udp"
    ports    = ["0-65535"]
  }

  allow {
    protocol = "icmp"
  }

  source_ranges = var.allowed_cidrs
  description   = "Allow internal traffic only — no internet exposure."

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# CIS 3.6: Deny SSH/RDP from internet — checkov:skip=CKV_GCP_75
resource "google_compute_firewall" "deny_ssh_internet" {
  name    = "deny-ssh-internet-${var.environment}"
  network = google_compute_network.banking_vpc.id

  priority  = 500
  direction = "INGRESS"

  deny {
    protocol = "tcp"
    ports    = ["22", "3389"]
  }

  source_ranges = ["0.0.0.0/0"]
  description   = "Explicitly deny SSH/RDP from internet — CIS 3.6."

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# ────────────────────────────────────────────────
# Cloud Armor WAF Policy
# ────────────────────────────────────────────────
resource "google_compute_security_policy" "banking_waf" {
  name        = "banking-api-waf-${var.environment}"
  description = "Cloud Armor WAF policy for banking API protection."

  # Default deny rule
  rule {
    action   = "deny(403)"
    priority = 2147483647
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    description = "Default deny all."
  }

  # Allow trusted IP ranges
  rule {
    action   = "allow"
    priority = 100
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = var.allowed_cidrs
      }
    }
    description = "Allow internal CIDR ranges."
  }

  # OWASP SQLi protection
  rule {
    action   = "deny(403)"
    priority = 1000
    match {
      expr {
        expression = "evaluatePreconfiguredExpr('sqli-v33-stable')"
      }
    }
    description = "OWASP CRS: SQL injection protection."
  }

  # OWASP XSS protection
  rule {
    action   = "deny(403)"
    priority = 1010
    match {
      expr {
        expression = "evaluatePreconfiguredExpr('xss-v33-stable')"
      }
    }
    description = "OWASP CRS: Cross-site scripting protection."
  }

  # Rate limiting
  rule {
    action   = "throttle"
    priority = 200
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      rate_limit_threshold {
        count        = 100
        interval_sec = 1
      }
      enforce_on_key = "IP"
    }
    description = "Rate limit: 100 RPS per IP."
  }
}

# ────────────────────────────────────────────────
# Service Account (Least Privilege)
# ────────────────────────────────────────────────
resource "google_service_account" "security_scanner" {
  account_id   = "security-scanner-${var.environment}"
  display_name = "Security Scanner Service Account"
  description  = "Minimal permissions for security scanning workloads."
}

# Minimal IAM binding — no primitive roles
resource "google_project_iam_member" "scanner_scc_reader" {
  project = var.project_id
  role    = "roles/securitycenter.findingsViewer"
  member  = "serviceAccount:${google_service_account.security_scanner.email}"
}

resource "google_project_iam_member" "scanner_log_viewer" {
  project = var.project_id
  role    = "roles/logging.viewer"
  member  = "serviceAccount:${google_service_account.security_scanner.email}"
}

# ────────────────────────────────────────────────
# GKE Cluster (CIS Hardened)
# ────────────────────────────────────────────────
resource "google_container_cluster" "banking_gke" {
  name     = "banking-gke-${var.environment}"
  location = var.region

  network    = google_compute_network.banking_vpc.id
  subnetwork = google_compute_subnetwork.banking_subnet.id

  # Remove default node pool — use separately managed node pools
  remove_default_node_pool = true
  initial_node_count       = 1

  # Enable Workload Identity — replaces service account keys
  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }

  # Enable Binary Authorization — verifies container signatures
  binary_authorization {
    evaluation_mode = "PROJECT_SINGLETON_POLICY_ENFORCE"
  }

  # Private cluster — no public endpoint for nodes
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false
    master_ipv4_cidr_block  = "172.16.0.32/28"
  }

  # Enable network policy (Calico)
  network_policy {
    enabled  = true
    provider = "CALICO"
  }

  # Enable Dataplane V2 (eBPF network policy)
  datapath_provider = "ADVANCED_DATAPATH"

  # Enable Security Posture — vulnerability scanning
  security_posture_config {
    mode               = "BASIC"
    vulnerability_mode = "VULNERABILITY_ENTERPRISE"
  }

  # Enable Shielded nodes — CIS GKE 6.5
  node_config {
    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }
    workload_metadata_config {
      mode = "GKE_METADATA"
    }
    service_account = google_service_account.security_scanner.email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]
  }

  # Enable audit logging
  logging_config {
    enable_components = [
      "SYSTEM_COMPONENTS",
      "WORKLOADS",
      "API_SERVER",
      "CONTROLLER_MANAGER",
      "SCHEDULER",
    ]
  }

  monitoring_config {
    enable_components = [
      "SYSTEM_COMPONENTS",
      "APISERVER",
      "SCHEDULER",
      "CONTROLLER_MANAGER",
      "STORAGE",
      "HPA",
      "POD",
      "DAEMONSET",
      "DEPLOYMENT",
      "STATEFULSET",
    ]
    managed_prometheus {
      enabled = true
    }
  }

  # Enforce release channel for auto-upgrades
  release_channel {
    channel = "REGULAR"
  }

  maintenance_policy {
    recurring_window {
      start_time = "2024-01-01T02:00:00Z"
      end_time   = "2024-01-01T06:00:00Z"
      recurrence = "FREQ=WEEKLY;BYDAY=SA"
    }
  }

  resource_labels = {
    environment = var.environment
    managed_by  = "terraform"
    security    = "cis-compliant"
  }

  lifecycle {
    ignore_changes = [node_config]
  }
}

# ────────────────────────────────────────────────
# Outputs
# ────────────────────────────────────────────────
output "vpc_id" {
  value       = google_compute_network.banking_vpc.id
  description = "Banking VPC network ID."
}

output "gke_cluster_endpoint" {
  value       = google_container_cluster.banking_gke.endpoint
  description = "GKE cluster API server endpoint."
  sensitive   = true
}

output "security_scanner_sa_email" {
  value       = google_service_account.security_scanner.email
  description = "Security scanner service account email."
}

output "waf_policy_id" {
  value       = google_compute_security_policy.banking_waf.id
  description = "Cloud Armor WAF policy ID."
}
