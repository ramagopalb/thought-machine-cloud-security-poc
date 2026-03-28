# OPA/Rego policies for Kubernetes admission control
# Enforces CIS Kubernetes Benchmark and Pod Security Standards (Restricted profile)
# for Thought Machine banking infrastructure.

package kubernetes.security

import future.keywords.in
import future.keywords.every

# ────────────────────────────────────────────────
# Deny privileged containers
# ────────────────────────────────────────────────
deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    container.securityContext.privileged == true
    msg := sprintf("Container '%v' must not run in privileged mode.", [container.name])
}

deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.initContainers[_]
    container.securityContext.privileged == true
    msg := sprintf("InitContainer '%v' must not run in privileged mode.", [container.name])
}

# ────────────────────────────────────────────────
# Require non-root containers
# ────────────────────────────────────────────────
deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    not container.securityContext.runAsNonRoot == true
    not _is_system_namespace(input.request.namespace)
    msg := sprintf("Container '%v' must set runAsNonRoot: true.", [container.name])
}

deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    container.securityContext.runAsUser == 0
    msg := sprintf("Container '%v' must not run as UID 0 (root).", [container.name])
}

# ────────────────────────────────────────────────
# Require dropping ALL capabilities
# ────────────────────────────────────────────────
deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    not _drops_all_capabilities(container)
    not _is_system_namespace(input.request.namespace)
    msg := sprintf("Container '%v' must drop all capabilities: set capabilities.drop: [ALL].", [container.name])
}

_drops_all_capabilities(container) {
    container.securityContext.capabilities.drop[_] == "ALL"
}

# ────────────────────────────────────────────────
# Deny dangerous capability additions
# ────────────────────────────────────────────────
dangerous_caps := {
    "NET_ADMIN", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE",
    "DAC_OVERRIDE", "DAC_READ_SEARCH", "SETUID", "SETGID",
    "NET_RAW", "SYS_RAWIO",
}

deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    cap := container.securityContext.capabilities.add[_]
    cap in dangerous_caps
    msg := sprintf("Container '%v' adds dangerous capability '%v'.", [container.name, cap])
}

# ────────────────────────────────────────────────
# Require read-only root filesystem
# ────────────────────────────────────────────────
deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    not container.securityContext.readOnlyRootFilesystem == true
    not _is_system_namespace(input.request.namespace)
    msg := sprintf("Container '%v' must use readOnlyRootFilesystem: true.", [container.name])
}

# ────────────────────────────────────────────────
# Deny host namespace usage
# ────────────────────────────────────────────────
deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.object.spec.hostPID == true
    msg := "Pod must not use host PID namespace."
}

deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.object.spec.hostNetwork == true
    not _is_system_namespace(input.request.namespace)
    msg := "Pod must not use host network namespace (outside system namespaces)."
}

deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.object.spec.hostIPC == true
    msg := "Pod must not use host IPC namespace."
}

# ────────────────────────────────────────────────
# Require resource limits
# ────────────────────────────────────────────────
deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    not container.resources.limits.memory
    msg := sprintf("Container '%v' must specify memory limit.", [container.name])
}

deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    not container.resources.limits.cpu
    msg := sprintf("Container '%v' must specify CPU limit.", [container.name])
}

# ────────────────────────────────────────────────
# Enforce trusted image registries
# ────────────────────────────────────────────────
trusted_registries := {
    "gcr.io/",
    "europe-docker.pkg.dev/",
    "us-docker.pkg.dev/",
    "asia-docker.pkg.dev/",
}

deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    not _from_trusted_registry(container.image)
    msg := sprintf(
        "Container '%v' uses image '%v' from untrusted registry. Use gcr.io/ or pkg.dev/.",
        [container.name, container.image]
    )
}

_from_trusted_registry(image) {
    registry := trusted_registries[_]
    startswith(image, registry)
}

# ────────────────────────────────────────────────
# Deny :latest image tags
# ────────────────────────────────────────────────
deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    endswith(container.image, ":latest")
    msg := sprintf("Container '%v' uses ':latest' image tag. Pin to a specific digest.", [container.name])
}

deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    not contains(container.image, ":")
    msg := sprintf("Container '%v' image has no tag. Pin to a specific digest.", [container.name])
}

# ────────────────────────────────────────────────
# Require service account token auto-mount disabled
# ────────────────────────────────────────────────
warn[msg] {
    input.request.kind.kind == "Pod"
    input.request.object.spec.automountServiceAccountToken != false
    not _is_system_namespace(input.request.namespace)
    msg := "Pod should set automountServiceAccountToken: false if SA token is not required."
}

# ────────────────────────────────────────────────
# Deny privilege escalation
# ────────────────────────────────────────────────
deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    container.securityContext.allowPrivilegeEscalation == true
    msg := sprintf("Container '%v' must not allow privilege escalation.", [container.name])
}

# ────────────────────────────────────────────────
# Required labels for traceability
# ────────────────────────────────────────────────
required_labels := {"app", "version", "team"}

deny[msg] {
    input.request.kind.kind == "Pod"
    label := required_labels[_]
    not input.request.object.metadata.labels[label]
    not _is_system_namespace(input.request.namespace)
    msg := sprintf("Pod missing required label '%v'. Required labels: app, version, team.", [label])
}

# ────────────────────────────────────────────────
# Helper: system namespace exemptions
# ────────────────────────────────────────────────
system_namespaces := {"kube-system", "kube-public", "kube-node-lease"}

_is_system_namespace(ns) {
    ns in system_namespaces
}
