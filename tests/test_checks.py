"""Tests for individual security checks."""

from __future__ import annotations

import pytest

from container_scanner.checks.dockerfile_checks import (
    check_latest_tag,
    check_missing_healthcheck,
    check_package_cache,
    check_privileged_instructions,
    check_running_as_root,
    check_secrets_in_env,
    check_sensitive_copy,
)
from container_scanner.checks.k8s_checks import (
    check_dangerous_capabilities,
    check_host_namespaces,
    check_missing_security_context,
    check_privileged,
    check_resource_limits,
    check_run_as_non_root,
    check_writable_root_filesystem,
)
from container_scanner.models import Severity


class TestDockerfileChecks:
    def test_root_check_no_user(self):
        lines = ["FROM ubuntu", "RUN echo hi"]
        assert check_running_as_root(lines, "Dockerfile") is not None

    def test_root_check_with_user(self):
        lines = ["FROM ubuntu", "USER app"]
        assert check_running_as_root(lines, "Dockerfile") is None

    def test_latest_explicit(self):
        lines = ["FROM nginx:latest"]
        findings = check_latest_tag(lines, "Dockerfile")
        assert len(findings) == 1

    def test_latest_implicit(self):
        lines = ["FROM nginx"]
        findings = check_latest_tag(lines, "Dockerfile")
        assert len(findings) == 1

    def test_scratch_ok(self):
        lines = ["FROM scratch"]
        findings = check_latest_tag(lines, "Dockerfile")
        assert len(findings) == 0

    def test_secrets_env(self):
        lines = ["ENV API_KEY=abc123"]
        findings = check_secrets_in_env(lines, "Dockerfile")
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_secrets_arg(self):
        lines = ["ARG DB_PASSWORD=test"]
        findings = check_secrets_in_env(lines, "Dockerfile")
        assert len(findings) == 1

    def test_no_secrets(self):
        lines = ["ENV APP_PORT=8080"]
        findings = check_secrets_in_env(lines, "Dockerfile")
        assert len(findings) == 0

    def test_sensitive_copy_env(self):
        lines = ["COPY .env /app/"]
        findings = check_sensitive_copy(lines, "Dockerfile")
        assert len(findings) == 1

    def test_sensitive_copy_ssh_key(self):
        lines = ["ADD id_rsa /root/.ssh/"]
        findings = check_sensitive_copy(lines, "Dockerfile")
        assert len(findings) == 1

    def test_no_sensitive_copy(self):
        lines = ["COPY requirements.txt /app/"]
        findings = check_sensitive_copy(lines, "Dockerfile")
        assert len(findings) == 0

    def test_healthcheck_missing(self):
        lines = ["FROM ubuntu", "CMD echo"]
        assert check_missing_healthcheck(lines, "Dockerfile") is not None

    def test_healthcheck_present(self):
        lines = ["FROM ubuntu", "HEALTHCHECK CMD curl localhost"]
        assert check_missing_healthcheck(lines, "Dockerfile") is None

    def test_chmod_777(self):
        lines = ["RUN chmod 777 /app"]
        findings = check_privileged_instructions(lines, "Dockerfile")
        assert len(findings) == 1

    def test_package_cache_not_cleaned(self):
        lines = ["RUN apt-get update && apt-get install -y curl"]
        findings = check_package_cache(lines, "Dockerfile")
        assert len(findings) == 1

    def test_package_cache_cleaned(self):
        lines = ["RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*"]
        findings = check_package_cache(lines, "Dockerfile")
        assert len(findings) == 0

    def test_apk_no_cache(self):
        lines = ["RUN apk add --no-cache curl"]
        findings = check_package_cache(lines, "Dockerfile")
        assert len(findings) == 0


class TestK8sChecks:
    def _deployment(self, container_spec: dict, pod_spec_extra: dict | None = None) -> dict:
        spec = {"containers": [{"name": "app", **container_spec}]}
        if pod_spec_extra:
            spec.update(pod_spec_extra)
        return {
            "kind": "Deployment",
            "metadata": {"name": "test"},
            "spec": {"template": {"spec": spec}},
        }

    def test_privileged_detected(self):
        m = self._deployment({"securityContext": {"privileged": True}})
        findings = check_privileged(m, "test.yaml")
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_not_privileged(self):
        m = self._deployment({"securityContext": {"privileged": False}})
        findings = check_privileged(m, "test.yaml")
        assert len(findings) == 0

    def test_run_as_non_root_missing(self):
        m = self._deployment({})
        findings = check_run_as_non_root(m, "test.yaml")
        assert len(findings) == 1

    def test_run_as_non_root_set(self):
        m = self._deployment({"securityContext": {"runAsNonRoot": True}})
        findings = check_run_as_non_root(m, "test.yaml")
        assert len(findings) == 0

    def test_host_network(self):
        m = self._deployment({}, pod_spec_extra={"hostNetwork": True})
        findings = check_host_namespaces(m, "test.yaml")
        assert any("hostNetwork" in f.description for f in findings)

    def test_host_pid(self):
        m = self._deployment({}, pod_spec_extra={"hostPID": True})
        findings = check_host_namespaces(m, "test.yaml")
        assert len(findings) == 1

    def test_no_host_namespaces(self):
        m = self._deployment({})
        findings = check_host_namespaces(m, "test.yaml")
        assert len(findings) == 0

    def test_missing_resource_limits(self):
        m = self._deployment({})
        findings = check_resource_limits(m, "test.yaml")
        limit_findings = [f for f in findings if "limits" in f.title.lower()]
        assert len(limit_findings) == 1

    def test_resource_limits_present(self):
        m = self._deployment({
            "resources": {
                "requests": {"cpu": "100m", "memory": "128Mi"},
                "limits": {"cpu": "500m", "memory": "256Mi"},
            }
        })
        findings = check_resource_limits(m, "test.yaml")
        assert len(findings) == 0

    def test_dangerous_caps(self):
        m = self._deployment({
            "securityContext": {"capabilities": {"add": ["SYS_ADMIN"]}}
        })
        findings = check_dangerous_capabilities(m, "test.yaml")
        assert len(findings) == 1

    def test_safe_caps(self):
        m = self._deployment({
            "securityContext": {"capabilities": {"add": ["CHOWN"]}}
        })
        findings = check_dangerous_capabilities(m, "test.yaml")
        assert len(findings) == 0

    def test_missing_security_context(self):
        m = self._deployment({"image": "app:1.0"})
        findings = check_missing_security_context(m, "test.yaml")
        assert len(findings) == 1

    def test_writable_root_fs(self):
        m = self._deployment({"securityContext": {}})
        findings = check_writable_root_filesystem(m, "test.yaml")
        assert len(findings) == 1

    def test_readonly_root_fs(self):
        m = self._deployment({"securityContext": {"readOnlyRootFilesystem": True}})
        findings = check_writable_root_filesystem(m, "test.yaml")
        assert len(findings) == 0
