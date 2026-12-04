# Changelog

## 0.3.0

- Add HTML report generation with severity donut chart and category breakdown
- Add demo mode with synthetic scan data for showcase and CI testing
- Support scanning multiple targets (Dockerfiles and K8s manifests) in a single run

## 0.2.0

- Add Kubernetes manifest scanner covering Deployments, DaemonSets, StatefulSets, Jobs, CronJobs, and bare Pods
- Detect privileged containers, missing runAsNonRoot, hostNetwork/hostPID/hostIPC, dangerous capabilities, and missing resource limits
- Add Docker image scanner with mock mode for exposed ports and embedded secrets

## 0.1.0

- Initial release
- Dockerfile scanner with 7 rules: root user, untagged base images, secrets in ENV/ARG, sensitive files in COPY, missing healthcheck, chmod 777, uncleaned package caches
- Exit code 1 for HIGH findings, exit code 2 for CRITICAL (CI gating)
- Text, HTML, and JSON report output formats
