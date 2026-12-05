# Container Security Scanner

[![CI](https://github.com/rumaiiis/container-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/container-security-scanner/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![CodeQL](https://github.com/rumaiiis/container-security-scanner/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/container-security-scanner/actions/workflows/codeql.yml)

Catches security misconfigs in Dockerfiles and Kubernetes manifests before they ship. Privileged containers, root users, hardcoded secrets, dangerous capabilities, missing resource limits -- the stuff that keeps getting through code review.

```bash
pip install -e .

container-scanner scan Dockerfile                      # scan a Dockerfile
container-scanner scan deployment.yaml                 # scan K8s manifest
container-scanner scan Dockerfile deployment.yaml      # mix and match
container-scanner scan -o ./output samples/            # HTML + JSON report
```

Returns exit code 1 for HIGH findings, 2 for CRITICAL. Drop it in CI to gate deploys.

## What it checks

**Dockerfiles** (7 rules) -- running as root, untagged base images (`FROM ubuntu` without a version), secrets in ENV/ARG, .env or SSH keys in COPY, missing healthcheck, chmod 777, uncleaned package caches.

**Kubernetes manifests** (7 rules) -- `privileged: true`, missing `runAsNonRoot`, hostNetwork/hostPID/hostIPC, SYS_ADMIN/NET_RAW/ALL capabilities, no resource limits, missing securityContext, writable root filesystem. Covers Deployments, DaemonSets, StatefulSets, Jobs, CronJobs, and bare Pods.

**Images** -- exposed ports, embedded secrets, bloat analysis. Mock mode only for now.

## Example output

```
Target: samples/Dockerfile.insecure
Risk score: 29
  [CRITICAL] Potential secret in ENV or ARG
    Fix: Use build secrets or runtime env vars instead of hardcoding.
  [HIGH] Container runs as root
    Fix: Add a USER directive to run as a non-root user.
  [HIGH] Sensitive file copied into image: .env
    Fix: Use .dockerignore or mount at runtime.
```

## Tests

```bash
pytest tests/ -v    # 60+ tests
```

Python 3.8+, no external dependencies.

## See also

- [cloud-audit-toolkit](https://github.com/rumaiiis/cloud-audit-toolkit) -- AWS security audit with CIS mapping
- [entra-posture-audit](https://github.com/rumaiiis/entra-posture-audit) -- Entra ID security posture checks

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT

## Docker

```bash
docker build -t rumaiiis/container-security-scanner .
docker run --rm rumaiiis/container-security-scanner --help
```
