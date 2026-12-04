# Container Security Scanner

[![CI](https://github.com/rumaiiis/container-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/container-security-scanner/actions/workflows/ci.yml)

> **Status:** v0.1.0 -- Dockerfile and Kubernetes manifest security scanning, 40+ tests passing

Scan Dockerfiles, Kubernetes manifests, and container images for security misconfigurations. Finds privileged containers, root users, exposed secrets, dangerous capabilities, missing resource limits, and more. Outputs reports in HTML (dark-themed), plain text, and JSON.

## Overview

Container deployments ship fast, and security misconfigurations slip through. This tool catches common issues before they hit production:

1. **Dockerfile scanning** -- root users, untagged images, hardcoded secrets, sensitive file copies, missing healthchecks
2. **Kubernetes manifest scanning** -- privileged pods, host namespaces, dangerous capabilities, missing resource limits, writable filesystems
3. **Image metadata scanning** -- exposed ports, embedded secrets, image bloat (mock mode for demo)

## Features

### Dockerfile Checks

| Check | ID | Severity | What it finds |
| --- | --- | --- | --- |
| Running as root | DF-001 | HIGH | No USER directive in Dockerfile |
| Latest/untagged base | DF-002 | MEDIUM | FROM with no pinned version tag |
| Secrets in ENV/ARG | DF-003 | CRITICAL | Passwords, API keys, tokens in build directives |
| Sensitive file copy | DF-004 | HIGH | .env, SSH keys, credentials copied into image |
| Missing healthcheck | DF-005 | LOW | No HEALTHCHECK directive |
| Privileged instructions | DF-006 | MEDIUM-HIGH | chmod 777, --privileged flag |
| Package cache | DF-007 | LOW | apt/yum/apk cache not cleaned |

### Kubernetes Checks

| Check | ID | Severity | What it finds |
| --- | --- | --- | --- |
| Privileged container | K8S-001 | CRITICAL | privileged: true in securityContext |
| Run as root | K8S-002 | HIGH | No runAsNonRoot constraint |
| Host namespaces | K8S-003 | HIGH | hostNetwork, hostPID, hostIPC enabled |
| Resource limits | K8S-004 | MEDIUM-LOW | Missing CPU/memory limits or requests |
| Dangerous capabilities | K8S-005 | HIGH | SYS_ADMIN, NET_RAW, ALL added |
| Missing securityContext | K8S-006 | MEDIUM | Container has no securityContext |
| Writable root filesystem | K8S-007 | MEDIUM | readOnlyRootFilesystem not set |

### Supported Kubernetes Kinds

Deployment, DaemonSet, StatefulSet, ReplicaSet, Job, CronJob, Pod

## Installation

```bash
git clone https://github.com/rumaiiis/container-security-scanner.git
cd container-security-scanner
pip install -e .
```

## Usage

### Scan Dockerfiles

```bash
container-scanner scan Dockerfile
container-scanner scan samples/Dockerfile.insecure samples/Dockerfile.secure
```

### Scan Kubernetes manifests

```bash
container-scanner scan deployment.yaml
container-scanner scan samples/deployment.yaml samples/deployment-secure.yaml
```

### Scan mixed targets

```bash
container-scanner scan Dockerfile deployment.yaml service.yaml
```

### Scan Docker images (mock mode)

```bash
container-scanner image --mock vulnerable-app:latest
```

### Generate reports

```bash
# All formats (text + HTML + JSON)
container-scanner scan -o ./output samples/Dockerfile.insecure samples/deployment.yaml

# HTML only
container-scanner scan -o ./output --format html samples/Dockerfile.insecure
```

### Exit codes

- **0** -- no high or critical findings
- **1** -- at least one HIGH finding
- **2** -- at least one CRITICAL finding

Use in CI pipelines to gate deployments on security posture.

## Sample Output

```
Target: samples/Dockerfile.insecure
Type: dockerfile
Risk score: 29
----------------------------------------
  [CRITICAL] Potential secret in ENV or ARG
    Sensitive value detected in a build directive.
    Fix: Use build secrets or runtime environment variables instead of hardcoding.
  [HIGH] Container runs as root
    No USER directive found. Container will run as root by default.
    Fix: Add a USER directive to run as a non-root user.
  [HIGH] Sensitive file copied into image: .env
    COPY/ADD includes '.env' which may contain secrets.
    Fix: Use .dockerignore to exclude sensitive files or mount them at runtime.
```

## Architecture

```
container-scanner scan <targets>
        |
        v
  File type detection
  (Dockerfile / YAML / image ref)
        |
        +---> Dockerfile Scanner ---> Dockerfile Checks (7 rules)
        |                                     |
        +---> K8s Scanner ----------> K8s Checks (7 rules)
        |                                     |
        +---> Image Scanner --------> Image Checks (mock)
                                              |
                                              v
                                      ScanResult + Findings
                                              |
                                              v
                                      Reporter (text / HTML / JSON)
```

## See Also

- [cloud-audit-toolkit](https://github.com/rumaiiis/cloud-audit-toolkit) -- AWS IAM and infrastructure security audit
- [entra-posture-audit](https://github.com/rumaiiis/entra-posture-audit) -- Microsoft Entra ID security posture checks

## Author

**Rumais PP** -- Cyber Threat Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
