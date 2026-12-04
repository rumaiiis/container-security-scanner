"""Shared test fixtures for container-security-scanner."""

from __future__ import annotations

import pytest


@pytest.fixture
def insecure_dockerfile() -> str:
    return (
        "FROM ubuntu\n"
        "RUN apt-get update && apt-get install -y python3\n"
        "ENV DB_PASSWORD=changeme\n"
        "COPY .env /app/.env\n"
        "RUN chmod 777 /app\n"
        "EXPOSE 80\n"
        'CMD ["python3", "app.py"]\n'
    )


@pytest.fixture
def secure_dockerfile() -> str:
    return (
        "FROM python:3.11-slim\n"
        "RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*\n"
        "RUN useradd -r appuser\n"
        "WORKDIR /app\n"
        "COPY requirements.txt .\n"
        "RUN pip install --no-cache-dir -r requirements.txt\n"
        "USER appuser\n"
        "EXPOSE 8080\n"
        "HEALTHCHECK CMD curl -f http://localhost:8080/health\n"
        'CMD ["python3", "app.py"]\n'
    )


@pytest.fixture
def insecure_manifest() -> dict:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "insecure-app"},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": "insecure"}},
            "template": {
                "metadata": {"labels": {"app": "insecure"}},
                "spec": {
                    "hostNetwork": True,
                    "hostPID": True,
                    "containers": [
                        {
                            "name": "webapp",
                            "image": "webapp:latest",
                            "securityContext": {
                                "privileged": True,
                                "capabilities": {"add": ["SYS_ADMIN", "NET_RAW"]},
                            },
                        }
                    ],
                },
            },
        },
    }


@pytest.fixture
def secure_manifest() -> dict:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "secure-app"},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": "secure"}},
            "template": {
                "metadata": {"labels": {"app": "secure"}},
                "spec": {
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
                    "containers": [
                        {
                            "name": "webapp",
                            "image": "webapp:1.2.3",
                            "securityContext": {
                                "readOnlyRootFilesystem": True,
                                "allowPrivilegeEscalation": False,
                                "capabilities": {"drop": ["ALL"]},
                                "runAsNonRoot": True,
                            },
                            "resources": {
                                "requests": {"cpu": "100m", "memory": "128Mi"},
                                "limits": {"cpu": "500m", "memory": "256Mi"},
                            },
                        }
                    ],
                },
            },
        },
    }
