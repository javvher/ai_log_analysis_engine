#!/usr/bin/env python3
"""
Grafana Dashboard Traffic Generator
====================================
Sends realistic, randomized requests to every API endpoint of the AI Log Analyzer
to populate all Grafana dashboard panels with time-series data.

Usage:
    python scripts/generate_traffic.py                          # default: 200 iterations
    python scripts/generate_traffic.py --iterations 500         # custom count
    python scripts/generate_traffic.py --forever                # run until Ctrl+C
    python scripts/generate_traffic.py --base-url http://X:8000 # custom host
    python scripts/generate_traffic.py --fast                   # no sleep between calls

Metrics populated:
    - ai_analyzer_analysis_requests_total (tier, status, severity)
    - ai_analyzer_analysis_duration_seconds (tier)
    - ai_analyzer_analysis_confidence (tier)
    - ai_analyzer_pattern_hit_rate
    - ai_analyzer_pattern_matches_total (category, pattern_name)
    - ai_analyzer_llm_requests_total (status)
    - ai_analyzer_llm_duration_seconds
    - ai_analyzer_rag_similar_cases_found
    - ai_analyzer_alerts_sent_total (severity, channel)
    - ai_analyzer_security_scans_total (scan_type)
    - ai_analyzer_vulnerabilities_found_total (severity, scan_type)
    - ai_analyzer_vector_db_entries
    - ai_analyzer_embedding_cache_hits_total / misses
    - ai_analyzer_logs_processed_total
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from datetime import datetime, timezone

import httpx

# =============================================================================
# Configuration
# =============================================================================
DEFAULT_BASE_URL = "http://localhost:8000"
DEFAULT_ITERATIONS = 200

# =============================================================================
# Log samples — each one maps to a known pattern in patterns.yaml
# so we exercise both Tier 1 (pattern match) and Tier 2 (RAG/LLM)
# =============================================================================

# --- GitLab CI errors (Tier 1 pattern matches) ---
GITLAB_CI_LOGS = [
    {
        "log_content": (
            "Could not transfer artifact org.springframework:spring-core:jar:6.1.0 "
            "from/to central (https://repo.maven.apache.org/maven2): "
            "GET request failed. Error transferring file: "
            "java.net.SocketTimeoutException: Read timed out"
        ),
        "job_name": "maven-build",
        "stage": "build",
    },
    {
        "log_content": (
            "Could not transfer artifact com.google.guava:guava:jar:32.1.2 "
            "from/to nexus-proxy (https://nexus.internal.com/repository/maven-public/): "
            "Connection timed out (Connection timed out)"
        ),
        "job_name": "maven-compile",
        "stage": "build",
    },
    {
        "log_content": (
            "Could not find artifact com.mycompany:shared-utils:jar:2.4.0 "
            "in nexus-releases (https://nexus.internal.com/repository/releases/)"
        ),
        "job_name": "maven-build",
        "stage": "build",
    },
    {
        "log_content": (
            "ERROR: Job failed: execution took longer than 3600s timeout"
        ),
        "job_name": "integration-tests",
        "stage": "test",
    },
    {
        "log_content": (
            "ERROR: Job failed: execution took longer than 7200s timeout\n"
            "The runner exceeded the maximum timeout set for the job."
        ),
        "job_name": "e2e-tests",
        "stage": "test",
    },
    {
        "log_content": (
            "ERROR: Job failed (system failure): "
            "prepare environment: Cannot connect to the Docker daemon at "
            "unix:///var/run/docker.sock. Is the docker daemon running?"
        ),
        "job_name": "docker-build",
        "stage": "build",
    },
    {
        "log_content": (
            "ERROR: Job failed (system failure): "
            "runner process forced to shutdown by signal: terminated"
        ),
        "job_name": "deploy-staging",
        "stage": "deploy",
    },
    {
        "log_content": "ERROR: Job failed: exit code 1",
        "job_name": "lint",
        "stage": "test",
    },
    {
        "log_content": "ERROR: Job failed: exit code 137",
        "job_name": "unit-tests",
        "stage": "test",
    },
    {
        "log_content": "ERROR: Job failed: exit code 127\n/bin/bash: line 3: mvn: command not found",
        "job_name": "maven-build",
        "stage": "build",
    },
]

# --- Docker errors (Tier 1 pattern matches) ---
DOCKER_LOGS = [
    {
        "log_content": (
            "failed to compute cache key: failed to calculate checksum of ref "
            "moby-content-local://sha256:abc123: not found"
        ),
        "job_name": "docker-build",
        "stage": "package",
    },
    {
        "log_content": (
            "failed to solve with frontend dockerfile.v0: "
            "failed to create LLB definition: rpc error: code = Unknown desc = "
            "failed to compute cache key: /go.sum not found"
        ),
        "job_name": "docker-build",
        "stage": "package",
    },
    {
        "log_content": (
            "ERROR: failed to solve: failed to resolve source metadata for "
            "registry.internal.com/base/python:3.12-slim: "
            "failed to authorize: failed to fetch oauth token: "
            "unexpected status from GET request: 401 Unauthorized"
        ),
        "job_name": "docker-build",
        "stage": "package",
    },
    {
        "log_content": (
            "denied: access forbidden to image registry.internal.com/prod/api:latest\n"
            "unauthorized: authentication required"
        ),
        "job_name": "docker-push",
        "stage": "package",
    },
    {
        "log_content": (
            "java.lang.OutOfMemoryError: Java heap space\n"
            "\tat java.base/java.util.Arrays.copyOf(Arrays.java:3512)\n"
            "\tat org.apache.maven.surefire.booter.ForkedBooter.main(ForkedBooter.java:75)\n"
            "Container killed by OOM Killer. Memory limit: 512Mi, Usage: 524288Ki"
        ),
        "job_name": "unit-tests",
        "stage": "test",
    },
    {
        "log_content": (
            "FATAL ERROR: Reached heap limit Allocation failed - "
            "JavaScript heap out of memory\n"
            "exit code: 137\n"
            "OOMKilled: true"
        ),
        "job_name": "webpack-build",
        "stage": "build",
    },
    {
        "log_content": (
            "Error response from daemon: manifest for myorg/backend-api:v2.5.0 not found: "
            "manifest unknown: manifest unknown"
        ),
        "job_name": "deploy-prod",
        "stage": "deploy",
    },
    {
        "log_content": (
            "Error: ErrImagePull for registry.internal.com/infra/sidecar:latest\n"
            "rpc error: code = NotFound desc = failed to pull and unpack image: "
            "repository does not exist or may require docker login"
        ),
        "job_name": "deploy-staging",
        "stage": "deploy",
    },
    {
        "log_content": (
            "ERROR: permission denied while trying to connect to the Docker daemon socket\n"
            "failed to create overlay mount: EPERM (Operation not permitted)\n"
            "SELinux is preventing /usr/bin/dockerd from mounton access on overlay2"
        ),
        "job_name": "docker-build",
        "stage": "package",
    },
]

# --- Security errors ---
SECURITY_LOGS = [
    {
        "log_content": (
            "trivy image scan timed out after 600s\n"
            "FATAL: context deadline exceeded while downloading vulnerability database"
        ),
        "job_name": "trivy-scan",
        "stage": "security",
    },
    {
        "log_content": (
            "CRITICAL: CVE-2024-3094 found in xz-utils 5.6.0\n"
            "Total: 1 (CRITICAL: 1)\n"
            "Severity: CRITICAL  CVE-2024-3094  xz-utils  5.6.0  5.6.1"
        ),
        "job_name": "trivy-scan",
        "stage": "security",
    },
    {
        "log_content": (
            "CRITICAL: CVE-2024-0567 found in libgnutls30\n"
            "CRITICAL: CVE-2023-44487 found in golang.org/x/net (HTTP/2 Rapid Reset)\n"
            "Total: 5 (CRITICAL: 2, HIGH: 3)"
        ),
        "job_name": "container-scan",
        "stage": "security",
    },
    {
        "log_content": (
            "WARN-NEW: 3\tFAIL-NEW: 2\tWARN-INPROG: 0\tFAIL-INPROG: 0\n"
            "Risk: High — SQL Injection found on /api/v1/users?id=1' OR '1'='1\n"
            "Risk: High — Cross-Site Scripting (Reflected) on /search?q=<script>alert(1)</script>"
        ),
        "job_name": "owasp-zap-scan",
        "stage": "security",
    },
    {
        "log_content": (
            "SonarQube Quality Gate status: ERROR\n"
            "Quality Gate failed: Coverage on new code < 80% (actual: 42.3%)\n"
            "Quality Gate failed: Duplicated Lines > 3% (actual: 8.7%)\n"
            "Task failed because of quality gate failure"
        ),
        "job_name": "sonar-analysis",
        "stage": "test",
    },
    {
        "log_content": (
            "Error making API request to Vault: permission denied\n"
            "Vault token has expired. VAULT_TOKEN is no longer valid.\n"
            "vault: authentication failed: 403 Forbidden"
        ),
        "job_name": "deploy-secrets",
        "stage": "deploy",
    },
]

# --- Infrastructure errors ---
INFRA_LOGS = [
    {
        "log_content": (
            "write /tmp/build-output.tar.gz: No space left on device\n"
            "ENOSPC: no space left on device, write\n"
            "Build cache exceeded 10GB limit"
        ),
        "job_name": "docker-build",
        "stage": "build",
    },
    {
        "log_content": (
            "Cannot create directory '/var/lib/docker/overlay2': "
            "No space left on device\n"
            "disk quota exceeded on /dev/sda1\n"
            "filesystem /dev/sda1 full (100% used, 0 bytes remaining)"
        ),
        "job_name": "build-image",
        "stage": "build",
    },
    {
        "log_content": (
            "ERROR: connection timed out to redis-cluster.internal.com:6379\n"
            "ETIMEDOUT: Could not connect to Redis sentinel at 10.0.4.15:26379"
        ),
        "job_name": "integration-tests",
        "stage": "test",
    },
    {
        "log_content": (
            "Connection refused to postgres-primary.internal.com:5432\n"
            "FATAL: too many connections for role 'app_user'\n"
            "No route to host 10.0.5.20"
        ),
        "job_name": "db-migration",
        "stage": "deploy",
    },
    {
        "log_content": (
            "getaddrinfo ENOTFOUND api.partner-service.com\n"
            "Name or service not known: api.partner-service.com\n"
            "DNS NXDOMAIN for api.partner-service.com"
        ),
        "job_name": "integration-tests",
        "stage": "test",
    },
    {
        "log_content": (
            "Temporary failure in name resolution for nexus.internal.com\n"
            "Could not resolve host: registry.internal.com\n"
            "DNS SERVFAIL from nameserver 10.0.0.2"
        ),
        "job_name": "maven-build",
        "stage": "build",
    },
    {
        "log_content": (
            "SSL certificate problem: certificate has expired\n"
            "CERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate\n"
            "curl: (60) SSL certificate problem: self-signed certificate in certificate chain"
        ),
        "job_name": "api-health-check",
        "stage": "deploy",
    },
    {
        "log_content": (
            "unable to get local issuer certificate for internal-ca.pem\n"
            "ERR_CERT_DATE_INVALID: certificate has expired on 2026-03-15\n"
            "self-signed certificate encountered while connecting to nexus.internal.com:443"
        ),
        "job_name": "deploy-staging",
        "stage": "deploy",
    },
]

# --- Logs that will NOT match Tier 1 patterns -> force Tier 2 (RAG + LLM) ---
TIER2_ONLY_LOGS = [
    {
        "log_content": (
            "FATAL: password authentication failed for user 'deploy_bot'\n"
            "psql: error: connection to server at 'db-cluster.internal.com' (10.0.4.22), "
            "port 5432 failed: FATAL: no pg_hba.conf entry for host '10.0.2.15', "
            "user 'deploy_bot', database 'staging', no encryption"
        ),
        "job_name": "db-migration",
        "stage": "deploy",
        "force_tier2": True,
    },
    {
        "log_content": (
            "Traceback (most recent call last):\n"
            "  File '/app/manage.py', line 22, in <module>\n"
            "    main()\n"
            "  File '/app/myapp/settings.py', line 48, in <module>\n"
            "    DATABASES = {'default': dj_database_url.config()}\n"
            "KeyError: 'DATABASE_URL'\n"
            "django.core.exceptions.ImproperlyConfigured: DATABASE_URL not set"
        ),
        "job_name": "django-migrate",
        "stage": "deploy",
        "force_tier2": True,
    },
    {
        "log_content": (
            "error: externally-managed-environment\n"
            "This environment is externally managed by Debian.\n"
            "Use pip install --break-system-packages or create a venv.\n"
            "pip install failed with exit code 1"
        ),
        "job_name": "pip-install",
        "stage": "build",
        "force_tier2": True,
    },
    {
        "log_content": (
            "Gradle build daemon disappeared unexpectedly "
            "(it may have been killed or may have crashed)\n"
            "Expiring Daemon because JVM heap space is exhausted\n"
            "org.gradle.launcher.daemon.server.DaemonExpirationPeriodicCheck"
        ),
        "job_name": "gradle-build",
        "stage": "build",
        "force_tier2": True,
    },
    {
        "log_content": (
            "helm upgrade --install myapp ./chart failed:\n"
            "Error: UPGRADE FAILED: another operation (install/upgrade/rollback) "
            "is in progress\n"
            "Release 'myapp' is in state 'pending-upgrade'"
        ),
        "job_name": "helm-deploy",
        "stage": "deploy",
        "force_tier2": True,
    },
    {
        "log_content": (
            "kubectl rollout status deployment/api-server --timeout=300s\n"
            "error: deployment 'api-server' exceeded its progress deadline\n"
            "Pods: 0/3 ready, 3 CrashLoopBackOff\n"
            "Back-off restarting failed container"
        ),
        "job_name": "k8s-deploy",
        "stage": "deploy",
        "force_tier2": True,
    },
    {
        "log_content": (
            "Terraform plan failed:\n"
            "Error: Error acquiring the state lock\n"
            "Lock Info:\n"
            "  ID:        a1b2c3d4-e5f6-7890-abcd-ef1234567890\n"
            "  Operation: OperationTypePlan\n"
            "Terraform acquires a state lock to protect against concurrent modifications."
        ),
        "job_name": "terraform-plan",
        "stage": "infrastructure",
        "force_tier2": True,
    },
    {
        "log_content": (
            "ansible-playbook deploy.yml failed:\n"
            "fatal: [web-server-01]: UNREACHABLE! => {\n"
            '    "msg": "Failed to connect to the host via ssh: '
            "ssh: connect to host 10.0.3.45 port 22: Connection timed out\",\n"
            '    "unreachable": true\n'
            "}"
        ),
        "job_name": "ansible-deploy",
        "stage": "deploy",
        "force_tier2": True,
    },
    {
        "log_content": (
            "npm ERR! ERESOLVE unable to resolve dependency tree\n"
            "npm ERR! While resolving: myapp@1.0.0\n"
            "npm ERR! Found: react@18.2.0\n"
            "npm ERR! peer dep missing: react@^17.0.0, required by react-router-dom@5.3.4\n"
            "npm ERR! Fix the upstream dependency conflict"
        ),
        "job_name": "npm-install",
        "stage": "build",
        "force_tier2": True,
    },
    {
        "log_content": (
            "go build ./...\n"
            "# myorg/api/handlers\n"
            "handlers/user.go:45:12: cannot use resp (variable of type *http.Response) "
            "as io.ReadCloser value in argument to json.NewDecoder\n"
            "handlers/auth.go:89:6: undefined: jwt.ParseWithClaims\n"
            "note: module requires Go >= 1.22"
        ),
        "job_name": "go-build",
        "stage": "build",
        "force_tier2": True,
    },
]

# --- Trivy security scan payloads (for /api/v1/analyze/security) ---
TRIVY_PAYLOADS = [
    {
        "scan_type": "trivy",
        "format": "json",
        "target": "myorg/backend-api:latest",
        "report_content": json.dumps({
            "Results": [{
                "Target": "python:3.12-slim (debian 12.4)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2024-0567", "PkgName": "libgnutls30", "InstalledVersion": "3.7.9-2+deb12u1", "FixedVersion": "3.7.9-2+deb12u2", "Severity": "HIGH", "Title": "GnuTLS certificate verification bypass", "CVSS": {"nvd": {"V3Score": 7.5}}},
                    {"VulnerabilityID": "CVE-2023-50782", "PkgName": "python3.12", "InstalledVersion": "3.12.0-1", "FixedVersion": "3.12.1-1", "Severity": "MEDIUM", "Title": "Python SSL certificate verification issue", "CVSS": {"nvd": {"V3Score": 5.3}}},
                    {"VulnerabilityID": "CVE-2024-3094", "PkgName": "xz-utils", "InstalledVersion": "5.4.1-0.2", "FixedVersion": "5.6.1+really5.4.5-1", "Severity": "CRITICAL", "Title": "XZ Utils backdoor (supply chain attack)", "CVSS": {"nvd": {"V3Score": 10.0}}},
                ]
            }]
        }),
    },
    {
        "scan_type": "trivy",
        "format": "json",
        "target": "myorg/frontend:v3.2.1",
        "report_content": json.dumps({
            "Results": [{
                "Target": "node:20-alpine (alpine 3.18)",
                "Class": "os-pkgs",
                "Type": "alpine",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2024-1234", "PkgName": "openssl", "InstalledVersion": "3.1.2-r0", "FixedVersion": "3.1.4-r0", "Severity": "HIGH", "Title": "OpenSSL buffer overflow", "CVSS": {"nvd": {"V3Score": 7.8}}},
                    {"VulnerabilityID": "CVE-2024-5678", "PkgName": "curl", "InstalledVersion": "8.4.0-r0", "FixedVersion": "8.5.0-r0", "Severity": "MEDIUM", "Title": "Curl cookie leak", "CVSS": {"nvd": {"V3Score": 5.0}}},
                ]
            }]
        }),
    },
    {
        "scan_type": "trivy",
        "format": "json",
        "target": "myorg/ml-pipeline:latest",
        "report_content": json.dumps({
            "Results": [{
                "Target": "python:3.11-bookworm",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2024-9999", "PkgName": "libexpat1", "InstalledVersion": "2.5.0-1", "FixedVersion": "2.6.0-1", "Severity": "CRITICAL", "Title": "Expat XML parser RCE", "CVSS": {"nvd": {"V3Score": 9.8}}},
                    {"VulnerabilityID": "CVE-2024-8888", "PkgName": "zlib", "InstalledVersion": "1.2.13.dfsg-1", "FixedVersion": "1.3-1", "Severity": "HIGH", "Title": "Zlib heap overflow", "CVSS": {"nvd": {"V3Score": 7.0}}},
                    {"VulnerabilityID": "CVE-2024-7777", "PkgName": "libsqlite3-0", "InstalledVersion": "3.40.1-2", "FixedVersion": "3.44.0-1", "Severity": "MEDIUM", "Title": "SQLite use-after-free", "CVSS": {"nvd": {"V3Score": 5.5}}},
                    {"VulnerabilityID": "CVE-2024-6666", "PkgName": "libtiff", "InstalledVersion": "4.5.0-6", "FixedVersion": "4.6.0-1", "Severity": "LOW", "Title": "LibTIFF integer overflow", "CVSS": {"nvd": {"V3Score": 3.3}}},
                ]
            }]
        }),
    },
]

# --- Batch payloads (for /api/v1/analyze/batch) ---
BATCH_PAYLOADS = [
    [
        {"log_content": "ERROR: connection timed out to redis-cluster:6379", "pipeline_id": "33333", "stage": "test"},
        {"log_content": "CRITICAL: Disk usage exceeded 95% on /var/lib/docker", "pipeline_id": "33333", "stage": "build"},
        {"log_content": "Container killed by OOM Killer. Memory limit: 1Gi", "pipeline_id": "33333", "stage": "test"},
    ],
    [
        {"log_content": "Could not find artifact com.myorg:core-lib:jar:1.0.0 in central", "pipeline_id": "44444", "stage": "build"},
        {"log_content": "unauthorized: authentication required for registry.internal.com", "pipeline_id": "44444", "stage": "package"},
    ],
    [
        {"log_content": "ERROR: Job failed: exit code 137", "pipeline_id": "55555", "stage": "test", "job_name": "stress-test"},
        {"log_content": "SSL certificate problem: certificate has expired", "pipeline_id": "55555", "stage": "deploy", "job_name": "api-check"},
        {"log_content": "Temporary failure in name resolution for db.internal.com", "pipeline_id": "55555", "stage": "test", "job_name": "integration"},
        {"log_content": "Quality Gate status: ERROR. Coverage: 35%", "pipeline_id": "55555", "stage": "test", "job_name": "sonar"},
    ],
]

# --- GitLab webhook payloads (for /api/v1/webhook/pipeline) ---
WEBHOOK_PAYLOADS = [
    {
        "object_kind": "pipeline",
        "object_attributes": {"id": 99001, "status": "failed", "ref": "main", "sha": "abc123def456"},
        "project": {"id": 100, "name": "backend-api", "path_with_namespace": "myorg/backend-api"},
        "builds": [
            {"id": 200001, "name": "unit-tests", "stage": "test", "status": "failed"},
            {"id": 200002, "name": "lint", "stage": "test", "status": "success"},
            {"id": 200003, "name": "docker-build", "stage": "package", "status": "skipped"},
        ],
    },
    {
        "object_kind": "pipeline",
        "object_attributes": {"id": 99002, "status": "failed", "ref": "develop", "sha": "def456abc789"},
        "project": {"id": 101, "name": "frontend", "path_with_namespace": "myorg/frontend"},
        "builds": [
            {"id": 200010, "name": "npm-install", "stage": "build", "status": "failed"},
            {"id": 200011, "name": "webpack-build", "stage": "build", "status": "skipped"},
        ],
    },
    {
        "object_kind": "pipeline",
        "object_attributes": {"id": 99003, "status": "failed", "ref": "release/v2.0", "sha": "789xyz000111"},
        "project": {"id": 102, "name": "infra", "path_with_namespace": "myorg/infra"},
        "builds": [
            {"id": 200020, "name": "terraform-plan", "stage": "infrastructure", "status": "failed"},
            {"id": 200021, "name": "deploy-staging", "stage": "deploy", "status": "failed"},
            {"id": 200022, "name": "deploy-prod", "stage": "deploy", "status": "skipped"},
        ],
    },
]

# =============================================================================
# Helper lists
# =============================================================================
ALL_LOG_SAMPLES = GITLAB_CI_LOGS + DOCKER_LOGS + SECURITY_LOGS + INFRA_LOGS + TIER2_ONLY_LOGS

PROJECTS = [
    "myorg/backend-api",
    "myorg/frontend",
    "myorg/ml-pipeline",
    "myorg/infra",
    "myorg/payment-service",
    "myorg/auth-service",
    "myorg/data-pipeline",
    "myorg/mobile-backend",
]


# =============================================================================
# Traffic sender
# =============================================================================
class TrafficGenerator:
    """Sends requests to the AI Log Analyzer to populate Grafana metrics."""

    def __init__(self, base_url: str, fast: bool = False) -> None:
        self.base_url = base_url.rstrip("/")
        self.fast = fast
        self.client = httpx.Client(timeout=60)
        self.stats = {
            "analyze_ok": 0,
            "analyze_fail": 0,
            "security_ok": 0,
            "security_fail": 0,
            "batch_ok": 0,
            "batch_fail": 0,
            "webhook_ok": 0,
            "webhook_fail": 0,
            "health_ok": 0,
            "stats_ok": 0,
        }

    # ----- single analysis -----
    def send_analyze(self) -> None:
        sample = random.choice(ALL_LOG_SAMPLES)
        payload = {
            "log_content": sample["log_content"],
            "job_name": sample.get("job_name", "unknown"),
            "stage": sample.get("stage", "unknown"),
            "pipeline_id": str(random.randint(10000, 99999)),
            "project": random.choice(PROJECTS),
            "force_tier2": sample.get("force_tier2", random.random() < 0.2),
            "skip_alert": random.random() < 0.3,  # 70% of requests generate alerts
        }
        try:
            r = self.client.post(f"{self.base_url}/api/v1/analyze", json=payload)
            tier = ""
            sev = ""
            if r.status_code == 200:
                body = r.json()
                tier = body.get("tier", "?")
                sev = body.get("severity", "?")
                self.stats["analyze_ok"] += 1
            else:
                self.stats["analyze_fail"] += 1
            print(f"  [analyze] {r.status_code}  tier={tier}  severity={sev}  job={payload['job_name']}")
        except Exception as e:
            self.stats["analyze_fail"] += 1
            print(f"  [analyze] ERROR: {e}")

    # ----- security scan -----
    def send_security(self) -> None:
        payload = random.choice(TRIVY_PAYLOADS)
        try:
            r = self.client.post(f"{self.base_url}/api/v1/analyze/security", json=payload)
            risk = ""
            if r.status_code == 200:
                body = r.json()
                risk = body.get("risk_level", "?")
                self.stats["security_ok"] += 1
            else:
                self.stats["security_fail"] += 1
            print(f"  [security] {r.status_code}  risk={risk}  target={payload.get('target', '?')}")
        except Exception as e:
            self.stats["security_fail"] += 1
            print(f"  [security] ERROR: {e}")

    # ----- batch analysis -----
    def send_batch(self) -> None:
        payload = random.choice(BATCH_PAYLOADS)
        try:
            r = self.client.post(f"{self.base_url}/api/v1/analyze/batch", json=payload)
            total = 0
            if r.status_code == 200:
                body = r.json()
                total = body.get("total", 0)
                self.stats["batch_ok"] += 1
            else:
                self.stats["batch_fail"] += 1
            print(f"  [batch] {r.status_code}  entries={len(payload)}  results={total}")
        except Exception as e:
            self.stats["batch_fail"] += 1
            print(f"  [batch] ERROR: {e}")

    # ----- webhook -----
    def send_webhook(self) -> None:
        payload = random.choice(WEBHOOK_PAYLOADS)
        try:
            r = self.client.post(f"{self.base_url}/api/v1/webhook/pipeline", json=payload)
            if r.status_code == 200:
                self.stats["webhook_ok"] += 1
            else:
                self.stats["webhook_fail"] += 1
            proj = payload["project"]["path_with_namespace"]
            print(f"  [webhook] {r.status_code}  project={proj}  builds={len(payload['builds'])}")
        except Exception as e:
            self.stats["webhook_fail"] += 1
            print(f"  [webhook] ERROR: {e}")

    # ----- health / stats / management -----
    def send_health(self) -> None:
        try:
            r = self.client.get(f"{self.base_url}/health")
            body = r.json()
            self.stats["health_ok"] += 1
            print(f"  [health] {r.status_code}  status={body.get('status')}")
        except Exception as e:
            print(f"  [health] ERROR: {e}")

    def send_stats(self) -> None:
        try:
            r = self.client.get(f"{self.base_url}/api/v1/stats")
            body = r.json()
            self.stats["stats_ok"] += 1
            print(
                f"  [stats] {r.status_code}  "
                f"analyses={body.get('total_analyses', 0)}  "
                f"hit_rate={body.get('pattern_hit_rate', 0):.2f}  "
                f"alerts={body.get('total_alerts', 0)}  "
                f"vectors={body.get('vector_db_size', 0)}"
            )
        except Exception as e:
            print(f"  [stats] ERROR: {e}")

    def send_management_checks(self) -> None:
        """Hit the management endpoints to exercise all metrics."""
        for endpoint in ["/api/v1/patterns/stats", "/api/v1/vector-db/info", "/api/v1/embeddings/stats"]:
            try:
                r = self.client.get(f"{self.base_url}{endpoint}")
                print(f"  [mgmt] {endpoint} -> {r.status_code}")
            except Exception as e:
                print(f"  [mgmt] {endpoint} -> ERROR: {e}")

    # ----- sleep -----
    def wait(self) -> None:
        if not self.fast:
            delay = random.uniform(1.0, 5.0)
            time.sleep(delay)

    # ----- run loop -----
    def run(self, iterations: int | None) -> None:
        """Run the traffic generator.

        Args:
            iterations: Number of iterations, or None for infinite.
        """
        i = 0
        try:
            while iterations is None or i < iterations:
                i += 1
                now = datetime.now(timezone.utc).strftime("%H:%M:%S")
                print(f"\n{'='*60}")
                print(f"  Iteration {i}{f'/{iterations}' if iterations else ''} — {now}")
                print(f"{'='*60}")

                # Every iteration: 1-3 analyze requests (the main flow)
                for _ in range(random.randint(1, 3)):
                    self.send_analyze()
                    self.wait()

                # Every 3rd iteration: security scan
                if i % 3 == 0:
                    self.send_security()
                    self.wait()

                # Every 5th iteration: batch analysis
                if i % 5 == 0:
                    self.send_batch()
                    self.wait()

                # Every 7th iteration: webhook
                if i % 7 == 0:
                    self.send_webhook()
                    self.wait()

                # Every 10th iteration: health + stats + management
                if i % 10 == 0:
                    self.send_health()
                    self.send_stats()
                    self.send_management_checks()

                self.wait()

        except KeyboardInterrupt:
            print("\n\nStopped by user.")

        self.print_summary(i)

    def print_summary(self, total_iterations: int) -> None:
        print(f"\n{'='*60}")
        print(f"  TRAFFIC GENERATION SUMMARY")
        print(f"{'='*60}")
        print(f"  Total iterations:   {total_iterations}")
        print(f"  Analyze OK/Fail:    {self.stats['analyze_ok']}/{self.stats['analyze_fail']}")
        print(f"  Security OK/Fail:   {self.stats['security_ok']}/{self.stats['security_fail']}")
        print(f"  Batch OK/Fail:      {self.stats['batch_ok']}/{self.stats['batch_fail']}")
        print(f"  Webhook OK/Fail:    {self.stats['webhook_ok']}/{self.stats['webhook_fail']}")
        print(f"  Health checks:      {self.stats['health_ok']}")
        print(f"  Stats fetched:      {self.stats['stats_ok']}")
        total_ok = sum(v for k, v in self.stats.items() if k.endswith("_ok"))
        total_fail = sum(v for k, v in self.stats.items() if k.endswith("_fail"))
        print(f"  ---")
        print(f"  Total OK:           {total_ok}")
        print(f"  Total Fail:         {total_fail}")
        print(f"{'='*60}")


# =============================================================================
# CLI
# =============================================================================
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate traffic to populate the AI Log Analyzer Grafana dashboard",
    )
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=f"Base URL of the AI Log Analyzer (default: {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help=f"Number of iterations to run (default: {DEFAULT_ITERATIONS})",
    )
    parser.add_argument(
        "--forever",
        action="store_true",
        help="Run forever until Ctrl+C",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="No delay between requests (stress test mode)",
    )
    args = parser.parse_args()

    iterations = None if args.forever else args.iterations

    print(f"AI Log Analyzer — Grafana Traffic Generator")
    print(f"{'='*60}")
    print(f"  Target:      {args.base_url}")
    print(f"  Iterations:  {'infinite (Ctrl+C to stop)' if args.forever else args.iterations}")
    print(f"  Mode:        {'fast (no delay)' if args.fast else 'realistic (1-5s delays)'}")
    print(f"  Log samples: {len(ALL_LOG_SAMPLES)} unique error scenarios")
    print(f"  Scan types:  {len(TRIVY_PAYLOADS)} Trivy reports")
    print(f"  Batch sets:  {len(BATCH_PAYLOADS)}")
    print(f"  Webhooks:    {len(WEBHOOK_PAYLOADS)} pipeline failure events")
    print(f"{'='*60}")

    # Quick connectivity check
    gen = TrafficGenerator(args.base_url, fast=args.fast)
    print("\nChecking connectivity...")
    try:
        r = gen.client.get(f"{args.base_url}/health", timeout=10)
        body = r.json()
        print(f"  Service is {body.get('status', 'unknown')} (v{body.get('version', '?')})")
    except Exception as e:
        print(f"  WARNING: Cannot reach {args.base_url}/health — {e}")
        print(f"  Will proceed anyway (requests may fail).\n")

    print("\nStarting traffic generation...\n")
    gen.run(iterations)


if __name__ == "__main__":
    main()
