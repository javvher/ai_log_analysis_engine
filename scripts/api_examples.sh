#!/usr/bin/env bash
# =============================================================================
# AI Log Analyzer — API Examples
# =============================================================================
# Usage: ./scripts/api_examples.sh
# Requires: curl, jq
#
# Set BASE_URL if the service is running on a different host:
#   BASE_URL=http://10.0.0.5:8000 ./scripts/api_examples.sh
# =============================================================================

set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:8000}"
BOLD='\033[1m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

section() {
  echo ""
  echo -e "${BOLD}${CYAN}━━━ $1 ━━━${NC}"
  echo ""
}

# =============================================================================
section "1. Health Check"
# =============================================================================
curl -s "${BASE_URL}/health" | jq .

# =============================================================================
section "2. Readiness Check"
# =============================================================================
curl -s "${BASE_URL}/ready" | jq .

# =============================================================================
section "3. Analyze a Maven Timeout"
# =============================================================================
curl -s -X POST "${BASE_URL}/api/v1/analyze" \
  -H "Content-Type: application/json" \
  -d '{
    "log_content": "Could not transfer artifact org.springframework:spring-core:jar:6.1.0 from/to central (https://repo.maven.apache.org/maven2): GET request of: org/springframework/spring-core/6.1.0/spring-core-6.1.0.jar from central failed. Error transferring file: java.net.SocketTimeoutException: Read timed out",
    "pipeline_id": "12345",
    "job_name": "maven-build",
    "stage": "build",
    "project": "myorg/backend-api"
  }' | jq .

# =============================================================================
section "4. Analyze an OOM Kill"
# =============================================================================
curl -s -X POST "${BASE_URL}/api/v1/analyze" \
  -H "Content-Type: application/json" \
  -d '{
    "log_content": "java.lang.OutOfMemoryError: Java heap space\n\tat java.base/java.util.Arrays.copyOf(Arrays.java:3512)\n\tat org.apache.maven.surefire.booter.ForkedBooter.main(ForkedBooter.java:75)\nContainer killed by OOM Killer. Memory limit: 512Mi, Usage: 524288Ki",
    "pipeline_id": "67890",
    "job_name": "unit-tests",
    "stage": "test",
    "project": "myorg/payment-service",
    "force_tier2": false
  }' | jq .

# =============================================================================
section "5. Analyze a Docker Build Failure"
# =============================================================================
curl -s -X POST "${BASE_URL}/api/v1/analyze" \
  -H "Content-Type: application/json" \
  -d '{
    "log_content": "ERROR: failed to solve: failed to resolve source metadata for registry.internal.com/base/python:3.12-slim: failed to authorize: failed to fetch oauth token: unexpected status from GET request to https://registry.internal.com/v2/token: 401 Unauthorized",
    "pipeline_id": "11111",
    "job_name": "docker-build",
    "stage": "package",
    "project": "myorg/ml-pipeline"
  }' | jq .

# =============================================================================
section "6. Force Tier 2 (RAG + LLM) Analysis"
# =============================================================================
curl -s -X POST "${BASE_URL}/api/v1/analyze" \
  -H "Content-Type: application/json" \
  -d '{
    "log_content": "FATAL: password authentication failed for user \"deploy_bot\"\npsql: error: connection to server at \"db-cluster.internal.com\" (10.0.4.22), port 5432 failed: FATAL: no pg_hba.conf entry for host \"10.0.2.15\", user \"deploy_bot\", database \"staging\", no encryption",
    "pipeline_id": "22222",
    "job_name": "db-migration",
    "stage": "deploy",
    "project": "myorg/infra",
    "force_tier2": true,
    "skip_alert": true
  }' | jq .

# =============================================================================
section "7. Analyze Trivy Security Scan"
# =============================================================================
curl -s -X POST "${BASE_URL}/api/v1/analyze/security" \
  -H "Content-Type: application/json" \
  -d '{
    "scan_type": "trivy",
    "format": "json",
    "report_content": {
      "Results": [
        {
          "Target": "python:3.12-slim (debian 12.4)",
          "Class": "os-pkgs",
          "Type": "debian",
          "Vulnerabilities": [
            {
              "VulnerabilityID": "CVE-2024-0567",
              "PkgName": "libgnutls30",
              "InstalledVersion": "3.7.9-2+deb12u1",
              "FixedVersion": "3.7.9-2+deb12u2",
              "Severity": "HIGH",
              "Title": "GnuTLS certificate verification bypass",
              "Description": "A vulnerability was found in GnuTLS that allows a crafted certificate chain to bypass verification.",
              "CVSS": {
                "nvd": {"V3Score": 7.5}
              }
            },
            {
              "VulnerabilityID": "CVE-2023-50782",
              "PkgName": "python3.12",
              "InstalledVersion": "3.12.0-1",
              "FixedVersion": "3.12.1-1",
              "Severity": "MEDIUM",
              "Title": "Python SSL certificate verification issue",
              "CVSS": {
                "nvd": {"V3Score": 5.3}
              }
            }
          ]
        }
      ]
    }
  }' | jq .

# =============================================================================
section "8. Batch Analysis"
# =============================================================================
curl -s -X POST "${BASE_URL}/api/v1/analyze/batch" \
  -H "Content-Type: application/json" \
  -d '[
    {
      "log_content": "ERROR: connection timed out to redis-cluster:6379",
      "pipeline_id": "33333",
      "stage": "test"
    },
    {
      "log_content": "CRITICAL: Disk usage exceeded 95% on /var/lib/docker",
      "pipeline_id": "33333",
      "stage": "build"
    }
  ]' | jq .

# =============================================================================
section "9. Service Statistics"
# =============================================================================
curl -s "${BASE_URL}/api/v1/stats" | jq .

# =============================================================================
section "10. Pattern Matcher Statistics"
# =============================================================================
curl -s "${BASE_URL}/api/v1/patterns/stats" | jq .

# =============================================================================
section "11. Vector DB Info"
# =============================================================================
curl -s "${BASE_URL}/api/v1/vector-db/info" | jq .

# =============================================================================
section "12. Embedding Cache Stats"
# =============================================================================
curl -s "${BASE_URL}/api/v1/embeddings/stats" | jq .

# =============================================================================
section "13. Reload Patterns"
# =============================================================================
curl -s -X POST "${BASE_URL}/api/v1/patterns/reload" | jq .

# =============================================================================
section "14. Simulate GitLab Pipeline Webhook"
# =============================================================================
curl -s -X POST "${BASE_URL}/api/v1/webhook/pipeline" \
  -H "Content-Type: application/json" \
  -d '{
    "object_attributes": {
      "id": 99999,
      "status": "failed",
      "ref": "main",
      "sha": "abc123def456"
    },
    "project": {
      "path_with_namespace": "myorg/critical-service"
    },
    "builds": [
      {
        "id": 100001,
        "name": "integration-test",
        "stage": "test",
        "status": "failed",
        "runner": {
          "description": "shared-runner-01"
        }
      },
      {
        "id": 100002,
        "name": "build-image",
        "stage": "package",
        "status": "success",
        "runner": {
          "description": "docker-runner-02"
        }
      }
    ]
  }' | jq .

# =============================================================================
section "15. Prometheus Metrics (raw)"
# =============================================================================
curl -s "${BASE_URL}/metrics" | head -50

echo ""
echo -e "${GREEN}${BOLD}All examples completed successfully!${NC}"
