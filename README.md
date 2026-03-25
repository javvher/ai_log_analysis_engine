# AI Log Analyzer — Production-Grade Observability Platform

An AI-powered, fully local observability platform for CI/CD pipeline analysis in containerized environments. Integrates with GitLab CI/CD, ELK Stack, Prometheus, Grafana, and Ollama to provide intelligent root-cause analysis, self-learning pattern detection, and automated alerting.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      AI Log Analyzer                             │
│                                                                  │
│  ┌──────────────┐   ┌──────────────┐   ┌──────────────────────┐ │
│  │ Tier 1       │   │ Tier 2       │   │ Security Analyzer    │ │
│  │ Pattern      │──▶│ RAG + LLM    │   │ Trivy / ZAP /        │ │
│  │ Matching     │   │ (Ollama)     │   │ SonarQube            │ │
│  │ <10ms        │   │ <5s          │   │                      │ │
│  └──────────────┘   └──────────────┘   └──────────────────────┘ │
│         │                  │                      │              │
│         ▼                  ▼                      ▼              │
│  ┌─────────────────────────────────────────────────────────────┐ │
│  │              Alert Manager (dedup + rate limit)             │ │
│  └─────────────────────────────────────────────────────────────┘ │
│         │                  │                      │              │
│    Grafana            GitLab              Elasticsearch          │
│    Annotations        Issues              Storage                │
└─────────────────────────────────────────────────────────────────┘
         │                                        │
    ┌────▼────┐   ┌───────────┐   ┌──────────────▼──────────────┐
    │ Qdrant  │   │  Ollama   │   │    Elasticsearch (ELK)      │
    │ Vector  │   │ llama3.1  │   │    Source logs + alerts      │
    │ DB      │   │   :8b     │   │                              │
    └─────────┘   └───────────┘   └─────────────────────────────┘
```

### Two-Tier Analysis Pipeline

| Tier | Method | Latency | When Used |
|------|--------|---------|-----------|
| **Tier 1** | Pre-compiled regex patterns | <10ms | Known failure patterns (OOM, timeout, CVE, etc.) |
| **Tier 2** | RAG + LLM (Sentence-BERT → Qdrant → Ollama) | <5s | Unknown patterns escalated from Tier 1 |

### Self-Learning Loop

When Tier 2 produces a high-confidence analysis with an extractable regex pattern, it's automatically added to Tier 1's pattern library. Over time, more failures resolve at Tier 1 speeds.

## Quick Start

### Prerequisites

- Docker & Docker Compose v2
- 8GB+ RAM (Ollama requires ~6GB for llama3.1:8b)
- External Docker network: `monitoring_net`
- Running ELK stack (Elasticsearch accessible)

### 1. Create the external network

```bash
docker network create monitoring_net
```

### 2. Configure environment variables

```bash
# Copy and edit the environment file
cp .env.example .env

# Required variables:
# ELASTICSEARCH_URL=https://elasticsearch:9200
# ELASTICSEARCH_USERNAME=elastic
# ELASTICSEARCH_PASSWORD=your-password
# ELASTICSEARCH_INDEX=filebeat-*
# GRAFANA_API_KEY=your-grafana-api-key
# GITLAB_TOKEN=your-gitlab-token
```

### 3. Start the services

```bash
docker compose up -d
```

This starts:
- **Qdrant** (vector database) on port 6333
- **Ollama** (LLM runtime) on port 11434
- **AI Analyzer** (FastAPI service) on port 8000

### 4. Verify the service

```bash
# Health check
curl http://localhost:8000/health | jq .

# Readiness check
curl http://localhost:8000/ready | jq .
```

### 5. Run your first analysis

```bash
curl -X POST http://localhost:8000/api/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "log_content": "Could not transfer artifact: Read timed out",
    "pipeline_id": "12345",
    "stage": "build",
    "project": "myorg/myapp"
  }' | jq .
```

## API Reference

### Health & Monitoring

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Liveness probe with component status |
| `/ready` | GET | Readiness probe (200 only when fully initialized) |
| `/metrics` | GET | Prometheus metrics (scrape target) |

### Analysis

| Endpoint | Method | Rate Limit | Description |
|----------|--------|------------|-------------|
| `/api/v1/analyze` | POST | 60/min | Analyze a single log entry |
| `/api/v1/analyze/batch` | POST | 10/min | Analyze multiple logs (max 50) |
| `/api/v1/analyze/security` | POST | 30/min | Analyze security scan report |
| `/api/v1/webhook/pipeline` | POST | 30/min | Receive GitLab pipeline webhooks |

### Management

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/stats` | GET | Service statistics |
| `/api/v1/patterns/stats` | GET | Pattern matcher statistics |
| `/api/v1/patterns/reload` | POST | Reload patterns from YAML |
| `/api/v1/vector-db/info` | GET | Qdrant collection info |
| `/api/v1/embeddings/stats` | GET | Embedding cache statistics |

### Request: POST /api/v1/analyze

```json
{
  "log_content": "Error message from CI/CD pipeline...",
  "pipeline_id": "12345",
  "job_name": "build",
  "stage": "build",
  "project": "myorg/myapp",
  "force_tier2": false,
  "skip_alert": false
}
```

### Response

```json
{
  "analysis_id": "abc123",
  "tier": "tier1",
  "status": "success",
  "root_cause": "Maven dependency resolution timed out",
  "solution": "Add retry configuration to settings.xml...",
  "prevention": "Use a local Maven mirror or Nexus proxy",
  "confidence": 0.92,
  "severity": "high",
  "processing_time_ms": 8.5,
  "similar_cases_count": 3,
  "pattern_name": "maven_timeout",
  "alert_sent": true
}
```

## Configuration

### Service Configuration (`config/config.yaml`)

All sensitive values are loaded from environment variables:

```yaml
elasticsearch:
  url: ${ELASTICSEARCH_URL}
  username: ${ELASTICSEARCH_USERNAME}
  password: ${ELASTICSEARCH_PASSWORD}
  index: ${ELASTICSEARCH_INDEX}

qdrant:
  host: qdrant
  port: 6333
  collection: ci_cd_logs

ollama:
  base_url: http://ollama:11434
  model: llama3.1:8b
  temperature: 0.3
```

### Pattern Configuration (`config/patterns.yaml`)

Pre-built patterns organized by category:
- **gitlab_ci**: Maven timeouts, pipeline timeouts, runner failures
- **docker**: BuildKit cache, registry auth, overlay2/SELinux, OOM
- **security**: Trivy CVEs, OWASP ZAP findings, SonarQube gates, Vault tokens
- **infrastructure**: Disk space, network, DNS, TLS certificates

### Prompt Templates (`config/prompts.yaml`)

LLM prompt templates for different analysis scenarios. All return structured JSON.

## Monitoring

### Grafana Dashboard

Import [grafana/dashboard.json](grafana/dashboard.json) into your Grafana instance.

Panels include:
- Service overview (status, uptime, analysis count)
- Analysis pipeline metrics (rate, latency by tier, severity/category breakdown)
- LLM performance (response time, token usage, circuit breaker state)
- Alerting metrics (by severity, channel, dedup/rate-limit counts)
- Self-learning tracking (pattern growth, hit rate trend)
- Resource usage (memory, CPU)

### Prometheus Alerts

Deploy [prometheus/alert_rules.yml](prometheus/alert_rules.yml):

| Alert | Severity | Description |
|-------|----------|-------------|
| `AIAnalyzerDown` | critical | Service unreachable for 2+ minutes |
| `AIAnalyzerHighErrorRate` | warning | >10% analysis failure rate |
| `AIAnalyzerTier1LatencyHigh` | warning | Tier 1 p95 >50ms |
| `AIAnalyzerTier2LatencyHigh` | warning | Tier 2 p95 >10s |
| `AIAnalyzerLLMCircuitOpen` | critical | Ollama circuit breaker tripped |
| `AIAnalyzerAlertStorm` | warning | >20 alerts/minute |
| `AIAnalyzerHighMemory` | warning | Memory >1.8GB (limit 2GB) |
| `AIAnalyzerLowPatternHitRate` | info | <10% Tier 1 hit rate |

## GitLab Integration

### Webhook Setup

1. Go to **Settings → Webhooks** in your GitLab project
2. URL: `http://ai-analyzer:8000/api/v1/webhook/pipeline`
3. Trigger: **Pipeline events**
4. Save

The analyzer will automatically process failed pipelines and generate alerts.

### CI/CD Stage Integration

Add the analyzer as a stage in `.gitlab-ci.yml`:

```yaml
stages:
  - build
  - test
  - analyze
  - deploy

ai-analysis:
  stage: analyze
  image: curlimages/curl:latest
  when: on_failure
  script:
    - |
      curl -s -X POST "http://ai-analyzer:8000/api/v1/analyze" \
        -H "Content-Type: application/json" \
        -d "{
          \"log_content\": \"$(cat $CI_PROJECT_DIR/build.log | tail -100)\",
          \"pipeline_id\": \"${CI_PIPELINE_ID}\",
          \"job_name\": \"${CI_JOB_NAME}\",
          \"stage\": \"${CI_JOB_STAGE}\",
          \"project\": \"${CI_PROJECT_PATH}\"
        }"
  allow_failure: true
```

## Development

### Project Structure

```
ai-observability/
├── config/
│   ├── config.yaml          # Service configuration
│   ├── patterns.yaml        # Tier 1 regex patterns
│   └── prompts.yaml         # LLM prompt templates
├── grafana/
│   └── dashboard.json       # Grafana dashboard
├── prometheus/
│   ├── prometheus.yml        # Prometheus scrape config
│   └── alert_rules.yml      # Alerting rules
├── scripts/
│   └── api_examples.sh      # curl-based API examples
├── src/
│   ├── main.py              # FastAPI application
│   ├── processors/
│   │   └── log_processor.py  # Analysis orchestrator
│   ├── analyzers/
│   │   ├── pattern_matcher.py # Tier 1 regex engine
│   │   ├── rag_engine.py      # Tier 2 RAG + LLM
│   │   └── security_analyzer.py
│   ├── models/
│   │   └── embeddings.py     # Sentence-BERT embeddings
│   ├── storage/
│   │   ├── elasticsearch_client.py
│   │   └── vector_db.py      # Qdrant client
│   ├── alerting/
│   │   └── alert_manager.py  # Deduplicated alert delivery
│   ├── utils/
│   │   ├── logger.py         # Structured JSON logging
│   │   └── metrics.py        # Prometheus metrics
│   └── schemas/
│       └── models.py         # Pydantic v2 data models
├── tests/
│   ├── test_pattern_matcher.py
│   ├── test_alert_manager.py
│   └── test_api.py
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
└── pytest.ini
```

### Running Tests

```bash
# Install test dependencies
pip install pytest pytest-asyncio pytest-cov httpx

# Run all tests
pytest

# Run with coverage
pytest --cov=src --cov-report=term-missing

# Run specific test file
pytest tests/test_pattern_matcher.py -v
```

### Local Development (without Docker)

```bash
# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows

# Install dependencies
pip install -r requirements.txt

# Set required environment variables
export ELASTICSEARCH_URL=https://localhost:9200
export ELASTICSEARCH_USERNAME=elastic
export ELASTICSEARCH_PASSWORD=changeme
export ELASTICSEARCH_INDEX=filebeat-*

# Start the service
uvicorn src.main:app --host 0.0.0.0 --port 8000 --reload
```

## Resource Requirements

| Component | Memory | CPU | Notes |
|-----------|--------|-----|-------|
| Ollama (llama3.1:8b) | 6 GB | 2+ cores | GPU recommended but CPU works |
| AI Analyzer | 2 GB | 1 core | Includes Sentence-BERT model |
| Qdrant | 1 GB | 0.5 core | HNSW index in memory |
| **Total** | **~9 GB** | **3.5 cores** | Minimum for production |

## Key Design Decisions

- **Fully local**: No cloud API calls. All AI inference runs on Ollama locally.
- **Two-tier architecture**: Fast regex matching handles known patterns instantly; expensive LLM analysis is reserved for unknowns.
- **Self-learning**: New patterns extracted from LLM analyses are promoted to Tier 1, reducing LLM load over time.
- **Circuit breaker**: Protects the system when Ollama is overloaded or unavailable.
- **Deduplication + rate limiting**: Prevents alert storms during cascading failures.
- **Structured JSON logging**: All logs are JSON-formatted for Filebeat/ELK ingestion.
- **Secret sanitization**: Passwords, tokens, and keys are redacted before analysis.

## License

Internal use only. See your organization's licensing policies.
