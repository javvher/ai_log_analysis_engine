"""
Prometheus metrics for the AI Log Analyzer.

Provides counters, histograms, and gauges for monitoring:
- Analysis requests by tier and status
- Processing latency by tier
- Pattern hit rates
- System health indicators
"""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram, Info

# =============================================================================
# Service Info
# =============================================================================
SERVICE_INFO = Info(
    "ai_analyzer",
    "AI Log Analyzer service information",
)

# =============================================================================
# Analysis Metrics
# =============================================================================
ANALYSIS_REQUESTS = Counter(
    "ai_analyzer_analysis_requests_total",
    "Total number of analysis requests",
    ["tier", "status", "severity"],
)

ANALYSIS_DURATION = Histogram(
    "ai_analyzer_analysis_duration_seconds",
    "Time spent on analysis",
    ["tier"],
    buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
)

ANALYSIS_CONFIDENCE = Histogram(
    "ai_analyzer_analysis_confidence",
    "Confidence score distribution of analyses",
    ["tier"],
    buckets=[0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 1.0],
)

# =============================================================================
# Pattern Matcher (Tier 1) Metrics
# =============================================================================
PATTERN_HIT_RATE = Gauge(
    "ai_analyzer_pattern_hit_rate",
    "Current hit rate of the pattern matcher (Tier 1)",
)

PATTERN_MATCHES = Counter(
    "ai_analyzer_pattern_matches_total",
    "Total pattern matches by category and pattern name",
    ["category", "pattern_name"],
)

PATTERNS_TOTAL = Gauge(
    "ai_analyzer_patterns_total",
    "Number of loaded patterns by category",
    ["category"],
)

PATTERNS_LEARNED = Counter(
    "ai_analyzer_patterns_learned_total",
    "Total patterns auto-learned from LLM analysis",
)

# =============================================================================
# RAG Engine (Tier 2) Metrics
# =============================================================================
RAG_SIMILAR_CASES = Histogram(
    "ai_analyzer_rag_similar_cases_found",
    "Number of similar cases found per query",
    buckets=[0, 1, 2, 3, 4, 5, 10],
)

LLM_REQUESTS = Counter(
    "ai_analyzer_llm_requests_total",
    "Total LLM requests",
    ["status"],  # success, error, timeout, circuit_open
)

LLM_DURATION = Histogram(
    "ai_analyzer_llm_duration_seconds",
    "LLM response time",
    buckets=[0.5, 1.0, 2.0, 3.0, 5.0, 10.0, 15.0, 30.0],
)

LLM_TOKENS = Counter(
    "ai_analyzer_llm_tokens_total",
    "Total tokens processed by LLM",
    ["type"],  # prompt, completion
)

CIRCUIT_BREAKER_STATE = Gauge(
    "ai_analyzer_circuit_breaker_state",
    "Circuit breaker state (0=closed, 1=open, 2=half-open)",
    ["service"],
)

# =============================================================================
# Embedding Metrics
# =============================================================================
EMBEDDING_DURATION = Histogram(
    "ai_analyzer_embedding_duration_seconds",
    "Time to generate embeddings",
    buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5],
)

EMBEDDING_CACHE_HITS = Counter(
    "ai_analyzer_embedding_cache_hits_total",
    "Embedding cache hit count",
)

EMBEDDING_CACHE_MISSES = Counter(
    "ai_analyzer_embedding_cache_misses_total",
    "Embedding cache miss count",
)

# =============================================================================
# Log Processing Metrics
# =============================================================================
LOGS_PROCESSED = Counter(
    "ai_analyzer_logs_processed_total",
    "Total logs processed from Elasticsearch",
    ["index_pattern", "severity"],
)

LOG_STREAM_LAG = Gauge(
    "ai_analyzer_log_stream_lag_seconds",
    "Lag between log timestamp and processing time",
)

ACTIVE_STREAMS = Gauge(
    "ai_analyzer_active_streams",
    "Number of active log streams",
)

LOG_BATCH_SIZE = Histogram(
    "ai_analyzer_log_batch_size",
    "Size of log batches processed",
    buckets=[1, 5, 10, 25, 50, 100, 250, 500],
)

# =============================================================================
# Vector Database Metrics
# =============================================================================
VECTOR_DB_SIZE = Gauge(
    "ai_analyzer_vector_db_entries",
    "Number of vectors in the database",
    ["collection"],
)

VECTOR_SEARCH_DURATION = Histogram(
    "ai_analyzer_vector_search_duration_seconds",
    "Vector similarity search duration",
    buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25],
)

VECTOR_UPSERT_DURATION = Histogram(
    "ai_analyzer_vector_upsert_duration_seconds",
    "Vector upsert duration",
    buckets=[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5],
)

# =============================================================================
# Alert Metrics
# =============================================================================
ALERTS_SENT = Counter(
    "ai_analyzer_alerts_sent_total",
    "Total alerts sent",
    ["severity", "channel"],  # channel: grafana, gitlab, elasticsearch
)

ALERTS_DEDUPLICATED = Counter(
    "ai_analyzer_alerts_deduplicated_total",
    "Total alerts suppressed by deduplication",
)

ALERTS_RATE_LIMITED = Counter(
    "ai_analyzer_alerts_rate_limited_total",
    "Total alerts suppressed by rate limiting",
)

ALERT_PROCESSING_DURATION = Histogram(
    "ai_analyzer_alert_processing_duration_seconds",
    "Alert processing and delivery time",
    buckets=[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5],
)

ALERT_FAILURES = Counter(
    "ai_analyzer_alert_failures_total",
    "Total alerts that failed to be delivered",
    ["channel"],  # grafana, gitlab, elasticsearch
)

# =============================================================================
# Security Analysis Metrics
# =============================================================================
SECURITY_SCANS = Counter(
    "ai_analyzer_security_scans_total",
    "Total security scans processed",
    ["scan_type"],  # trivy, owasp_zap, sonarqube
)

VULNERABILITIES_FOUND = Counter(
    "ai_analyzer_vulnerabilities_found_total",
    "Total vulnerabilities found",
    ["severity", "scan_type"],
)

# =============================================================================
# Health Metrics
# =============================================================================
COMPONENT_HEALTH = Gauge(
    "ai_analyzer_component_health",
    "Health status of dependent components (1=healthy, 0=unhealthy)",
    ["component"],  # elasticsearch, qdrant, ollama
)

STARTUP_DURATION = Gauge(
    "ai_analyzer_startup_duration_seconds",
    "Time taken for service startup",
)


def init_metrics(version: str = "1.0.0") -> None:
    """Initialize service info metric with version details."""
    SERVICE_INFO.info({
        "version": version,
        "model": "all-MiniLM-L6-v2",
        "llm": "llama3.1:8b",
    })
