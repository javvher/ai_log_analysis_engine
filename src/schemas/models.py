"""
Pydantic models (schemas) for data validation across the AI Analyzer.

All data structures used for API requests/responses, internal communication,
and storage are defined here for type safety and validation.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_serializer


def _utcnow() -> datetime:
    """Return a timezone-aware current UTC datetime (replaces deprecated datetime.utcnow())."""
    return datetime.now(timezone.utc)


# =============================================================================
# Enums
# =============================================================================
class Severity(str, Enum):
    """Alert/finding severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AnalysisTier(str, Enum):
    """Analysis tier indicator."""
    TIER1_PATTERN = "tier1_pattern"
    TIER2_RAG_LLM = "tier2_rag_llm"


class AnalysisStatus(str, Enum):
    """Analysis result status."""
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"


class AlertChannel(str, Enum):
    """Alert delivery channels."""
    GRAFANA = "grafana"
    GITLAB = "gitlab"
    ELASTICSEARCH = "elasticsearch"


class CircuitState(str, Enum):
    """Circuit breaker states."""
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class ScanType(str, Enum):
    """Security scan types."""
    TRIVY = "trivy"
    OWASP_ZAP = "owasp_zap"
    SONARQUBE = "sonarqube"


# =============================================================================
# Log Models
# =============================================================================
class LogEntry(BaseModel):
    """A single log entry from Elasticsearch."""
    id: str = Field(default="", description="Elasticsearch document ID")
    timestamp: datetime = Field(default_factory=_utcnow)
    message: str = Field(..., description="Log message content")
    level: str = Field(default="INFO", description="Log level")
    source: str = Field(default="unknown", description="Log source/index")
    pipeline_id: str | None = Field(default=None, description="GitLab pipeline ID")
    job_name: str | None = Field(default=None, description="CI job name")
    stage: str | None = Field(default=None, description="CI pipeline stage")
    runner_id: str | None = Field(default=None, description="GitLab runner ID")
    project: str | None = Field(default=None, description="GitLab project path")
    container_id: str | None = Field(default=None, description="Docker container ID")
    container_name: str | None = Field(default=None, description="Docker container name")
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_serializer("timestamp")
    def _ser_timestamp(self, value: datetime) -> str:
        return value.isoformat()


class LogBatch(BaseModel):
    """A batch of log entries for processing."""
    entries: list[LogEntry]
    index_pattern: str = Field(default="*")
    batch_id: str = Field(default="")


# =============================================================================
# Analysis Models
# =============================================================================
class PatternMatch(BaseModel):
    """Result from Tier 1 pattern matching."""
    pattern_name: str
    category: str
    root_cause: str
    solution: str
    prevention: str
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Severity
    estimated_fix_time: str = ""
    tags: list[str] = Field(default_factory=list)
    matched_text: str = ""


class SimilarCase(BaseModel):
    """A similar historical case from vector search."""
    id: str
    score: float = Field(ge=0.0, le=1.01, description="Similarity score")
    root_cause: str
    solution: str
    severity: str
    timestamp: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class LLMResponse(BaseModel):
    """Parsed response from Ollama LLM."""
    root_cause: str
    solution: str
    prevention: str = ""
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Severity = Severity.MEDIUM
    category: str = ""
    estimated_fix_time: str = ""
    related_components: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    raw_response: str = Field(default="", exclude=True)


class AnalysisResult(BaseModel):
    """Complete analysis result combining all tiers."""
    id: str = Field(default="", description="Unique analysis ID")
    timestamp: datetime = Field(default_factory=_utcnow)
    tier: AnalysisTier
    status: AnalysisStatus
    log_entry: LogEntry
    root_cause: str
    solution: str
    prevention: str = ""
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Severity
    category: str = ""
    estimated_fix_time: str = ""
    tags: list[str] = Field(default_factory=list)
    similar_cases: list[SimilarCase] = Field(default_factory=list)
    pattern_name: str | None = None
    processing_time_ms: float = 0.0
    related_components: list[str] = Field(default_factory=list)

    @field_serializer("timestamp")
    def _ser_timestamp(self, value: datetime) -> str:
        return value.isoformat()


# =============================================================================
# Alert Models
# =============================================================================
class Alert(BaseModel):
    """An alert generated from analysis."""
    id: str = Field(default="")
    timestamp: datetime = Field(default_factory=_utcnow)
    severity: Severity
    title: str
    description: str
    root_cause: str
    solution: str
    prevention: str = ""
    source: str = "ai-analyzer"
    analysis_id: str = ""
    pipeline_id: str | None = None
    project: str | None = None
    job_name: str | None = None
    tags: list[str] = Field(default_factory=list)
    channels_sent: list[AlertChannel] = Field(default_factory=list)
    deduplicated: bool = False
    fingerprint: str = Field(default="", description="Dedup fingerprint hash")

    @field_serializer("timestamp")
    def _ser_timestamp(self, value: datetime) -> str:
        return value.isoformat()


# =============================================================================
# Security Models
# =============================================================================
class Vulnerability(BaseModel):
    """A single vulnerability finding."""
    id: str = ""
    cve_id: str | None = None
    title: str
    severity: Severity
    description: str = ""
    package_name: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    scan_type: ScanType
    target: str = ""
    url: str = ""
    cvss_score: float | None = None


class SecurityScanResult(BaseModel):
    """Results from a security scan."""
    scan_type: ScanType
    target: str
    timestamp: datetime = Field(default_factory=_utcnow)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    summary: dict[str, int] = Field(default_factory=dict)
    quality_gate_passed: bool | None = None
    raw_report: dict[str, Any] | None = Field(default=None, exclude=True)


class SecurityAnalysisResult(BaseModel):
    """Analysis result for security scans."""
    scan_type: ScanType
    risk_level: Severity
    summary: str
    total_findings: dict[str, int]
    priority_actions: list[dict[str, Any]]
    recommendations: list[str]
    compliance_notes: str = ""
    llm_analysis: str = ""


# =============================================================================
# API Request/Response Models
# =============================================================================
class AnalyzeRequest(BaseModel):
    """API request to analyze a log entry."""
    log_content: str = Field(..., min_length=1, max_length=1048576)
    stage: str = Field(default="unknown")
    job_name: str = Field(default="unknown")
    pipeline_id: str | None = None
    project: str | None = None
    force_tier2: bool = Field(default=False, description="Force LLM analysis")
    skip_alert: bool = Field(default=False, description="Skip alert generation")


class AnalyzeResponse(BaseModel):
    """API response with analysis results."""
    analysis_id: str
    tier: AnalysisTier
    status: AnalysisStatus
    root_cause: str
    solution: str
    prevention: str
    confidence: float
    severity: Severity
    processing_time_ms: float
    similar_cases_count: int = 0
    pattern_name: str | None = None
    alert_sent: bool = False


class SecurityAnalyzeRequest(BaseModel):
    """API request for security scan analysis."""
    scan_type: ScanType
    report_content: str = Field(..., min_length=1)
    target: str = Field(default="unknown")
    format: str = Field(default="json", pattern="^(json|html|xml)$")


class SecurityReportRequest(BaseModel):
    """API request to generate a downloadable security PDF report."""
    scan_type: ScanType
    report_content: str = Field(..., min_length=1)
    target: str = Field(default="unknown")
    format: str = Field(default="json", pattern="^(json|html|xml)$")
    project_name: str = Field(default="unknown")
    pipeline_id: int = Field(default=0)


class HealthResponse(BaseModel):
    """Health check response."""
    status: str = "healthy"
    version: str = "1.0.0"
    components: dict[str, str] = Field(default_factory=dict)
    uptime_seconds: float = 0.0


class StatsResponse(BaseModel):
    """Service statistics response."""
    total_analyses: int = 0
    tier1_analyses: int = 0
    tier2_analyses: int = 0
    pattern_hit_rate: float = 0.0
    total_patterns: int = 0
    patterns_learned: int = 0
    total_alerts: int = 0
    vector_db_size: int = 0
    uptime_seconds: float = 0.0


# =============================================================================
# GitLab Webhook Models
# =============================================================================
class GitLabBuild(BaseModel):
    """A single job/build within a GitLab pipeline event."""
    id: int = Field(default=0, description="Job ID")
    name: str = Field(default="", description="Job name")
    stage: str = Field(default="", description="Pipeline stage")
    status: str = Field(default="", description="Job status (failed, success, etc.)")
    runner: dict[str, Any] | None = Field(default=None)


class GitLabObjectAttributes(BaseModel):
    """Pipeline object attributes from GitLab webhook."""
    id: int = Field(default=0, description="Pipeline ID")
    status: str = Field(default="failed", description="Pipeline status")
    ref: str = Field(default="", description="Branch or tag name")
    sha: str = Field(default="", description="Commit SHA")
    source: str = Field(default="", description="Pipeline source (push, web, etc.)")


class GitLabProject(BaseModel):
    """Project info from GitLab webhook."""
    id: int = Field(default=0)
    name: str = Field(default="")
    path_with_namespace: str = Field(default="", description="e.g. myorg/myapp")
    web_url: str = Field(default="")


class GitLabWebhookPayload(BaseModel):
    """GitLab Pipeline webhook event payload."""

    object_kind: str = Field(default="pipeline", description="Always 'pipeline'")
    object_attributes: GitLabObjectAttributes = Field(
        default_factory=GitLabObjectAttributes
    )
    project: GitLabProject = Field(default_factory=GitLabProject)
    builds: list[GitLabBuild] = Field(
        default_factory=list,
        description="List of all jobs in the pipeline",
    )

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "object_kind": "pipeline",
                    "object_attributes": {
                        "id": 456,
                        "status": "failed",
                        "ref": "main",
                        "sha": "abc123def456",
                        "source": "push",
                    },
                    "project": {
                        "id": 1,
                        "name": "my-app",
                        "path_with_namespace": "myorg/my-app",
                        "web_url": "https://gitlab.com/myorg/my-app",
                    },
                    "builds": [
                        {
                            "id": 789,
                            "name": "unit-test",
                            "stage": "test",
                            "status": "failed",
                            "runner": {"description": "shared-runner-01"},
                        }
                    ],
                }
            ]
        }
    }


# =============================================================================
# Vector DB Models
# =============================================================================
class VectorEntry(BaseModel):
    """A vector entry for storage in Qdrant."""
    id: str
    vector: list[float]
    payload: dict[str, Any]


class VectorSearchResult(BaseModel):
    """Result from a vector similarity search."""
    id: str
    score: float
    payload: dict[str, Any]
