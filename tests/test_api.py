"""
Tests for FastAPI endpoints — health, analysis, stats.
"""

from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from src.schemas.models import (
    AnalysisResult,
    AnalysisStatus,
    AnalysisTier,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture
def mock_app_state():
    """Patch app_state with mocked components."""
    from src import main as main_module

    state = main_module.app_state
    state.ready = True
    state.start_time = datetime.now(timezone.utc).timestamp() - 120

    # Mock components
    state.es_client = AsyncMock()
    state.es_client.health_check = AsyncMock(return_value=True)

    state.vector_db = AsyncMock()
    state.vector_db.health_check = AsyncMock(return_value=True)
    state.vector_db.get_collection_size = AsyncMock(return_value=500)
    state.vector_db.get_collection_info = AsyncMock(return_value={"vectors_count": 500})

    state.embeddings = MagicMock()
    state.embeddings.get_cache_stats = MagicMock(return_value={
        "cache_size": 100,
        "cache_hits": 50,
        "cache_misses": 50,
    })

    state.pattern_matcher = MagicMock()
    state.pattern_matcher.get_pattern_count = MagicMock(return_value=25)
    state.pattern_matcher.get_stats = MagicMock(return_value={
        "total_patterns": 25,
        "hit_rate": 0.65,
        "total_hits": 130,
        "total_misses": 70,
        "patterns_learned": 5,
    })
    state.pattern_matcher.reload_patterns = MagicMock()

    state.rag_engine = MagicMock()
    state.rag_engine.circuit_breaker_state = "closed"
    state.rag_engine.health_check = AsyncMock(return_value=True)

    state.security_analyzer = MagicMock()

    state.alert_manager = AsyncMock()
    state.alert_manager.process_analysis_result = AsyncMock(return_value=None)
    state.alert_manager.get_stats = MagicMock(return_value={
        "total_alerts_sent": 42,
        "total_deduplicated": 10,
        "total_rate_limited": 3,
    })

    state.log_processor = AsyncMock()

    return state


@pytest.fixture
def client(mock_app_state):
    """Create a test client (no lifespan — we mock everything)."""
    from src.main import app
    # Override the lifespan to avoid actual initialization
    app.router.lifespan_context = None
    return TestClient(app, raise_server_exceptions=False)


def make_mock_analysis_result(**kwargs) -> AnalysisResult:
    """Create a mock AnalysisResult."""
    defaults = {
        "id": "test-analysis-001",
        "log_entry_id": "log-001",
        "timestamp": datetime.now(timezone.utc),
        "tier": AnalysisTier.TIER1,
        "status": AnalysisStatus.SUCCESS,
        "root_cause": "Maven dependency resolution timed out",
        "solution": "Add retry logic to Maven settings.xml",
        "prevention": "Use a Maven mirror or cache",
        "confidence": 0.92,
        "severity": "high",
        "category": "gitlab_ci",
        "pattern_name": "maven_timeout",
        "similar_cases": [],
        "processing_time_ms": 8.5,
        "pipeline_id": "12345",
        "job_name": "build",
        "stage": "build",
        "project": "myorg/myapp",
        "original_log": "Could not transfer artifact... Read timed out",
    }
    defaults.update(kwargs)
    return AnalysisResult(**defaults)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
class TestHealthEndpoint:
    """Tests for /health endpoint."""

    def test_health_returns_200(self, client, mock_app_state):
        """Health endpoint should return 200 with component status."""
        response = client.get("/health")
        assert response.status_code == 200

        data = response.json()
        assert "status" in data
        assert "components" in data
        assert "uptime_seconds" in data
        assert data["uptime_seconds"] > 0

    def test_health_shows_version(self, client):
        """Health endpoint should include service version."""
        response = client.get("/health")
        data = response.json()
        assert data.get("version") == "1.0.0"


class TestReadinessEndpoint:
    """Tests for /ready endpoint."""

    def test_ready_when_initialized(self, client, mock_app_state):
        """Should return 200 when fully initialized."""
        response = client.get("/ready")
        assert response.status_code == 200
        assert response.json()["status"] == "ready"

    def test_not_ready_when_starting(self, client, mock_app_state):
        """Should return 503 when not yet ready."""
        mock_app_state.ready = False
        response = client.get("/ready")
        assert response.status_code == 503


class TestMetricsEndpoint:
    """Tests for /metrics endpoint."""

    def test_metrics_returns_prometheus_format(self, client):
        """Should return Prometheus metrics in text format."""
        response = client.get("/metrics")
        assert response.status_code == 200
        assert "text/plain" in response.headers.get("content-type", "") or \
               "text/plain" in response.headers.get("Content-Type", "") or \
               "openmetrics" in response.headers.get("content-type", "")


class TestAnalyzeEndpoint:
    """Tests for POST /api/v1/analyze."""

    def test_analyze_success(self, client, mock_app_state):
        """Should analyze a log entry and return results."""
        mock_result = make_mock_analysis_result()
        mock_app_state.log_processor.analyze_single = AsyncMock(return_value=mock_result)

        response = client.post(
            "/api/v1/analyze",
            json={
                "log_content": "Could not transfer artifact from Maven Central: Read timed out",
                "pipeline_id": "12345",
                "job_name": "build",
                "stage": "build",
                "project": "myorg/myapp",
            },
        )

        assert response.status_code == 200
        data = response.json()
        assert data["root_cause"] == "Maven dependency resolution timed out"
        assert data["confidence"] == pytest.approx(0.92)
        assert data["tier"] == "tier1"

    def test_analyze_empty_log_rejected(self, client, mock_app_state):
        """Should reject empty log content."""
        response = client.post(
            "/api/v1/analyze",
            json={"log_content": ""},
        )
        # FastAPI validation should reject empty string or it's handled by Pydantic
        assert response.status_code in (400, 422)

    def test_analyze_too_large_log(self, client, mock_app_state):
        """Should reject oversized log content."""
        mock_app_state.config = {
            "security": {"max_log_size_bytes": 100}
        }
        response = client.post(
            "/api/v1/analyze",
            json={"log_content": "x" * 200},
        )
        assert response.status_code == 413

    def test_analyze_service_unavailable(self, client, mock_app_state):
        """Should return 503 when processor is not ready."""
        mock_app_state.log_processor = None
        response = client.post(
            "/api/v1/analyze",
            json={"log_content": "some error"},
        )
        assert response.status_code == 503


class TestStatsEndpoint:
    """Tests for GET /api/v1/stats."""

    def test_stats_returns_data(self, client, mock_app_state):
        """Should return service statistics."""
        response = client.get("/api/v1/stats")
        assert response.status_code == 200

        data = response.json()
        assert "uptime_seconds" in data
        assert data["total_patterns"] == 25
        assert data["pattern_hit_rate"] == pytest.approx(0.65)


class TestPatternsEndpoints:
    """Tests for pattern management endpoints."""

    def test_reload_patterns(self, client, mock_app_state):
        """Should reload patterns and return count."""
        response = client.post("/api/v1/patterns/reload")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "reloaded"
        assert data["pattern_count"] == 25

    def test_pattern_stats(self, client, mock_app_state):
        """Should return pattern matcher statistics."""
        response = client.get("/api/v1/patterns/stats")
        assert response.status_code == 200
        data = response.json()
        assert "total_patterns" in data
        assert "hit_rate" in data


class TestVectorDBEndpoint:
    """Tests for vector DB info endpoint."""

    def test_vector_db_info(self, client, mock_app_state):
        """Should return vector DB collection info."""
        response = client.get("/api/v1/vector-db/info")
        assert response.status_code == 200
        data = response.json()
        assert "vectors_count" in data


class TestWebhookEndpoint:
    """Tests for GitLab pipeline webhook."""

    def test_webhook_ignores_success(self, client, mock_app_state):
        """Should ignore non-failure pipeline events."""
        response = client.post(
            "/api/v1/webhook/pipeline",
            json={
                "object_attributes": {
                    "status": "success",
                    "id": 123,
                },
                "project": {"path_with_namespace": "myorg/myapp"},
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ignored"

    def test_webhook_processes_failure(self, client, mock_app_state):
        """Should process failed pipeline events."""
        mock_result = make_mock_analysis_result()
        mock_app_state.log_processor.analyze_single = AsyncMock(return_value=mock_result)

        response = client.post(
            "/api/v1/webhook/pipeline",
            json={
                "object_attributes": {
                    "status": "failed",
                    "id": 456,
                },
                "project": {"path_with_namespace": "myorg/myapp"},
                "builds": [
                    {
                        "id": 789,
                        "name": "unit-test",
                        "stage": "test",
                        "status": "failed",
                        "runner": {"description": "runner-01"},
                    }
                ],
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "processed"
        assert len(data["analyses"]) == 1

    def test_webhook_invalid_json(self, client, mock_app_state):
        """Should reject invalid JSON payload."""
        response = client.post(
            "/api/v1/webhook/pipeline",
            content=b"not json",
            headers={"content-type": "application/json"},
        )
        assert response.status_code == 400
