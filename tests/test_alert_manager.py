"""
Tests for AlertManager — deduplication, rate limiting, and routing.
"""

import asyncio
import hashlib
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.alerting.alert_manager import AlertManager
from src.schemas.models import (
    AnalysisResult,
    AnalysisTier,
    AnalysisStatus,
    Severity,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
ALERT_CONFIG = {
    "alerting": {
        "enabled": True,
        "dedup_window_minutes": 30,
        "rate_limit": {
            "per_minute": 10,
            "per_hour": 60,
        },
        "channels": {
            "grafana_annotation": {
                "enabled": True,
                "url": "http://grafana:3000",
                "api_key": "test-key",
            },
            "gitlab_issue": {
                "enabled": False,
                "url": "http://gitlab:8080",
                "token": "test-token",
                "project_id": 1,
            },
            "elasticsearch": {
                "enabled": True,
            },
        },
        "severity_routing": {
            "critical": ["grafana_annotation", "elasticsearch"],
            "high": ["grafana_annotation", "elasticsearch"],
            "medium": ["elasticsearch"],
            "low": ["elasticsearch"],
        },
    }
}


def make_analysis_result(
    root_cause: str = "Test root cause",
    solution: str = "Test solution",
    severity: str = "high",
    confidence: float = 0.9,
    pattern_name: str | None = "test_pattern",
    category: str = "test_category",
    stage: str = "build",
    tier: AnalysisTier = AnalysisTier.TIER1,
) -> AnalysisResult:
    """Factory for AnalysisResult instances."""
    return AnalysisResult(
        id=f"test-{hashlib.md5(root_cause.encode()).hexdigest()[:8]}",
        log_entry_id="log-001",
        timestamp=datetime.now(timezone.utc),
        tier=tier,
        status=AnalysisStatus.SUCCESS,
        root_cause=root_cause,
        solution=solution,
        prevention="Test prevention",
        confidence=confidence,
        severity=severity,
        category=category,
        pattern_name=pattern_name,
        similar_cases=[],
        processing_time_ms=15.0,
        pipeline_id="pipe-123",
        job_name="test-job",
        stage=stage,
        project="test/project",
        original_log="Test log message",
    )


@pytest.fixture
def mock_es_client():
    """Mock Elasticsearch client."""
    client = AsyncMock()
    client.store_alert = AsyncMock(return_value=True)
    return client


@pytest.fixture
def alert_manager(mock_es_client):
    """Create AlertManager with test config."""
    return AlertManager(ALERT_CONFIG, mock_es_client)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
class TestAlertCreation:
    """Tests for alert building and fingerprinting."""

    @pytest.mark.asyncio
    async def test_creates_alert_from_analysis(self, alert_manager):
        """Should create an alert from an analysis result."""
        result = make_analysis_result()

        with patch.object(alert_manager, "_send_to_channel", new_callable=AsyncMock):
            alert = await alert_manager.process_analysis_result(result)

        assert alert is not None
        assert alert.severity == "high"
        assert alert.root_cause == "Test root cause"
        assert alert.fingerprint is not None
        assert len(alert.fingerprint) == 64  # SHA-256 hex

    @pytest.mark.asyncio
    async def test_low_confidence_skipped(self, alert_manager):
        """Should skip alerts with low confidence."""
        result = make_analysis_result(confidence=0.2)
        alert = await alert_manager.process_analysis_result(result)
        assert alert is None


class TestDeduplication:
    """Tests for alert fingerprint-based deduplication."""

    @pytest.mark.asyncio
    async def test_duplicate_alert_suppressed(self, alert_manager):
        """Identical alerts within the dedup window should be suppressed."""
        result = make_analysis_result(root_cause="Same root cause")

        with patch.object(alert_manager, "_send_to_channel", new_callable=AsyncMock) as _mock_send:
            # First alert should go through
            alert1 = await alert_manager.process_analysis_result(result)
            assert alert1 is not None

            # Second identical alert should be suppressed
            alert2 = await alert_manager.process_analysis_result(result)
            assert alert2 is None

    @pytest.mark.asyncio
    async def test_different_alerts_not_suppressed(self, alert_manager):
        """Different alerts should not be suppressed by deduplication."""
        result1 = make_analysis_result(root_cause="Root cause A")
        result2 = make_analysis_result(root_cause="Root cause B")

        with patch.object(alert_manager, "_send_to_channel", new_callable=AsyncMock):
            alert1 = await alert_manager.process_analysis_result(result1)
            alert2 = await alert_manager.process_analysis_result(result2)

        assert alert1 is not None
        assert alert2 is not None


class TestRateLimiting:
    """Tests for per-minute and per-hour rate limiting."""

    @pytest.mark.asyncio
    async def test_per_minute_rate_limit(self, alert_manager):
        """Should enforce per-minute rate limit."""
        with patch.object(alert_manager, "_send_to_channel", new_callable=AsyncMock):
            alerts_sent = 0
            for i in range(15):
                result = make_analysis_result(root_cause=f"Unique cause {i}")
                alert = await alert_manager.process_analysis_result(result)
                if alert is not None:
                    alerts_sent += 1

            # Should be capped at per_minute limit (10)
            assert alerts_sent <= 10


class TestSeverityRouting:
    """Tests for severity-based channel routing."""

    @pytest.mark.asyncio
    async def test_critical_routed_to_all_channels(self, alert_manager):
        """Critical alerts should be sent to grafana and elasticsearch."""
        result = make_analysis_result(severity="critical")
        channels_called = []

        async def track_channel(alert, channel):
            channels_called.append(channel)

        with patch.object(alert_manager, "_send_to_channel", side_effect=track_channel):
            await alert_manager.process_analysis_result(result)

        assert "grafana_annotation" in channels_called
        assert "elasticsearch" in channels_called

    @pytest.mark.asyncio
    async def test_low_severity_minimal_routing(self, alert_manager):
        """Low severity alerts should only go to elasticsearch."""
        result = make_analysis_result(severity="low")
        channels_called = []

        async def track_channel(alert, channel):
            channels_called.append(channel)

        with patch.object(alert_manager, "_send_to_channel", side_effect=track_channel):
            await alert_manager.process_analysis_result(result)

        assert channels_called == ["elasticsearch"]


class TestStatistics:
    """Tests for alert manager statistics."""

    @pytest.mark.asyncio
    async def test_tracks_statistics(self, alert_manager):
        """Should track alert processing statistics."""
        with patch.object(alert_manager, "_send_to_channel", new_callable=AsyncMock):
            await alert_manager.process_analysis_result(
                make_analysis_result(root_cause="Alert 1")
            )
            await alert_manager.process_analysis_result(
                make_analysis_result(root_cause="Alert 2")
            )
            # Duplicate
            await alert_manager.process_analysis_result(
                make_analysis_result(root_cause="Alert 1")
            )

        stats = alert_manager.get_stats()
        assert stats["total_alerts_sent"] >= 2
        assert stats["total_deduplicated"] >= 1
