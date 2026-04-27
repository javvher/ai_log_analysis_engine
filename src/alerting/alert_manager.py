"""
Alert Manager — handles deduplication, routing, and delivery of alerts.

Integrates with:
- Grafana (webhook annotations)
- GitLab (issues and MR comments)
- Elasticsearch (alert history)

Includes rate limiting to prevent alert storms and severity-based routing.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

import httpx

from src.schemas.models import (
    Alert,
    AlertChannel,
    AnalysisResult,
    Severity,
)
from src.storage.elasticsearch_client import ElasticsearchClient
from src.utils.logger import get_logger
from src.utils.metrics import (
    ALERT_FAILURES,
    ALERT_PROCESSING_DURATION,
    ALERTS_DEDUPLICATED,
    ALERTS_RATE_LIMITED,
    ALERTS_SENT,
)

logger = get_logger("alert_manager")


class AlertManager:
    """
    Manages alert lifecycle: creation, deduplication, routing, and delivery.

    Features:
    - Fingerprint-based deduplication (avoid duplicate alerts)
    - Severity-based routing (critical → immediate, low → daily digest)
    - Rate limiting (prevent alert storms)
    - Multi-channel delivery (Grafana, GitLab, ES)
    - Alert enrichment with analysis details
    """

    def __init__(
        self,
        config: dict[str, Any],
        es_client: ElasticsearchClient,
    ) -> None:
        """
        Initialize the alert manager.

        Args:
            config: Alerting section of config.yaml
            es_client: Elasticsearch client for alert history
        """
        self._config = config.get("alerting", {})
        self._es_client = es_client

        # Deduplication
        self._dedup_window = self._config.get("dedup_window_seconds", 300)
        self._recent_fingerprints: dict[str, float] = {}  # fingerprint -> timestamp

        # Rate limiting
        self._max_per_minute = self._config.get("max_alerts_per_minute", 10)
        self._max_per_hour = self._config.get("max_alerts_per_hour", 100)
        self._alerts_this_minute: list[float] = []
        self._alerts_this_hour: list[float] = []

        # Severity routing config
        self._severity_config = self._config.get("severity", {})

        # Grafana config
        grafana_cfg = self._config.get("grafana", {})
        self._grafana_url = os.environ.get(
            "GRAFANA_WEBHOOK_URL",
            grafana_cfg.get("webhook_url", ""),
        )
        self._grafana_token = os.environ.get("GRAFANA_API_TOKEN", "")
        self._grafana_dashboard_uid = grafana_cfg.get("dashboard_uid", "ai-analyzer")

        # GitLab config
        gitlab_cfg = self._config.get("gitlab", {})
        self._gitlab_url = os.environ.get(
            "GITLAB_URL", gitlab_cfg.get("url", "")
        )
        self._gitlab_token = os.environ.get("GITLAB_API_TOKEN", "")
        self._gitlab_project_id = gitlab_cfg.get("default_project_id", 1)
        self._gitlab_create_issues = gitlab_cfg.get("create_issues", True)
        self._gitlab_comment_mr = gitlab_cfg.get("comment_on_mr", True)

        # Async HTTP client
        self._http_client: httpx.AsyncClient | None = None

        # Pending alerts queue (for delayed/aggregated delivery)
        self._pending_alerts: dict[str, list[Alert]] = defaultdict(list)

        # Stats
        self._total_alerts_sent = 0
        self._total_deduplicated = 0

        logger.info(
            "Alert manager initialized",
            extra={
                "dedup_window": self._dedup_window,
                "max_per_minute": self._max_per_minute,
                "grafana_configured": bool(self._grafana_url),
                "gitlab_configured": bool(self._gitlab_url and self._gitlab_token),
            },
        )

    async def _get_http_client(self) -> httpx.AsyncClient:
        """Get or create async HTTP client."""
        if self._http_client is None or self._http_client.is_closed:
            self._http_client = httpx.AsyncClient(timeout=100.0)
        return self._http_client

    # -------------------------------------------------------------------------
    # Main Alert Pipeline
    # -------------------------------------------------------------------------
    async def process_analysis_result(self, result: AnalysisResult) -> Alert | None:
        """
        Create and route an alert from an analysis result.

        Pipeline:
        1. Build alert from analysis result
        2. Generate fingerprint for deduplication
        3. Check deduplication
        4. Check rate limits
        5. Route to appropriate channels based on severity
        6. Store in Elasticsearch

        Args:
            result: The analysis result to alert on

        Returns:
            Alert if sent, None if deduplicated or rate-limited
        """
        with ALERT_PROCESSING_DURATION.time():
            # Build alert
            alert = self._build_alert(result)

            # Check deduplication
            if self._is_duplicate(alert):
                ALERTS_DEDUPLICATED.inc()
                self._total_deduplicated += 1
                logger.debug(
                    "Alert deduplicated",
                    extra={
                        "fingerprint": alert.fingerprint,
                        "title": alert.title,
                    },
                )
                return None

            # Check rate limits
            if not self._check_rate_limit():
                ALERTS_RATE_LIMITED.inc()
                logger.warning(
                    "Alert rate-limited",
                    extra={"title": alert.title},
                )
                return None

            # Get routing channels for this severity
            channels = self._get_channels(alert.severity)

            # Deliver to each channel, tracking which channels actually have tasks
            delivery_tasks = []
            active_channels = []
            for channel in channels:
                if channel == AlertChannel.GRAFANA and self._grafana_url:
                    delivery_tasks.append(self._send_grafana(alert))
                    active_channels.append(channel)
                elif channel == AlertChannel.GITLAB and self._gitlab_url and self._gitlab_token:
                    delivery_tasks.append(self._send_gitlab(alert))
                    active_channels.append(channel)
                elif channel == AlertChannel.ELASTICSEARCH:
                    delivery_tasks.append(self._send_elasticsearch(alert))
                    active_channels.append(channel)

            # Execute all deliveries concurrently
            if delivery_tasks:
                results = await asyncio.gather(*delivery_tasks, return_exceptions=True)
                for i, res in enumerate(results):
                    if isinstance(res, Exception):
                        logger.error(
                            "Alert delivery failed",
                            extra={
                                "channel": active_channels[i].value,
                                "error": str(res),
                            },
                        )
                    else:
                        alert.channels_sent.append(active_channels[i])

            # Record the alert
            self._record_alert(alert)
            self._total_alerts_sent += 1

            logger.info(
                "Alert processed",
                extra={
                    "alert_id": alert.id,
                    "severity": alert.severity.value,
                    "channels": [c.value for c in alert.channels_sent],
                    "title": alert.title,
                },
            )

            return alert

    # -------------------------------------------------------------------------
    # Alert Construction
    # -------------------------------------------------------------------------
    def _build_alert(self, result: AnalysisResult) -> Alert:
        """Build an alert from an analysis result with enrichment."""
        # Generate a descriptive title
        category = result.category or "General"
        stage = result.log_entry.stage or "unknown"
        title = f"[{result.severity.value.upper()}] {category} failure in {stage}"

        if result.pattern_name:
            title = f"[{result.severity.value.upper()}] {result.pattern_name}"

        # Build description
        description = (
            f"**Root Cause:** {result.root_cause}\n\n"
            f"**Solution:** {result.solution}\n\n"
        )
        if result.prevention:
            description += f"**Prevention:** {result.prevention}\n\n"
        if result.estimated_fix_time:
            description += f"**Estimated Fix Time:** {result.estimated_fix_time}\n\n"

        description += (
            f"---\n"
            f"*Analysis: {result.tier.value} | "
            f"Confidence: {result.confidence:.0%} | "
            f"Processing: {result.processing_time_ms:.0f}ms*"
        )

        # Generate fingerprint for deduplication
        fingerprint = self._generate_fingerprint(result)

        return Alert(
            id=f"alert-{result.id}",
            timestamp=datetime.now(timezone.utc),
            severity=result.severity,
            title=title,
            description=description,
            root_cause=result.root_cause,
            solution=result.solution,
            prevention=result.prevention,
            source="ai-analyzer",
            analysis_id=result.id,
            pipeline_id=result.log_entry.pipeline_id,
            project=result.log_entry.project,
            job_name=result.log_entry.job_name,
            tags=result.tags,
            fingerprint=fingerprint,
        )

    @staticmethod
    def _generate_fingerprint(result: AnalysisResult) -> str:
        """
        Generate a deduplication fingerprint from the analysis result.

        Uses a combination of: pattern name, category, severity, and
        a hash of the root cause to identify 'same' alerts.
        """
        components = [
            result.pattern_name or "",
            result.category or "",
            result.severity.value,
            result.log_entry.stage or "",
            # Hash just key parts of root cause for fuzzy dedup
            result.root_cause[:100] if result.root_cause else "",
        ]
        raw = "|".join(components)
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    # -------------------------------------------------------------------------
    # Deduplication
    # -------------------------------------------------------------------------
    def _is_duplicate(self, alert: Alert) -> bool:
        """Check if an alert with this fingerprint was recently sent."""
        now = time.time()

        # Clean expired fingerprints
        expired = [
            fp
            for fp, ts in self._recent_fingerprints.items()
            if now - ts > self._dedup_window
        ]
        for fp in expired:
            del self._recent_fingerprints[fp]

        # Check for duplicate
        if alert.fingerprint in self._recent_fingerprints:
            return True

        # Record this fingerprint
        self._recent_fingerprints[alert.fingerprint] = now
        return False

    # -------------------------------------------------------------------------
    # Rate Limiting
    # -------------------------------------------------------------------------
    def _check_rate_limit(self) -> bool:
        """Check if we're within rate limits."""
        now = time.time()

        # Clean old entries
        self._alerts_this_minute = [
            t for t in self._alerts_this_minute if now - t < 60
        ]
        self._alerts_this_hour = [
            t for t in self._alerts_this_hour if now - t < 3600
        ]

        # Check limits
        if len(self._alerts_this_minute) >= self._max_per_minute:
            return False
        if len(self._alerts_this_hour) >= self._max_per_hour:
            return False

        return True

    def _record_alert(self, alert: Alert) -> None:
        """Record an alert for rate limiting tracking."""
        now = time.time()
        self._alerts_this_minute.append(now)
        self._alerts_this_hour.append(now)

    # -------------------------------------------------------------------------
    # Channel Routing
    # -------------------------------------------------------------------------
    def _get_channels(self, severity: Severity) -> list[AlertChannel]:
        """Get the delivery channels for a given severity level."""
        sev_config = self._severity_config.get(severity.value, {})
        channel_names = sev_config.get("channels", ["elasticsearch"])

        channels: list[AlertChannel] = []
        for name in channel_names:
            try:
                channels.append(AlertChannel(name))
            except ValueError:
                pass

        return channels or [AlertChannel.ELASTICSEARCH]

    # -------------------------------------------------------------------------
    # Delivery: Grafana
    # -------------------------------------------------------------------------
    async def _send_grafana(self, alert: Alert) -> None:
        """Send alert as a Grafana annotation via webhook."""
        try:
            client = await self._get_http_client()

            # Grafana annotation API
            payload = {
                "dashboardUID": self._grafana_dashboard_uid,
                "time": int(alert.timestamp.timestamp() * 1000),
                "tags": [
                    f"severity:{alert.severity.value}",
                    "ai-analyzer",
                    *alert.tags[:5],
                ],
                "text": (
                    f"<b>{alert.title}</b><br/>"
                    f"Root Cause: {alert.root_cause[:200]}<br/>"
                    f"Solution: {alert.solution[:200]}"
                ),
            }

            headers: dict[str, str] = {"Content-Type": "application/json"}
            if self._grafana_token:
                headers["Authorization"] = f"Bearer {self._grafana_token}"

            response = await client.post(
                self._grafana_url,
                json=payload,
                headers=headers,
            )
            response.raise_for_status()

            ALERTS_SENT.labels(
                severity=alert.severity.value, channel="grafana"
            ).inc()

            logger.debug(
                "Alert sent to Grafana",
                extra={"alert_id": alert.id},
            )

        except Exception as exc:
            ALERT_FAILURES.labels(channel="grafana").inc()
            logger.error(
                "Failed to send Grafana alert",
                extra={"error": str(exc), "alert_id": alert.id},
            )
            raise

    # -------------------------------------------------------------------------
    # Delivery: GitLab
    # -------------------------------------------------------------------------
    async def _send_gitlab(self, alert: Alert) -> None:
        """Send alert as a GitLab issue or MR comment."""
        try:
            client = await self._get_http_client()
            headers = {
                "Content-Type": "application/json",
                "PRIVATE-TOKEN": self._gitlab_token,
            }

            project_id = self._gitlab_project_id

            if self._gitlab_create_issues:
                # Create a GitLab issue
                issue_body = (
                    f"## AI Analysis Alert\n\n"
                    f"**Severity:** {alert.severity.value.upper()}\n\n"
                    f"**Pipeline:** {alert.pipeline_id or 'N/A'}\n"
                    f"**Job:** {alert.job_name or 'N/A'}\n\n"
                    f"---\n\n"
                    f"{alert.description}"
                )

                # Map severity to labels
                labels = [
                    f"severity::{alert.severity.value}",
                    "ai-analysis",
                    "auto-generated",
                ]

                payload = {
                    "title": alert.title,
                    "description": issue_body,
                    "labels": ",".join(labels),
                    "confidential": alert.severity == Severity.CRITICAL,
                }

                response = await client.post(
                    f"{self._gitlab_url}/api/v4/projects/{project_id}/issues",
                    json=payload,
                    headers=headers,
                )
                response.raise_for_status()

                issue_iid = response.json().get("iid", "?")
                logger.debug(
                    "GitLab issue created",
                    extra={"issue_iid": issue_iid, "alert_id": alert.id},
                )

            ALERTS_SENT.labels(
                severity=alert.severity.value, channel="gitlab"
            ).inc()

        except Exception as exc:
            ALERT_FAILURES.labels(channel="gitlab").inc()
            logger.error(
                "Failed to send GitLab alert",
                extra={"error": str(exc), "alert_id": alert.id},
            )
            raise

    # -------------------------------------------------------------------------
    # Delivery: Elasticsearch
    # -------------------------------------------------------------------------
    async def _send_elasticsearch(self, alert: Alert) -> None:
        """Store alert in Elasticsearch for history and dashboards."""
        try:
            await self._es_client.store_alert(alert)

            ALERTS_SENT.labels(
                severity=alert.severity.value, channel="elasticsearch"
            ).inc()

            logger.debug(
                "Alert stored in Elasticsearch",
                extra={"alert_id": alert.id},
            )

        except Exception as exc:
            ALERT_FAILURES.labels(channel="elasticsearch").inc()
            logger.error(
                "Failed to store alert in ES",
                extra={"error": str(exc), "alert_id": alert.id},
            )
            raise

    # -------------------------------------------------------------------------
    # Lifecycle & Stats
    # -------------------------------------------------------------------------
    async def close(self) -> None:
        """Close the HTTP client."""
        if self._http_client and not self._http_client.is_closed:
            await self._http_client.aclose()
        logger.info("Alert manager closed")

    def get_stats(self) -> dict[str, Any]:
        """Return alert manager statistics."""
        return {
            "total_alerts_sent": self._total_alerts_sent,
            "total_deduplicated": self._total_deduplicated,
            "active_fingerprints": len(self._recent_fingerprints),
            "alerts_last_minute": len(self._alerts_this_minute),
            "alerts_last_hour": len(self._alerts_this_hour),
        }
