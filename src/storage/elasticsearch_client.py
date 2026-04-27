"""
Elasticsearch client for the AI Log Analyzer.

Handles:
- Connection to existing ES cluster with retry logic
- Real-time log streaming using search_after for efficiency
- Query DSL for filtering by index patterns
- Writing analysis results and alerts back to ES
- Connection pooling and health checks
"""

from __future__ import annotations

import asyncio
import os
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator

from elasticsearch import AsyncElasticsearch, NotFoundError
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from src.schemas.models import Alert, AnalysisResult, LogEntry
from src.utils.logger import get_logger
from src.utils.metrics import COMPONENT_HEALTH, LOGS_PROCESSED

logger = get_logger("elasticsearch_client")


class ElasticsearchClient:
    """
    Async Elasticsearch client with connection pooling, retry logic,
    and real-time log streaming capabilities.
    """

    def __init__(self, config: dict[str, Any]) -> None:
        """
        Initialize the ES client from service configuration.

        Args:
            config: Elasticsearch section of config.yaml
        """
        self._config = config
        hosts = os.environ.get("ES_HOSTS", ",".join(config.get("hosts", ["http://elasticsearch:9200"])))
        host_list = [h.strip() for h in hosts.split(",")]

        # Require ES_PASSWORD to be explicitly set. Fail fast rather than
        # silently falling back to a well-known default credential.
        es_username = os.environ.get("ES_USERNAME", "elastic")
        es_password = os.environ.get("ES_PASSWORD")
        if not es_password:
            # Allow only for explicit, non-production local development.
            if os.environ.get("ES_ALLOW_INSECURE_DEFAULT") == "1":
                logger.warning(
                    "ES_PASSWORD not set; using insecure default 'changeme' "
                    "because ES_ALLOW_INSECURE_DEFAULT=1. DO NOT use in production."
                )
                es_password = "changeme"
            else:
                raise RuntimeError(
                    "ES_PASSWORD environment variable is required. "
                    "Set ES_ALLOW_INSECURE_DEFAULT=1 to bypass for local development only."
                )

        self._client = AsyncElasticsearch(
            hosts=host_list,
            basic_auth=(es_username, es_password),
            request_timeout=config.get("timeout", 30),
            max_retries=config.get("max_retries", 3),
            retry_on_timeout=config.get("retry_on_timeout", True),
            sniff_on_start=False,
            sniff_on_connection_fail=False,
        )
        self._index_patterns: list[str] = config.get("index_patterns", [])
        self._alert_index: str = config.get("alert_index", "alerts-ai-analyzer")
        self._scroll_size: int = config.get("scroll_size", 100)
        # Track last processed timestamp per index for incremental streaming
        self._last_timestamps: dict[str, str] = {}
        self._running = False
        logger.info(
            "Elasticsearch client initialized",
            extra={"hosts": host_list, "index_patterns": self._index_patterns},
        )

    async def health_check(self) -> bool:
        """Check Elasticsearch cluster health."""
        try:
            info = await self._client.cluster.health()
            status = info.get("status", "red")
            healthy = status in ("green", "yellow")
            COMPONENT_HEALTH.labels(component="elasticsearch").set(1 if healthy else 0)
            if not healthy:
                logger.warning("Elasticsearch cluster unhealthy", extra={"status": status})
            return healthy
        except Exception as exc:
            logger.error("Elasticsearch health check failed", extra={"error": str(exc)})
            COMPONENT_HEALTH.labels(component="elasticsearch").set(0)
            return False

    async def close(self) -> None:
        """Close the ES client and release connections."""
        self._running = False
        await self._client.close()
        logger.info("Elasticsearch client closed")

    # -------------------------------------------------------------------------
    # Log Streaming
    # -------------------------------------------------------------------------
    async def stream_logs(
        self,
        index_patterns: list[str] | None = None,
        lookback_minutes: int = 5,
        batch_size: int = 50,
        poll_interval: int = 10,
    ) -> AsyncIterator[list[LogEntry]]:
        """
        Continuously stream new logs from Elasticsearch using search_after.

        Uses search_after pagination instead of scroll API for real-time
        streaming, as scroll is designed for batch exports rather than
        continuous queries.

        Args:
            index_patterns: ES index patterns to query (defaults to config)
            lookback_minutes: How far back to look on first query
            batch_size: Maximum logs per batch
            poll_interval: Seconds between polls

        Yields:
            Batches of LogEntry objects
        """
        patterns = index_patterns or self._index_patterns
        if not patterns:
            logger.warning("No index patterns configured for streaming")
            return

        index_str = ",".join(patterns)
        self._running = True

        # Initialize last timestamp to lookback period
        start_time = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)
        search_after: list[Any] | None = None

        logger.info(
            "Starting log stream",
            extra={
                "indices": index_str,
                "lookback_minutes": lookback_minutes,
                "batch_size": batch_size,
            },
        )

        while self._running:
            try:
                query_body: dict[str, Any] = {
                    "query": {
                        "bool": {
                            "must": [
                                {
                                    "range": {
                                        "@timestamp": {
                                            "gte": start_time.isoformat(),
                                            "format": "strict_date_optional_time",
                                        }
                                    }
                                }
                            ],
                            "should": [
                                {"match": {"level": "ERROR"}},
                                {"match": {"level": "FATAL"}},
                                {"match": {"level": "WARN"}},
                                {"exists": {"field": "error"}},
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                    "sort": [
                        {"@timestamp": {"order": "asc"}},
                        {"_id": {"order": "asc"}},
                    ],
                    "size": batch_size,
                }

                if search_after:
                    query_body["search_after"] = search_after

                response = await self._client.search(
                    index=index_str,
                    body=query_body,
                    ignore_unavailable=True,
                )

                hits = response.get("hits", {}).get("hits", [])

                if hits:
                    entries = []
                    for hit in hits:
                        entry = self._parse_log_entry(hit)
                        if entry:
                            entries.append(entry)
                            LOGS_PROCESSED.labels(
                                index_pattern=hit.get("_index", "unknown"),
                                severity=entry.level,
                            ).inc()

                    # Update search_after cursor from the last hit
                    search_after = hits[-1].get("sort")
                    # Update start_time for next iteration fallback
                    if entries:
                        start_time = entries[-1].timestamp

                    if entries:
                        yield entries
                else:
                    # No new logs — wait before polling again
                    await asyncio.sleep(poll_interval)

            except Exception as exc:
                logger.error(
                    "Error streaming logs from Elasticsearch",
                    extra={"error": str(exc), "indices": index_str},
                )
                await asyncio.sleep(poll_interval * 2)

    async def fetch_logs_batch(
        self,
        index_patterns: list[str] | None = None,
        lookback_days: int = 30,
        batch_size: int = 500,
        max_docs: int = 10000,
    ) -> AsyncIterator[list[LogEntry]]:
        """
        Fetch historical logs in batches for initial indexing.

        Uses scroll API for efficient bulk retrieval of historical data.

        Args:
            index_patterns: ES index patterns to query
            lookback_days: How far back to fetch
            batch_size: Documents per scroll page
            max_docs: Maximum total documents to fetch

        Yields:
            Batches of LogEntry objects
        """
        patterns = index_patterns or self._index_patterns
        index_str = ",".join(patterns)
        start_time = datetime.now(timezone.utc) - timedelta(days=lookback_days)
        total_fetched = 0

        logger.info(
            "Starting historical log fetch",
            extra={
                "indices": index_str,
                "lookback_days": lookback_days,
                "max_docs": max_docs,
            },
        )

        query_body: dict[str, Any] = {
            "query": {
                "bool": {
                    "must": [
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": start_time.isoformat(),
                                    "format": "strict_date_optional_time",
                                }
                            }
                        }
                    ],
                    "should": [
                        {"match": {"level": "ERROR"}},
                        {"match": {"level": "FATAL"}},
                        {"exists": {"field": "error"}},
                    ],
                    "minimum_should_match": 1,
                }
            },
            "sort": [{"@timestamp": {"order": "asc"}}],
            "size": batch_size,
        }

        try:
            response = await self._client.search(
                index=index_str,
                body=query_body,
                scroll="5m",
                ignore_unavailable=True,
            )
            scroll_id = response.get("_scroll_id")
            hits = response.get("hits", {}).get("hits", [])

            while hits and total_fetched < max_docs:
                entries = []
                for hit in hits:
                    entry = self._parse_log_entry(hit)
                    if entry:
                        entries.append(entry)
                        total_fetched += 1

                if entries:
                    yield entries

                if total_fetched >= max_docs:
                    break

                response = await self._client.scroll(scroll_id=scroll_id, scroll="5m")
                scroll_id = response.get("_scroll_id")
                hits = response.get("hits", {}).get("hits", [])

            # Clean up scroll context
            if scroll_id:
                await self._client.clear_scroll(scroll_id=scroll_id)

        except Exception as exc:
            logger.error(
                "Error fetching historical logs",
                extra={"error": str(exc), "indices": index_str},
            )

        logger.info(
            "Historical log fetch complete",
            extra={"total_fetched": total_fetched},
        )

    # -------------------------------------------------------------------------
    # Write Operations
    # -------------------------------------------------------------------------
    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        retry=retry_if_exception_type(Exception),
    )
    async def store_alert(self, alert: Alert) -> str | None:
        """
        Store an alert in the alerts index.

        Args:
            alert: Alert to store

        Returns:
            Document ID if stored successfully
        """
        try:
            doc = alert.model_dump(mode="json")
            response = await self._client.index(
                index=self._alert_index,
                document=doc,
                refresh="wait_for",
            )
            doc_id = response.get("_id", "")
            logger.debug("Alert stored in ES", extra={"doc_id": doc_id, "alert_id": alert.id})
            return doc_id
        except Exception as exc:
            logger.error("Failed to store alert in ES", extra={"error": str(exc)})
            raise

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        retry=retry_if_exception_type(Exception),
    )
    async def store_analysis_result(self, result: AnalysisResult) -> str | None:
        """
        Store an analysis result in ES for historical reference.

        Args:
            result: Analysis result to store

        Returns:
            Document ID if stored successfully
        """
        try:
            doc = result.model_dump(mode="json")
            response = await self._client.index(
                index="analysis-results",
                document=doc,
                refresh=False,
            )
            return response.get("_id", "")
        except Exception as exc:
            logger.error("Failed to store analysis result", extra={"error": str(exc)})
            raise

    async def get_recent_alerts(
        self,
        minutes: int = 30,
        severity: str | None = None,
        max_results: int = 100,
    ) -> list[dict[str, Any]]:
        """
        Retrieve recent alerts for deduplication checks.

        Args:
            minutes: Look back this many minutes
            severity: Filter by severity (optional)
            max_results: Maximum alerts to return
        """
        since = datetime.now(timezone.utc) - timedelta(minutes=minutes)

        query: dict[str, Any] = {
            "bool": {
                "must": [
                    {"range": {"timestamp": {"gte": since.isoformat()}}},
                ]
            }
        }
        if severity:
            query["bool"]["must"].append({"term": {"severity": severity}})

        try:
            response = await self._client.search(
                index=self._alert_index,
                query=query,
                size=max_results,
                sort=[{"timestamp": {"order": "desc"}}],
                ignore_unavailable=True,
            )
            return [hit["_source"] for hit in response.get("hits", {}).get("hits", [])]
        except NotFoundError:
            return []
        except Exception as exc:
            logger.error("Failed to fetch recent alerts", extra={"error": str(exc)})
            return []

    # -------------------------------------------------------------------------
    # Index Management
    # -------------------------------------------------------------------------
    async def ensure_alert_index(self) -> None:
        """Create the alert index with proper mappings if it doesn't exist."""
        try:
            exists = await self._client.indices.exists(index=self._alert_index)
            if not exists:
                await self._client.indices.create(
                    index=self._alert_index,
                    body={
                        "mappings": {
                            "properties": {
                                "timestamp": {"type": "date"},
                                "severity": {"type": "keyword"},
                                "title": {"type": "text"},
                                "description": {"type": "text"},
                                "root_cause": {"type": "text"},
                                "solution": {"type": "text"},
                                "source": {"type": "keyword"},
                                "analysis_id": {"type": "keyword"},
                                "pipeline_id": {"type": "keyword"},
                                "project": {"type": "keyword"},
                                "job_name": {"type": "keyword"},
                                "tags": {"type": "keyword"},
                                "fingerprint": {"type": "keyword"},
                                "deduplicated": {"type": "boolean"},
                            }
                        },
                        "settings": {
                            "number_of_shards": 1,
                            "number_of_replicas": 0,
                            "index.lifecycle.name": "alerts-policy",
                        },
                    },
                )
                logger.info("Created alert index", extra={"index": self._alert_index})
        except Exception as exc:
            logger.warning(
                "Failed to create alert index (may already exist)",
                extra={"error": str(exc)},
            )

    # -------------------------------------------------------------------------
    # Internal Helpers
    # -------------------------------------------------------------------------
    def _parse_log_entry(self, hit: dict[str, Any]) -> LogEntry | None:
        """
        Parse an Elasticsearch hit into a LogEntry model.

        Handles multiple common log field layouts (ECS, Filebeat, custom).
        """
        try:
            source = hit.get("_source", {})

            # Extract timestamp (try multiple field names)
            ts_str = source.get("@timestamp") or source.get("timestamp") or ""
            try:
                timestamp = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            except (ValueError, AttributeError):
                timestamp = datetime.now(timezone.utc)

            # Extract message (try multiple fields)
            message = (
                source.get("message")
                or source.get("log", {}).get("message", "")
                or source.get("msg", "")
                or ""
            )
            if not message:
                return None

            # Extract level
            level = (
                source.get("level")
                or source.get("log", {}).get("level", "")
                or source.get("severity", "")
                or "INFO"
            ).upper()

            return LogEntry(
                id=hit.get("_id", ""),
                timestamp=timestamp,
                message=message,
                level=level,
                source=hit.get("_index", "unknown"),
                pipeline_id=source.get("pipeline_id") or source.get("ci_pipeline_id"),
                job_name=source.get("job_name") or source.get("ci_job_name"),
                stage=source.get("stage") or source.get("ci_stage"),
                runner_id=source.get("runner_id") or source.get("ci_runner_id"),
                project=source.get("project") or source.get("ci_project_path"),
                container_id=source.get("container", {}).get("id")
                or source.get("container_id"),
                container_name=source.get("container", {}).get("name")
                or source.get("container_name"),
                metadata={
                    k: v
                    for k, v in source.items()
                    if k
                    not in (
                        "@timestamp",
                        "message",
                        "level",
                        "pipeline_id",
                        "job_name",
                        "stage",
                    )
                },
            )
        except Exception as exc:
            logger.debug("Failed to parse log entry", extra={"error": str(exc)})
            return None

    def stop_streaming(self) -> None:
        """Signal the stream loop to stop."""
        self._running = False
