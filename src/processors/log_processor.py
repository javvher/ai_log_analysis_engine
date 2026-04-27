"""
Log processor — orchestrates the two-tier analysis pipeline.

Streams logs from Elasticsearch, classifies them, runs through
Tier 1 (pattern matching) and Tier 2 (RAG + LLM) analysis,
and triggers alerts for significant findings.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any

from src.analyzers.pattern_matcher import PatternMatcher
from src.analyzers.rag_engine import RAGEngine
from src.models.embeddings import EmbeddingGenerator
from src.schemas.models import (
    AnalysisResult,
    AnalysisStatus,
    AnalysisTier,
    LogEntry,
    Severity,
    VectorEntry,
)
from src.storage.elasticsearch_client import ElasticsearchClient
from src.storage.vector_db import VectorDBClient
from src.utils.logger import get_logger, new_correlation_id
from src.utils.metrics import (
    ACTIVE_STREAMS,
    ANALYSIS_DURATION,
    LOG_BATCH_SIZE,
    LOG_STREAM_LAG,
)

logger = get_logger("log_processor")


class LogProcessor:
    """
    Orchestrates the two-tier log analysis pipeline:
    1. Stream/receive logs from Elasticsearch
    2. Classify and filter logs by severity
    3. Run Tier 1 (pattern matching) for fast resolution
    4. Escalate unmatched logs to Tier 2 (RAG + LLM)
    5. Trigger self-learning and alerting

    Handles batch processing, anomaly detection via statistical methods,
    and graceful error recovery.
    """

    def __init__(
        self,
        config: dict[str, Any],
        es_client: ElasticsearchClient,
        vector_db: VectorDBClient,
        embeddings: EmbeddingGenerator,
        pattern_matcher: PatternMatcher,
        rag_engine: RAGEngine,
    ) -> None:
        """
        Initialize the log processor with all dependencies.

        Args:
            config: Full service configuration
            es_client: Elasticsearch client for log streaming
            vector_db: Qdrant client for vector storage
            embeddings: Embedding generator
            pattern_matcher: Tier 1 pattern matcher
            rag_engine: Tier 2 RAG engine
        """
        self._config = config
        self._es_client = es_client
        self._vector_db = vector_db
        self._embeddings = embeddings
        self._pattern_matcher = pattern_matcher
        self._rag_engine = rag_engine

        # Streaming configuration
        es_streaming = config.get("elasticsearch", {}).get("streaming", {})
        self._poll_interval = es_streaming.get("poll_interval_seconds", 10)
        self._batch_size = es_streaming.get("batch_size", 50)
        self._lookback_minutes = es_streaming.get("lookback_minutes", 5)

        # Analysis config
        self._tier1_enabled = config.get("analysis", {}).get("tier1", {}).get("enabled", True)
        self._tier2_enabled = config.get("analysis", {}).get("tier2", {}).get("enabled", True)
        self._self_learning = config.get("analysis", {}).get("self_learning", {})

        # Secret sanitization patterns (compiled for performance)
        secret_patterns = config.get("security", {}).get("secret_patterns", [])
        self._secret_regexes: list[re.Pattern[str]] = []
        for pattern in secret_patterns:
            try:
                self._secret_regexes.append(re.compile(pattern, re.IGNORECASE))
            except re.error as exc:
                logger.warning(
                    "Invalid secret-sanitization regex; skipping",
                    extra={"pattern": pattern, "error": str(exc)},
                )

        # Processing state
        self._running = False
        # FIFO-bounded dedup cache (OrderedDict acts as an ordered set here).
        self._processed_ids: OrderedDict[str, None] = OrderedDict()
        self._max_dedup_cache = 50000

        # Anomaly detection: track error rates for statistical analysis
        self._error_counts: dict[str, int] = {}
        self._error_rate_window: list[tuple[float, int]] = []

        # Alert callback (set by main app)
        self._alert_callback: Any = None

        logger.info(
            "Log processor initialized",
            extra={
                "tier1_enabled": self._tier1_enabled,
                "tier2_enabled": self._tier2_enabled,
                "poll_interval": self._poll_interval,
            },
        )

    def set_alert_callback(self, callback: Any) -> None:
        """Set the callback function for triggering alerts."""
        self._alert_callback = callback

    # -------------------------------------------------------------------------
    # Main Processing Loop
    # -------------------------------------------------------------------------
    async def start_streaming(self) -> None:
        """
        Start the continuous log streaming and processing loop.

        This is the main background task that runs continuously,
        pulling new logs from Elasticsearch and processing them.
        """
        self._running = True
        ACTIVE_STREAMS.inc()

        logger.info("Starting log stream processing")

        try:
            async for batch in self._es_client.stream_logs(
                lookback_minutes=self._lookback_minutes,
                batch_size=self._batch_size,
                poll_interval=self._poll_interval,
            ):
                if not self._running:
                    break

                await self._process_batch(batch)

        except asyncio.CancelledError:
            logger.info("Log stream processing cancelled")
        except Exception as exc:
            logger.error("Log stream processing error", extra={"error": str(exc)})
        finally:
            self._running = False
            ACTIVE_STREAMS.dec()
            logger.info("Log stream processing stopped")

    async def stop(self) -> None:
        """Signal the processing loop to stop gracefully."""
        self._running = False
        self._es_client.stop_streaming()
        logger.info("Log processor stop requested")

    # -------------------------------------------------------------------------
    # Batch Processing
    # -------------------------------------------------------------------------
    async def _process_batch(self, entries: list[LogEntry]) -> None:
        """
        Process a batch of log entries through the analysis pipeline.

        Steps:
        1. Deduplicate entries within session
        2. Sanitize sensitive data
        3. Classify by severity
        4. Run analysis (Tier 1 → Tier 2 if needed)
        5. Trigger alerts for significant findings

        Args:
            entries: Batch of log entries from ES
        """
        if not entries:
            return

        LOG_BATCH_SIZE.observe(len(entries))

        # Calculate stream lag
        now = datetime.now(timezone.utc)
        for entry in entries:
            if entry.timestamp:
                lag = (now - entry.timestamp).total_seconds()
                LOG_STREAM_LAG.set(max(0, lag))
                break

        # Filter and deduplicate
        unique_entries = self._deduplicate(entries)
        if not unique_entries:
            return

        logger.info(
            "Processing log batch",
            extra={
                "total": len(entries),
                "unique": len(unique_entries),
                "deduplicated": len(entries) - len(unique_entries),
            },
        )

        # Process each entry
        for entry in unique_entries:
            try:
                cid = new_correlation_id()
                sanitized = self._sanitize_log(entry)
                result = await self.analyze_single(sanitized)

                if result and result.status != AnalysisStatus.FAILED:
                    # Trigger alert if configured
                    if self._alert_callback and result.confidence > 0.5:
                        try:
                            await self._alert_callback(result)
                        except Exception as exc:
                            logger.error(
                                "Alert callback failed",
                                extra={"error": str(exc), "analysis_id": result.id},
                            )

            except Exception as exc:
                logger.error(
                    "Failed to process log entry",
                    extra={"error": str(exc), "entry_id": entry.id},
                )

    # -------------------------------------------------------------------------
    # Single Entry Analysis
    # -------------------------------------------------------------------------
    async def analyze_single(
        self,
        log_entry: LogEntry,
        force_tier2: bool = False,
    ) -> AnalysisResult | None:
        """
        Analyze a single log entry through the two-tier pipeline.

        Args:
            log_entry: Log entry to analyze
            force_tier2: Force Tier 2 analysis even if Tier 1 matches

        Returns:
            AnalysisResult or None if entry is not worth analyzing
        """
        start_time = time.perf_counter()

        # Skip entries that are unlikely to be actionable
        if not self._is_actionable(log_entry):
            return None

        result: AnalysisResult | None = None

        # ---- Tier 1: Pattern Matching (fast path) ----
        if self._tier1_enabled and not force_tier2:
            pattern_match = self._pattern_matcher.match(log_entry.message)

            if pattern_match:
                elapsed_ms = (time.perf_counter() - start_time) * 1000
                ANALYSIS_DURATION.labels(tier="tier1_pattern").observe(elapsed_ms / 1000)

                result = AnalysisResult(
                    id=str(uuid.uuid4()),
                    timestamp=datetime.now(timezone.utc),
                    tier=AnalysisTier.TIER1_PATTERN,
                    status=AnalysisStatus.SUCCESS,
                    log_entry=log_entry,
                    root_cause=pattern_match.root_cause,
                    solution=pattern_match.solution,
                    prevention=pattern_match.prevention,
                    confidence=pattern_match.confidence,
                    severity=pattern_match.severity,
                    category=pattern_match.category,
                    estimated_fix_time=pattern_match.estimated_fix_time,
                    tags=pattern_match.tags,
                    pattern_name=pattern_match.pattern_name,
                    processing_time_ms=round(elapsed_ms, 2),
                )

                logger.info(
                    "Tier 1 match found",
                    extra={
                        "pattern": pattern_match.pattern_name,
                        "confidence": pattern_match.confidence,
                        "elapsed_ms": round(elapsed_ms, 2),
                    },
                )

                # Still store for future vector search
                await self._store_for_search(result)
                return result

        # ---- Tier 2: RAG + LLM (complex/novel errors) ----
        if self._tier2_enabled:
            logger.info("Escalating to Tier 2 (RAG + LLM)")
            result = await self._rag_engine.analyze(log_entry)

            # Self-learning: extract patterns from high-confidence LLM results
            if (
                result
                and result.status == AnalysisStatus.SUCCESS
                and result.confidence >= self._self_learning.get("min_confidence_to_learn", 0.85)
                and self._self_learning.get("enabled", True)
            ):
                await self._try_learn_pattern(result)

            return result

        return None

    # -------------------------------------------------------------------------
    # Historical Indexing
    # -------------------------------------------------------------------------
    async def index_historical_logs(self) -> int:
        """
        Index historical logs from ES into the vector database.

        Called on startup to backfill the vector DB with historical data
        for effective similarity search.

        Returns:
            Number of entries indexed
        """
        indexing_config = self._config.get("indexing", {}).get("startup", {})
        if not indexing_config.get("enabled", True):
            logger.info("Historical indexing is disabled")
            return 0

        lookback_days = indexing_config.get("lookback_days", 30)
        batch_size = indexing_config.get("batch_size", 500)

        logger.info(
            "Starting historical log indexing",
            extra={"lookback_days": lookback_days},
        )

        total_indexed = 0
        vector_entries: list[VectorEntry] = []

        try:
            async for batch in self._es_client.fetch_logs_batch(
                lookback_days=lookback_days,
                batch_size=batch_size,
                max_docs=10000,
            ):
                for entry in batch:
                    sanitized = self._sanitize_log(entry)
                    try:
                        embedding = self._embeddings.generate(sanitized.message)
                        payload = {
                            "message_preview": sanitized.message[:500],
                            "level": sanitized.level,
                            "source": sanitized.source,
                            "stage": sanitized.stage or "",
                            "pipeline_id": sanitized.pipeline_id or "",
                            "timestamp": sanitized.timestamp.isoformat(),
                            "root_cause": "",
                            "solution": "",
                            "severity": self._classify_severity(sanitized).value,
                        }
                        vector_entries.append(
                            VectorEntry(
                                id=sanitized.id or str(uuid.uuid4()),
                                vector=embedding,
                                payload=payload,
                            )
                        )
                    except Exception as exc:
                        logger.debug(
                            "Failed to embed historical log",
                            extra={"error": str(exc)},
                        )

                # Batch upsert when we have enough
                if len(vector_entries) >= 100:
                    count = await self._vector_db.batch_upsert(vector_entries)
                    total_indexed += count
                    vector_entries.clear()

            # Final batch
            if vector_entries:
                count = await self._vector_db.batch_upsert(vector_entries)
                total_indexed += count

        except Exception as exc:
            logger.error(
                "Historical indexing failed",
                extra={"error": str(exc), "indexed_so_far": total_indexed},
            )

        logger.info(
            "Historical log indexing complete",
            extra={"total_indexed": total_indexed},
        )
        return total_indexed

    # -------------------------------------------------------------------------
    # Internal Helpers
    # -------------------------------------------------------------------------
    def _deduplicate(self, entries: list[LogEntry]) -> list[LogEntry]:
        """Remove duplicate log entries within the current session."""
        unique: list[LogEntry] = []
        for entry in entries:
            entry_key = entry.id or hashlib.md5(
                entry.message[:200].encode()
            ).hexdigest()

            if entry_key not in self._processed_ids:
                self._processed_ids[entry_key] = None
                unique.append(entry)

        # Prevent unbounded memory growth (FIFO eviction of oldest keys).
        overflow = len(self._processed_ids) - self._max_dedup_cache
        if overflow > 0:
            for _ in range(overflow):
                self._processed_ids.popitem(last=False)

        return unique

    def _sanitize_log(self, entry: LogEntry) -> LogEntry:
        """Remove sensitive information from log messages before analysis."""
        if not self._secret_regexes:
            return entry

        sanitized_message = entry.message
        for regex in self._secret_regexes:
            sanitized_message = regex.sub("[REDACTED]", sanitized_message)

        return entry.model_copy(update={"message": sanitized_message})

    @staticmethod
    def _is_actionable(entry: LogEntry) -> bool:
        """
        Determine if a log entry is worth analyzing.

        Filters out noisy/routine logs that don't indicate real issues.
        """
        if not entry.message or len(entry.message.strip()) < 10:
            return False

        # Skip common non-actionable patterns
        skip_patterns = [
            r"^\s*$",
            r"^(Running|Preparing|Downloading|Uploading|Executing)\s",
            r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+/",
            r"^\d+\.\d+\.\d+\.\d+\s+-\s+-\s+\[",  # Access logs
            r"^(INFO|DEBUG):\s+(Waiting|Checking|Starting)\s",
        ]

        for pattern in skip_patterns:
            if re.match(pattern, entry.message, re.IGNORECASE):
                return False

        # Only analyze ERROR, FATAL, WARN levels
        if entry.level.upper() in ("DEBUG", "TRACE"):
            return False

        return True

    @staticmethod
    def _classify_severity(entry: LogEntry) -> Severity:
        """Classify log severity based on level and content."""
        level = entry.level.upper()

        if level in ("FATAL", "CRITICAL", "EMERGENCY"):
            return Severity.CRITICAL
        if level == "ERROR":
            # Check for critical keywords
            critical_keywords = [
                "out of memory", "oom", "segfault", "core dump",
                "data loss", "corruption", "security breach",
            ]
            for kw in critical_keywords:
                if kw in entry.message.lower():
                    return Severity.CRITICAL
            return Severity.HIGH
        if level in ("WARN", "WARNING"):
            return Severity.MEDIUM

        return Severity.LOW

    async def _store_for_search(self, result: AnalysisResult) -> None:
        """Store a Tier 1 result in the vector DB for similarity search.

        Uses a deterministic UUID derived from the log message so repeated
        occurrences of the same error overwrite (deduplicate) the existing
        point instead of inserting near-identical duplicates.
        """
        try:
            embedding = self._embeddings.generate(result.log_entry.message)
            payload = {
                "root_cause": result.root_cause,
                "solution": result.solution,
                "prevention": result.prevention,
                "severity": result.severity.value,
                "confidence": result.confidence,
                "category": result.category,
                "stage": result.log_entry.stage or "",
                "pipeline_id": result.log_entry.pipeline_id or "",
                "timestamp": result.timestamp.isoformat(),
                "pattern_name": result.pattern_name or "",
                "tier": result.tier.value,
            }
            # Content-addressed point ID: same message -> same UUID -> dedup on upsert.
            point_id = str(uuid.uuid5(uuid.NAMESPACE_OID, result.log_entry.message))
            await self._vector_db.upsert(
                vector=embedding,
                payload=payload,
                point_id=point_id,
            )
        except Exception as exc:
            logger.debug(
                "Failed to store Tier 1 result for search",
                extra={"error": str(exc)},
            )

    async def _try_learn_pattern(self, result: AnalysisResult) -> None:
        """
        Attempt to extract a reusable pattern from a high-confidence LLM result.

        This is the self-improvement mechanism: Tier 2 discoveries become Tier 1 patterns.
        """
        try:
            # Generate a simple pattern from the log message
            # Extract key error phrases that could serve as regex patterns
            message = result.log_entry.message
            # Use the first significant error line
            error_lines = [
                line.strip()
                for line in message.split("\n")
                if any(
                    kw in line.lower()
                    for kw in ("error", "fail", "exception", "fatal", "denied")
                )
            ]

            if not error_lines:
                return

            # Take the most distinctive error line
            key_line = error_lines[0]
            # Escape special regex chars and create a flexible pattern
            escaped = re.escape(key_line[:100])
            # Relax the pattern slightly by allowing variable whitespace
            pattern = escaped.replace(r"\ ", r"\s+")

            # Generate a name
            pattern_name = f"auto_{result.category or 'general'}_{uuid.uuid4().hex[:8]}"

            success = self._pattern_matcher.learn_pattern(
                name=pattern_name,
                regex_pattern=pattern,
                category=result.category or "auto_learned",
                root_cause=result.root_cause,
                solution=result.solution,
                prevention=result.prevention,
                confidence=min(result.confidence, 0.85),
                severity=result.severity.value,
                estimated_fix_time=result.estimated_fix_time,
                tags=result.tags + ["auto_learned", "from_llm"],
                persist=True,
            )

            if success:
                logger.info(
                    "Self-learning: new pattern extracted from LLM analysis",
                    extra={
                        "pattern_name": pattern_name,
                        "category": result.category,
                        "confidence": result.confidence,
                    },
                )

        except Exception as exc:
            logger.debug(
                "Self-learning pattern extraction failed",
                extra={"error": str(exc)},
            )

    # -------------------------------------------------------------------------
    # Statistics
    # -------------------------------------------------------------------------
    def get_stats(self) -> dict[str, Any]:
        """Return processing statistics."""
        return {
            "running": self._running,
            "processed_ids_cached": len(self._processed_ids),
            "pattern_matcher_stats": self._pattern_matcher.get_stats(),
        }
