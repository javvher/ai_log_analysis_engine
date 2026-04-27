"""
Tier 2 RAG Engine — Retrieval-Augmented Generation with Ollama LLM.

Handles complex/novel errors that Tier 1 pattern matching cannot resolve.
Uses vector similarity search in Qdrant to find similar historical cases,
builds context, and sends structured prompts to Ollama for analysis.

Includes circuit breaker for LLM resilience and self-learning integration.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import yaml

from src.models.embeddings import EmbeddingGenerator
from src.schemas.models import (
    AnalysisResult,
    AnalysisTier,
    AnalysisStatus,
    LLMResponse,
    LogEntry,
    Severity,
    SimilarCase,
)
from src.storage.vector_db import VectorDBClient
from src.utils.logger import get_logger
from src.utils.metrics import (
    ANALYSIS_CONFIDENCE,
    ANALYSIS_DURATION,
    ANALYSIS_REQUESTS,
    CIRCUIT_BREAKER_STATE,
    LLM_DURATION,
    LLM_REQUESTS,
    LLM_TOKENS,
    RAG_SIMILAR_CASES,
)

logger = get_logger("rag_engine")


class CircuitBreaker:
    """
    Circuit breaker to protect against cascading LLM failures.

    States:
    - CLOSED: Normal operation, requests pass through
    - OPEN: Requests fail fast, LLM is assumed unavailable
    - HALF_OPEN: Limited requests allowed to test recovery
    """

    def __init__(self, config: dict[str, Any]) -> None:
        self._failure_threshold = config.get("failure_threshold", 5)
        self._recovery_timeout = config.get("recovery_timeout_seconds", 60)
        self._half_open_max = config.get("half_open_max_calls", 2)

        self._failure_count = 0
        self._last_failure_time: float = 0
        self._state = "closed"
        self._half_open_calls = 0

        CIRCUIT_BREAKER_STATE.labels(service="ollama").set(0)

    @property
    def state(self) -> str:
        """Current circuit breaker state."""
        if self._state == "open":
            # Check if recovery timeout has elapsed
            if time.time() - self._last_failure_time > self._recovery_timeout:
                self._state = "half_open"
                self._half_open_calls = 0
                CIRCUIT_BREAKER_STATE.labels(service="ollama").set(2)
                logger.info("Circuit breaker transitioning to HALF_OPEN")
        return self._state

    def allow_request(self) -> bool:
        """Check if a request should be allowed through."""
        state = self.state
        if state == "closed":
            return True
        if state == "half_open":
            return self._half_open_calls < self._half_open_max
        return False  # open

    def record_success(self) -> None:
        """Record a successful request."""
        if self._state == "half_open":
            self._half_open_calls += 1
            if self._half_open_calls >= self._half_open_max:
                # Recovery confirmed
                self._state = "closed"
                self._failure_count = 0
                CIRCUIT_BREAKER_STATE.labels(service="ollama").set(0)
                logger.info("Circuit breaker CLOSED (recovered)")
        elif self._state == "closed":
            self._failure_count = 0

    def record_failure(self) -> None:
        """Record a failed request."""
        self._failure_count += 1
        self._last_failure_time = time.time()

        if self._state == "half_open":
            self._state = "open"
            CIRCUIT_BREAKER_STATE.labels(service="ollama").set(1)
            logger.warning("Circuit breaker OPEN (failed during half-open)")
        elif self._failure_count >= self._failure_threshold:
            self._state = "open"
            CIRCUIT_BREAKER_STATE.labels(service="ollama").set(1)
            logger.warning(
                "Circuit breaker OPEN",
                extra={"failures": self._failure_count},
            )


class RAGEngine:
    """
    Retrieval-Augmented Generation engine for complex log analysis.

    Pipeline:
    1. Generate embedding for the error log
    2. Search Qdrant for similar historical cases
    3. Build context from similar cases
    4. Send structured prompt to Ollama
    5. Parse and validate LLM response
    6. Store result for future similarity matching
    7. Optionally extract patterns for Tier 1 self-learning
    """

    def __init__(
        self,
        config: dict[str, Any],
        vector_db: VectorDBClient,
        embeddings: EmbeddingGenerator,
        prompts_path: str | None = None,
    ) -> None:
        """
        Initialize the RAG engine.

        Args:
            config: Full service configuration dict
            vector_db: Qdrant vector database client
            embeddings: Embedding generator instance
            prompts_path: Path to prompts.yaml
        """
        self._config = config
        self._vector_db = vector_db
        self._embeddings = embeddings

        # Ollama configuration
        ollama_config = config.get("ollama", {})
        self._ollama_url = os.environ.get(
            "OLLAMA_BASE_URL", ollama_config.get("base_url", "http://ollama:11434")
        )
        self._model = ollama_config.get("model", "llama3.1:8b")
        self._timeout = ollama_config.get("timeout", 60)
        self._max_retries = ollama_config.get("max_retries", 2)
        self._options = ollama_config.get("options", {})
        self._keep_alive = ollama_config.get("keep_alive", "10m")

        # Analysis config
        analysis_config = config.get("analysis", {}).get("tier2", {})
        self._confidence_threshold = analysis_config.get("confidence_threshold", 0.5)
        self._min_similar = analysis_config.get("min_similar_cases", 1)
        self._max_similar = analysis_config.get("max_similar_cases", 5)

        # Self-learning config
        self._self_learning_enabled = (
            config.get("analysis", {}).get("self_learning", {}).get("enabled", True)
        )
        self._learn_confidence_threshold = (
            config.get("analysis", {})
            .get("self_learning", {})
            .get("min_confidence_to_learn", 0.85)
        )

        # Load prompts
        self._prompts = self._load_prompts(prompts_path)

        # Circuit breaker for Ollama resilience
        cb_config = ollama_config.get("circuit_breaker", {})
        self._circuit_breaker = CircuitBreaker(cb_config)

        # Async HTTP client for Ollama
        self._http_client: httpx.AsyncClient | None = None

        logger.info(
            "RAG engine initialized",
            extra={
                "ollama_url": self._ollama_url,
                "model": self._model,
                "temperature": self._options.get("temperature"),
            },
        )

    async def _get_http_client(self) -> httpx.AsyncClient:
        """Get or create the async HTTP client."""
        if self._http_client is None or self._http_client.is_closed:
            self._http_client = httpx.AsyncClient(
                base_url=self._ollama_url,
                timeout=httpx.Timeout(self._timeout, connect=10.0),
            )
        return self._http_client

    def _load_prompts(self, prompts_path: str | None = None) -> dict[str, Any]:
        """Load prompt templates from YAML."""
        path = prompts_path or str(
            Path(__file__).parent.parent.parent / "config" / "prompts.yaml"
        )
        try:
            with open(path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception as exc:
            logger.error("Failed to load prompts", extra={"error": str(exc), "path": path})
            return {}

    # -------------------------------------------------------------------------
    # Main Analysis Pipeline
    # -------------------------------------------------------------------------
    async def analyze(self, log_entry: LogEntry) -> AnalysisResult:
        """
        Perform full RAG analysis on a log entry.

        Pipeline:
        1. Generate embedding → search similar cases
        2. Build context prompt → query Ollama
        3. Parse response → store result → return

        Args:
            log_entry: The log entry to analyze

        Returns:
            AnalysisResult with root cause, solution, confidence, etc.
        """
        start_time = time.perf_counter()

        try:
            # Step 1: Generate embedding for the log message
            embedding = self._embeddings.generate(log_entry.message)

            # Step 2: Search for similar historical cases
            filters: dict[str, Any] = {}
            if log_entry.stage:
                filters["stage"] = log_entry.stage

            similar_cases = await self._vector_db.search_similar(
                vector=embedding,
                top_k=self._max_similar,
                filters=filters if filters else None,
            )
            RAG_SIMILAR_CASES.observe(len(similar_cases))

            # Step 3: Query LLM (with circuit breaker check)
            llm_response: LLMResponse | None = None
            if self._circuit_breaker.allow_request():
                try:
                    llm_response = await self._query_llm(log_entry, similar_cases)
                    self._circuit_breaker.record_success()
                    LLM_REQUESTS.labels(status="success").inc()
                except httpx.TimeoutException:
                    self._circuit_breaker.record_failure()
                    LLM_REQUESTS.labels(status="timeout").inc()
                    logger.warning("LLM request timed out, using fallback")
                except Exception as exc:
                    self._circuit_breaker.record_failure()
                    LLM_REQUESTS.labels(status="error").inc()
                    logger.error("LLM request failed", extra={"error": str(exc)})
            else:
                LLM_REQUESTS.labels(status="circuit_open").inc()
                logger.warning("Circuit breaker OPEN, skipping LLM")

            # Step 4: Build result (from LLM or fallback to similar cases)
            elapsed_ms = (time.perf_counter() - start_time) * 1000

            if llm_response:
                result = AnalysisResult(
                    id=str(uuid.uuid4()),
                    timestamp=datetime.now(timezone.utc),
                    tier=AnalysisTier.TIER2_RAG_LLM,
                    status=AnalysisStatus.SUCCESS,
                    log_entry=log_entry,
                    root_cause=llm_response.root_cause,
                    solution=llm_response.solution,
                    prevention=llm_response.prevention,
                    confidence=llm_response.confidence,
                    severity=llm_response.severity,
                    category=llm_response.category,
                    estimated_fix_time=llm_response.estimated_fix_time,
                    tags=llm_response.tags,
                    similar_cases=similar_cases,
                    related_components=llm_response.related_components,
                    processing_time_ms=round(elapsed_ms, 2),
                )
            elif similar_cases:
                # Fallback: use the best similar case
                best = similar_cases[0]
                result = AnalysisResult(
                    id=str(uuid.uuid4()),
                    timestamp=datetime.now(timezone.utc),
                    tier=AnalysisTier.TIER2_RAG_LLM,
                    status=AnalysisStatus.PARTIAL,
                    log_entry=log_entry,
                    root_cause=best.root_cause,
                    solution=best.solution,
                    prevention="Review similar past incidents for prevention strategies.",
                    confidence=best.score * 0.7,  # Reduce confidence for fallback
                    severity=Severity(best.severity) if best.severity in [s.value for s in Severity] else Severity.MEDIUM,
                    similar_cases=similar_cases,
                    processing_time_ms=round(elapsed_ms, 2),
                )
            else:
                result = AnalysisResult(
                    id=str(uuid.uuid4()),
                    timestamp=datetime.now(timezone.utc),
                    tier=AnalysisTier.TIER2_RAG_LLM,
                    status=AnalysisStatus.FAILED,
                    log_entry=log_entry,
                    root_cause="Unable to determine root cause. No similar cases found and LLM unavailable.",
                    solution="Manual investigation required. Review the full log context and check service health.",
                    confidence=0.1,
                    severity=Severity.MEDIUM,
                    processing_time_ms=round(elapsed_ms, 2),
                )

            # Record metrics
            ANALYSIS_DURATION.labels(tier="tier2_rag_llm").observe(elapsed_ms / 1000)
            ANALYSIS_CONFIDENCE.labels(tier="tier2_rag_llm").observe(result.confidence)
            ANALYSIS_REQUESTS.labels(
                tier="tier2_rag_llm",
                status=result.status.value,
                severity=result.severity.value,
            ).inc()

            # Step 5: Store the result in vector DB for future similarity search
            await self._store_result(result, embedding)

            return result

        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            logger.error(
                "RAG analysis failed",
                extra={"error": str(exc), "elapsed_ms": round(elapsed_ms, 2)},
            )
            return AnalysisResult(
                id=str(uuid.uuid4()),
                timestamp=datetime.now(timezone.utc),
                tier=AnalysisTier.TIER2_RAG_LLM,
                status=AnalysisStatus.FAILED,
                log_entry=log_entry,
                root_cause=f"Analysis error: {exc!s}",
                solution="Retry the analysis or investigate manually.",
                confidence=0.0,
                severity=Severity.MEDIUM,
                processing_time_ms=round(elapsed_ms, 2),
            )

    # -------------------------------------------------------------------------
    # LLM Interaction
    # -------------------------------------------------------------------------
    async def _query_llm(
        self,
        log_entry: LogEntry,
        similar_cases: list[SimilarCase],
    ) -> LLMResponse:
        """
        Query Ollama LLM with a structured prompt.

        Builds a prompt from templates, sends to Ollama, and parses the response.
        """
        # Build the prompt
        system_prompt = self._prompts.get("analysis", {}).get("system", "")
        user_template = self._prompts.get("analysis", {}).get("user_template", "")

        # Build similar cases section
        similar_section = ""
        if similar_cases:
            prefix = self._prompts.get("analysis", {}).get("similar_cases_prefix", "")
            case_template = self._prompts.get("analysis", {}).get(
                "similar_case_template", ""
            )
            similar_section = prefix
            for i, case in enumerate(similar_cases, 1):
                similar_section += case_template.format(
                    case_number=i,
                    similarity_score=case.score,
                    root_cause=case.root_cause,
                    solution=case.solution,
                    severity=case.severity,
                )

        # Format the user prompt
        user_prompt = user_template.format(
            stage=log_entry.stage or "unknown",
            job_name=log_entry.job_name or "unknown",
            timestamp=log_entry.timestamp.isoformat(),
            runner_info=log_entry.runner_id or "unknown",
            log_content=log_entry.message[:4000],  # Limit log size
            log_lines=min(50, log_entry.message.count("\n") + 1),
            similar_cases_section=similar_section or "No similar past failures found.",
        )

        # Send to Ollama
        client = await self._get_http_client()

        request_body = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "format": "json",
            "keep_alive": self._keep_alive,
            "options": self._options,
        }

        with LLM_DURATION.time():
            response = await client.post(
                "/api/chat",
                json=request_body,
                timeout=self._timeout,
            )
            response.raise_for_status()

        result = response.json()

        # Track token usage
        if "prompt_eval_count" in result:
            LLM_TOKENS.labels(type="prompt").inc(result["prompt_eval_count"])
        if "eval_count" in result:
            LLM_TOKENS.labels(type="completion").inc(result["eval_count"])

        # Parse the LLM response
        content = result.get("message", {}).get("content", "")
        return self._parse_llm_response(content)

    def _parse_llm_response(self, content: str) -> LLMResponse:
        """
        Parse and validate the LLM JSON response.

        Handles:
        - Valid JSON responses
        - JSON embedded in markdown code blocks
        - Partial/malformed responses with fallback extraction
        """
        # Try direct JSON parse
        try:
            data = json.loads(content)
            return self._build_llm_response(data, content)
        except json.JSONDecodeError:
            pass

        # Try extracting JSON from markdown code blocks
        json_match = re.search(r"```(?:json)?\s*\n?(.*?)\n?\s*```", content, re.DOTALL)
        if json_match:
            try:
                data = json.loads(json_match.group(1))
                return self._build_llm_response(data, content)
            except json.JSONDecodeError:
                pass

        # Try to find any JSON object in the response
        json_obj_match = re.search(r"\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", content, re.DOTALL)
        if json_obj_match:
            try:
                data = json.loads(json_obj_match.group(0))
                return self._build_llm_response(data, content)
            except json.JSONDecodeError:
                pass

        # Fallback: extract what we can from plain text
        logger.warning(
            "Failed to parse LLM response as JSON, using fallback extraction",
            extra={"content_length": len(content)},
        )
        return LLMResponse(
            root_cause=content[:500] if content else "Unable to parse LLM response",
            solution="Manual review required. LLM response could not be parsed.",
            prevention="",
            confidence=0.3,
            severity=Severity.MEDIUM,
            raw_response=content,
        )

    @staticmethod
    def _build_llm_response(data: dict[str, Any], raw: str) -> LLMResponse:
        """Build a validated LLMResponse from parsed JSON data."""
        # Helper to convert any value to string
        def to_string(value: Any, default: str = "") -> str:
            if isinstance(value, str):
                return value
            elif isinstance(value, list):
                return "\n".join(str(v) for v in value)
            elif isinstance(value, dict):
                return json.dumps(value, indent=2)
            elif value is None:
                return default
            else:
                return str(value)
        
        # Map severity string to enum
        severity_str = str(data.get("severity", "medium")).lower()
        try:
            severity = Severity(severity_str)
        except ValueError:
            severity = Severity.MEDIUM

        return LLMResponse(
            root_cause=to_string(data.get("root_cause"), "Unknown"),
            solution=to_string(data.get("solution"), "Manual investigation required."),
            prevention=to_string(data.get("prevention"), ""),
            confidence=min(1.0, max(0.0, float(data.get("confidence", 0.5)))),
            severity=severity,
            category=to_string(data.get("category"), ""),
            estimated_fix_time=to_string(data.get("estimated_fix_time"), ""),
            related_components=data.get("related_components", []) if isinstance(data.get("related_components"), list) else [],
            tags=data.get("tags", []) if isinstance(data.get("tags"), list) else [],
            raw_response=raw,
        )

    # -------------------------------------------------------------------------
    # Vector Storage
    # -------------------------------------------------------------------------
    async def _store_result(
        self, result: AnalysisResult, embedding: list[float]
    ) -> None:
        """Store analysis result in vector DB for future similarity search.

        Uses a deterministic UUID derived from the log message so repeated
        occurrences of the same error overwrite (deduplicate) the existing
        point instead of inserting near-identical duplicates.
        """
        if result.status == AnalysisStatus.FAILED and result.confidence < 0.3:
            return  # Don't store low-quality results

        try:
            payload = {
                "root_cause": result.root_cause,
                "solution": result.solution,
                "prevention": result.prevention,
                "severity": result.severity.value,
                "confidence": result.confidence,
                "category": result.category,
                "stage": result.log_entry.stage or "",
                "pipeline_id": result.log_entry.pipeline_id or "",
                "error_type": result.category,
                "timestamp": result.timestamp.isoformat(),
                "tags": result.tags,
                "tier": result.tier.value,
            }

            # Content-addressed point ID: same message -> same UUID -> dedup on upsert.
            point_id = str(uuid.uuid5(uuid.NAMESPACE_OID, result.log_entry.message))
            await self._vector_db.upsert(
                vector=embedding,
                payload=payload,
                point_id=point_id,
            )

            logger.debug(
                "Analysis result stored in vector DB",
                extra={"result_id": result.id, "point_id": point_id},
            )
        except Exception as exc:
            logger.error(
                "Failed to store analysis result in vector DB",
                extra={"error": str(exc)},
            )

    # -------------------------------------------------------------------------
    # Health & Lifecycle
    # -------------------------------------------------------------------------
    async def health_check(self) -> bool:
        """Check if Ollama is reachable and the model is loaded."""
        try:
            client = await self._get_http_client()
            response = await client.get("/api/tags", timeout=10.0)
            if response.status_code == 200:
                models = response.json().get("models", [])
                model_loaded = any(
                    self._model in m.get("name", "") for m in models
                )
                if not model_loaded:
                    logger.warning(
                        "Ollama reachable but model not loaded",
                        extra={"model": self._model},
                    )
                return True
            return False
        except Exception as exc:
            logger.error("Ollama health check failed", extra={"error": str(exc)})
            return False

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._http_client and not self._http_client.is_closed:
            await self._http_client.aclose()
            logger.info("RAG engine HTTP client closed")

    @property
    def circuit_breaker_state(self) -> str:
        """Return the current circuit breaker state."""
        return self._circuit_breaker.state

    @property
    def self_learning_enabled(self) -> bool:
        """Whether self-learning pattern extraction is enabled."""
        return self._self_learning_enabled

    @property
    def learn_confidence_threshold(self) -> float:
        """Minimum confidence for LLM results to trigger self-learning."""
        return self._learn_confidence_threshold
