"""
AI Log Analyzer — FastAPI main application.

Production-grade service with:
- Health/readiness endpoints for orchestration
- Prometheus metrics integration
- Background task for continuous log streaming
- RESTful API for on-demand analysis
- Graceful shutdown handling
- Rate limiting on API endpoints
"""

import asyncio
import os
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator

import yaml
from dotenv import load_dotenv

# Load .env before anything else so all os.environ.get() calls see the values
load_dotenv(override=False)
from fastapi import BackgroundTasks, Body, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from prometheus_fastapi_instrumentator import Instrumentator
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from starlette.responses import Response

from src.alerting.alert_manager import AlertManager
from src.analyzers.pattern_matcher import PatternMatcher
from src.analyzers.rag_engine import RAGEngine
from src.analyzers.security_analyzer import SecurityAnalyzer
from src.models.embeddings import EmbeddingGenerator
from src.processors.log_processor import LogProcessor
from src.schemas.models import (
    AnalysisResult,
    AnalysisTier,
    AnalyzeRequest,
    AnalyzeResponse,
    GitLabWebhookPayload,
    HealthResponse,
    LogEntry,
    SecurityAnalyzeRequest,
    SecurityReportRequest,
    StatsResponse,
)
from src.storage.elasticsearch_client import ElasticsearchClient
from src.storage.vector_db import VectorDBClient
from src.utils.gitlab_client import GitLabClient
from src.utils.logger import get_logger, new_correlation_id, setup_logging
from src.utils.metrics import (
    COMPONENT_HEALTH,
    STARTUP_DURATION,
    init_metrics,
)

# =============================================================================
# Configuration Loading
# =============================================================================
def load_config() -> dict[str, Any]:
    """Load service configuration from YAML file."""
    config_path = os.environ.get(
        "CONFIG_PATH",
        str(Path(__file__).parent.parent / "config" / "config.yaml"),
    )
    with open(config_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


# =============================================================================
# Application State
# =============================================================================
class AppState:
    """Holds all application components for dependency injection."""

    def __init__(self) -> None:
        self.config: dict[str, Any] = {}
        self.es_client: ElasticsearchClient | None = None
        self.vector_db: VectorDBClient | None = None
        self.embeddings: EmbeddingGenerator | None = None
        self.pattern_matcher: PatternMatcher | None = None
        self.rag_engine: RAGEngine | None = None
        self.security_analyzer: SecurityAnalyzer | None = None
        self.log_processor: LogProcessor | None = None
        self.alert_manager: AlertManager | None = None
        self.gitlab_client: GitLabClient | None = None
        self.stream_task: asyncio.Task[None] | None = None
        self.start_time: float = time.time()
        self.ready: bool = False


app_state = AppState()


# =============================================================================
# Lifecycle Management
# =============================================================================
@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """
    Application lifecycle manager.

    Startup:
    1. Load configuration
    2. Initialize all components
    3. Run health checks on dependencies
    4. Start background log streaming

    Shutdown:
    1. Cancel background tasks
    2. Close all connections gracefully
    """
    startup_start = time.time()
    log_level = os.environ.get("LOG_LEVEL", "INFO")
    logger_root = setup_logging(log_level)
    logger = get_logger("main")
    logger.info("Starting AI Log Analyzer service")

    try:
        # Load config
        config = load_config()
        app_state.config = config
        init_metrics(config.get("service", {}).get("version", "1.0.0"))

        # Initialize components
        logger.info("Initializing Elasticsearch client")
        app_state.es_client = ElasticsearchClient(config.get("elasticsearch", {}))

        logger.info("Initializing Qdrant vector database")
        app_state.vector_db = VectorDBClient(config.get("qdrant", {}))
        await app_state.vector_db.initialize()

        logger.info("Loading embedding model (this may take a moment)")
        app_state.embeddings = EmbeddingGenerator(config.get("embeddings", {}))

        logger.info("Initializing pattern matcher (Tier 1)")
        app_state.pattern_matcher = PatternMatcher(
            config.get("analysis", {}),
            patterns_path=str(Path(__file__).parent.parent / "config" / "patterns.yaml"),
        )

        logger.info("Initializing RAG engine (Tier 2)")
        app_state.rag_engine = RAGEngine(
            config=config,
            vector_db=app_state.vector_db,
            embeddings=app_state.embeddings,
            prompts_path=str(Path(__file__).parent.parent / "config" / "prompts.yaml"),
        )

        logger.info("Initializing security analyzer")
        app_state.security_analyzer = SecurityAnalyzer(config)

        logger.info("Initializing alert manager")
        app_state.alert_manager = AlertManager(config, app_state.es_client)

        logger.info("Initializing log processor")
        app_state.log_processor = LogProcessor(
            config=config,
            es_client=app_state.es_client,
            vector_db=app_state.vector_db,
            embeddings=app_state.embeddings,
            pattern_matcher=app_state.pattern_matcher,
            rag_engine=app_state.rag_engine,
        )

        # Wire up alert callback
        app_state.log_processor.set_alert_callback(
            app_state.alert_manager.process_analysis_result
        )

        logger.info("Initializing GitLab client")
        app_state.gitlab_client = GitLabClient(config)

        # Ensure ES alert index exists
        await app_state.es_client.ensure_alert_index()

        # Run health checks
        es_healthy = await app_state.es_client.health_check()
        qdrant_healthy = await app_state.vector_db.health_check()
        ollama_healthy = await app_state.rag_engine.health_check()

        logger.info(
            "Dependency health checks",
            extra={
                "elasticsearch": "healthy" if es_healthy else "unhealthy",
                "qdrant": "healthy" if qdrant_healthy else "unhealthy",
                "ollama": "healthy" if ollama_healthy else "unhealthy",
            },
        )

        # Index historical logs (background)
        indexing_config = config.get("indexing", {}).get("startup", {})
        if indexing_config.get("enabled", True) and es_healthy:
            asyncio.create_task(
                _safe_index_historical(app_state.log_processor),
                name="historical-indexing",
            )

        # Start background log streaming
        if es_healthy:
            app_state.stream_task = asyncio.create_task(
                _safe_stream(app_state.log_processor),
                name="log-streaming",
            )
            logger.info("Background log streaming started")

        startup_duration = time.time() - startup_start
        STARTUP_DURATION.set(startup_duration)
        app_state.ready = True
        logger.info(
            "AI Log Analyzer ready",
            extra={"startup_seconds": round(startup_duration, 2)},
        )

        yield  # Application runs here

    except Exception as exc:
        logger.error(f"Startup failed: {exc}", extra={"error": str(exc)})
        raise
    finally:
        # Shutdown
        logger.info("Shutting down AI Log Analyzer")

        if app_state.stream_task and not app_state.stream_task.done():
            app_state.stream_task.cancel()
            try:
                await app_state.stream_task
            except asyncio.CancelledError:
                pass

        if app_state.log_processor:
            await app_state.log_processor.stop()
        if app_state.rag_engine:
            await app_state.rag_engine.close()
        if app_state.alert_manager:
            await app_state.alert_manager.close()
        if app_state.gitlab_client:
            await app_state.gitlab_client.close()
        if app_state.es_client:
            await app_state.es_client.close()
        if app_state.vector_db:
            app_state.vector_db.close()

        logger.info("AI Log Analyzer shutdown complete")


async def _safe_stream(processor: LogProcessor) -> None:
    """Wrapper for log streaming with error recovery."""
    logger = get_logger("main")
    while True:
        try:
            await processor.start_streaming()
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error(
                "Log streaming crashed, restarting in 30s",
                extra={"error": str(exc)},
            )
            await asyncio.sleep(30)


async def _safe_index_historical(processor: LogProcessor) -> None:
    """Wrapper for historical indexing with error handling."""
    logger = get_logger("main")
    try:
        count = await processor.index_historical_logs()
        logger.info("Historical indexing complete", extra={"count": count})
    except Exception as exc:
        logger.error("Historical indexing failed", extra={"error": str(exc)})


# =============================================================================
# FastAPI Application
# =============================================================================
# Rate limiter
limiter = Limiter(key_func=get_remote_address)

app = FastAPI(
    title="AI Log Analyzer",
    description="AI-powered observability platform for CI/CD pipeline analysis",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# Rate limit error handler
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS middleware — configurable allowlist (no wildcard in production)
# Provide comma-separated origins via ALLOWED_ORIGINS env var or the
# `security.allowed_origins` config section.
def _resolve_allowed_origins() -> list[str]:
    raw = os.environ.get("ALLOWED_ORIGINS", "").strip()
    if raw:
        return [o.strip() for o in raw.split(",") if o.strip()]
    return []


_allowed_origins = _resolve_allowed_origins()
_allow_credentials = bool(_allowed_origins)
# Fallback for local dev only: explicit localhost origins (never "*" with credentials)
if not _allowed_origins:
    _allowed_origins = [
        "http://localhost:3000",
        "http://localhost:8000",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:8000",
    ]
    _allow_credentials = False

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=_allow_credentials,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
)

# Prometheus instrumentation (auto-instruments HTTP metrics)
Instrumentator().instrument(app)

logger = get_logger("main")


# =============================================================================
# Health & Readiness Endpoints
# =============================================================================
@app.get("/health", response_model=HealthResponse, tags=["Health"])
async def health_check() -> HealthResponse:
    """
    Liveness probe. Returns 200 if the service is running.
    Used by Docker/Kubernetes health checks.
    """
    components: dict[str, str] = {}
    overall = "healthy"

    # Check each component
    if app_state.es_client:
        es_ok = await app_state.es_client.health_check()
        components["elasticsearch"] = "healthy" if es_ok else "degraded"
    else:
        components["elasticsearch"] = "not_initialized"

    if app_state.vector_db:
        qdrant_ok = await app_state.vector_db.health_check()
        components["qdrant"] = "healthy" if qdrant_ok else "degraded"
    else:
        components["qdrant"] = "not_initialized"

    if app_state.rag_engine:
        components["ollama_circuit_breaker"] = app_state.rag_engine.circuit_breaker_state
    else:
        components["ollama"] = "not_initialized"

    if app_state.pattern_matcher:
        components["pattern_matcher"] = f"{app_state.pattern_matcher.get_pattern_count()} patterns"

    # Determine overall health
    if any(v == "not_initialized" for v in components.values()):
        overall = "starting"
    elif any(v in ("degraded", "open") for v in components.values()):
        overall = "degraded"

    uptime = time.time() - app_state.start_time

    return HealthResponse(
        status=overall,
        version="1.0.0",
        components=components,
        uptime_seconds=round(uptime, 2),
    )


@app.get("/ready", tags=["Health"])
async def readiness_check() -> JSONResponse:
    """
    Readiness probe. Returns 200 only when the service is fully ready
    to accept traffic (all components initialized).
    """
    if not app_state.ready:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "not_ready"},
        )
    return JSONResponse(content={"status": "ready"})


# =============================================================================
# Prometheus Metrics Endpoint
# =============================================================================
@app.get("/metrics", tags=["Monitoring"])
async def metrics() -> Response:
    """Prometheus metrics endpoint."""
    return Response(
        content=generate_latest(),
        media_type=CONTENT_TYPE_LATEST,
    )


# =============================================================================
# Analysis Endpoints
# =============================================================================
@app.post("/api/v1/analyze", response_model=AnalyzeResponse, tags=["Analysis"])
@limiter.limit("60/minute")
async def analyze_log(request: Request, body: AnalyzeRequest = Body(...)) -> AnalyzeResponse:
    """
    Analyze a log entry on-demand through the two-tier pipeline.

    The log is first checked against Tier 1 (pattern matching).
    If no pattern matches, it's escalated to Tier 2 (RAG + LLM).

    Rate limited to 60 requests/minute.
    """
    if not app_state.log_processor:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service not ready",
        )

    cid = new_correlation_id()

    # Validate input size
    max_size = app_state.config.get("security", {}).get("max_log_size_bytes", 1048576)
    if len(body.log_content.encode("utf-8")) > max_size:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Log content exceeds maximum size of {max_size} bytes",
        )

    # Build LogEntry
    log_entry = LogEntry(
        id=str(uuid.uuid4()),
        timestamp=datetime.now(timezone.utc),
        message=body.log_content,
        level="ERROR",
        source="api",
        pipeline_id=body.pipeline_id,
        job_name=body.job_name,
        stage=body.stage,
        project=body.project,
    )

    # Run analysis
    result = await app_state.log_processor.analyze_single(
        log_entry=log_entry,
        force_tier2=body.force_tier2,
    )

    if not result:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Log entry was not actionable (filtered as not an error)",
        )

    # Trigger alert if not skipped
    alert_sent = False
    if (
        not body.skip_alert
        and app_state.alert_manager
        and result.confidence > 0.5
    ):
        alert = await app_state.alert_manager.process_analysis_result(result)
        alert_sent = alert is not None

    return AnalyzeResponse(
        analysis_id=result.id,
        tier=result.tier,
        status=result.status,
        root_cause=result.root_cause,
        solution=result.solution,
        prevention=result.prevention,
        confidence=result.confidence,
        severity=result.severity,
        processing_time_ms=result.processing_time_ms,
        similar_cases_count=len(result.similar_cases),
        pattern_name=result.pattern_name,
        alert_sent=alert_sent,
    )


@app.post("/api/v1/analyze/security", tags=["Security"])
@limiter.limit("30/minute")
async def analyze_security_scan(
    request: Request, body: SecurityAnalyzeRequest
) -> JSONResponse:
    """
    Analyze a security scan report (Trivy, OWASP ZAP, or SonarQube).

    Parses the report, aggregates findings, and returns prioritized
    remediation guidance.
    """
    if not app_state.security_analyzer:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service not ready",
        )

    analyzer = app_state.security_analyzer

    # Parse based on scan type
    if body.scan_type.value == "trivy":
        scan_result = analyzer.parse_trivy_report(body.report_content)
    elif body.scan_type.value == "owasp_zap":
        scan_result = analyzer.parse_zap_report(body.report_content, body.format)
    elif body.scan_type.value == "sonarqube":
        scan_result = analyzer.parse_sonarqube_report(body.report_content)
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported scan type: {body.scan_type}",
        )

    # Aggregate and analyze with LLM
    analysis = await analyzer.analyze_with_llm(scan_result)

    return JSONResponse(content=analysis.model_dump(mode="json"))


@app.post("/api/v1/report/security/pdf", tags=["Security"])
@limiter.limit("10/minute")
async def download_security_report(
    request: Request, body: SecurityReportRequest
) -> Response:
    """
    Analyze a security scan and return the report as a downloadable PDF.

    The response is a PDF file with Content-Disposition: attachment,
    so the browser will download it directly.
    """
    if not app_state.security_analyzer:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service not ready",
        )

    analyzer = app_state.security_analyzer

    # Parse based on scan type
    if body.scan_type.value == "trivy":
        scan_result = analyzer.parse_trivy_report(body.report_content)
    elif body.scan_type.value == "owasp_zap":
        scan_result = analyzer.parse_zap_report(body.report_content, body.format)
    elif body.scan_type.value == "sonarqube":
        scan_result = analyzer.parse_sonarqube_report(body.report_content)
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported scan type: {body.scan_type}",
        )

    # Aggregate and analyze
    analysis = await analyzer.analyze_with_llm(scan_result)

    # Build results list for the PDF template
    results = [{
        "job": body.target,
        "stage": "security",
        "scan_type": body.scan_type.value,
        "artifact": f"{body.scan_type.value}-report.{body.format}",
        "risk_level": analysis.risk_level.value,
        "findings_total": (
            sum(analysis.total_findings.values())
            if isinstance(analysis.total_findings, dict)
            else analysis.total_findings
        ),
        "findings_by_severity": (
            analysis.total_findings
            if isinstance(analysis.total_findings, dict)
            else {}
        ),
        "summary": analysis.summary,
        "priority_actions": analysis.priority_actions,
        "recommendations": analysis.recommendations,
        "llm_analysis": analysis.llm_analysis,
    }]

    # Generate PDF in memory
    try:
        from scripts.analyze_pipeline import generate_pdf_bytes

        pdf_bytes = generate_pdf_bytes(
            results,
            project_name=body.project_name,
            pipeline_id=body.pipeline_id,
        )
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="PDF generation requires weasyprint and jinja2. "
                   "Install with: pip install weasyprint jinja2",
        ) from exc
    except Exception as exc:
        logger.error("PDF generation failed", extra={"error": str(exc)})
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="PDF generation failed",
        ) from exc

    filename = f"security_report_{body.pipeline_id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/v1/analyze/batch", tags=["Analysis"])
@limiter.limit("10/minute")
async def analyze_batch(request: Request, logs: list[AnalyzeRequest]) -> JSONResponse:
    """
    Analyze multiple log entries in a single request.

    Rate limited to 10 requests/minute. Max 50 entries per batch.
    """
    if not app_state.log_processor:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service not ready",
        )

    if len(logs) > 50:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Maximum 50 entries per batch",
        )

    # Bounded concurrency to protect Ollama / Qdrant from overload while
    # still keeping total batch latency close to the slowest single entry.
    semaphore = asyncio.Semaphore(5)

    async def _analyze_one(log_req: AnalyzeRequest) -> dict[str, Any] | None:
        log_entry = LogEntry(
            id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            message=log_req.log_content,
            level="ERROR",
            source="api-batch",
            pipeline_id=log_req.pipeline_id,
            job_name=log_req.job_name,
            stage=log_req.stage,
            project=log_req.project,
        )
        async with semaphore:
            result = await app_state.log_processor.analyze_single(
                log_entry=log_entry,
                force_tier2=log_req.force_tier2,
            )
        if not result:
            return None
        return AnalyzeResponse(
            analysis_id=result.id,
            tier=result.tier,
            status=result.status,
            root_cause=result.root_cause,
            solution=result.solution,
            prevention=result.prevention,
            confidence=result.confidence,
            severity=result.severity,
            processing_time_ms=result.processing_time_ms,
            similar_cases_count=len(result.similar_cases),
            pattern_name=result.pattern_name,
        ).model_dump(mode="json")

    gathered = await asyncio.gather(
        *(_analyze_one(lr) for lr in logs),
        return_exceptions=True,
    )
    results: list[dict[str, Any]] = []
    for item in gathered:
        if isinstance(item, Exception):
            logger.error("Batch analysis item failed", extra={"error": str(item)})
            continue
        if item is not None:
            results.append(item)

    return JSONResponse(content={"results": results, "total": len(results)})


# =============================================================================
# Management Endpoints
# =============================================================================
@app.get("/api/v1/stats", response_model=StatsResponse, tags=["Management"])
async def get_stats() -> StatsResponse:
    """Get service statistics and performance metrics."""
    uptime = time.time() - app_state.start_time

    stats = StatsResponse(uptime_seconds=round(uptime, 2))

    if app_state.pattern_matcher:
        pm_stats = app_state.pattern_matcher.get_stats()
        stats.total_patterns = pm_stats["total_patterns"]
        stats.pattern_hit_rate = pm_stats["hit_rate"]
        stats.patterns_learned = pm_stats["patterns_learned"]
        stats.tier1_analyses = pm_stats["total_hits"]

    if app_state.vector_db:
        stats.vector_db_size = await app_state.vector_db.get_collection_size()

    if app_state.alert_manager:
        am_stats = app_state.alert_manager.get_stats()
        stats.total_alerts = am_stats["total_alerts_sent"]

    return stats


@app.post("/api/v1/patterns/reload", tags=["Management"])
async def reload_patterns() -> JSONResponse:
    """Reload pattern definitions from patterns.yaml."""
    if not app_state.pattern_matcher:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service not ready",
        )

    app_state.pattern_matcher.reload_patterns()
    count = app_state.pattern_matcher.get_pattern_count()

    return JSONResponse(
        content={
            "status": "reloaded",
            "pattern_count": count,
        }
    )


@app.get("/api/v1/patterns/stats", tags=["Management"])
async def get_pattern_stats() -> JSONResponse:
    """Get detailed pattern matcher statistics."""
    if not app_state.pattern_matcher:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service not ready",
        )
    return JSONResponse(content=app_state.pattern_matcher.get_stats())


@app.get("/api/v1/vector-db/info", tags=["Management"])
async def get_vector_db_info() -> JSONResponse:
    """Get Qdrant collection information."""
    if not app_state.vector_db:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service not ready",
        )
    info = await app_state.vector_db.get_collection_info()
    return JSONResponse(content=info)


@app.get("/api/v1/embeddings/stats", tags=["Management"])
async def get_embedding_stats() -> JSONResponse:
    """Get embedding model cache statistics."""
    if not app_state.embeddings:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service not ready",
        )
    return JSONResponse(content=app_state.embeddings.get_cache_stats())


# =============================================================================
# Webhook Background Processor
# =============================================================================
async def _process_pipeline_webhook(
    payload: GitLabWebhookPayload,
    pipeline_id: str,
    project_id: int,
    project_name: str,
) -> None:
    """Background task: fetch logs, run analysis, check security artifacts.

    Failed builds are processed concurrently (bounded to 5) to keep webhook
    turnaround well below GitLab's timeout window.
    """
    gl = app_state.gitlab_client
    failed_builds = [b for b in payload.builds if b.status == "failed"][:5]

    if not failed_builds:
        return

    async def _process_build(build: Any) -> None:
        # -----------------------------------------------------------------
        # Step 1: Fetch the real job log from GitLab API
        # -----------------------------------------------------------------
        job_log: str | None = None
        if gl and gl.is_configured:
            job_log = await gl.get_job_log(project_id, build.id)

        # Fall back to a descriptive summary if log fetch failed / no token
        if not job_log:
            runner_desc = (
                build.runner.get("description", "unknown")
                if isinstance(build.runner, dict)
                else "unknown"
            )
            job_log = (
                f"Pipeline {pipeline_id} failed in project {project_name}.\n"
                f"Job '{build.name}' in stage '{build.stage}' failed.\n"
                f"Runner: {runner_desc}"
            )

        # -----------------------------------------------------------------
        # Step 2: Analyze the log through Tier 1 / Tier 2 pipeline
        # -----------------------------------------------------------------
        log_entry = LogEntry(
            id=f"webhook-{pipeline_id}-{build.id}",
            timestamp=datetime.now(timezone.utc),
            message=job_log,
            level="ERROR",
            source="gitlab-webhook",
            pipeline_id=pipeline_id,
            job_name=build.name,
            stage=build.stage,
            project=project_name,
        )

        if app_state.log_processor:
            result = await app_state.log_processor.analyze_single(log_entry)
            if result:
                logger.info(
                    "Webhook job analyzed",
                    extra={
                        "pipeline_id": pipeline_id,
                        "job": build.name,
                        "tier": result.tier.value,
                        "confidence": result.confidence,
                        "root_cause": result.root_cause[:200],
                    },
                )

        # -----------------------------------------------------------------
        # Step 3: Check artifacts for security reports
        # -----------------------------------------------------------------
        if gl and gl.is_configured and app_state.security_analyzer:
            artifacts = await gl.get_security_artifacts(project_id, build.id)
            for scan_type, (filename, content) in artifacts.items():
                try:
                    analyzer = app_state.security_analyzer
                    if scan_type == "trivy":
                        scan_result = analyzer.parse_trivy_report(content)
                    elif scan_type == "owasp_zap":
                        fmt = "xml" if filename.endswith(".xml") else "json"
                        scan_result = analyzer.parse_zap_report(content, format=fmt)
                    elif scan_type == "sonarqube":
                        scan_result = analyzer.parse_sonarqube_report(content)
                    else:
                        continue

                    analysis = await analyzer.analyze_with_llm(scan_result)
                    logger.info(
                        "Security artifact analyzed",
                        extra={
                            "job": build.name,
                            "scan_type": scan_type,
                            "risk_level": analysis.risk_level.value,
                        },
                    )
                except Exception as exc:
                    logger.error(
                        "Security artifact analysis failed",
                        extra={"scan_type": scan_type, "error": str(exc)},
                    )

    # Run all failed-build analyses concurrently; capture per-task errors.
    results = await asyncio.gather(
        *(_process_build(b) for b in failed_builds),
        return_exceptions=True,
    )
    for build, res in zip(failed_builds, results):
        if isinstance(res, Exception):
            logger.error(
                "Webhook build processing failed",
                extra={"job": build.name, "error": str(res)},
            )


# =============================================================================
# Webhook Endpoint (for GitLab CI integration)
# =============================================================================
@app.post("/api/v1/webhook/pipeline", tags=["Webhooks"], status_code=202)
@limiter.limit("30/minute")
async def pipeline_webhook(
    request: Request,
    payload: GitLabWebhookPayload,
    background_tasks: BackgroundTasks,
) -> JSONResponse:
    """
    Receive GitLab pipeline webhook events.

    Returns 202 Accepted immediately and processes the analysis in the
    background to avoid GitLab's 10-second webhook timeout.

    Configure in GitLab: Settings → Webhooks → Pipeline events
    """
    pipeline_status = payload.object_attributes.status
    if pipeline_status != "failed":
        return JSONResponse(
            status_code=200,
            content={"status": "ignored", "reason": "not a failure"},
        )

    pipeline_id = str(payload.object_attributes.id)
    project_id = payload.project.id
    project_name = payload.project.path_with_namespace or "unknown"

    logger.info(
        "Pipeline failure webhook received, queuing background analysis",
        extra={"pipeline_id": pipeline_id, "project": project_name},
    )

    background_tasks.add_task(
        _process_pipeline_webhook,
        payload,
        pipeline_id,
        project_id,
        project_name,
    )

    return JSONResponse(
        status_code=202,
        content={
            "status": "accepted",
            "pipeline_id": pipeline_id,
            "message": "Analysis queued",
        },
    )
