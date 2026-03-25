"""
Structured JSON logging with correlation IDs for request tracing.

Outputs JSON-formatted logs to stdout, which are captured by Filebeat
and forwarded to Elasticsearch for centralized log management.
"""

from __future__ import annotations

import logging
import sys
import uuid
from contextvars import ContextVar
from typing import Any

from pythonjsonlogger import json as json_logger

# Context variable for correlation ID tracking across async tasks
_correlation_id: ContextVar[str] = ContextVar("correlation_id", default="")


def get_correlation_id() -> str:
    """Get the current correlation ID, or generate one if not set."""
    cid = _correlation_id.get()
    if not cid:
        cid = str(uuid.uuid4())
        _correlation_id.set(cid)
    return cid


def set_correlation_id(correlation_id: str) -> None:
    """Set the correlation ID for the current async context."""
    _correlation_id.set(correlation_id)


def new_correlation_id() -> str:
    """Generate and set a new correlation ID."""
    cid = str(uuid.uuid4())
    _correlation_id.set(cid)
    return cid


class CorrelationJsonFormatter(json_logger.JsonFormatter):
    """Custom JSON formatter that injects correlation ID and service metadata."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.service_name = "ai-log-analyzer"

    def add_fields(
        self,
        log_record: dict[str, Any],
        record: logging.LogRecord,
        message_dict: dict[str, Any],
    ) -> None:
        """Inject standard fields into every log record."""
        super().add_fields(log_record, record, message_dict)

        # Standard fields
        log_record["service"] = self.service_name
        log_record["level"] = record.levelname
        log_record["logger"] = record.name
        log_record["module"] = record.module
        log_record["function"] = record.funcName
        log_record["line"] = record.lineno

        # Correlation ID for request tracing
        correlation_id = _correlation_id.get()
        if correlation_id:
            log_record["correlation_id"] = correlation_id

        # Remove redundant default fields
        log_record.pop("levelname", None)
        log_record.pop("name", None)


def setup_logging(level: str = "INFO") -> logging.Logger:
    """
    Configure structured JSON logging for the application.

    Args:
        level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)

    Returns:
        Configured root logger for the application.
    """
    log_level = getattr(logging, level.upper(), logging.INFO)

    # Create formatter
    formatter = CorrelationJsonFormatter(
        fmt="%(asctime)s %(levelname)s %(name)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    # Console handler (stdout for container logging)
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    console_handler.setLevel(log_level)

    # Configure root logger for our application
    root_logger = logging.getLogger("ai_analyzer")
    root_logger.setLevel(log_level)
    root_logger.handlers.clear()
    root_logger.addHandler(console_handler)
    root_logger.propagate = False

    # Suppress noisy third-party loggers
    for noisy_logger in [
        "elasticsearch",
        "urllib3",
        "httpcore",
        "httpx",
        "uvicorn.access",
        "sentence_transformers",
        "transformers",
        "torch",
    ]:
        logging.getLogger(noisy_logger).setLevel(logging.WARNING)

    return root_logger


def get_logger(name: str) -> logging.Logger:
    """
    Get a child logger for a specific module.

    Args:
        name: Module name (e.g., 'pattern_matcher', 'rag_engine')

    Returns:
        Logger instance prefixed with 'ai_analyzer.'
    """
    return logging.getLogger(f"ai_analyzer.{name}")
