"""
Tier 1 Pattern Matcher — fast regex-based error classification.

Handles 70-80% of known errors with <10ms response time.
Patterns are loaded from patterns.yaml and pre-compiled at startup.
Supports self-learning: new patterns can be added from LLM analysis.
"""

from __future__ import annotations

import re
import threading
import time
from pathlib import Path
from typing import Any

import yaml

from src.schemas.models import PatternMatch, Severity
from src.utils.logger import get_logger
from src.utils.metrics import (
    ANALYSIS_REQUESTS,
    PATTERNS_TOTAL,
    PATTERN_HIT_RATE,
    PATTERN_MATCHES,
    PATTERNS_LEARNED,
)

logger = get_logger("pattern_matcher")


class CompiledPattern:
    """A pre-compiled regex pattern with associated metadata."""

    __slots__ = (
        "name",
        "regex",
        "root_cause",
        "solution",
        "prevention",
        "confidence",
        "severity",
        "estimated_fix_time",
        "tags",
        "category",
        "hit_count",
    )

    def __init__(
        self,
        name: str,
        regex: re.Pattern[str],
        root_cause: str,
        solution: str,
        prevention: str,
        confidence: float,
        severity: str,
        estimated_fix_time: str,
        tags: list[str],
        category: str,
    ) -> None:
        self.name = name
        self.regex = regex
        self.root_cause = root_cause
        self.solution = solution
        self.prevention = prevention
        self.confidence = confidence
        self.severity = severity
        self.estimated_fix_time = estimated_fix_time
        self.tags = tags
        self.category = category
        self.hit_count = 0


class PatternMatcher:
    """
    Fast, regex-based pattern matching engine for known error types.

    Features:
    - Pre-compiled regex patterns for <10ms matching
    - Pattern library loaded from YAML configuration
    - Self-learning: dynamically add patterns from LLM analysis
    - Hit rate tracking for optimization
    - Thread-safe pattern updates
    """

    def __init__(self, config: dict[str, Any], patterns_path: str | None = None) -> None:
        """
        Initialize the pattern matcher.

        Args:
            config: Analysis config section
            patterns_path: Path to patterns.yaml (defaults to config/patterns.yaml)
        """
        self._config = config
        self._confidence_threshold = config.get("tier1", {}).get(
            "confidence_threshold", 0.7
        )
        self._patterns_path = patterns_path or str(
            Path(__file__).parent.parent.parent / "config" / "patterns.yaml"
        )

        # Pattern storage: category -> list of compiled patterns
        self._patterns: dict[str, list[CompiledPattern]] = {}
        self._lock = threading.RLock()

        # Statistics
        self._total_attempts = 0
        self._total_hits = 0
        self._patterns_learned_count = 0

        # Load patterns from YAML
        self._load_patterns()

    def _load_patterns(self) -> None:
        """Load and compile patterns from the YAML config file."""
        try:
            with open(self._patterns_path, "r", encoding="utf-8") as f:
                raw_patterns = yaml.safe_load(f)

            if not raw_patterns:
                logger.warning("No patterns found in config", extra={"path": self._patterns_path})
                return

            total = 0
            for category, pattern_list in raw_patterns.items():
                if not isinstance(pattern_list, list):
                    continue

                compiled_list: list[CompiledPattern] = []
                for p in pattern_list:
                    try:
                        compiled = CompiledPattern(
                            name=p["name"],
                            regex=re.compile(p["pattern"], re.IGNORECASE | re.MULTILINE),
                            root_cause=p.get("root_cause", ""),
                            solution=p.get("solution", ""),
                            prevention=p.get("prevention", ""),
                            confidence=float(p.get("confidence", 0.8)),
                            severity=p.get("severity", "medium"),
                            estimated_fix_time=p.get("estimated_fix_time", ""),
                            tags=p.get("tags", []),
                            category=category,
                        )
                        compiled_list.append(compiled)
                        total += 1
                    except re.error as exc:
                        logger.error(
                            "Invalid regex in pattern",
                            extra={
                                "pattern_name": p.get("name", "unknown"),
                                "category": category,
                                "error": str(exc),
                            },
                        )

                self._patterns[category] = compiled_list
                PATTERNS_TOTAL.labels(category=category).set(len(compiled_list))

            logger.info(
                "Patterns loaded and compiled",
                extra={
                    "total_patterns": total,
                    "categories": list(self._patterns.keys()),
                },
            )

        except FileNotFoundError:
            logger.error(
                "Patterns file not found",
                extra={"path": self._patterns_path},
            )
        except Exception as exc:
            logger.error(
                "Failed to load patterns",
                extra={"error": str(exc), "path": self._patterns_path},
            )

    def match(self, log_text: str) -> PatternMatch | None:
        """
        Attempt to match a log entry against all known patterns.

        Iterates through all categories and patterns. Returns the first
        match with confidence above the threshold.

        Args:
            log_text: The log message to analyze

        Returns:
            PatternMatch if a match is found, None otherwise
        """
        start_time = time.perf_counter()
        self._total_attempts += 1

        # Snapshot the patterns dict for lock-free iteration.
        # Writers (learn_pattern / reload) atomically replace category lists,
        # so reading a local reference is safe in CPython.
        patterns_snapshot = self._patterns

        for category, patterns in patterns_snapshot.items():
            for pattern in patterns:
                if pattern.confidence < self._confidence_threshold:
                    continue

                match_result = pattern.regex.search(log_text)
                if match_result:
                    pattern.hit_count += 1
                    self._total_hits += 1

                    # Update metrics
                    PATTERN_MATCHES.labels(
                        category=category,
                        pattern_name=pattern.name,
                    ).inc()
                    self._update_hit_rate()

                    elapsed_ms = (time.perf_counter() - start_time) * 1000

                    # Map severity string to enum
                    try:
                        severity = Severity(pattern.severity.lower())
                    except ValueError:
                        severity = Severity.MEDIUM

                    logger.debug(
                        "Pattern match found",
                        extra={
                            "pattern": pattern.name,
                            "category": category,
                            "confidence": pattern.confidence,
                            "elapsed_ms": round(elapsed_ms, 2),
                        },
                    )

                    ANALYSIS_REQUESTS.labels(
                        tier="tier1_pattern",
                        status="success",
                        severity=severity.value,
                    ).inc()

                    return PatternMatch(
                        pattern_name=pattern.name,
                        category=category,
                        root_cause=pattern.root_cause,
                        solution=pattern.solution,
                        prevention=pattern.prevention,
                        confidence=pattern.confidence,
                        severity=severity,
                        estimated_fix_time=pattern.estimated_fix_time,
                        tags=pattern.tags,
                        matched_text=match_result.group(0)[:500],
                    )

        # No match found
        self._update_hit_rate()
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        logger.debug(
            "No pattern match found",
            extra={"elapsed_ms": round(elapsed_ms, 2)},
        )

        ANALYSIS_REQUESTS.labels(
            tier="tier1_pattern",
            status="miss",
            severity="unknown",
        ).inc()

        return None

    def match_all(self, log_text: str) -> list[PatternMatch]:
        """
        Find all matching patterns for a log entry.

        Useful for cases where multiple errors appear in the same log.

        Args:
            log_text: The log message to analyze

        Returns:
            List of all matching patterns, sorted by confidence descending
        """
        matches: list[PatternMatch] = []

        # Lock-free snapshot read (see match() for rationale).
        patterns_snapshot = self._patterns

        for category, patterns in patterns_snapshot.items():
            for pattern in patterns:
                if pattern.confidence < self._confidence_threshold:
                    continue

                match_result = pattern.regex.search(log_text)
                if match_result:
                    try:
                        severity = Severity(pattern.severity.lower())
                    except ValueError:
                        severity = Severity.MEDIUM

                    matches.append(
                        PatternMatch(
                            pattern_name=pattern.name,
                            category=category,
                            root_cause=pattern.root_cause,
                            solution=pattern.solution,
                            prevention=pattern.prevention,
                            confidence=pattern.confidence,
                            severity=severity,
                            estimated_fix_time=pattern.estimated_fix_time,
                            tags=pattern.tags,
                            matched_text=match_result.group(0)[:500],
                        )
                    )

        # Sort by confidence (highest first)
        matches.sort(key=lambda m: m.confidence, reverse=True)
        return matches

    # -------------------------------------------------------------------------
    # Self-Learning
    # -------------------------------------------------------------------------
    def learn_pattern(
        self,
        name: str,
        regex_pattern: str,
        category: str,
        root_cause: str,
        solution: str,
        prevention: str = "",
        confidence: float = 0.80,
        severity: str = "medium",
        estimated_fix_time: str = "",
        tags: list[str] | None = None,
        persist: bool = True,
    ) -> bool:
        """
        Add a new pattern learned from LLM analysis.

        This enables self-improvement: when Tier 2 (LLM) identifies
        a new error pattern with high confidence, it's added to Tier 1
        for faster future matching.

        Args:
            name: Unique pattern identifier
            regex_pattern: Python regex pattern string
            category: Pattern category (gitlab_ci, docker, etc.)
            root_cause: Explanation of the root cause
            solution: Fix instructions
            prevention: How to prevent recurrence
            confidence: Confidence score (0.0 - 1.0)
            severity: Severity level
            estimated_fix_time: Time estimate to fix
            tags: Associated tags
            persist: Whether to save to patterns.yaml

        Returns:
            True if pattern was added successfully
        """
        try:
            compiled_regex = re.compile(regex_pattern, re.IGNORECASE | re.MULTILINE)
        except re.error as exc:
            logger.error(
                "Invalid regex in learned pattern",
                extra={"name": name, "pattern": regex_pattern, "error": str(exc)},
            )
            return False

        # Check for duplicate names
        with self._lock:
            for cat_patterns in self._patterns.values():
                for existing in cat_patterns:
                    if existing.name == name:
                        logger.debug("Pattern already exists, skipping", extra={"name": name})
                        return False

            # Check max auto-patterns limit
            max_patterns = (
                self._config.get("self_learning", {}).get("max_auto_patterns_per_category", 50)
            )
            auto_patterns = [
                p
                for p in self._patterns.get(category, [])
                if "auto_learned" in p.tags
            ]
            if len(auto_patterns) >= max_patterns:
                logger.warning(
                    "Max auto-learned patterns reached for category",
                    extra={"category": category, "max": max_patterns},
                )
                return False

            # Add the new pattern
            new_pattern = CompiledPattern(
                name=name,
                regex=compiled_regex,
                root_cause=root_cause,
                solution=solution,
                prevention=prevention,
                confidence=confidence,
                severity=severity,
                estimated_fix_time=estimated_fix_time,
                tags=(tags or []) + ["auto_learned"],
                category=category,
            )

            if category not in self._patterns:
                self._patterns[category] = []
            self._patterns[category].append(new_pattern)
            PATTERNS_TOTAL.labels(category=category).set(len(self._patterns[category]))
            self._patterns_learned_count += 1
            PATTERNS_LEARNED.inc()

        logger.info(
            "New pattern learned from LLM analysis",
            extra={
                "name": name,
                "category": category,
                "confidence": confidence,
                "severity": severity,
            },
        )

        # Persist to YAML file
        if persist:
            self._persist_pattern(
                name=name,
                regex_pattern=regex_pattern,
                category=category,
                root_cause=root_cause,
                solution=solution,
                prevention=prevention,
                confidence=confidence,
                severity=severity,
                estimated_fix_time=estimated_fix_time,
                tags=(tags or []) + ["auto_learned"],
            )

        return True

    def _persist_pattern(self, **kwargs: Any) -> None:
        """Append a new pattern to the YAML patterns file."""
        try:
            with open(self._patterns_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}

            category = kwargs.pop("category")
            regex_pattern = kwargs.pop("regex_pattern")

            entry = {
                "name": kwargs["name"],
                "pattern": regex_pattern,
                "root_cause": kwargs.get("root_cause", ""),
                "solution": kwargs.get("solution", ""),
                "prevention": kwargs.get("prevention", ""),
                "confidence": kwargs.get("confidence", 0.8),
                "severity": kwargs.get("severity", "medium"),
                "estimated_fix_time": kwargs.get("estimated_fix_time", ""),
                "tags": kwargs.get("tags", []),
            }

            if category not in data:
                data[category] = []
            data[category].append(entry)

            with open(self._patterns_path, "w", encoding="utf-8") as f:
                yaml.dump(data, f, default_flow_style=False, sort_keys=False)

            logger.debug("Pattern persisted to YAML", extra={"name": kwargs["name"]})

        except Exception as exc:
            logger.error(
                "Failed to persist learned pattern",
                extra={"error": str(exc), "name": kwargs.get("name", "unknown")},
            )

    # -------------------------------------------------------------------------
    # Statistics & Management
    # -------------------------------------------------------------------------
    def _update_hit_rate(self) -> None:
        """Recalculate and update the hit rate metric."""
        if self._total_attempts > 0:
            rate = self._total_hits / self._total_attempts
            PATTERN_HIT_RATE.set(rate)

    def get_stats(self) -> dict[str, Any]:
        """Return current pattern matcher statistics."""
        total_patterns = sum(len(p) for p in self._patterns.values())
        hit_rate = (
            self._total_hits / self._total_attempts
            if self._total_attempts > 0
            else 0.0
        )

        # Top patterns by hit count
        all_patterns = [
            p
            for patterns in self._patterns.values()
            for p in patterns
        ]
        top_patterns = sorted(all_patterns, key=lambda p: p.hit_count, reverse=True)[:10]

        return {
            "total_patterns": total_patterns,
            "categories": {
                cat: len(patterns) for cat, patterns in self._patterns.items()
            },
            "total_attempts": self._total_attempts,
            "total_hits": self._total_hits,
            "hit_rate": round(hit_rate, 4),
            "patterns_learned": self._patterns_learned_count,
            "top_patterns": [
                {
                    "name": p.name,
                    "category": p.category,
                    "hits": p.hit_count,
                    "confidence": p.confidence,
                }
                for p in top_patterns
                if p.hit_count > 0
            ],
        }

    def reload_patterns(self) -> None:
        """Reload patterns from YAML (e.g., after manual edits)."""
        with self._lock:
            self._patterns.clear()
        self._load_patterns()
        logger.info("Patterns reloaded from disk")

    def get_pattern_count(self) -> int:
        """Return the total number of loaded patterns."""
        return sum(len(p) for p in self._patterns.values())
