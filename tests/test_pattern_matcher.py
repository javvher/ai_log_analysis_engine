"""
Tests for PatternMatcher — Tier 1 regex-based analysis.
"""

import os
import tempfile

import pytest
import yaml

from src.analyzers.pattern_matcher import PatternMatcher
from src.schemas.models import LogEntry
from datetime import datetime, timezone


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
SAMPLE_PATTERNS = {
    "categories": {
        "test_category": {
            "patterns": {
                "oom_pattern": {
                    "regex": r"Out[Oo]f[Mm]emory|OOM\s*[Kk]iller|oom-kill",
                    "severity": "critical",
                    "confidence": 0.95,
                    "root_cause": "Container or process ran out of memory",
                    "solution": "Increase memory limits in resource configuration",
                    "prevention": "Set appropriate memory requests and limits",
                },
                "timeout_pattern": {
                    "regex": r"(?:connection|read|write)\s*timed?\s*out",
                    "severity": "high",
                    "confidence": 0.85,
                    "root_cause": "Network timeout occurred",
                    "solution": "Increase timeout value or check network connectivity",
                    "prevention": "Configure appropriate timeouts and retry logic",
                },
                "low_confidence": {
                    "regex": r"something happened",
                    "severity": "low",
                    "confidence": 0.3,
                    "root_cause": "Generic event",
                    "solution": "Investigate further",
                    "prevention": "Add more specific logging",
                },
            }
        },
        "security": {
            "patterns": {
                "cve_pattern": {
                    "regex": r"CVE-\d{4}-\d{4,}",
                    "severity": "critical",
                    "confidence": 0.92,
                    "root_cause": "Known vulnerability detected",
                    "solution": "Update affected package to patched version",
                    "prevention": "Enable automated dependency scanning",
                }
            }
        },
    }
}


@pytest.fixture
def patterns_file(tmp_path):
    """Create a temporary patterns YAML file."""
    path = tmp_path / "patterns.yaml"
    with open(path, "w") as f:
        yaml.dump(SAMPLE_PATTERNS, f)
    return str(path)


@pytest.fixture
def matcher(patterns_file):
    """Create a PatternMatcher instance with test patterns."""
    config = {
        "tier1": {
            "confidence_threshold": 0.5,
        }
    }
    return PatternMatcher(config, patterns_path=patterns_file)


@pytest.fixture
def make_log_entry():
    """Factory for creating LogEntry instances."""
    def _make(message: str, **kwargs) -> LogEntry:
        defaults = {
            "id": "test-001",
            "timestamp": datetime.now(timezone.utc),
            "message": message,
            "level": "ERROR",
            "source": "test",
        }
        defaults.update(kwargs)
        return LogEntry(**defaults)
    return _make


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
class TestPatternLoading:
    """Tests for pattern loading and compilation."""

    def test_loads_patterns_from_yaml(self, matcher):
        """Should load all patterns from the YAML file."""
        count = matcher.get_pattern_count()
        assert count == 4  # 3 in test_category + 1 in security

    def test_patterns_are_compiled(self, matcher):
        """All patterns should be pre-compiled regex objects."""
        for p in matcher._compiled_patterns:
            assert p.regex is not None

    def test_reload_patterns(self, matcher):
        """Should reload patterns from file."""
        original_count = matcher.get_pattern_count()
        matcher.reload_patterns()
        assert matcher.get_pattern_count() == original_count

    def test_invalid_patterns_file(self, tmp_path):
        """Should handle missing patterns file gracefully."""
        config = {"tier1": {"confidence_threshold": 0.5}}
        matcher = PatternMatcher(config, patterns_path=str(tmp_path / "nonexistent.yaml"))
        assert matcher.get_pattern_count() == 0


class TestPatternMatching:
    """Tests for the match() method."""

    def test_matches_oom_pattern(self, matcher, make_log_entry):
        """Should match OOM-related log messages."""
        entry = make_log_entry("Container killed by OOM Killer: java process")
        result = matcher.match(entry)
        assert result is not None
        assert result.pattern_name == "oom_pattern"
        assert result.confidence == pytest.approx(0.95)
        assert result.severity == "critical"
        assert "memory" in result.root_cause.lower()

    def test_matches_timeout_pattern(self, matcher, make_log_entry):
        """Should match timeout-related log messages."""
        entry = make_log_entry("Error: connection timed out after 30s")
        result = matcher.match(entry)
        assert result is not None
        assert result.pattern_name == "timeout_pattern"
        assert result.confidence == pytest.approx(0.85)

    def test_matches_cve_pattern(self, matcher, make_log_entry):
        """Should match CVE identifiers."""
        entry = make_log_entry("Found vulnerability CVE-2024-12345 in openssl")
        result = matcher.match(entry)
        assert result is not None
        assert result.pattern_name == "cve_pattern"

    def test_no_match_returns_none(self, matcher, make_log_entry):
        """Should return None when no pattern matches."""
        entry = make_log_entry("Application started successfully on port 8080")
        result = matcher.match(entry)
        assert result is None

    def test_confidence_threshold_filtering(self, matcher, make_log_entry):
        """Patterns below confidence threshold should be filtered out."""
        # "something happened" matches low_confidence (0.3) which is below threshold (0.5)
        entry = make_log_entry("something happened in the service")
        result = matcher.match(entry)
        assert result is None  # Filtered by confidence threshold

    def test_case_insensitive_matching(self, matcher, make_log_entry):
        """Pattern matching should be case-insensitive."""
        entry = make_log_entry("CONTAINER KILLED BY OOM KILLER")
        result = matcher.match(entry)
        assert result is not None

    def test_multiline_matching(self, matcher, make_log_entry):
        """Should match across multi-line log messages."""
        entry = make_log_entry(
            "Error occurred:\n"
            "connection timed out\n"
            "retrying..."
        )
        result = matcher.match(entry)
        assert result is not None
        assert result.pattern_name == "timeout_pattern"


class TestMatchAll:
    """Tests for the match_all() method."""

    def test_returns_all_matches(self, matcher, make_log_entry):
        """Should return all matching patterns sorted by confidence."""
        entry = make_log_entry(
            "OOM Killer triggered, connection timed out, CVE-2024-99999"
        )
        results = matcher.match_all(entry)
        assert len(results) >= 2
        # Should be sorted by confidence (highest first)
        for i in range(len(results) - 1):
            assert results[i].confidence >= results[i + 1].confidence

    def test_empty_when_no_matches(self, matcher, make_log_entry):
        """Should return empty list when nothing matches."""
        entry = make_log_entry("Everything is fine, no errors here")
        results = matcher.match_all(entry)
        assert results == []


class TestSelfLearning:
    """Tests for the self-learning (learn_pattern) functionality."""

    def test_learn_new_pattern(self, matcher, make_log_entry):
        """Should be able to learn a new pattern at runtime."""
        original_count = matcher.get_pattern_count()

        success = matcher.learn_pattern(
            name="new_error_pattern",
            regex=r"FATAL:\s*database.*connection\s*refused",
            category="learned",
            severity="high",
            confidence=0.8,
            root_cause="Database connection refused",
            solution="Check database service status",
            prevention="Add connection pooling with health checks",
        )

        assert success is True
        assert matcher.get_pattern_count() == original_count + 1

        # Verify the new pattern actually works
        entry = make_log_entry("FATAL: database connection refused on port 5432")
        result = matcher.match(entry)
        assert result is not None
        assert result.pattern_name == "new_error_pattern"

    def test_duplicate_pattern_rejected(self, matcher):
        """Should reject patterns with duplicate names."""
        # oom_pattern already exists
        success = matcher.learn_pattern(
            name="oom_pattern",
            regex=r"some regex",
            category="test",
            severity="low",
            confidence=0.5,
            root_cause="duplicate",
            solution="n/a",
            prevention="n/a",
        )
        assert success is False

    def test_invalid_regex_rejected(self, matcher):
        """Should reject patterns with invalid regex."""
        success = matcher.learn_pattern(
            name="bad_regex_pattern",
            regex=r"[invalid(regex",
            category="test",
            severity="low",
            confidence=0.5,
            root_cause="test",
            solution="test",
            prevention="test",
        )
        assert success is False


class TestStatistics:
    """Tests for pattern matcher statistics tracking."""

    def test_get_stats(self, matcher, make_log_entry):
        """Should track match statistics."""
        # Perform some matches
        matcher.match(make_log_entry("OOM Killer triggered"))
        matcher.match(make_log_entry("no match here"))
        matcher.match(make_log_entry("connection timed out"))

        stats = matcher.get_stats()
        assert "total_patterns" in stats
        assert "total_hits" in stats
        assert "total_misses" in stats
        assert "hit_rate" in stats
        assert stats["total_patterns"] == 4
        assert stats["total_hits"] >= 2
        assert stats["total_misses"] >= 1
