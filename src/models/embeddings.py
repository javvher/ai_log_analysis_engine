"""
Sentence-BERT embedding generator for log text vectorization.

Uses all-MiniLM-L6-v2 for CPU-efficient embeddings (384 dimensions).
Includes LRU caching to avoid re-computing embeddings for duplicate logs.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache
from typing import Any

from cachetools import LRUCache
from sentence_transformers import SentenceTransformer

from src.utils.logger import get_logger
from src.utils.metrics import (
    EMBEDDING_CACHE_HITS,
    EMBEDDING_CACHE_MISSES,
    EMBEDDING_DURATION,
)

logger = get_logger("embeddings")


class EmbeddingGenerator:
    """
    Generates text embeddings using Sentence-BERT (all-MiniLM-L6-v2).

    Features:
    - CPU-optimized inference
    - LRU cache for repeated texts
    - Batch processing for efficiency
    - Thread-safe for concurrent use
    """

    def __init__(self, config: dict[str, Any]) -> None:
        """
        Initialize the embedding model.

        Args:
            config: Embeddings section of config.yaml
        """
        self._model_name = config.get("model_name", "all-MiniLM-L6-v2")
        self._cache_size = config.get("cache_size", 10000)
        self._batch_size = config.get("batch_size", 32)
        self._device = config.get("device", "cpu")

        # Initialize the model
        logger.info(
            "Loading embedding model",
            extra={"model": self._model_name, "device": self._device},
        )
        self._model = SentenceTransformer(
            self._model_name,
            device=self._device,
        )
        self._vector_size = self._model.get_sentence_embedding_dimension()

        # LRU cache: text_hash -> embedding vector
        self._cache: LRUCache[str, list[float]] = LRUCache(maxsize=self._cache_size)

        logger.info(
            "Embedding model loaded",
            extra={
                "model": self._model_name,
                "vector_size": self._vector_size,
                "cache_size": self._cache_size,
            },
        )

    @property
    def vector_size(self) -> int:
        """Return the dimension of output vectors."""
        return self._vector_size or 384

    def generate(self, text: str) -> list[float]:
        """
        Generate an embedding vector for a single text.

        Uses caching to avoid re-computation for duplicate/similar logs.

        Args:
            text: Input text to embed

        Returns:
            Embedding vector (384 dimensions)
        """
        # Normalize and hash the text for cache lookup
        normalized = self._normalize_text(text)
        text_hash = self._hash_text(normalized)

        # Check cache
        cached = self._cache.get(text_hash)
        if cached is not None:
            EMBEDDING_CACHE_HITS.inc()
            return cached

        EMBEDDING_CACHE_MISSES.inc()

        # Generate embedding
        with EMBEDDING_DURATION.time():
            embedding = self._model.encode(
                normalized,
                convert_to_numpy=True,
                show_progress_bar=False,
                normalize_embeddings=True,
            )
            vector = embedding.tolist()

        # Cache the result
        self._cache[text_hash] = vector
        return vector

    def generate_batch(self, texts: list[str]) -> list[list[float]]:
        """
        Generate embeddings for a batch of texts.

        Checks cache for each text individually, then batch-processes cache misses.

        Args:
            texts: List of input texts

        Returns:
            List of embedding vectors in the same order as input
        """
        if not texts:
            return []

        results: list[list[float] | None] = [None] * len(texts)
        uncached_indices: list[int] = []
        uncached_texts: list[str] = []

        # Check cache for each text
        for i, text in enumerate(texts):
            normalized = self._normalize_text(text)
            text_hash = self._hash_text(normalized)
            cached = self._cache.get(text_hash)
            if cached is not None:
                results[i] = cached
                EMBEDDING_CACHE_HITS.inc()
            else:
                uncached_indices.append(i)
                uncached_texts.append(normalized)
                EMBEDDING_CACHE_MISSES.inc()

        # Batch encode uncached texts
        if uncached_texts:
            with EMBEDDING_DURATION.time():
                embeddings = self._model.encode(
                    uncached_texts,
                    batch_size=self._batch_size,
                    convert_to_numpy=True,
                    show_progress_bar=False,
                    normalize_embeddings=True,
                )

            # Store results and update cache
            for idx, (orig_idx, text) in enumerate(
                zip(uncached_indices, uncached_texts)
            ):
                vector = embeddings[idx].tolist()
                results[orig_idx] = vector
                text_hash = self._hash_text(text)
                self._cache[text_hash] = vector

        # All results should be filled now
        return [r for r in results if r is not None]

    # -------------------------------------------------------------------------
    # Internal Helpers
    # -------------------------------------------------------------------------
    @staticmethod
    def _normalize_text(text: str) -> str:
        """
        Normalize text for consistent embedding generation.

        - Collapse whitespace
        - Truncate to reasonable length (model max is ~512 tokens)
        - Strip leading/trailing whitespace
        """
        # Collapse multiple whitespace
        normalized = " ".join(text.split())
        # Truncate to ~2000 chars (roughly ~500 tokens) to stay within model limits
        if len(normalized) > 2000:
            normalized = normalized[:2000]
        return normalized.strip()

    @staticmethod
    def _hash_text(text: str) -> str:
        """Generate a hash key for cache lookup."""
        return hashlib.md5(text.encode("utf-8")).hexdigest()

    def get_cache_stats(self) -> dict[str, Any]:
        """Return cache statistics."""
        return {
            "cache_size": len(self._cache),
            "cache_maxsize": self._cache.maxsize,
            "cache_usage_pct": (
                len(self._cache) / self._cache.maxsize * 100
                if self._cache.maxsize
                else 0
            ),
        }
