"""
Qdrant vector database client for the AI Log Analyzer.

Handles:
- Collection creation and management
- Vector similarity search with metadata filtering
- Batch upsert operations for storing analyzed log vectors
- Health checks and collection statistics
"""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from qdrant_client import QdrantClient
from qdrant_client.http import models as qmodels
from qdrant_client.http.exceptions import UnexpectedResponse
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from src.schemas.models import SimilarCase, VectorEntry, VectorSearchResult
from src.utils.logger import get_logger
from src.utils.metrics import (
    COMPONENT_HEALTH,
    VECTOR_DB_SIZE,
    VECTOR_SEARCH_DURATION,
    VECTOR_UPSERT_DURATION,
)

logger = get_logger("vector_db")


class VectorDBClient:
    """
    Qdrant vector database client with collection management,
    similarity search, and batch upsert capabilities.
    """

    def __init__(self, config: dict[str, Any]) -> None:
        """
        Initialize client from service configuration.

        Args:
            config: Qdrant section of config.yaml
        """
        self._config = config
        host = os.environ.get("QDRANT_HOST", config.get("host", "qdrant"))
        port = int(os.environ.get("QDRANT_PORT", config.get("port", 6333)))

        self._client = QdrantClient(
            host=host,
            port=port,
            timeout=config.get("timeout", 30),
            prefer_grpc=False,
        )
        self._collection_name = config.get("collection_name", "log_analysis")
        self._vector_size = config.get("vector_size", 384)
        self._distance = config.get("distance", "Cosine")
        self._hnsw_config = config.get("hnsw", {})
        self._search_config = config.get("search", {})

        logger.info(
            "Qdrant client initialized",
            extra={
                "host": host,
                "port": port,
                "collection": self._collection_name,
                "vector_size": self._vector_size,
            },
        )

    # -------------------------------------------------------------------------
    # Lifecycle
    # -------------------------------------------------------------------------
    async def initialize(self) -> None:
        """Create collection and indices if they don't exist."""
        await self._ensure_collection()
        await self._update_size_metric()

    async def health_check(self) -> bool:
        """Check Qdrant service health."""
        try:
            # Qdrant client is synchronous; run in executor to avoid blocking the event loop
            collections = await asyncio.to_thread(self._client.get_collections)
            healthy = any(
                c.name == self._collection_name for c in collections.collections
            )
            COMPONENT_HEALTH.labels(component="qdrant").set(1 if healthy else 0)
            return healthy
        except Exception as exc:
            logger.error("Qdrant health check failed", extra={"error": str(exc)})
            COMPONENT_HEALTH.labels(component="qdrant").set(0)
            return False

    def close(self) -> None:
        """Close the Qdrant client."""
        self._client.close()
        logger.info("Qdrant client closed")

    # -------------------------------------------------------------------------
    # Collection Management
    # -------------------------------------------------------------------------
    async def _ensure_collection(self) -> None:
        """Create the collection with HNSW indexing if it doesn't exist."""
        try:
            collections = await asyncio.to_thread(self._client.get_collections)
            exists = any(
                c.name == self._collection_name for c in collections.collections
            )

            if not exists:
                # Map distance string to enum
                distance_map = {
                    "Cosine": qmodels.Distance.COSINE,
                    "Euclid": qmodels.Distance.EUCLID,
                    "Dot": qmodels.Distance.DOT,
                }
                distance = distance_map.get(self._distance, qmodels.Distance.COSINE)

                await asyncio.to_thread(
                    self._client.create_collection,
                    collection_name=self._collection_name,
                    vectors_config=qmodels.VectorParams(
                        size=self._vector_size,
                        distance=distance,
                    ),
                    hnsw_config=qmodels.HnswConfigDiff(
                        m=self._hnsw_config.get("m", 16),
                        ef_construct=self._hnsw_config.get("ef_construct", 100),
                        full_scan_threshold=self._hnsw_config.get(
                            "full_scan_threshold", 10000
                        ),
                    ),
                    optimizers_config=qmodels.OptimizersConfigDiff(
                        indexing_threshold=20000,
                    ),
                )

                # Create payload indexes for filtering
                for field_name, field_type in [
                    ("category", qmodels.PayloadSchemaType.KEYWORD),
                    ("severity", qmodels.PayloadSchemaType.KEYWORD),
                    ("stage", qmodels.PayloadSchemaType.KEYWORD),
                    ("error_type", qmodels.PayloadSchemaType.KEYWORD),
                    ("timestamp", qmodels.PayloadSchemaType.DATETIME),
                    ("pipeline_id", qmodels.PayloadSchemaType.KEYWORD),
                ]:
                    await asyncio.to_thread(
                        self._client.create_payload_index,
                        collection_name=self._collection_name,
                        field_name=field_name,
                        field_schema=field_type,
                    )

                logger.info(
                    "Created Qdrant collection with HNSW indexing",
                    extra={
                        "collection": self._collection_name,
                        "vector_size": self._vector_size,
                        "distance": self._distance,
                    },
                )
            else:
                logger.info(
                    "Qdrant collection already exists",
                    extra={"collection": self._collection_name},
                )

        except Exception as exc:
            logger.error(
                "Failed to ensure Qdrant collection",
                extra={"error": str(exc)},
            )
            raise

    async def _update_size_metric(self) -> None:
        """Update the vector DB size Prometheus metric."""
        try:
            info = await asyncio.to_thread(
                self._client.get_collection, self._collection_name
            )
            size = info.points_count or 0
            VECTOR_DB_SIZE.labels(collection=self._collection_name).set(size)
        except Exception:
            pass

    # -------------------------------------------------------------------------
    # Search Operations
    # -------------------------------------------------------------------------
    @retry(
        stop=stop_after_attempt(2),
        wait=wait_exponential(multiplier=0.5, min=0.5, max=5),
        retry=retry_if_exception_type(Exception),
    )
    async def search_similar(
        self,
        vector: list[float],
        top_k: int | None = None,
        score_threshold: float | None = None,
        filters: dict[str, Any] | None = None,
    ) -> list[SimilarCase]:
        """
        Search for similar vectors using approximate nearest neighbors.

        Args:
            vector: Query vector (384 dimensions for all-MiniLM-L6-v2)
            top_k: Number of results to return
            score_threshold: Minimum similarity score
            filters: Metadata filters (e.g., {"category": "docker"})

        Returns:
            List of similar cases ordered by similarity score
        """
        top_k = top_k or self._search_config.get("top_k", 5)
        score_threshold = score_threshold or self._search_config.get(
            "score_threshold", 0.65
        )

        # Build Qdrant filter from dict
        query_filter = self._build_filter(filters) if filters else None

        with VECTOR_SEARCH_DURATION.time():
            try:
                results = await asyncio.to_thread(
                    self._client.query_points,
                    collection_name=self._collection_name,
                    query=vector,
                    query_filter=query_filter,
                    limit=top_k,
                    score_threshold=score_threshold,
                    search_params=qmodels.SearchParams(
                        hnsw_ef=self._search_config.get("ef", 128),
                        exact=False,
                    ),
                    with_payload=True,
                )

                similar_cases: list[SimilarCase] = []
                for point in results.points:
                    payload = point.payload or {}
                    ts = payload.get("timestamp")
                    timestamp = None
                    if ts:
                        try:
                            timestamp = datetime.fromisoformat(str(ts))
                        except (ValueError, TypeError):
                            pass

                    similar_cases.append(
                        SimilarCase(
                            id=str(point.id),
                            score=point.score if point.score is not None else 0.0,
                            root_cause=payload.get("root_cause", ""),
                            solution=payload.get("solution", ""),
                            severity=payload.get("severity", "medium"),
                            timestamp=timestamp,
                            metadata=payload,
                        )
                    )

                logger.debug(
                    "Vector search completed",
                    extra={
                        "results": len(similar_cases),
                        "top_score": similar_cases[0].score if similar_cases else 0,
                    },
                )
                return similar_cases

            except UnexpectedResponse as exc:
                logger.error(
                    "Qdrant search failed",
                    extra={"error": str(exc), "status": getattr(exc, "status_code", None)},
                )
                raise
            except Exception as exc:
                logger.error("Vector search error", extra={"error": str(exc)})
                raise

    # -------------------------------------------------------------------------
    # Write Operations
    # -------------------------------------------------------------------------
    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        retry=retry_if_exception_type(Exception),
    )
    async def upsert(
        self,
        vector: list[float],
        payload: dict[str, Any],
        point_id: str | None = None,
    ) -> str:
        """
        Insert or update a single vector with payload.

        Args:
            vector: Embedding vector
            payload: Metadata to store with the vector
            point_id: Optional ID (generated if not provided)

        Returns:
            The point ID
        """
        point_id = point_id or str(uuid.uuid4())

        # Ensure timestamp is serializable
        if "timestamp" in payload and isinstance(payload["timestamp"], datetime):
            payload["timestamp"] = payload["timestamp"].isoformat()

        with VECTOR_UPSERT_DURATION.time():
            await asyncio.to_thread(
                self._client.upsert,
                collection_name=self._collection_name,
                points=[
                    qmodels.PointStruct(
                        id=point_id,
                        vector=vector,
                        payload=payload,
                    )
                ],
            )

        logger.debug("Vector upserted", extra={"point_id": point_id})
        await self._update_size_metric()
        return point_id

    async def batch_upsert(self, entries: list[VectorEntry]) -> int:
        """
        Batch upsert multiple vectors.

        Args:
            entries: List of VectorEntry objects

        Returns:
            Number of successfully upserted entries
        """
        if not entries:
            return 0

        points = []
        for entry in entries:
            payload = entry.payload.copy()
            if "timestamp" in payload and isinstance(payload["timestamp"], datetime):
                payload["timestamp"] = payload["timestamp"].isoformat()

            points.append(
                qmodels.PointStruct(
                    id=entry.id,
                    vector=entry.vector,
                    payload=payload,
                )
            )

        try:
            # Batch in chunks of 100 for memory efficiency
            chunk_size = 100
            total_upserted = 0

            for i in range(0, len(points), chunk_size):
                chunk = points[i : i + chunk_size]
                with VECTOR_UPSERT_DURATION.time():
                    await asyncio.to_thread(
                        self._client.upsert,
                        collection_name=self._collection_name,
                        points=chunk,
                    )
                total_upserted += len(chunk)

            logger.info(
                "Batch upsert completed",
                extra={"total": total_upserted},
            )
            await self._update_size_metric()
            return total_upserted

        except Exception as exc:
            logger.error("Batch upsert failed", extra={"error": str(exc)})
            raise

    # -------------------------------------------------------------------------
    # Collection Info
    # -------------------------------------------------------------------------
    async def get_collection_size(self) -> int:
        """Get the number of points/vectors in the collection."""
        try:
            info = await asyncio.to_thread(
                self._client.get_collection, self._collection_name
            )
            return info.points_count or 0
        except Exception:
            return 0

    async def get_collection_info(self) -> dict[str, Any]:
        """Get detailed collection information."""
        try:
            info = await asyncio.to_thread(
                self._client.get_collection, self._collection_name
            )
            return {
                "name": self._collection_name,
                "points_count": info.points_count,
                "vectors_count": info.vectors_count,
                "indexed_vectors_count": info.indexed_vectors_count,
                "status": str(info.status),
                "optimizer_status": str(info.optimizer_status),
            }
        except Exception as exc:
            logger.error("Failed to get collection info", extra={"error": str(exc)})
            return {"name": self._collection_name, "error": str(exc)}

    # -------------------------------------------------------------------------
    # Internal Helpers
    # -------------------------------------------------------------------------
    @staticmethod
    def _build_filter(filters: dict[str, Any]) -> qmodels.Filter:
        """
        Build a Qdrant filter from a simple dict.

        Supports:
        - Exact match: {"category": "docker"}
        - Date range: {"timestamp_gte": "2024-01-01T00:00:00Z"}
        """
        conditions: list[qmodels.Condition] = []

        for key, value in filters.items():
            if key.endswith("_gte"):
                field = key[:-4]
                conditions.append(
                    qmodels.FieldCondition(
                        key=field,
                        range=qmodels.Range(gte=value),
                    )
                )
            elif key.endswith("_lte"):
                field = key[:-4]
                conditions.append(
                    qmodels.FieldCondition(
                        key=field,
                        range=qmodels.Range(lte=value),
                    )
                )
            else:
                if isinstance(value, list):
                    conditions.append(
                        qmodels.FieldCondition(
                            key=key,
                            match=qmodels.MatchAny(any=value),
                        )
                    )
                else:
                    conditions.append(
                        qmodels.FieldCondition(
                            key=key,
                            match=qmodels.MatchValue(value=value),
                        )
                    )

        return qmodels.Filter(must=conditions)
