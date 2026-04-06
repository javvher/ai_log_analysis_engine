"""
GitLab API client for fetching job logs and security artifacts.

Used by the webhook handler to retrieve real CI data so the analyzer
works on actual error output rather than fabricated summary strings.
"""

from __future__ import annotations

import os
from typing import Any

import httpx

from src.utils.logger import get_logger

logger = get_logger("gitlab_client")

# Security artifact filenames recognized by the analyzer
# Keys match the ScanType enum values used by SecurityAnalyzer
SECURITY_ARTIFACT_FILES: dict[str, str] = {
    "trivy": "trivy-image-report.json",
    "owasp_zap": "report.json",
    "sonarqube": "sonarqube-report.json",
}

# Fallback filenames to try if the primary name isn't found
SECURITY_ARTIFACT_FALLBACKS: dict[str, list[str]] = {
    "trivy": ["trivy-fs-report.json", "trivy-report.json", "gl-container-scanning-report.json"],
    "owasp_zap": ["report.xml", "zap-report.json", "gl-dast-report.json"],
    "sonarqube": ["gl-sast-sonarqube-report.json", "sonar-report.json"],
}


class GitLabClient:
    """
    Lightweight async GitLab API client.

    Covers only what the webhook handler needs:
    - Fetching job/trace logs
    - Listing and downloading job artifacts
    """

    def __init__(self, config: dict[str, Any]) -> None:
        gitlab_cfg = config.get("alerting", {}).get("gitlab", {})
        self._base_url = os.environ.get(
            "GITLAB_URL", gitlab_cfg.get("url", "https://gitlab.com")
        ).rstrip("/")
        self._token = os.environ.get("GITLAB_API_TOKEN", "")
        self._timeout = 30.0
        self._http: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._http is None or self._http.is_closed:
            headers = {}
            if self._token:
                headers["PRIVATE-TOKEN"] = self._token
            self._http = httpx.AsyncClient(
                base_url=self._base_url,
                headers=headers,
                timeout=self._timeout,
            )
        return self._http

    async def close(self) -> None:
        if self._http and not self._http.is_closed:
            await self._http.aclose()

    @property
    def is_configured(self) -> bool:
        """True if a GitLab URL and token are available."""
        return bool(self._base_url and self._token)

    # -------------------------------------------------------------------------
    # Job logs
    # -------------------------------------------------------------------------
    async def get_job_log(self, project_id: int, job_id: int) -> str | None:
        """
        Fetch the raw trace log for a GitLab CI job.

        API: GET /api/v4/projects/{project_id}/jobs/{job_id}/trace

        Returns the last 8 000 characters to stay within LLM context limits.
        Returns None if the request fails or the token is not configured.
        """
        if not self.is_configured:
            logger.warning("GitLab token not configured, cannot fetch job log")
            return None

        client = await self._get_client()
        url = f"/api/v4/projects/{project_id}/jobs/{job_id}/trace"
        logger.info(
            "Fetching job log from GitLab",
            extra={
                "url": f"{self._base_url}{url}",
                "project_id": project_id,
                "job_id": job_id,
            },
        )
        try:
            response = await client.get(url)
            response.raise_for_status()
            log_text = response.text
            logger.info(
                "Job log fetched successfully",
                extra={"job_id": job_id, "log_length": len(log_text)},
            )
            # Return the tail — the most relevant part is at the end
            return log_text[-8000:] if len(log_text) > 8000 else log_text
        except httpx.HTTPStatusError as exc:
            logger.warning(
                "Failed to fetch job log",
                extra={
                    "project_id": project_id,
                    "job_id": job_id,
                    "status": exc.response.status_code,
                },
            )
            return None
        except Exception as exc:
            logger.error(
                "Error fetching job log",
                extra={"project_id": project_id, "job_id": job_id, "error": str(exc)},
            )
            return None

    # -------------------------------------------------------------------------
    # Security artifacts
    # -------------------------------------------------------------------------
    async def get_security_artifacts(
        self, project_id: int, job_id: int
    ) -> dict[str, tuple[str, str]]:
        """
        Download security scan artifacts produced by a CI job.

        Tries known filenames for Trivy, OWASP ZAP, and SonarQube reports.
        Returns a dict of {scan_type: (filename, content)} for each artifact found.

        API: GET /api/v4/projects/{project_id}/jobs/{job_id}/artifacts/{path}
        """
        if not self.is_configured:
            return {}

        found: dict[str, tuple[str, str]] = {}
        client = await self._get_client()

        for scan_type, primary_filename in SECURITY_ARTIFACT_FILES.items():
            candidates = [primary_filename] + SECURITY_ARTIFACT_FALLBACKS.get(scan_type, [])
            for filename in candidates:
                url = f"/api/v4/projects/{project_id}/jobs/{job_id}/artifacts/{filename}"
                try:
                    response = await client.get(url)
                    if response.status_code == 200:
                        found[scan_type] = (filename, response.text)
                        logger.info(
                            "Security artifact found",
                            extra={
                                "scan_type": scan_type,
                                "filename": filename,
                                "job_id": job_id,
                            },
                        )
                        break  # Found this scan type, move on to the next
                    # 404 is expected — artifact not present, try next filename
                except Exception as exc:
                    logger.debug(
                        "Artifact fetch error",
                        extra={"filename": filename, "error": str(exc)},
                    )

        return found

    async def list_job_artifacts(
        self, project_id: int, job_id: int
    ) -> list[dict[str, Any]]:
        """
        List all artifacts for a job using the artifacts metadata endpoint.

        Useful for discovering artifact filenames dynamically.
        """
        if not self.is_configured:
            return []

        client = await self._get_client()
        url = f"/api/v4/projects/{project_id}/jobs/{job_id}/artifacts"
        try:
            response = await client.get(url)
            response.raise_for_status()
            return response.json() if isinstance(response.json(), list) else []
        except Exception:
            return []
