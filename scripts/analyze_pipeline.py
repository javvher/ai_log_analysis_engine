#!/usr/bin/env python
"""
Standalone script to fetch and analyze security artifacts from a GitLab pipeline.

Usage:
    python scripts/analyze_pipeline.py <project_id> <pipeline_id>
    python scripts/analyze_pipeline.py 77636114 2351096171

Requires GITLAB_API_TOKEN env var (or in .env file).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

# Add project root to path so imports work
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dotenv import load_dotenv

load_dotenv()

import httpx

from src.analyzers.security_analyzer import SecurityAnalyzer

# Same artifact filenames as gitlab_client.py
SECURITY_ARTIFACT_FILES: dict[str, str] = {
    "trivy": "trivy-image-report.json",
    "owasp_zap": "report.json",
    "sonarqube": "sonarqube-report.json",
}

SECURITY_ARTIFACT_FALLBACKS: dict[str, list[str]] = {
    "trivy": ["trivy-fs-report.json", "trivy-report.json", "gl-container-scanning-report.json"],
    "owasp_zap": ["report.xml", "zap-report.json", "gl-dast-report.json"],
    "sonarqube": ["gl-sast-sonarqube-report.json", "sonar-report.json"],
}


async def get_pipeline_jobs(
    client: httpx.AsyncClient, project_id: int, pipeline_id: int
) -> list[dict]:
    """Fetch all jobs for a pipeline."""
    url = f"/api/v4/projects/{project_id}/pipelines/{pipeline_id}/jobs"
    resp = await client.get(url, params={"per_page": 100})
    resp.raise_for_status()
    return resp.json()


async def try_download_artifact(
    client: httpx.AsyncClient, project_id: int, job_id: int, filename: str
) -> str | None:
    """Download a single artifact file. Returns content or None if not found."""
    url = f"/api/v4/projects/{project_id}/jobs/{job_id}/artifacts/{filename}"
    try:
        resp = await client.get(url)
        if resp.status_code == 200:
            return resp.text
    except Exception:
        pass
    return None


async def scan_job_for_artifacts(
    client: httpx.AsyncClient, project_id: int, job_id: int
) -> dict[str, tuple[str, str]]:
    """Try all known security artifact filenames for a job."""
    found: dict[str, tuple[str, str]] = {}

    for scan_type, primary in SECURITY_ARTIFACT_FILES.items():
        candidates = [primary] + SECURITY_ARTIFACT_FALLBACKS.get(scan_type, [])
        for filename in candidates:
            content = await try_download_artifact(client, project_id, job_id, filename)
            if content:
                found[scan_type] = (filename, content)
                break

    return found


async def main(project_id: int, pipeline_id: int) -> None:
    token = os.environ.get("GITLAB_API_TOKEN", "")
    if not token:
        print("ERROR: GITLAB_API_TOKEN not set. Export it or add to .env")
        sys.exit(1)

    base_url = os.environ.get("GITLAB_URL", "https://gitlab.com")
    analyzer = SecurityAnalyzer()

    async with httpx.AsyncClient(
        base_url=base_url,
        headers={"PRIVATE-TOKEN": token},
        timeout=30.0,
    ) as client:
        # 1. List all jobs in the pipeline
        print(f"\n{'='*60}")
        print(f"  Pipeline {pipeline_id}  •  Project {project_id}")
        print(f"{'='*60}\n")

        jobs = await get_pipeline_jobs(client, project_id, pipeline_id)
        print(f"Found {len(jobs)} jobs in pipeline\n")

        for job in jobs:
            print(f"  [{job['status']:>8}]  {job['stage']} / {job['name']}  (id={job['id']})")
        print()

        # 2. Scan every job for security artifacts
        total_artifacts = 0
        all_results: list[dict] = []

        for job in jobs:
            artifacts = await scan_job_for_artifacts(client, project_id, job["id"])
            if not artifacts:
                continue

            total_artifacts += len(artifacts)
            print(f"{'─'*60}")
            print(f"Job: {job['name']}  (stage: {job['stage']})")

            for scan_type, (filename, content) in artifacts.items():
                print(f"\n  ▸ Found {scan_type} artifact: {filename}")

                # Parse
                if scan_type == "trivy":
                    scan_result = analyzer.parse_trivy_report(content)
                elif scan_type == "owasp_zap":
                    fmt = "xml" if filename.endswith(".xml") else "json"
                    scan_result = analyzer.parse_zap_report(content, format=fmt)
                elif scan_type == "sonarqube":
                    scan_result = analyzer.parse_sonarqube_report(content)
                else:
                    continue

                # Aggregate — use LLM if available, else static fallback
                analysis = await analyzer.analyze_with_llm(scan_result)

                print(f"    Risk level : {analysis.risk_level.value.upper()}")
                print(f"    Findings   : {analysis.total_findings}")
                print(f"    Summary    : {analysis.summary}")

                if analysis.priority_actions:
                    print(f"    Top actions:")
                    for action in analysis.priority_actions[:5]:
                        print(f"      [{action['severity'].upper()}] {action['title']}")
                        if action.get("remediation"):
                            print(f"           → {action['remediation']}")

                if analysis.recommendations:
                    print(f"    Recommendations:")
                    for rec in analysis.recommendations[:3]:
                        print(f"      • {rec}")

                if analysis.llm_analysis:
                    print(f"\n    [LLM Analysis]")
                    print(f"    {analysis.summary}")

                all_results.append({
                    "job": job["name"],
                    "scan_type": scan_type,
                    "artifact": filename,
                    "risk_level": analysis.risk_level.value,
                    "total_findings": analysis.total_findings,
                    "priority_actions_count": len(analysis.priority_actions),
                })

        # 3. Summary
        print(f"\n{'='*60}")
        if total_artifacts == 0:
            print("  No security artifacts found in any job.")
            print("  This means your CI jobs don't produce Trivy/ZAP/SonarQube reports,")
            print("  or the artifact filenames don't match the expected patterns.")
        else:
            print(f"  Analyzed {total_artifacts} security artifact(s)")
            for r in all_results:
                print(f"    {r['job']}: {r['scan_type']} → {r['risk_level'].upper()} "
                      f"({sum(r['total_findings'].values())} findings)")
        print(f"{'='*60}\n")

        # 4. Optionally dump JSON
        if "--json" in sys.argv:
            print(json.dumps(all_results, indent=2))


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"Usage: python {sys.argv[0]} <project_id> <pipeline_id> [--json]")
        print(f"Example: python {sys.argv[0]} 77636114 2351096171")
        sys.exit(1)

    asyncio.run(main(int(sys.argv[1]), int(sys.argv[2])))