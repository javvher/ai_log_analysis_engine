#!/usr/bin/env python
"""
Standalone script to fetch and analyze security artifacts from a GitLab pipeline.

Usage:
    python scripts/analyze_pipeline.py <project_id> <pipeline_id> [--json] [--pdf [file.pdf]]
    python scripts/analyze_pipeline.py 77636114 2351096171
    python scripts/analyze_pipeline.py 77636114 2351096171 --pdf report.pdf

Requires GITLAB_API_TOKEN env var (or in .env file).

Customize the PDF layout by editing:
    scripts/security_report_template.html
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Add project root to path so imports work
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dotenv import load_dotenv

load_dotenv()

import httpx

from src.analyzers.security_analyzer import SecurityAnalyzer

# PDF report template (sits next to this script)
_TEMPLATE_PATH = Path(__file__).parent / "security_report_template.html"


def _format_llm_analysis(raw: str | None) -> str:
    """
    Parse the raw LLM JSON response and return a clean, human-readable summary.

    Handles truncated JSON (common when LLM hits token limit), varied structures,
    and plain text responses.
    """
    if not raw:
        return ""

    data = _try_parse_json(raw)
    if not isinstance(data, dict):
        # Could not parse as JSON at all — return cleaned raw text
        # Strip any JSON syntax artifacts that make it unreadable
        cleaned = raw.strip()
        cleaned = re.sub(r'[{}\[\]"]+', ' ', cleaned)
        cleaned = re.sub(r'\s{2,}', ' ', cleaned)
        return cleaned.strip()

    parts: list[str] = []

    # 1. Summary
    summary = data.get("summary") or data.get("executive_summary") or ""
    if summary:
        parts.append(str(summary))

    # 2. Risk level
    risk = data.get("risk_level") or data.get("overall_risk") or ""
    if risk:
        parts.append(f"Risk level: {str(risk).upper()}")

    # 3. Collect all action-like items from any key in the response
    actions: list[dict] = []
    _collect_actions(data, actions)

    # Deduplicate by title
    seen_titles: set[str] = set()
    unique_actions: list[dict] = []
    for act in actions:
        title = str(act.get("title", act.get("description", "")))
        if title and title not in seen_titles:
            seen_titles.add(title)
            unique_actions.append(act)

    if unique_actions:
        parts.append("Priority actions:")
        for i, act in enumerate(unique_actions[:5], 1):
            sev = act.get("severity", act.get("risk_level", ""))
            title = act.get("title", act.get("description", ""))
            remediation = act.get("remediation", act.get("fix", ""))
            effort = act.get("estimated_effort", "")
            line = f"  {i}. [{str(sev).upper()}] {title}" if sev else f"  {i}. {title}"
            if remediation:
                line += f"\n     → {remediation}"
            if effort:
                line += f" (effort: {effort})"
            parts.append(line)

    # 4. Recommendations
    recs = data.get("recommendations", [])
    if isinstance(recs, list) and recs:
        parts.append("Recommendations:")
        for rec in recs[:5]:
            if isinstance(rec, str):
                parts.append(f"  • {rec}")

    # 5. Compliance notes
    compliance = data.get("compliance_notes") or ""
    if compliance:
        parts.append(f"Compliance: {str(compliance)}")

    return "\n".join(parts) if parts else raw.strip()


def _collect_actions(obj: Any, actions: list[dict], depth: int = 0) -> None:
    """Recursively collect action-like dicts from any nested structure."""
    if depth > 5:
        return
    if isinstance(obj, dict):
        # If this dict looks like an action (has title or description), collect it
        if obj.get("title") or obj.get("description"):
            actions.append(obj)
        else:
            # Recurse into values
            for v in obj.values():
                _collect_actions(v, actions, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _collect_actions(item, actions, depth + 1)


def _try_parse_json(raw: str) -> dict | None:
    """Try to parse JSON, including truncated/malformed JSON from LLMs."""
    text = raw.strip()

    # 1. Direct parse
    try:
        result = json.loads(text)
        if isinstance(result, dict):
            return result
    except json.JSONDecodeError:
        pass

    # 2. Extract from markdown code block
    match = re.search(r"```(?:json)?\s*\n?(.*?)\n?\s*```", text, re.DOTALL)
    if match:
        try:
            result = json.loads(match.group(1))
            if isinstance(result, dict):
                return result
        except json.JSONDecodeError:
            pass

    # 3. Find outermost { ... } with proper brace counting
    start = text.find("{")
    if start == -1:
        return None

    depth = 0
    in_string = False
    escape_next = False
    end = -1
    for i in range(start, len(text)):
        ch = text[i]
        if escape_next:
            escape_next = False
            continue
        if ch == "\\":
            escape_next = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = i
                break

    if end != -1:
        candidate = text[start : end + 1]
        # Try as-is
        try:
            result = json.loads(candidate)
            if isinstance(result, dict):
                return result
        except json.JSONDecodeError:
            pass
        # Try fixing trailing commas
        cleaned = re.sub(r",\s*([}\]])", r"\1", candidate)
        try:
            result = json.loads(cleaned)
            if isinstance(result, dict):
                return result
        except json.JSONDecodeError:
            pass

    # 4. Truncated JSON — try to repair by closing open brackets/braces
    candidate = text[start:]
    # Remove trailing incomplete key-value (after last comma or colon)
    candidate = re.sub(r',\s*"[^"]*"?\s*:?\s*"?[^"{}\[\]]*$', '', candidate)
    # Count and close open brackets
    open_braces = candidate.count("{") - candidate.count("}")
    open_brackets = candidate.count("[") - candidate.count("]")
    if open_braces > 0 or open_brackets > 0:
        candidate += "]" * max(0, open_brackets) + "}" * max(0, open_braces)
        # Fix trailing commas before closing
        candidate = re.sub(r",\s*([}\]])", r"\1", candidate)
        try:
            result = json.loads(candidate)
            if isinstance(result, dict):
                return result
        except json.JSONDecodeError:
            pass

    return None


def generate_pdf_bytes(results: list[dict], project_name: str, pipeline_id: int) -> bytes:
    """
    Render the Jinja2 HTML template and return the PDF as bytes.

    Can be used both by the CLI (write to file) and by the API (return as download).

    Customize the output by editing:
        scripts/security_report_template.html  ← layout + CSS
    """
    import base64
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    from weasyprint import HTML

    template_dir = _TEMPLATE_PATH.parent.resolve()

    # Embed the logo as a base64 data URI
    logo_path = template_dir / "sopralogo.png"
    if logo_path.exists():
        logo_b64 = base64.b64encode(logo_path.read_bytes()).decode()
        logo_src = f"data:image/png;base64,{logo_b64}"
    else:
        logo_src = ""

    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html"]),
    )
    template = env.get_template(_TEMPLATE_PATH.name)

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    html_string = template.render(
        project_name=project_name,
        pipeline_id=pipeline_id,
        generated_at=generated_at,
        results=results,
        logo_src=logo_src,
    )

    return HTML(string=html_string, base_url=str(template_dir)).write_pdf()


def generate_pdf(results: list[dict], output_path: str, project_name: str, pipeline_id: int) -> None:
    """CLI wrapper: generate PDF and write to disk."""
    try:
        pdf_bytes = generate_pdf_bytes(results, project_name, pipeline_id)
    except ImportError as exc:
        print(f"\nERROR: Missing PDF dependency — {exc}")
        print("Run:  pip install weasyprint jinja2")
        sys.exit(1)

    try:
        with open(output_path, "wb") as f:
            f.write(pdf_bytes)
        print(f"\n✓ PDF report saved → {output_path}")
    except Exception as exc:
        print(f"\nERROR: PDF generation failed — {exc}")
        sys.exit(1)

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

    # Load config so the analyzer can reach Ollama with the right URL/model
    # Priority: config.analysis.yaml (for this script) → CONFIG_PATH env var → config.yaml
    config_dir = Path(__file__).resolve().parent.parent / "config"
    
    # Try config.analysis.yaml first (optimized for pipeline analysis)
    analysis_config = config_dir / "config.analysis.yaml"
    if analysis_config.exists():
        config_path = str(analysis_config)
    else:
        # Fall back to CONFIG_PATH or config.yaml
        config_path = os.environ.get(
            "CONFIG_PATH",
            str(config_dir / "config.yaml"),
        )
    
    try:
        import yaml as _yaml
        with open(config_path, "r", encoding="utf-8") as _f:
            config = _yaml.safe_load(_f) or {}
    except Exception:
        config = {}

    analyzer = SecurityAnalyzer(config=config)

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
                    print("    Top actions:")
                    for action in analysis.priority_actions[:5]:
                        sev = action.get("severity", action.get("risk_level", "N/A"))
                        title = action.get("title", action.get("description", "No title"))
                        if isinstance(sev, str):
                            sev = sev.upper()
                        print(f"      [{sev}] {title}")
                        remediation = action.get("remediation", action.get("fix", ""))
                        if remediation:
                            print(f"           → {remediation}")

                if analysis.recommendations:
                    print(f"    Recommendations:")
                    for rec in analysis.recommendations[:3]:
                        print(f"      • {rec}")

                if analysis.llm_analysis:
                    print(f"\n    [LLM Analysis]")
                    print(f"    {analysis.summary}")

                all_results.append({
                    "job": job["name"],
                    "stage": job["stage"],
                    "scan_type": scan_type,
                    "artifact": filename,
                    "risk_level": analysis.risk_level.value,
                    "findings_total": sum(analysis.total_findings.values()) if isinstance(analysis.total_findings, dict) else analysis.total_findings,
                    "findings_by_severity": analysis.total_findings if isinstance(analysis.total_findings, dict) else {},
                    "summary": analysis.summary,
                    "priority_actions": analysis.priority_actions,
                    "recommendations": analysis.recommendations,
                    "llm_analysis": _format_llm_analysis(analysis.llm_analysis),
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
                      f"({r['findings_total']} findings)")
        print(f"{'='*60}\n")

        # 4. Optionally dump JSON
        if "--json" in sys.argv:
            # Strip non-serialisable objects before dumping
            json_safe = [
                {k: v for k, v in r.items() if k != "llm_analysis"}
                for r in all_results
            ]
            print(json.dumps(json_safe, indent=2))

        # 5. Optionally generate PDF
        if "--pdf" in sys.argv:
            idx = sys.argv.index("--pdf")
            explicit = (
                sys.argv[idx + 1]
                if idx + 1 < len(sys.argv) and not sys.argv[idx + 1].startswith("--")
                else None
            )
            if explicit:
                pdf_path = explicit
            else:
                # Default to the user's Downloads folder
                downloads = Path.home() / "Downloads"
                downloads.mkdir(parents=True, exist_ok=True)
                pdf_path = str(downloads / f"security_report_{pipeline_id}.pdf")

            if total_artifacts == 0:
                print("\nNo artifacts found — skipping PDF generation.")
            else:
                generate_pdf(all_results, pdf_path, project_name=f"project-{project_id}", pipeline_id=pipeline_id)
                # Auto-open the PDF in the default viewer
                import webbrowser
                webbrowser.open(str(Path(pdf_path).resolve()))


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"Usage: python {sys.argv[0]} <project_id> <pipeline_id> [--json] [--pdf [file.pdf]]")
        print(f"Example: python {sys.argv[0]} 77636114 2351096171 --pdf report.pdf")
        sys.exit(1)

    asyncio.run(main(int(sys.argv[1]), int(sys.argv[2])))