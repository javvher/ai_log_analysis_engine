"""
Security scan analyzer for Trivy, OWASP ZAP, and SonarQube reports.

Parses scan outputs, aggregates findings by severity, and optionally
sends results to the LLM for prioritized remediation guidance.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import httpx
import yaml

from src.schemas.models import (
    ScanType,
    SecurityAnalysisResult,
    SecurityScanResult,
    Severity,
    Vulnerability,
)
from src.utils.logger import get_logger
from src.utils.metrics import SECURITY_SCANS, VULNERABILITIES_FOUND

logger = get_logger("security_analyzer")


class SecurityAnalyzer:
    """
    Parses and aggregates security scan reports from multiple tools.

    Supported formats:
    - Trivy: JSON output
    - OWASP ZAP: JSON, XML, or HTML (basic)
    - SonarQube: JSON quality gate API response
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self._config = config or {}

    # -------------------------------------------------------------------------
    # Trivy
    # -------------------------------------------------------------------------
    def parse_trivy_report(self, report_content: str) -> SecurityScanResult:
        """
        Parse a Trivy JSON vulnerability scan report.

        Expected format: `trivy image --format json <image>`

        Args:
            report_content: Raw JSON string from Trivy

        Returns:
            SecurityScanResult with parsed vulnerabilities
        """
        SECURITY_SCANS.labels(scan_type="trivy").inc()

        try:
            data = json.loads(report_content)
        except json.JSONDecodeError as exc:
            logger.error("Failed to parse Trivy JSON", extra={"error": str(exc)})
            return SecurityScanResult(
                scan_type=ScanType.TRIVY,
                target="unknown",
                summary={"error": 1},
            )

        vulnerabilities: list[Vulnerability] = []
        summary: dict[str, int] = {
            "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0
        }

        # Trivy output has a "Results" array with per-target findings
        results = data.get("Results", [])
        artifact_name = data.get("ArtifactName", "unknown")

        for result_block in results:
            target = result_block.get("Target", "")
            vulns = result_block.get("Vulnerabilities", []) or []

            for v in vulns:
                sev_str = v.get("Severity", "UNKNOWN").upper()
                # Map to our Severity enum
                severity_map = {
                    "CRITICAL": Severity.CRITICAL,
                    "HIGH": Severity.HIGH,
                    "MEDIUM": Severity.MEDIUM,
                    "LOW": Severity.LOW,
                }
                severity = severity_map.get(sev_str, Severity.INFO)
                summary[sev_str] = summary.get(sev_str, 0) + 1
                VULNERABILITIES_FOUND.labels(
                    severity=severity.value, scan_type="trivy"
                ).inc()

                vuln = Vulnerability(
                    id=v.get("VulnerabilityID", ""),
                    cve_id=v.get("VulnerabilityID", ""),
                    title=v.get("Title", v.get("VulnerabilityID", "Unknown")),
                    severity=severity,
                    description=v.get("Description", "")[:500],
                    package_name=v.get("PkgName", ""),
                    installed_version=v.get("InstalledVersion", ""),
                    fixed_version=v.get("FixedVersion", ""),
                    scan_type=ScanType.TRIVY,
                    target=target,
                    url=v.get("PrimaryURL", ""),
                    cvss_score=self._extract_cvss_score(v),
                )
                vulnerabilities.append(vuln)

        return SecurityScanResult(
            scan_type=ScanType.TRIVY,
            target=artifact_name,
            vulnerabilities=vulnerabilities,
            summary=summary,
            raw_report=data,
        )

    @staticmethod
    def _extract_cvss_score(vuln_data: dict[str, Any]) -> float | None:
        """Extract the highest CVSS score from Trivy vulnerability data."""
        cvss = vuln_data.get("CVSS", {})
        scores: list[float] = []
        for source_data in cvss.values():
            if isinstance(source_data, dict):
                for score_key in ("V3Score", "V2Score"):
                    if score_key in source_data:
                        try:
                            scores.append(float(source_data[score_key]))
                        except (ValueError, TypeError):
                            pass
        return max(scores) if scores else None

    # -------------------------------------------------------------------------
    # OWASP ZAP
    # -------------------------------------------------------------------------
    def parse_zap_report(
        self, report_content: str, format: str = "json"
    ) -> SecurityScanResult:
        """
        Parse an OWASP ZAP scan report.

        Args:
            report_content: Raw report string
            format: 'json' or 'xml'

        Returns:
            SecurityScanResult with parsed findings
        """
        SECURITY_SCANS.labels(scan_type="owasp_zap").inc()

        if format == "json":
            return self._parse_zap_json(report_content)
        elif format == "xml":
            return self._parse_zap_xml(report_content)
        else:
            logger.warning("Unsupported ZAP format, attempting JSON", extra={"format": format})
            return self._parse_zap_json(report_content)

    def _parse_zap_json(self, content: str) -> SecurityScanResult:
        """Parse ZAP JSON report."""
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            logger.error("Failed to parse ZAP JSON", extra={"error": str(exc)})
            return SecurityScanResult(
                scan_type=ScanType.OWASP_ZAP,
                target="unknown",
                summary={"error": 1},
            )

        vulnerabilities: list[Vulnerability] = []
        summary: dict[str, int] = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}

        # ZAP JSON format varies; handle common structures
        sites = data.get("site", [])
        if isinstance(sites, dict):
            sites = [sites]

        target = ""
        for site in sites:
            target = site.get("@name", site.get("name", "unknown"))
            alerts = site.get("alerts", site.get("alert", []))
            if isinstance(alerts, dict):
                alerts = [alerts]

            for alert in alerts:
                risk = alert.get("riskdesc", alert.get("risk", "")).split(" ")[0]
                risk_map = {
                    "High": Severity.HIGH,
                    "Medium": Severity.MEDIUM,
                    "Low": Severity.LOW,
                    "Informational": Severity.INFO,
                }
                severity = risk_map.get(risk, Severity.INFO)
                summary[risk] = summary.get(risk, 0) + 1

                VULNERABILITIES_FOUND.labels(
                    severity=severity.value, scan_type="owasp_zap"
                ).inc()

                instances = alert.get("instances", [])
                instance_count = len(instances) if isinstance(instances, list) else 1

                vuln = Vulnerability(
                    id=alert.get("pluginid", alert.get("alertRef", "")),
                    title=alert.get("name", alert.get("alert", "Unknown")),
                    severity=severity,
                    description=(
                        alert.get("desc", alert.get("description", ""))[:500]
                    ),
                    scan_type=ScanType.OWASP_ZAP,
                    target=f"{target} ({instance_count} instances)",
                    url=alert.get("uri", alert.get("url", "")),
                )
                vulnerabilities.append(vuln)

        return SecurityScanResult(
            scan_type=ScanType.OWASP_ZAP,
            target=target,
            vulnerabilities=vulnerabilities,
            summary=summary,
            raw_report=data,
        )

    def _parse_zap_xml(self, content: str) -> SecurityScanResult:
        """Parse ZAP XML report."""
        vulnerabilities: list[Vulnerability] = []
        summary: dict[str, int] = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
        target = "unknown"

        try:
            root = ElementTree.fromstring(content)

            for site in root.findall(".//site"):
                target = site.get("name", "unknown")

                for alert in site.findall(".//alertitem"):
                    risk_elem = alert.find("riskcode")
                    risk_code = int(risk_elem.text) if risk_elem is not None and risk_elem.text else 0
                    risk_map = {3: Severity.HIGH, 2: Severity.MEDIUM, 1: Severity.LOW, 0: Severity.INFO}
                    severity = risk_map.get(risk_code, Severity.INFO)

                    risk_name = {3: "High", 2: "Medium", 1: "Low", 0: "Informational"}.get(
                        risk_code, "Informational"
                    )
                    summary[risk_name] = summary.get(risk_name, 0) + 1

                    VULNERABILITIES_FOUND.labels(
                        severity=severity.value, scan_type="owasp_zap"
                    ).inc()

                    name_elem = alert.find("alert")
                    desc_elem = alert.find("desc")
                    pluginid_elem = alert.find("pluginid")

                    vuln = Vulnerability(
                        id=pluginid_elem.text if pluginid_elem is not None else "",
                        title=name_elem.text if name_elem is not None else "Unknown",
                        severity=severity,
                        description=(desc_elem.text or "")[:500] if desc_elem is not None else "",
                        scan_type=ScanType.OWASP_ZAP,
                        target=target,
                    )
                    vulnerabilities.append(vuln)

        except ElementTree.ParseError as exc:
            logger.error("Failed to parse ZAP XML", extra={"error": str(exc)})

        return SecurityScanResult(
            scan_type=ScanType.OWASP_ZAP,
            target=target,
            vulnerabilities=vulnerabilities,
            summary=summary,
        )

    # -------------------------------------------------------------------------
    # SonarQube
    # -------------------------------------------------------------------------
    def parse_sonarqube_report(self, report_content: str) -> SecurityScanResult:
        """
        Parse a SonarQube quality gate / issues API response.

        Expected: JSON from SonarQube Web API (api/qualitygates/project_status
        or api/issues/search)

        Args:
            report_content: JSON string from SonarQube API

        Returns:
            SecurityScanResult with quality gate status and findings
        """
        SECURITY_SCANS.labels(scan_type="sonarqube").inc()

        try:
            data = json.loads(report_content)
        except json.JSONDecodeError as exc:
            logger.error("Failed to parse SonarQube JSON", extra={"error": str(exc)})
            return SecurityScanResult(
                scan_type=ScanType.SONARQUBE,
                target="unknown",
                summary={"error": 1},
            )

        vulnerabilities: list[Vulnerability] = []
        summary: dict[str, int] = {
            "BLOCKER": 0, "CRITICAL": 0, "MAJOR": 0, "MINOR": 0, "INFO": 0
        }

        # Check quality gate status
        qg_status = data.get("projectStatus", {}).get("status", "")
        quality_gate_passed = qg_status == "OK" if qg_status else None

        # Parse issues if present
        issues = data.get("issues", [])
        target = data.get("projectStatus", {}).get("name", "unknown")

        for issue in issues:
            sev_str = issue.get("severity", "INFO").upper()
            sonar_to_severity = {
                "BLOCKER": Severity.CRITICAL,
                "CRITICAL": Severity.HIGH,
                "MAJOR": Severity.MEDIUM,
                "MINOR": Severity.LOW,
                "INFO": Severity.INFO,
            }
            severity = sonar_to_severity.get(sev_str, Severity.INFO)
            summary[sev_str] = summary.get(sev_str, 0) + 1

            VULNERABILITIES_FOUND.labels(
                severity=severity.value, scan_type="sonarqube"
            ).inc()

            vuln = Vulnerability(
                id=issue.get("key", ""),
                title=issue.get("message", "Unknown issue"),
                severity=severity,
                description=issue.get("message", ""),
                package_name=issue.get("component", ""),
                scan_type=ScanType.SONARQUBE,
                target=issue.get("component", target),
            )
            vulnerabilities.append(vuln)

        # If no issues but quality gate data, parse conditions
        if not issues and "projectStatus" in data:
            conditions = data["projectStatus"].get("conditions", [])
            for cond in conditions:
                if cond.get("status") != "OK":
                    vuln = Vulnerability(
                        id=cond.get("metricKey", ""),
                        title=f"Quality gate failed: {cond.get('metricKey', 'unknown')}",
                        severity=Severity.MEDIUM,
                        description=(
                            f"Actual: {cond.get('actualValue', 'N/A')}, "
                            f"Threshold: {cond.get('errorThreshold', 'N/A')}"
                        ),
                        scan_type=ScanType.SONARQUBE,
                        target=target,
                    )
                    vulnerabilities.append(vuln)

        return SecurityScanResult(
            scan_type=ScanType.SONARQUBE,
            target=target,
            vulnerabilities=vulnerabilities,
            summary=summary,
            quality_gate_passed=quality_gate_passed,
            raw_report=data,
        )

    # -------------------------------------------------------------------------
    # Aggregation & Summarization
    # -------------------------------------------------------------------------
    def aggregate_findings(
        self, scan_result: SecurityScanResult
    ) -> SecurityAnalysisResult:
        """
        Aggregate and summarize security findings without LLM analysis.

        Provides a structured summary suitable for alerts and dashboards.

        Args:
            scan_result: Parsed scan results

        Returns:
            SecurityAnalysisResult with prioritized findings
        """
        vulns = scan_result.vulnerabilities
        total_findings = scan_result.summary

        # Determine overall risk level
        if total_findings.get("CRITICAL", 0) > 0 or total_findings.get("High", 0) > 0:
            risk_level = Severity.CRITICAL
        elif total_findings.get("HIGH", 0) > 0 or total_findings.get("MAJOR", 0) > 0:
            risk_level = Severity.HIGH
        elif total_findings.get("MEDIUM", 0) > 0 or total_findings.get("Medium", 0) > 0:
            risk_level = Severity.MEDIUM
        else:
            risk_level = Severity.LOW

        # Build priority actions from critical/high findings
        priority_actions: list[dict[str, Any]] = []
        critical_vulns = [
            v for v in vulns if v.severity in (Severity.CRITICAL, Severity.HIGH)
        ]

        for i, vuln in enumerate(critical_vulns[:10], 1):  # Top 10
            action: dict[str, Any] = {
                "priority": i,
                "title": vuln.title,
                "severity": vuln.severity.value,
                "description": vuln.description,
                "affected_components": [vuln.package_name or vuln.target],
                "remediation": self._get_remediation(vuln),
            }
            if vuln.fixed_version:
                action["remediation"] += f" Update to version {vuln.fixed_version}."
            if vuln.cvss_score:
                action["cvss_score"] = vuln.cvss_score
            priority_actions.append(action)

        # General recommendations
        recommendations = self._get_recommendations(scan_result)

        # Summary text
        total_count = sum(total_findings.values())
        summary = (
            f"Security scan ({scan_result.scan_type.value}) found {total_count} "
            f"findings in {scan_result.target}. "
            f"Risk level: {risk_level.value.upper()}."
        )
        if scan_result.quality_gate_passed is not None:
            qg_str = "PASSED" if scan_result.quality_gate_passed else "FAILED"
            summary += f" Quality gate: {qg_str}."

        return SecurityAnalysisResult(
            scan_type=scan_result.scan_type,
            risk_level=risk_level,
            summary=summary,
            total_findings=total_findings,
            priority_actions=priority_actions,
            recommendations=recommendations,
        )

    @staticmethod
    def _get_remediation(vuln: Vulnerability) -> str:
        """Generate specific remediation guidance from vulnerability data."""
        parts: list[str] = []

        if vuln.cve_id and vuln.package_name and vuln.fixed_version:
            parts.append(
                f"Upgrade {vuln.package_name} from {vuln.installed_version or 'current'} "
                f"to {vuln.fixed_version} to fix {vuln.cve_id}."
            )
        elif vuln.cve_id and vuln.fixed_version:
            parts.append(f"Apply fix for {vuln.cve_id}: upgrade to version {vuln.fixed_version}.")
        elif vuln.cve_id and vuln.package_name:
            parts.append(f"Review {vuln.cve_id} affecting {vuln.package_name} and apply the available patch.")
        elif vuln.cve_id:
            parts.append(f"Review {vuln.cve_id} and apply the available patch.")

        if vuln.url:
            parts.append(f"See {vuln.url}")

        if not parts:
            if vuln.scan_type == ScanType.OWASP_ZAP:
                return "Validate this is not a false positive and apply the recommended fix."
            if vuln.scan_type == ScanType.SONARQUBE:
                return "Review the code quality issue and refactor according to best practices."
            return "Investigate and apply appropriate remediation."

        return " ".join(parts)

    @staticmethod
    def _get_recommendations(scan_result: SecurityScanResult) -> list[str]:
        """Generate general recommendations based on scan type and findings."""
        recommendations: list[str] = []

        if scan_result.scan_type == ScanType.TRIVY:
            recommendations.extend([
                "Update base images to their latest stable versions",
                "Use multi-stage builds to minimize attack surface",
                "Regularly scan images as part of CI/CD pipeline",
                "Implement a vulnerability SLA: Critical=24h, High=7d, Medium=30d",
            ])
            critical_count = scan_result.summary.get("CRITICAL", 0)
            if critical_count > 0:
                recommendations.insert(
                    0,
                    f"URGENT: {critical_count} critical vulnerabilities require immediate patching",
                )

        elif scan_result.scan_type == ScanType.OWASP_ZAP:
            recommendations.extend([
                "Implement Content Security Policy (CSP) headers",
                "Enable HSTS for all HTTPS endpoints",
                "Review and implement proper input validation",
                "Run ZAP baseline scan on every merge request",
            ])

        elif scan_result.scan_type == ScanType.SONARQUBE:
            recommendations.extend([
                "Address code smells to prevent technical debt accumulation",
                "Increase test coverage for new code (target: 80%+)",
                "Run SonarLint in IDE for immediate feedback",
                "Review and tighten quality gate thresholds quarterly",
            ])

            if scan_result.quality_gate_passed is False:
                recommendations.insert(
                    0,
                    "Quality gate FAILED — pipeline should be blocked until resolved",
                )

        return recommendations

    # -------------------------------------------------------------------------
    # LLM-powered analysis
    # -------------------------------------------------------------------------
    def _load_prompts(self) -> dict[str, Any]:
        """Load prompt templates from prompts.yaml."""
        path = Path(__file__).parent.parent.parent / "config" / "prompts.yaml"
        try:
            with open(path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception as exc:
            logger.error("Failed to load prompts", extra={"error": str(exc)})
            return {}

    def _build_findings_text(self, scan_result: SecurityScanResult) -> tuple[str, str]:
        """Build summary and detailed findings text for the LLM prompt."""
        summary_lines = []
        for sev, count in scan_result.summary.items():
            if count > 0:
                summary_lines.append(f"  {sev}: {count}")
        findings_summary = "\n".join(summary_lines) if summary_lines else "  No findings"

        detail_lines = []
        for vuln in scan_result.vulnerabilities[:20]:  # Cap at 20 to fit context
            line = f"- [{vuln.severity.value.upper()}] {vuln.title}"
            if vuln.cve_id:
                line += f" [{vuln.cve_id}]"
            if vuln.package_name:
                line += f"\n  Package: {vuln.package_name}"
                if vuln.installed_version:
                    line += f" (installed: {vuln.installed_version})"
                if vuln.fixed_version:
                    line += f" → FIXED IN: {vuln.fixed_version}"
            if vuln.cvss_score is not None:
                line += f"\n  CVSS: {vuln.cvss_score}"
            if vuln.url:
                line += f"\n  Reference: {vuln.url}"
            if vuln.description:
                line += f"\n  Description: {vuln.description[:300]}"
            detail_lines.append(line)
        detailed_findings = "\n\n".join(detail_lines) if detail_lines else "  No detailed findings"

        return findings_summary, detailed_findings

    @staticmethod
    def _build_static_context(static_result: SecurityAnalysisResult) -> str:
        """Build a text summary of the static analysis for the LLM to reference."""
        lines = [f"Static risk level: {static_result.risk_level.value.upper()}"]
        if static_result.priority_actions:
            lines.append("Pre-computed remediation (refine and improve these):")
            for act in static_result.priority_actions[:5]:
                sev = act.get("severity", "unknown").upper()
                title = act.get("title", "")
                remediation = act.get("remediation", "")
                cvss = act.get("cvss_score", "")
                line = f"  - [{sev}] {title}"
                if cvss:
                    line += f" (CVSS: {cvss})"
                if remediation:
                    line += f"\n    Remediation: {remediation}"
                lines.append(line)
        return "\n".join(lines)

    async def analyze_with_llm(
        self, scan_result: SecurityScanResult
    ) -> SecurityAnalysisResult:
        """
        Analyze security findings using the LLM for intelligent remediation.

        Falls back to the static aggregate_findings() if the LLM is unavailable.

        Args:
            scan_result: Parsed scan results from any scanner

        Returns:
            SecurityAnalysisResult with LLM-generated guidance
        """
        # Always compute the static analysis first as a baseline/fallback
        static_result = self.aggregate_findings(scan_result)

        # If no findings, skip LLM — nothing to analyze
        total = sum(scan_result.summary.values())
        if total == 0:
            return static_result

        # Load Ollama config
        ollama_cfg = self._config.get("ollama", {})
        ollama_url = os.environ.get(
            "OLLAMA_BASE_URL", ollama_cfg.get("base_url", "http://localhost:11434")
        )
        model = ollama_cfg.get("model", "mistral:7b")
        timeout = ollama_cfg.get("timeout", 90)
        options = ollama_cfg.get("options", {})
        keep_alive = ollama_cfg.get("keep_alive", "10m")

        # Build prompt from templates
        prompts = self._load_prompts()
        sec_prompts = prompts.get("security_analysis", {})
        system_prompt = sec_prompts.get("system", "")
        user_template = sec_prompts.get("user_template", "")

        if not system_prompt or not user_template:
            logger.warning("Security analysis prompts not found, using static analysis")
            return static_result

        findings_summary, detailed_findings = self._build_findings_text(scan_result)

        # Include static analysis context so the LLM can build on it
        static_context = self._build_static_context(static_result)

        user_prompt = user_template.format(
            scan_type=scan_result.scan_type.value,
            scan_target=scan_result.target,
            scan_date=scan_result.timestamp.isoformat(),
            findings_summary=findings_summary,
            detailed_findings=detailed_findings,
            static_analysis=static_context,
        )

        # Call Ollama — override settings for security analysis accuracy
        security_options = {**options}
        # Need more tokens for detailed JSON response
        security_options.setdefault("num_predict", 8192)
        if security_options["num_predict"] < 8192:
            security_options["num_predict"] = 8192
        # Ensure context window is large enough for prompt + response
        security_options.setdefault("num_ctx", 32768)
        if security_options["num_ctx"] < 16384:
            security_options["num_ctx"] = 16384
        # Lower temperature for factual precision (security needs accuracy, not creativity)
        security_options["temperature"] = 0.1

        request_body = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "format": "json",
            "keep_alive": keep_alive,
            "options": security_options,
        }

        try:
            # Use higher timeout for security analysis (more context = slower)
            security_timeout = max(timeout, 120)
            async with httpx.AsyncClient(
                base_url=ollama_url,
                timeout=httpx.Timeout(security_timeout, connect=10.0),
            ) as client:
                logger.info(
                    "Sending security findings to LLM",
                    extra={"scan_type": scan_result.scan_type.value, "model": model},
                )
                response = await client.post("/api/chat", json=request_body)
                response.raise_for_status()

            result_data = response.json()
            content = result_data.get("message", {}).get("content", "")

            if not content:
                # Try alternative response paths (varies by Ollama version)
                content = result_data.get("response", "")

            logger.debug(
                "LLM raw response received",
                extra={"content_length": len(content), "content_preview": content[:300]},
            )

            # --- Debug: print raw LLM content for troubleshooting ---
            print(f"\n    [DEBUG] LLM response length: {len(content)} chars")
            print(f"    [DEBUG] LLM response preview: {content[:500]}")
            if len(content) > 500:
                print(f"    [DEBUG] LLM response tail:    ...{content[-200:]}")

            # Parse LLM JSON response
            llm_data = self._parse_llm_json(content)
            if not llm_data:
                logger.warning(
                    "Failed to parse LLM response as JSON, using raw content as analysis",
                    extra={"content_preview": content[:500]},
                )
                print(f"    [DEBUG] FULL LLM response:\n{content}")
                # Still use the LLM text — attach it as llm_analysis on the static result
                return SecurityAnalysisResult(
                    scan_type=static_result.scan_type,
                    risk_level=static_result.risk_level,
                    summary=static_result.summary,
                    total_findings=static_result.total_findings,
                    priority_actions=static_result.priority_actions,
                    recommendations=static_result.recommendations,
                    llm_analysis=content,
                )

            # Build result from LLM output, falling back to static for missing fields
            risk_str = llm_data.get("risk_level", static_result.risk_level.value)
            risk_map = {
                "critical": Severity.CRITICAL, "high": Severity.HIGH,
                "medium": Severity.MEDIUM, "low": Severity.LOW,
            }
            risk_level = risk_map.get(risk_str.lower(), static_result.risk_level)

            priority_actions = llm_data.get("priority_actions", static_result.priority_actions)
            # Normalize LLM actions and cross-reference with source vulnerabilities
            # to ensure severity and version data are accurate
            vuln_by_cve: dict[str, Vulnerability] = {}
            for v in scan_result.vulnerabilities:
                if v.cve_id:
                    vuln_by_cve[v.cve_id] = v
                vuln_by_cve[v.title.lower()] = v

            if isinstance(priority_actions, list):
                normalized: list[dict[str, Any]] = []
                for i, act in enumerate(priority_actions):
                    if not isinstance(act, dict):
                        continue

                    title = act.get("title", act.get("description", "Unknown"))
                    remediation = act.get("remediation", act.get("fix", ""))
                    severity = act.get("severity", act.get("risk_level", "medium"))

                    # Cross-reference: find the matching source vulnerability
                    matched_vuln = None
                    for cve, v in vuln_by_cve.items():
                        if cve in str(title) or cve in str(act.get("description", "")):
                            matched_vuln = v
                            break
                    if not matched_vuln:
                        # Try matching by component
                        for comp in act.get("affected_components", []):
                            for v in scan_result.vulnerabilities:
                                if v.package_name and v.package_name in str(comp):
                                    matched_vuln = v
                                    break

                    if matched_vuln:
                        # Correct severity from source data (LLM may have downgraded it)
                        severity = matched_vuln.severity.value
                        # Enrich remediation if LLM gave generic advice
                        if matched_vuln.fixed_version and matched_vuln.fixed_version not in str(remediation):
                            remediation = (
                                f"Upgrade {matched_vuln.package_name or 'affected package'} "
                                f"from {matched_vuln.installed_version or 'current'} "
                                f"to {matched_vuln.fixed_version}. {remediation}"
                            )

                    normalized.append({
                        "priority": act.get("priority", i + 1),
                        "title": title,
                        "severity": severity,
                        "description": act.get("description", act.get("title", "")),
                        "affected_components": act.get("affected_components", []),
                        "remediation": remediation,
                        "estimated_effort": act.get("estimated_effort", ""),
                    })
                priority_actions = normalized
            recommendations = llm_data.get("recommendations", static_result.recommendations)
            compliance_notes = llm_data.get("compliance_notes", "")

            # Use LLM total_findings only if it looks like a severity count dict,
            # otherwise keep the static counts (LLM sometimes nests actions here)
            llm_findings = llm_data.get("total_findings")
            if (
                isinstance(llm_findings, dict)
                and llm_findings
                and all(isinstance(v, (int, float)) for v in llm_findings.values())
            ):
                total_findings = llm_findings
            else:
                total_findings = static_result.total_findings

            return SecurityAnalysisResult(
                scan_type=scan_result.scan_type,
                risk_level=risk_level,
                summary=llm_data.get("summary", static_result.summary),
                total_findings=total_findings,
                priority_actions=priority_actions if isinstance(priority_actions, list) else static_result.priority_actions,
                recommendations=recommendations if isinstance(recommendations, list) else static_result.recommendations,
                compliance_notes=compliance_notes if isinstance(compliance_notes, str) else "",
                llm_analysis=content,
            )

        except httpx.TimeoutException:
            logger.warning("LLM timed out for security analysis, using static analysis")
            return static_result
        except Exception as exc:
            logger.error(
                "LLM security analysis failed, using static analysis",
                extra={"error": str(exc)},
            )
            return static_result

    @staticmethod
    def _parse_llm_json(content: str) -> dict[str, Any] | None:
        """Parse JSON from LLM response, handling various formats."""
        if not content or not content.strip():
            return None

        content = content.strip()

        # Helper: unwrap common LLM wrapping patterns
        def _unwrap(obj: Any) -> dict[str, Any] | None:
            if isinstance(obj, dict):
                # Direct dict — return as-is
                return obj
            if isinstance(obj, list) and obj:
                # Array of dicts — return the first dict
                for item in obj:
                    if isinstance(item, dict):
                        return item
            if isinstance(obj, dict):
                # Check for single-key wrapper: {"result": {...}}, {"response": {...}}, etc.
                if len(obj) == 1:
                    inner = next(iter(obj.values()))
                    if isinstance(inner, dict):
                        return inner
            return None

        # 1. Direct parse
        try:
            result = json.loads(content)
            unwrapped = _unwrap(result)
            if unwrapped is not None:
                return unwrapped
        except json.JSONDecodeError:
            pass

        # 2. JSON in markdown code block
        match = re.search(r"```(?:json)?\s*\n?(.*?)\n?\s*```", content, re.DOTALL)
        if match:
            try:
                result = json.loads(match.group(1).strip())
                unwrapped = _unwrap(result)
                if unwrapped is not None:
                    return unwrapped
            except json.JSONDecodeError:
                pass

        # Find the outermost { ... } by counting braces (handles deep nesting)
        start = content.find("{")
        if start != -1:
            depth = 0
            in_string = False
            escape = False
            end_pos = None
            for i in range(start, len(content)):
                c = content[i]
                if escape:
                    escape = False
                    continue
                if c == "\\":
                    escape = True
                    continue
                if c == '"' and not escape:
                    in_string = not in_string
                    continue
                if in_string:
                    continue
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        end_pos = i
                        break

            if end_pos is not None:
                candidate = content[start : end_pos + 1]
                for attempt in (candidate, re.sub(r",\s*([}\]])", r"\1", candidate)):
                    try:
                        result = json.loads(attempt)
                        unwrapped = _unwrap(result)
                        if unwrapped is not None:
                            return unwrapped
                    except json.JSONDecodeError:
                        continue

            # Truncated JSON — depth never reached 0, try to repair
            if end_pos is None and depth > 0:
                truncated = content[start:]
                # Close any open string
                if in_string:
                    truncated += '"'
                # Strip trailing comma or partial token
                truncated = re.sub(r",\s*$", "", truncated)
                truncated = re.sub(r':\s*$', ': null', truncated)
                truncated = re.sub(r',\s*"[^"]*$', '', truncated)  # partial key
                # Fix trailing commas before we close
                truncated = re.sub(r",\s*([}\]])", r"\1", truncated)
                # Close all open brackets / braces
                # Re-scan to find what's still open
                repair_depth_brace = 0
                repair_depth_bracket = 0
                in_str = False
                esc = False
                for ch in truncated:
                    if esc:
                        esc = False
                        continue
                    if ch == '\\':
                        esc = True
                        continue
                    if ch == '"' and not esc:
                        in_str = not in_str
                        continue
                    if in_str:
                        continue
                    if ch == '{':
                        repair_depth_brace += 1
                    elif ch == '}':
                        repair_depth_brace -= 1
                    elif ch == '[':
                        repair_depth_bracket += 1
                    elif ch == ']':
                        repair_depth_bracket -= 1
                # Strip any trailing comma before closing
                truncated = truncated.rstrip().rstrip(',')
                truncated += ']' * max(repair_depth_bracket, 0)
                truncated += '}' * max(repair_depth_brace, 0)
                try:
                    result = json.loads(truncated)
                    unwrapped = _unwrap(result)
                    if unwrapped is not None:
                        logger.info("Repaired truncated LLM JSON successfully")
                        return unwrapped
                except json.JSONDecodeError:
                    pass

        return None
