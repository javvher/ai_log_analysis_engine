"""
Security scan analyzer for Trivy, OWASP ZAP, and SonarQube reports.

Parses scan outputs, aggregates findings by severity, and optionally
sends results to the LLM for prioritized remediation guidance.
"""

from __future__ import annotations

import json
import re
from typing import Any
from xml.etree import ElementTree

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
        """Generate basic remediation guidance based on vulnerability type."""
        if vuln.cve_id:
            return f"Review {vuln.cve_id} and apply the available patch."
        if vuln.scan_type == ScanType.OWASP_ZAP:
            return "Review the finding, validate it's not a false positive, and apply the recommended fix."
        if vuln.scan_type == ScanType.SONARQUBE:
            return "Review the code quality issue and refactor according to best practices."
        return "Investigate and apply appropriate remediation."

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
