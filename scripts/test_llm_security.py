#!/usr/bin/env python
"""Quick test: send fake Trivy findings to the LLM for security analysis."""

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dotenv import load_dotenv
load_dotenv()

from src.analyzers.security_analyzer import SecurityAnalyzer

FAKE_TRIVY = json.dumps({
    "ArtifactName": "myapp:latest",
    "Results": [{
        "Target": "myapp:latest",
        "Vulnerabilities": [
            {
                "VulnerabilityID": "CVE-2024-21626",
                "Severity": "CRITICAL",
                "Title": "runc container breakout",
                "PkgName": "runc",
                "InstalledVersion": "1.1.9",
                "FixedVersion": "1.1.12",
                "Description": "Container breakout via leaked file descriptor",
            },
            {
                "VulnerabilityID": "CVE-2023-44487",
                "Severity": "HIGH",
                "Title": "HTTP/2 Rapid Reset DoS",
                "PkgName": "golang.org/x/net",
                "InstalledVersion": "0.15.0",
                "FixedVersion": "0.17.0",
                "Description": "HTTP/2 rapid reset attack causing DoS",
            },
            {
                "VulnerabilityID": "CVE-2023-39325",
                "Severity": "HIGH",
                "Title": "Go net/http resource consumption",
                "PkgName": "stdlib",
                "InstalledVersion": "1.20.7",
                "FixedVersion": "1.21.3",
                "Description": "Uncontrolled resource consumption in net/http",
            },
        ],
    }],
})


async def main() -> None:
    analyzer = SecurityAnalyzer({
        "ollama": {
            "base_url": "http://localhost:11434",
            "model": "mistral:7b",
            "timeout": 90,
            "options": {"temperature": 0.3},
        }
    })

    print("Parsing fake Trivy report (3 CVEs: 1 CRITICAL, 2 HIGH)...")
    scan = analyzer.parse_trivy_report(FAKE_TRIVY)

    print(f"Parsed: {sum(scan.summary.values())} findings")
    print("Sending to LLM for analysis...\n")

    result = await analyzer.analyze_with_llm(scan)

    print(f"LLM used: {bool(result.llm_analysis)}")
    print(f"Risk level: {result.risk_level.value.upper()}")
    print(f"Summary: {result.summary}\n")

    if result.priority_actions:
        print("Priority actions:")
        for action in result.priority_actions[:5]:
            title = action.get("title", action) if isinstance(action, dict) else action
            print(f"  • {title}")
            rem = action.get("remediation", "") if isinstance(action, dict) else ""
            if rem:
                print(f"    → {rem}")
        print()

    if result.recommendations:
        print("Recommendations:")
        for rec in result.recommendations:
            print(f"  • {rec}")


if __name__ == "__main__":
    asyncio.run(main())
