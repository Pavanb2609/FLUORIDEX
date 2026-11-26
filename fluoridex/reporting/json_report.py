"""JSON report generator for security assessments."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import CVE_DATABASE, REPORTS_DIR
from ..database import (
    add_report,
    get_assessment,
    get_cve_results,
    get_evidence,
    get_harness_runs,
)


def generate_json_report(
    assessment_id: str,
    output_dir: Path = REPORTS_DIR,
) -> Path:
    """Generate a comprehensive JSON assessment report."""
    output_dir.mkdir(parents=True, exist_ok=True)

    assessment = get_assessment(assessment_id)
    if not assessment:
        raise ValueError(f"Assessment {assessment_id} not found")

    cve_results = get_cve_results(assessment_id)
    evidence = get_evidence(assessment_id)
    harness_runs = get_harness_runs(assessment_id)

    report = {
        "metadata": {
            "tool": "FLUORIDEX",
            "version": "1.0.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "assessment_id": assessment_id,
        },
        "target": {
            "mac_address": assessment["target_mac"],
            "device_name": assessment.get("device_name"),
            "manufacturer": assessment.get("manufacturer"),
            "android_version": assessment.get("android_version"),
            "security_patch_level": assessment.get("patch_level"),
            "build_id": assessment.get("build_id"),
        },
        "assessment": {
            "mode": assessment["mode"],
            "status": assessment["status"],
            "started_at": assessment["started_at"],
            "finished_at": assessment.get("finished_at"),
            "error": assessment.get("error"),
        },
        "vulnerabilities": _format_cve_results(cve_results),
        "evidence": _format_evidence(evidence),
        "harness_results": _format_harness(harness_runs),
        "cve_knowledge_base": {
            cve_id: {
                "severity": rec.severity,
                "cvss_score": rec.cvss_score,
                "vuln_type": rec.vuln_type,
                "affected_versions": list(rec.affected_versions),
                "patched_spl": rec.patched_spl,
                "root_cause": rec.root_cause,
            }
            for cve_id, rec in CVE_DATABASE.items()
        },
        "summary": _build_summary(assessment, cve_results, harness_runs),
    }

    filename = f"fluoridex_{assessment_id}.json"
    out_path = output_dir / filename
    out_path.write_text(json.dumps(report, indent=2, default=str))

    add_report(assessment_id, "json", str(out_path))
    return out_path


def _format_cve_results(results: list[dict]) -> list[dict]:
    formatted = []
    for r in results:
        entry: dict[str, Any] = {
            "cve_id": r["cve_id"],
            "status": r["status"],
            "details": r["details"],
        }
        if r.get("evidence_json"):
            entry["evidence"] = json.loads(r["evidence_json"])
        formatted.append(entry)
    return formatted


def _format_evidence(evidence: list[dict]) -> list[dict]:
    formatted = []
    for e in evidence:
        entry: dict[str, Any] = {
            "type": e["evidence_type"],
            "source": e.get("source", ""),
            "timestamp": e["timestamp"],
        }
        if e.get("content"):
            try:
                entry["content"] = json.loads(e["content"])
            except (json.JSONDecodeError, TypeError):
                entry["content"] = e["content"]
        formatted.append(entry)
    return formatted


def _format_harness(runs: list[dict]) -> list[dict]:
    return [
        {
            "cve_id": r["cve_id"],
            "test_name": r["test_name"],
            "passed": bool(r["passed"]),
            "ran_at": r["ran_at"],
            "has_asan_output": bool(r.get("asan_output")),
        }
        for r in runs
    ]


def _build_summary(
    assessment: dict,
    cve_results: list[dict],
    harness_runs: list[dict],
) -> dict:
    vuln_count = sum(1 for r in cve_results if "VULNERABLE" in r["status"])
    patched_count = sum(1 for r in cve_results if r["status"] == "PATCHED")
    tests_passed = sum(1 for r in harness_runs if r["passed"])
    tests_total = len(harness_runs)

    risk = "LOW"
    if vuln_count > 0:
        risk = "CRITICAL"
    elif any("POTENTIALLY" in r["status"] for r in cve_results):
        risk = "HIGH"

    return {
        "overall_risk": risk,
        "vulnerabilities_found": vuln_count,
        "patched_cves": patched_count,
        "harness_tests_passed": tests_passed,
        "harness_tests_total": tests_total,
        "target": assessment.get("android_version", "Unknown"),
    }
