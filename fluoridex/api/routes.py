"""API routes for the FLUORIDEX dashboard."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, BackgroundTasks, HTTPException
from pydantic import BaseModel

import re

from pathlib import Path

from ..config import ASSESSMENT_MODES, CVE_DATABASE, REPORTS_DIR
from ..database import (
    add_cve_result,
    create_assessment,
    finish_assessment,
    update_assessment,
    get_assessment,
    list_assessments,
    get_cve_results,
    get_evidence,
    get_harness_runs,
    list_reports,
    delete_report,
    clear_cve_results,
)
from ..reproduction.harness_builder import HarnessBuilder
from ..reporting.json_report import generate_json_report
from ..reporting.html_report import generate_html_report
from ..applicability.cve_checker import CVEChecker
from ..analysis.integer_analyzer import IntegerVulnAnalyzer
from ..analysis.patch_comparator import PatchComparator
from ..pipeline import run_assessment

router = APIRouter()

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


# --- Request / response models ---

class AssessmentCreate(BaseModel):
    target_mac: str
    mode: str = "full"
    android_version: str = ""
    patch_level: str = ""
    cves: list[str] = []
    interface: str = "hci0"


class HarnessRunRequest(BaseModel):
    cve_id: str = "all"
    asan: bool = False
    assessment_id: Optional[str] = None


# --- Health ---

@router.get("/health")
async def health():
    return {"status": "ok", "service": "fluoridex", "version": "1.0.0"}


# --- CVE knowledge base ---

@router.get("/cves")
async def list_cves():
    """Return the known CVE database."""
    return {
        cve_id: {
            "cve_id": rec.cve_id,
            "severity": rec.severity,
            "cvss_score": rec.cvss_score,
            "cvss_vector": rec.cvss_vector,
            "cwe_id": rec.cwe_id,
            "cwe_name": rec.cwe_name,
            "vuln_type": rec.vuln_type,
            "root_cause": rec.root_cause,
            "affected_versions": list(rec.affected_versions),
            "patched_spl": rec.patched_spl,
            "vulnerable_file": rec.vulnerable_file,
            "vulnerable_function": rec.vulnerable_function,
            "patch_commit": rec.patch_commit,
            "description": rec.description,
            "attack_vector": rec.attack_vector,
        }
        for cve_id, rec in CVE_DATABASE.items()
    }


# --- Assessments ---

@router.get("/assessments")
async def api_list_assessments(limit: int = 50):
    rows = list_assessments(limit=limit)
    for row in rows:
        row["findings"] = {
            r["cve_id"]: r["status"] for r in get_cve_results(row["id"])
        }
    return rows


@router.post("/assessments")
async def api_create_assessment(req: AssessmentCreate, bg: BackgroundTasks):
    """Create an assessment and run it in the background."""
    if not _MAC_RE.match(req.target_mac):
        raise HTTPException(422, "target_mac must look like AA:BB:CC:DD:EE:FF")
    if req.mode not in ASSESSMENT_MODES:
        raise HTTPException(422, f"mode must be one of {list(ASSESSMENT_MODES)}")
    unknown = [c for c in req.cves if c not in CVE_DATABASE]
    if unknown:
        raise HTTPException(422, f"Unknown CVE(s): {unknown}")

    aid = create_assessment(req.target_mac.upper(), req.mode)
    bg.add_task(
        run_assessment, aid, req.target_mac.upper(), req.mode,
        req.android_version.strip(), req.patch_level.strip(),
        req.cves or None, req.interface,
    )
    return {
        "assessment_id": aid,
        "id": aid,
        "status": "running",
        "target_mac": req.target_mac.upper(),
        "mode": req.mode,
    }


@router.post("/assessments/{assessment_id}/check")
async def api_check_cves(assessment_id: str, android_version: str = "", spl: str = "", model: str = ""):
    """Run CVE applicability check."""
    assessment = get_assessment(assessment_id)
    if not assessment:
        raise HTTPException(404, f"Assessment {assessment_id} not found")

    checker = CVEChecker()
    result = checker.check_device(
        android_version=android_version,
        security_patch_level=spl,
        device_model=model,
    )

    # Persist so the dashboard's assessment detail/report reflect the check
    update_assessment(
        assessment_id, android_version=android_version, patch_level=spl,
    )
    clear_cve_results(assessment_id)  # re-check replaces earlier results
    results = {}
    for r in result.cve_results:
        add_cve_result(assessment_id, r.cve_id, r.status, details="; ".join(r.reasoning))
        results[r.cve_id] = r.to_dict()
    finish_assessment(assessment_id, results)
    return result.to_dict()


@router.get("/analysis/integer")
async def api_integer_analysis():
    """Run integer vulnerability simulations."""
    analyzer = IntegerVulnAnalyzer()
    results = analyzer.run_standard_tests()
    return {
        "tests": [
            {
                "cve_id": r.test.cve_id,
                "scenario": r.test.name,
                "vulnerable": r.is_underflow or r.is_overflow,
                "details": r.detail,
            }
            for r in results
        ],
        "total": len(results),
        "vulnerable_count": sum(1 for r in results if r.is_underflow or r.is_overflow),
    }


@router.get("/analysis/patches")
async def api_patch_analysis():
    """Return patch comparison."""
    comparator = PatchComparator()
    reports = comparator.analyze_all()
    return {
        "reports": [comparator.to_dict(report) for report in reports],
        "total": len(reports),
    }


@router.get("/assessments/{assessment_id}")
async def api_get_assessment(assessment_id: str):
    assessment = get_assessment(assessment_id)
    if not assessment:
        raise HTTPException(404, f"Assessment {assessment_id} not found")

    cve_results = get_cve_results(assessment_id)
    evidence = get_evidence(assessment_id)
    harness_runs = get_harness_runs(assessment_id)

    return {
        **assessment,
        "cve_results": cve_results,
        "evidence": evidence,
        "harness_runs": harness_runs,
    }


@router.get("/assessments/{assessment_id}/report/{fmt}")
async def api_generate_report(assessment_id: str, fmt: str):
    assessment = get_assessment(assessment_id)
    if not assessment:
        raise HTTPException(404, f"Assessment {assessment_id} not found")

    if fmt not in ("json", "html"):
        raise HTTPException(400, f"Unsupported format: {fmt}. Use 'json' or 'html'.")

    try:
        if fmt == "json":
            path = generate_json_report(assessment_id)
        else:
            path = generate_html_report(assessment_id)
        return {"format": fmt, "file_path": str(path)}
    except Exception as e:
        raise HTTPException(500, str(e))


# --- Harness ---

@router.get("/harness")
async def api_list_harness_runs(assessment_id: Optional[str] = None):
    return get_harness_runs(assessment_id)


@router.post("/harness/run")
async def api_run_harness(req: HarnessRunRequest, bg: BackgroundTasks):
    """Trigger a harness run (background)."""
    builder = HarnessBuilder()
    prereqs = builder.check_prerequisites()
    if not all(prereqs.values()):
        missing = [k for k, v in prereqs.items() if not v]
        raise HTTPException(500, f"Missing prerequisites: {missing}")

    def _run():
        builder.run_and_store(
            cve_id=req.cve_id,
            asan=req.asan,
            assessment_id=req.assessment_id,
        )

    bg.add_task(_run)
    return {"status": "started", "cve_id": req.cve_id, "asan": req.asan}


# --- Reports ---

@router.get("/reports")
async def api_list_reports():
    """Reports joined with their assessment, in the shape the dashboard shows."""
    out = []
    for rep in list_reports():
        a = get_assessment(rep["assessment_id"]) or {}
        findings = {r["cve_id"]: r["status"] for r in get_cve_results(rep["assessment_id"])}
        out.append({
            "id": rep["assessment_id"],
            "report_id": rep["id"],
            "format": rep["format"],
            "url": f"/report-files/{Path(rep['file_path']).name}",
            "target_mac": a.get("target_mac", ""),
            "target_name": a.get("device_name") or "",
            "mode": a.get("mode", ""),
            "status": _overall_status(findings),
            "created_at": rep["created_at"],
            "cves_tested": list(findings),
        })
    return out


@router.delete("/reports/{report_id}")
async def api_delete_report(report_id: str):
    """Delete a report record and its file (only files inside the reports dir)."""
    for rep in list_reports():
        if rep["id"] == report_id or rep["assessment_id"] == report_id:
            path = Path(rep["file_path"]).resolve()
            if REPORTS_DIR.resolve() in path.parents:
                path.unlink(missing_ok=True)
            delete_report(rep["id"])
            return {"deleted": rep["id"]}
    raise HTTPException(404, f"Report {report_id} not found")


def _overall_status(findings: dict) -> str:
    vals = set(findings.values())
    for status in ("CONFIRMED VULNERABLE", "POTENTIALLY VULNERABLE"):
        if status in vals:
            return status
    if vals and vals <= {"PATCHED", "NOT AFFECTED"}:
        return "PATCHED"
    return "INCONCLUSIVE"
