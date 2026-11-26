"""Quiet, non-interactive assessment pipeline (used by the API/dashboard).

The CLI prints progress with rich; this runs the same phases without any
terminal output and always leaves the assessment in a terminal state
(``completed`` or ``failed``), never stuck at ``running``.
"""

from __future__ import annotations

import logging
from typing import Optional, Sequence

from .config import CVE_DATABASE
from .database import (
    add_cve_result,
    fail_assessment,
    finish_assessment,
    update_assessment,
)

log = logging.getLogger(__name__)


def run_assessment(
    aid: str,
    target: str,
    mode: str = "full",
    android_version: str = "",
    spl: str = "",
    cve_ids: Optional[Sequence[str]] = None,
    interface: str = "hci0",
) -> None:
    """Run the assessment phases for an existing assessment row."""
    cve_ids = [c for c in (cve_ids or CVE_DATABASE) if c in CVE_DATABASE]
    results: dict = {}
    try:
        update_assessment(
            aid, status="running", android_version=android_version, patch_level=spl,
        )

        if mode in ("full", "discovery"):
            try:
                from .discovery.scanner import BluetoothScanner

                devices = BluetoothScanner(interface=interface).scan(
                    target_mac=target, timeout=10
                )
                results["discovery"] = {"found": bool(devices), "devices": devices or []}
                if devices:
                    name = (devices[0].get("name") or "").strip()
                    if name:
                        update_assessment(aid, device_name=name)
            except Exception as e:  # scanner/adapter missing is not fatal
                log.warning("Discovery unavailable: %s", e)
                results["discovery"] = {"found": False, "error": str(e)}

        if mode in ("full", "analysis"):
            from .applicability.cve_checker import CVEChecker

            device = CVEChecker().check_device(
                android_version=android_version, security_patch_level=spl,
            )
            for r in device.cve_results:
                if r.cve_id in cve_ids:
                    add_cve_result(aid, r.cve_id, r.status, details="; ".join(r.reasoning))
                    results[r.cve_id] = r.to_dict()

        if mode in ("full", "reproduction"):
            from .reproduction.harness_builder import HarnessBuilder

            builder = HarnessBuilder()
            prereqs = builder.check_prerequisites()
            if all(prereqs.values()):
                for cve_id in cve_ids:
                    builder.run_and_store(cve_id=cve_id, assessment_id=aid)
                results["harness"] = {"ran": True}
            else:
                results["harness"] = {
                    "ran": False,
                    "missing": [k for k, v in prereqs.items() if not v],
                }

        finish_assessment(aid, results)

        from .reporting.json_report import generate_json_report

        generate_json_report(aid)
    except Exception as e:  # never leave the row stuck at "running"
        log.exception("Assessment %s failed", aid)
        fail_assessment(aid, repr(e))
