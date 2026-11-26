"""CVE applicability checker.

Determines whether a target Android device is affected by CVE-2023-40129
and CVE-2023-35673 based on Android version, security patch level, and
build metadata.
"""

from __future__ import annotations

import re
import logging
from dataclasses import dataclass, field
from datetime import date
from typing import Optional

from fluoridex.config import CVE_DATABASE, ANDROID_VERSION_INFO, VULNERABILITY_STATUSES

log = logging.getLogger(__name__)


@dataclass
class PatchInfo:
    """Information about a specific patch."""
    commit: str
    applied: bool
    source: str = ""  # how we determined it


@dataclass
class CVEApplicability:
    """Result of checking one CVE against one device."""
    cve_id: str
    status: str = "INCONCLUSIVE"
    confidence: float = 0.0
    android_version: str = ""
    security_patch_level: str = ""
    version_affected: bool = False
    patch_applied: bool = False
    reasoning: list[str] = field(default_factory=list)
    patches: list[PatchInfo] = field(default_factory=list)
    risk_level: str = "unknown"

    def to_dict(self) -> dict:
        return {
            "cve_id": self.cve_id,
            "status": self.status,
            "confidence": self.confidence,
            "android_version": self.android_version,
            "security_patch_level": self.security_patch_level,
            "version_affected": self.version_affected,
            "patch_applied": self.patch_applied,
            "reasoning": self.reasoning,
            "risk_level": self.risk_level,
            "patches": [
                {"commit": p.commit, "applied": p.applied, "source": p.source}
                for p in self.patches
            ],
        }


@dataclass
class DeviceAssessment:
    """Full assessment of a device against all tracked CVEs."""
    device_model: str = ""
    android_version: str = ""
    security_patch_level: str = ""
    build_id: str = ""
    kernel_version: str = ""
    is_rooted: bool = False
    cve_results: list[CVEApplicability] = field(default_factory=list)
    overall_risk: str = "unknown"
    summary: str = ""

    def to_dict(self) -> dict:
        return {
            "device": {
                "model": self.device_model,
                "android_version": self.android_version,
                "security_patch_level": self.security_patch_level,
                "build_id": self.build_id,
                "kernel_version": self.kernel_version,
                "is_rooted": self.is_rooted,
            },
            "cve_results": [r.to_dict() for r in self.cve_results],
            "overall_risk": self.overall_risk,
            "summary": self.summary,
        }


class CVEChecker:
    """Check CVE applicability for Android devices."""

    # Security patch levels that include the fixes
    # CVE-2023-40129: October 2023 bulletin
    PATCH_DATE_40129 = date(2023, 10, 1)
    # CVE-2023-35673: September 2023 bulletin
    PATCH_DATE_35673 = date(2023, 9, 1)

    def check_device(
        self,
        android_version: str = "",
        security_patch_level: str = "",
        build_id: str = "",
        device_model: str = "",
        kernel_version: str = "",
        is_rooted: bool = False,
    ) -> DeviceAssessment:
        """Run full CVE applicability check on a device."""
        assessment = DeviceAssessment(
            device_model=device_model,
            android_version=android_version,
            security_patch_level=security_patch_level,
            build_id=build_id,
            kernel_version=kernel_version,
            is_rooted=is_rooted,
        )

        for cve_id, cve_info in CVE_DATABASE.items():
            result = self._check_single_cve(
                cve_id, cve_info,
                android_version, security_patch_level,
            )
            assessment.cve_results.append(result)

        # Determine overall risk
        assessment.overall_risk = self._compute_overall_risk(assessment.cve_results)
        assessment.summary = self._generate_summary(assessment)

        return assessment

    def _check_single_cve(
        self,
        cve_id: str,
        cve_info,
        android_version: str,
        security_patch_level: str,
    ) -> CVEApplicability:
        """Check if a single CVE applies to the device."""
        result = CVEApplicability(
            cve_id=cve_id,
            android_version=android_version,
            security_patch_level=security_patch_level,
        )

        # Step 1: Check Android version
        version_check = self._check_version(android_version, cve_info.affected_versions)
        result.version_affected = version_check["affected"]
        result.reasoning.append(version_check["reason"])

        if not version_check["affected"] and version_check["confidence"] > 0.7:
            result.status = VULNERABILITY_STATUSES["not_affected"]
            result.confidence = version_check["confidence"]
            result.risk_level = "none"
            result.reasoning.append(
                f"Android {android_version} is not in the affected version range"
            )
            return result

        # Step 2: Check security patch level
        spl_check = self._check_spl(security_patch_level, cve_id)
        result.patch_applied = spl_check["patched"]
        result.reasoning.append(spl_check["reason"])

        # Build patch info
        if cve_info.patch_commit:
            result.patches.append(PatchInfo(
                commit=cve_info.patch_commit,
                applied=spl_check["patched"],
                source=f"SPL {security_patch_level}" if security_patch_level else "unknown",
            ))

        # Step 3: Determine final status
        if result.version_affected and result.patch_applied:
            result.status = VULNERABILITY_STATUSES["patched"]
            result.confidence = spl_check["confidence"]
            result.risk_level = "low"
            result.reasoning.append(
                "Device version is affected but security patches are applied"
            )
        elif min(version_check["confidence"], spl_check["confidence"]) < 0.5:
            # Version or SPL missing/unparseable: don't claim a verdict
            result.status = VULNERABILITY_STATUSES["unknown"]
            result.confidence = min(version_check["confidence"], spl_check["confidence"])
            result.risk_level = "unknown"
            result.reasoning.append(
                "Android version and/or security patch level unknown or "
                "unparseable; supply both for a determination"
            )
        elif result.version_affected and not result.patch_applied:
            result.status = VULNERABILITY_STATUSES["vulnerable"]
            result.confidence = min(
                version_check["confidence"], spl_check["confidence"]
            )
            result.risk_level = "critical" if cve_info.severity == "Critical" else "high"
            result.reasoning.append(
                f"Device is POTENTIALLY VULNERABLE: affected version with no "
                f"patch (severity: {cve_info.severity}). Based on version/SPL only; "
                f"not confirmed on the device."
            )
        elif not result.version_affected and not result.patch_applied:
            result.status = VULNERABILITY_STATUSES["not_affected"]
            result.confidence = version_check["confidence"]
            result.risk_level = "none"
        else:
            result.status = VULNERABILITY_STATUSES["unknown"]
            result.confidence = 0.3
            result.risk_level = "unknown"
            result.reasoning.append("Insufficient information for determination")

        return result

    def _check_version(
        self, android_version: str, affected_versions: list[str],
    ) -> dict:
        """Check if Android version is in the affected range."""
        if not android_version:
            return {
                "affected": True,  # Assume affected when unknown
                "confidence": 0.3,
                "reason": "Android version unknown; assuming potentially affected",
            }

        # Normalize version
        version = android_version.strip()
        # Handle versions like "13" or "12" (no minor)
        major = version.split(".")[0]

        # Map version names
        version_aliases = {
            "12": ["12", "12.0"],
            "12L": ["12L", "12.1"],
            "12.1": ["12L", "12.1"],
            "13": ["13", "13.0"],
            "14": ["14", "14.0"],
            "11": ["11", "11.0"],
        }

        # Check if any alias matches affected versions
        aliases = version_aliases.get(major, [major])
        for alias in aliases:
            if alias in affected_versions:
                return {
                    "affected": True,
                    "confidence": 0.9,
                    "reason": f"Android {version} (matched as {alias}) is in "
                              f"affected versions: {', '.join(affected_versions)}",
                }

        # Check if version is older than all affected
        try:
            major_int = int(major)
            affected_majors = []
            for v in affected_versions:
                try:
                    affected_majors.append(int(v.split(".")[0].replace("L", "")))
                except ValueError:
                    continue

            if affected_majors:
                if major_int > max(affected_majors):
                    return {
                        "affected": False,
                        "confidence": 0.8,
                        "reason": f"Android {version} is newer than affected range "
                                  f"(max affected: {max(affected_majors)}). "
                                  f"May have been patched during development.",
                    }
                elif major_int < min(affected_majors):
                    return {
                        "affected": False,
                        "confidence": 0.7,
                        "reason": f"Android {version} is older than affected range "
                                  f"(min affected: {min(affected_majors)}). "
                                  f"Vulnerable code may not exist in this version.",
                    }
        except ValueError:
            pass

        return {
            "affected": False,
            "confidence": 0.5,
            "reason": f"Android {version} not found in affected versions: "
                      f"{', '.join(affected_versions)}",
        }

    def _check_spl(self, spl: str, cve_id: str) -> dict:
        """Check if security patch level includes the fix."""
        if not spl:
            return {
                "patched": False,
                "confidence": 0.3,
                "reason": "Security patch level unknown; cannot determine patch status",
            }

        # Parse SPL (format: YYYY-MM-DD)
        m = re.match(r"(\d{4})-(\d{2})-(\d{2})", spl)
        if not m:
            return {
                "patched": False,
                "confidence": 0.2,
                "reason": f"Cannot parse security patch level: {spl}",
            }

        try:
            spl_date = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return {
                "patched": False,
                "confidence": 0.2,
                "reason": f"Invalid date in security patch level: {spl}",
            }

        # Determine required patch date
        if cve_id == "CVE-2023-40129":
            required_date = self.PATCH_DATE_40129
            bulletin = "October 2023"
        elif cve_id == "CVE-2023-35673":
            required_date = self.PATCH_DATE_35673
            bulletin = "September 2023"
        else:
            return {
                "patched": False,
                "confidence": 0.1,
                "reason": f"Unknown CVE: {cve_id}",
            }

        if spl_date >= required_date:
            return {
                "patched": True,
                "confidence": 0.9,
                "reason": f"SPL {spl} >= {required_date.isoformat()} "
                          f"({bulletin} Android Security Bulletin). "
                          f"Patch should be included.",
            }
        else:
            return {
                "patched": False,
                "confidence": 0.9,
                "reason": f"SPL {spl} < {required_date.isoformat()} "
                          f"({bulletin} Android Security Bulletin). "
                          f"Patch is NOT included.",
            }

    def _compute_overall_risk(self, results: list[CVEApplicability]) -> str:
        """Compute overall device risk from individual CVE results."""
        risk_priority = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0, "unknown": -1}
        max_risk = "none"
        for r in results:
            if risk_priority.get(r.risk_level, -1) > risk_priority.get(max_risk, -1):
                max_risk = r.risk_level
        return max_risk

    def _generate_summary(self, assessment: DeviceAssessment) -> str:
        """Generate human-readable assessment summary."""
        parts = []
        device = assessment.device_model or "Target device"
        version = assessment.android_version or "unknown"
        spl = assessment.security_patch_level or "unknown"

        parts.append(
            f"{device} running Android {version} (SPL: {spl})"
        )

        vulnerable = [r for r in assessment.cve_results if r.status == VULNERABILITY_STATUSES["vulnerable"]]
        patched = [r for r in assessment.cve_results if r.status == VULNERABILITY_STATUSES["patched"]]
        not_affected = [r for r in assessment.cve_results if r.status == VULNERABILITY_STATUSES["not_affected"]]

        if vulnerable:
            cves = ", ".join(r.cve_id for r in vulnerable)
            parts.append(f"VULNERABLE to: {cves}")
        if patched:
            cves = ", ".join(r.cve_id for r in patched)
            parts.append(f"Patched for: {cves}")
        if not_affected:
            cves = ", ".join(r.cve_id for r in not_affected)
            parts.append(f"Not affected by: {cves}")

        parts.append(f"Overall risk: {assessment.overall_risk.upper()}")

        return ". ".join(parts) + "."
