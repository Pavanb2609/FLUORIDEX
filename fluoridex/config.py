"""Global configuration and CVE knowledge base."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = Path(os.environ.get("FLUORIDEX_REPORTS_DIR", BASE_DIR / "reports"))
HARNESS_DIR = BASE_DIR / "harness"

DB_PATH = Path(os.environ.get("FLUORIDEX_DB", BASE_DIR / "fluoridex.db"))


# ---------------------------------------------------------------------------
# CVE knowledge base — authoritative data verified in Phase 1
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CVERecord:
    cve_id: str
    android_bug_id: str
    bulletin: str
    bulletin_date: str
    severity: str
    cvss_score: float
    cvss_vector: str
    cwe_id: str
    cwe_name: str
    vuln_type: str
    root_cause: str
    affected_versions: tuple[str, ...]
    patched_spl: str
    vulnerable_file: str
    vulnerable_function: str
    patch_commit: str
    description: str
    user_interaction: str = "None"
    authentication: str = "None"
    attack_vector: str = "Adjacent (Bluetooth proximity)"


CVE_DATABASE: dict[str, CVERecord] = {
    "CVE-2023-40129": CVERecord(
        cve_id="CVE-2023-40129",
        android_bug_id="A-273874525",
        bulletin="Android Security Bulletin — October 2023",
        bulletin_date="2023-10-01",
        severity="Critical",
        cvss_score=8.8,
        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_id="CWE-787",
        cwe_name="Out-of-bounds Write",
        vuln_type="RCE",
        root_cause="Integer underflow in uint16_t arithmetic within "
                   "build_read_multi_rsp(). The variable-length response "
                   "truncation adds +2 to total_len for the length prefix "
                   "but does not account for it in the subtraction that "
                   "computes the truncated len, causing uint16_t wrap to "
                   "~0xFFFE (~64 KB) and a massive heap overflow via memcpy.",
        affected_versions=("12", "12L", "13"),
        patched_spl="2023-10-01",
        vulnerable_file="system/stack/gatt/gatt_sr.cc",
        vulnerable_function="build_read_multi_rsp",
        patch_commit="c0151aa3ba76c785b32c7f9d16c98febe53017b1",
        description="In build_read_multi_rsp of gatt_sr.cc, there is a "
                    "possible out of bounds write due to a heap buffer "
                    "overflow. This could lead to remote (proximal/adjacent) "
                    "code execution with no additional execution privileges "
                    "needed. User interaction is not needed for exploitation.",
    ),
    "CVE-2023-35673": CVERecord(
        cve_id="CVE-2023-35673",
        android_bug_id="A-273966636",
        bulletin="Android Security Bulletin — September 2023",
        bulletin_date="2023-09-01",
        severity="Critical",
        cvss_score=8.8,
        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_id="CWE-190",
        cwe_name="Integer Overflow or Wraparound",
        vuln_type="RCE",
        root_cause="Integer overflow in uint16_t size-tracking variables "
                   "within build_read_multi_rsp(). An attacker sets the "
                   "EATT TX MTU to a large value (e.g. 0xFFEB) via "
                   "L2CAP_CMD_CREDIT_BASED_CONN_REQ. The local uint16_t "
                   "variables overflow when a fixed-length offset is "
                   "appended, leading to incorrect buffer size calculations "
                   "and an out-of-bounds write.",
        affected_versions=("11", "12", "12L", "13"),
        patched_spl="2023-09-01",
        vulnerable_file="system/stack/gatt/gatt_sr.cc",
        vulnerable_function="build_read_multi_rsp",
        patch_commit="8770c07c102c7fdc74626dc717acc8f6dd1c92cc",
        description="In build_read_multi_rsp of gatt_sr.cc, there is a "
                    "possible out of bounds write due to an integer overflow. "
                    "This could lead to remote (proximal/adjacent) code "
                    "execution with no additional execution privileges needed. "
                    "User interaction is not needed for exploitation.",
    ),
}


# ---------------------------------------------------------------------------
# Android version → SPL mapping for applicability checks
# ---------------------------------------------------------------------------

ANDROID_VERSION_INFO = {
    "11": {"api_level": 30, "codename": "Red Velvet Cake", "eol": True},
    "12": {"api_level": 31, "codename": "Snow Cone", "eol": True},
    "12L": {"api_level": 32, "codename": "Snow Cone v2", "eol": True},
    "13": {"api_level": 33, "codename": "Tiramisu", "eol": True},
    "14": {"api_level": 34, "codename": "Upside Down Cake", "eol": False},
    "15": {"api_level": 35, "codename": "Vanilla Ice Cream", "eol": False},
}


# ---------------------------------------------------------------------------
# Assessment modes
# ---------------------------------------------------------------------------

ASSESSMENT_MODES = ("full", "discovery", "analysis", "reproduction")

VULNERABILITY_STATUSES = {
    "confirmed_vulnerable": "CONFIRMED VULNERABLE",
    "potentially_vulnerable": "POTENTIALLY VULNERABLE",
    "patched": "PATCHED",
    "not_affected": "NOT AFFECTED",
    "inconclusive": "INCONCLUSIVE",
    # Aliases used by the applicability checker. A version/SPL lookup can
    # only say a device is *potentially* vulnerable; "confirmed" would need
    # evidence from the device itself.
    "vulnerable": "POTENTIALLY VULNERABLE",
    "unknown": "INCONCLUSIVE",
}
