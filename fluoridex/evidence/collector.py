"""Evidence collection and management during assessments."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from ..database import add_evidence, get_evidence


class EvidenceType(str, Enum):
    DISCOVERY = "discovery"
    FINGERPRINT = "fingerprint"
    GATT_ENUM = "gatt_enum"
    SOURCE_ANALYSIS = "source_analysis"
    INTEGER_ANALYSIS = "integer_analysis"
    PATCH_COMPARISON = "patch_comparison"
    HARNESS_RESULT = "harness_result"
    ASAN_OUTPUT = "asan_output"
    PCAP_ANALYSIS = "pcap_analysis"
    CVE_CHECK = "cve_check"
    DEVICE_INFO = "device_info"
    LOG = "log"


@dataclass
class EvidenceItem:
    evidence_type: EvidenceType
    content: dict[str, Any]
    source: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class EvidenceCollector:
    """Gathers and stores evidence items during an assessment."""

    def __init__(self, assessment_id: str) -> None:
        self.assessment_id = assessment_id
        self._items: list[EvidenceItem] = []

    def add(
        self,
        evidence_type: EvidenceType,
        content: dict[str, Any],
        source: str = "",
    ) -> str:
        """Record an evidence item and persist to DB."""
        item = EvidenceItem(evidence_type=evidence_type, content=content, source=source)
        self._items.append(item)
        return add_evidence(
            self.assessment_id,
            evidence_type.value,
            json.dumps(content),
            source=source,
        )

    def add_discovery(self, devices: list[dict]) -> str:
        return self.add(EvidenceType.DISCOVERY, {"devices": devices}, source="bt_scanner")

    def add_fingerprint(self, info: dict) -> str:
        return self.add(EvidenceType.FINGERPRINT, info, source="device_fingerprint")

    def add_gatt_enum(self, services: list[dict]) -> str:
        return self.add(EvidenceType.GATT_ENUM, {"services": services}, source="gatt_enum")

    def add_analysis(self, analysis_type: EvidenceType, report: dict) -> str:
        return self.add(analysis_type, report, source=analysis_type.value)

    def add_harness_result(self, cve_id: str, results: dict) -> str:
        return self.add(
            EvidenceType.HARNESS_RESULT,
            {"cve_id": cve_id, **results},
            source="c_harness",
        )

    def add_cve_check(self, cve_id: str, status: str, details: dict) -> str:
        return self.add(
            EvidenceType.CVE_CHECK,
            {"cve_id": cve_id, "status": status, **details},
            source="cve_checker",
        )

    def add_log(self, message: str, level: str = "info") -> str:
        return self.add(EvidenceType.LOG, {"message": message, "level": level})

    @property
    def items(self) -> list[EvidenceItem]:
        return list(self._items)

    def get_stored(self) -> list[dict]:
        """Retrieve all evidence from the database for this assessment."""
        return get_evidence(self.assessment_id)

    def summary(self) -> dict[str, int]:
        """Count evidence items by type."""
        counts: dict[str, int] = {}
        for item in self._items:
            counts[item.evidence_type.value] = counts.get(item.evidence_type.value, 0) + 1
        return counts
