"""ASan output parser and memory corruption analyzer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class StackFrame:
    index: int
    address: str
    function: str
    file: str = ""
    line: int = 0


@dataclass
class AsanReport:
    error_type: str  # e.g. "heap-buffer-overflow"
    access_type: str  # READ or WRITE
    access_size: int
    access_address: str
    allocated_size: int = 0
    overflow_bytes: int = 0
    stack_trace: list[StackFrame] = field(default_factory=list)
    alloc_trace: list[StackFrame] = field(default_factory=list)
    raw_output: str = ""
    cve_match: Optional[str] = None


class MemoryAnalyzer:
    """Parse AddressSanitizer output and correlate with CVE patterns."""

    # CVE-2023-40129: heap-buffer-overflow on WRITE, large size (0xFFFE)
    # from build_read_multi_rsp → memcpy
    CVE_40129_PATTERNS = {
        "error_type": "heap-buffer-overflow",
        "access_type": "WRITE",
        "min_overflow": 1000,  # underflow produces ~64KB write
        "function_match": r"build_read_multi_rsp",
    }

    # CVE-2023-35673: heap-buffer-overflow due to overflowed size calc
    CVE_35673_PATTERNS = {
        "error_type": "heap-buffer-overflow",
        "access_type": "WRITE",
        "min_overflow": 100,
        "function_match": r"build_read_multi_rsp",
    }

    def parse_asan_output(self, output: str) -> list[AsanReport]:
        """Parse one or more ASan error reports from stderr."""
        reports = []
        # Split on the ASan error header
        sections = re.split(r"={10,}\n", output)

        for section in sections:
            report = self._parse_single_report(section)
            if report:
                report.raw_output = section
                report.cve_match = self._match_cve(report)
                reports.append(report)

        return reports

    def _parse_single_report(self, text: str) -> Optional[AsanReport]:
        """Parse a single ASan error section."""
        # Match: ERROR: AddressSanitizer: heap-buffer-overflow on address ...
        m = re.search(
            r"ERROR:\s+AddressSanitizer:\s+([\w-]+)\s+on\s+address\s+(0x[\da-f]+)"
            r"\s+at\s+pc\s+0x[\da-f]+\s+bp\s+0x[\da-f]+\s+sp\s+0x[\da-f]+",
            text,
        )
        if not m:
            return None

        error_type = m.group(1)
        access_address = m.group(2)

        # Match: READ/WRITE of size N
        access_type = "UNKNOWN"
        access_size = 0
        m2 = re.search(r"(READ|WRITE)\s+of\s+size\s+(\d+)", text)
        if m2:
            access_type = m2.group(1)
            access_size = int(m2.group(2))

        # Extract allocated region info
        allocated_size = 0
        m3 = re.search(r"(\d+)-byte\s+region\s+\[", text)
        if m3:
            allocated_size = int(m3.group(1))

        overflow_bytes = 0
        if allocated_size > 0 and access_size > 0:
            overflow_bytes = max(0, access_size - allocated_size)

        # Parse stack traces
        stack_trace = self._parse_stack_trace(text, "ERROR")
        alloc_trace = self._parse_stack_trace(text, "allocated")

        return AsanReport(
            error_type=error_type,
            access_type=access_type,
            access_size=access_size,
            access_address=access_address,
            allocated_size=allocated_size,
            overflow_bytes=overflow_bytes,
            stack_trace=stack_trace,
            alloc_trace=alloc_trace,
        )

    def _parse_stack_trace(self, text: str, section_marker: str) -> list[StackFrame]:
        """Extract stack frames from ASan output."""
        frames = []
        # Look for #N 0xADDR in function file:line
        pattern = r"#(\d+)\s+(0x[\da-f]+)\s+in\s+(\S+)\s*(?:(\S+):(\d+))?"
        for m in re.finditer(pattern, text):
            frames.append(StackFrame(
                index=int(m.group(1)),
                address=m.group(2),
                function=m.group(3),
                file=m.group(4) or "",
                line=int(m.group(5)) if m.group(5) else 0,
            ))
        return frames

    def _match_cve(self, report: AsanReport) -> Optional[str]:
        """Determine which CVE an ASan report most likely corresponds to."""
        if report.error_type != "heap-buffer-overflow":
            return None

        in_target_fn = any(
            re.search(r"build_read_multi_rsp", f.function)
            for f in report.stack_trace
        )
        if not in_target_fn:
            return None

        # CVE-2023-40129: very large overflow (underflow → ~64KB write)
        if report.access_size > 10000:
            return "CVE-2023-40129"

        # CVE-2023-35673: overflow from large MTU
        if report.overflow_bytes > 100:
            return "CVE-2023-35673"

        return None

    def analyze_heap_implications(self, report: AsanReport) -> dict:
        """Map ASan findings to real-world heap exploitation implications."""
        implications: dict = {
            "cve_match": report.cve_match,
            "corruption_type": report.error_type,
            "write_size": report.access_size,
            "overflow_bytes": report.overflow_bytes,
            "allocator_notes": [],
            "exploitation_difficulty": "Unknown",
        }

        if report.cve_match == "CVE-2023-40129":
            implications["allocator_notes"] = [
                "Scudo (Android 11+): ~64KB overflow crosses multiple allocation pages",
                "Overflow corrupts adjacent heap metadata and user data",
                "Scudo's size-class separation may limit reachable targets",
                "However, 64KB write spans many size classes → broad corruption",
            ]
            implications["exploitation_difficulty"] = "Medium — large overflow is noisy but powerful"

        elif report.cve_match == "CVE-2023-35673":
            implications["allocator_notes"] = [
                "Overflow size depends on attacker-controlled MTU value",
                "More precise overflow possible → targeted heap corruption",
                "Scudo chunk header corruption enables write-what-where",
                "Jemalloc (older Android): metadata in-band → easier to exploit",
            ]
            implications["exploitation_difficulty"] = "Medium — controlled overflow size aids exploitation"

        return implications

    def to_dict(self, report: AsanReport) -> dict:
        return {
            "error_type": report.error_type,
            "access_type": report.access_type,
            "access_size": report.access_size,
            "access_address": report.access_address,
            "allocated_size": report.allocated_size,
            "overflow_bytes": report.overflow_bytes,
            "cve_match": report.cve_match,
            "stack_trace": [
                {"index": f.index, "function": f.function, "file": f.file, "line": f.line}
                for f in report.stack_trace
            ],
        }
