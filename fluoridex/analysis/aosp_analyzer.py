"""AOSP Bluetooth source-code analysis engine.

Locates vulnerable functions, extracts code paths, identifies unsafe
arithmetic, and generates structured analysis reports.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..config import CVE_DATABASE


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class FunctionInfo:
    name: str
    file: str
    start_line: int
    end_line: int
    body: str
    signature: str


@dataclass
class UnsafeArithmetic:
    file: str
    line: int
    code: str
    issue: str
    variable_type: str
    cve_id: str | None = None


@dataclass
class BufferOperation:
    file: str
    line: int
    code: str
    operation: str  # "alloc", "memcpy", "write"
    size_expr: str


@dataclass
class ValidationCheck:
    file: str
    line: int
    code: str
    check_type: str  # "bounds", "null", "overflow"
    is_sufficient: bool
    note: str = ""


@dataclass
class SourceAnalysisReport:
    repo_path: str
    target_file: str
    functions: list[FunctionInfo] = field(default_factory=list)
    unsafe_arithmetic: list[UnsafeArithmetic] = field(default_factory=list)
    buffer_ops: list[BufferOperation] = field(default_factory=list)
    validation_checks: list[ValidationCheck] = field(default_factory=list)
    call_chain: list[str] = field(default_factory=list)
    data_structures: dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Patterns for static analysis
# ---------------------------------------------------------------------------

# Integer arithmetic that may overflow/underflow on uint16_t
_UINT16_ARITH_RE = re.compile(
    r"(uint16_t\s+\w+\s*=\s*[^;]*[-+*][^;]*;)"
    r"|((\w+)\s*=\s*[^;]*[-+][^;]*;)",
    re.MULTILINE,
)

_MEMCPY_RE = re.compile(
    r"memcpy\s*\(\s*([^,]+),\s*([^,]+),\s*([^)]+)\)", re.MULTILINE
)

_MALLOC_RE = re.compile(
    r"(osi_malloc|malloc|calloc|GKI_getbuf|osi_calloc)\s*\(([^)]+)\)",
    re.MULTILINE,
)

_BOUNDS_CHECK_RE = re.compile(
    r"if\s*\(\s*(\w+)\s*(>|>=|<|<=|==|!=)\s*([^)]+)\)", re.MULTILINE
)

_FUNCTION_RE = re.compile(
    r"^(?:static\s+)?(?:[\w*]+\s+)+(\w+)\s*\(([^)]*)\)\s*\{",
    re.MULTILINE,
)

_STRUCT_RE = re.compile(
    r"typedef\s+struct\s*\w*\s*\{([^}]+)\}\s*(\w+)\s*;", re.DOTALL
)

_UINT16_DECL_RE = re.compile(r"uint16_t\s+(\w+)")


class AOSPAnalyzer:
    """Analyze AOSP Bluetooth source for known vulnerability patterns."""

    def __init__(self, repo_path: str | Path):
        self.repo_path = Path(repo_path)

    # ------------------------------------------------------------------
    # File and function location
    # ------------------------------------------------------------------

    def find_file(self, filename: str) -> list[Path]:
        """Find source files matching a name within the repo."""
        results = []
        for root, _dirs, files in os.walk(self.repo_path):
            for f in files:
                if f == filename:
                    results.append(Path(root) / f)
        return results

    def find_function(self, filepath: Path, func_name: str) -> Optional[FunctionInfo]:
        """Extract a function body from a C/C++ source file."""
        try:
            source = filepath.read_text(errors="replace")
        except OSError:
            return None

        pattern = re.compile(
            rf"^((?:static\s+)?(?:[\w*:]+\s+)*{re.escape(func_name)})\s*\(([^)]*)\)\s*\{{",
            re.MULTILINE,
        )
        m = pattern.search(source)
        if not m:
            return None

        sig = m.group(0).rstrip("{").strip()
        start = source[:m.start()].count("\n") + 1
        # Find matching closing brace
        brace_depth = 1
        pos = m.end()
        while pos < len(source) and brace_depth > 0:
            if source[pos] == "{":
                brace_depth += 1
            elif source[pos] == "}":
                brace_depth -= 1
            pos += 1
        end = source[:pos].count("\n") + 1
        body = source[m.start():pos]

        return FunctionInfo(
            name=func_name,
            file=str(filepath.relative_to(self.repo_path)),
            start_line=start,
            end_line=end,
            body=body,
            signature=sig,
        )

    # ------------------------------------------------------------------
    # Arithmetic analysis
    # ------------------------------------------------------------------

    def find_unsafe_arithmetic(
        self, filepath: Path, func_body: str, start_line: int
    ) -> list[UnsafeArithmetic]:
        """Detect uint16_t arithmetic that may overflow or underflow."""
        results: list[UnsafeArithmetic] = []
        rel_path = str(filepath.relative_to(self.repo_path))

        # Find all uint16_t declarations in function scope
        uint16_vars = set(_UINT16_DECL_RE.findall(func_body))

        for i, line in enumerate(func_body.splitlines(), start=start_line):
            stripped = line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
                continue

            # Check for arithmetic on uint16_t variables
            for var in uint16_vars:
                # Subtraction → possible underflow
                if re.search(rf"\b{var}\b\s*=\s*[^;]*-[^;]*;", stripped):
                    results.append(UnsafeArithmetic(
                        file=rel_path, line=i, code=stripped,
                        issue=f"Subtraction assigned to uint16_t '{var}' — "
                              "possible underflow if result is negative",
                        variable_type="uint16_t",
                    ))
                # Addition → possible overflow
                if re.search(rf"\b{var}\b\s*=\s*[^;]*\+[^;]*;", stripped):
                    results.append(UnsafeArithmetic(
                        file=rel_path, line=i, code=stripped,
                        issue=f"Addition assigned to uint16_t '{var}' — "
                              "possible overflow if result exceeds 0xFFFF",
                        variable_type="uint16_t",
                    ))
                # Multiplication
                if re.search(rf"\b{var}\b\s*=\s*[^;]*\*[^;]*;", stripped):
                    results.append(UnsafeArithmetic(
                        file=rel_path, line=i, code=stripped,
                        issue=f"Multiplication assigned to uint16_t '{var}' — "
                              "possible overflow",
                        variable_type="uint16_t",
                    ))

        return results

    # ------------------------------------------------------------------
    # Buffer operation analysis
    # ------------------------------------------------------------------

    def find_buffer_operations(
        self, filepath: Path, func_body: str, start_line: int
    ) -> list[BufferOperation]:
        """Find memcpy, malloc, and direct buffer writes."""
        results: list[BufferOperation] = []
        rel_path = str(filepath.relative_to(self.repo_path))

        for i, line in enumerate(func_body.splitlines(), start=start_line):
            stripped = line.strip()

            for m in _MEMCPY_RE.finditer(stripped):
                results.append(BufferOperation(
                    file=rel_path, line=i, code=stripped,
                    operation="memcpy",
                    size_expr=m.group(3).strip(),
                ))

            for m in _MALLOC_RE.finditer(stripped):
                results.append(BufferOperation(
                    file=rel_path, line=i, code=stripped,
                    operation="alloc",
                    size_expr=m.group(2).strip(),
                ))

        return results

    # ------------------------------------------------------------------
    # Validation/bounds-check analysis
    # ------------------------------------------------------------------

    def find_validation_checks(
        self, filepath: Path, func_body: str, start_line: int
    ) -> list[ValidationCheck]:
        """Identify bounds checks and input validation."""
        results: list[ValidationCheck] = []
        rel_path = str(filepath.relative_to(self.repo_path))

        for i, line in enumerate(func_body.splitlines(), start=start_line):
            stripped = line.strip()
            m = _BOUNDS_CHECK_RE.search(stripped)
            if m:
                var, op, bound = m.group(1), m.group(2), m.group(3)
                # Heuristic: a check against mtu/MTU/max is likely a bounds check
                is_bounds = any(
                    kw in stripped.lower()
                    for kw in ("mtu", "max", "len", "size", "limit")
                )
                results.append(ValidationCheck(
                    file=rel_path, line=i, code=stripped,
                    check_type="bounds" if is_bounds else "comparison",
                    is_sufficient=False,  # conservative — requires manual review
                    note=f"Compares {var} {op} {bound.strip()}",
                ))

        return results

    # ------------------------------------------------------------------
    # Call-chain extraction
    # ------------------------------------------------------------------

    def trace_call_chain(
        self, filepath: Path, entry_func: str, depth: int = 3
    ) -> list[str]:
        """Trace which functions call entry_func (callers) up to depth levels."""
        chain: list[str] = [entry_func]
        try:
            source = filepath.read_text(errors="replace")
        except OSError:
            return chain

        # Simple: find lines calling the target function
        current_targets = {entry_func}
        for _ in range(depth):
            new_targets: set[str] = set()
            for func_match in _FUNCTION_RE.finditer(source):
                func_name = func_match.group(1)
                # Find the function body
                brace_depth = 1
                pos = func_match.end()
                while pos < len(source) and brace_depth > 0:
                    if source[pos] == "{":
                        brace_depth += 1
                    elif source[pos] == "}":
                        brace_depth -= 1
                    pos += 1
                body = source[func_match.end():pos]
                for target in current_targets:
                    if re.search(rf"\b{re.escape(target)}\b\s*\(", body):
                        if func_name not in chain:
                            chain.append(func_name)
                            new_targets.add(func_name)
            current_targets = new_targets
            if not new_targets:
                break

        return chain

    # ------------------------------------------------------------------
    # Data structure extraction
    # ------------------------------------------------------------------

    def extract_data_structures(self, filepath: Path) -> dict[str, str]:
        """Find struct/typedef definitions relevant to GATT."""
        try:
            source = filepath.read_text(errors="replace")
        except OSError:
            return {}

        structs: dict[str, str] = {}
        for m in _STRUCT_RE.finditer(source):
            name = m.group(2)
            if any(kw in name.lower() for kw in ("gatt", "att", "bt_hdr", "buf")):
                structs[name] = m.group(0)
        return structs

    # ------------------------------------------------------------------
    # Full analysis
    # ------------------------------------------------------------------

    def analyze(self, target_file: str = "gatt_sr.cc") -> SourceAnalysisReport:
        """Run full analysis on the target source file."""
        report = SourceAnalysisReport(
            repo_path=str(self.repo_path), target_file=target_file
        )

        files = self.find_file(target_file)
        if not files:
            return report

        fp = files[0]

        # Extract the main vulnerable function
        for func_name in ("build_read_multi_rsp", "gatts_process_read_multi_req",
                          "gatt_process_read_multi_req"):
            info = self.find_function(fp, func_name)
            if info:
                report.functions.append(info)
                report.unsafe_arithmetic.extend(
                    self.find_unsafe_arithmetic(fp, info.body, info.start_line)
                )
                report.buffer_ops.extend(
                    self.find_buffer_operations(fp, info.body, info.start_line)
                )
                report.validation_checks.extend(
                    self.find_validation_checks(fp, info.body, info.start_line)
                )

        # Trace call chain from entry point
        report.call_chain = self.trace_call_chain(fp, "build_read_multi_rsp")

        # Extract GATT-related data structures from header files
        for hdr_name in ("gatt_int.h", "gatt_api.h", "bt_target.h", "bt_types.h"):
            for hdr_path in self.find_file(hdr_name):
                report.data_structures.update(self.extract_data_structures(hdr_path))

        # Tag findings with CVE IDs based on pattern
        for ua in report.unsafe_arithmetic:
            if "underflow" in ua.issue.lower() or "-" in ua.code:
                ua.cve_id = "CVE-2023-40129"
            elif "overflow" in ua.issue.lower() or "+" in ua.code:
                ua.cve_id = "CVE-2023-35673"

        return report

    def to_dict(self, report: SourceAnalysisReport) -> dict:
        """Serialize a SourceAnalysisReport to a JSON-friendly dict."""
        return {
            "repo_path": report.repo_path,
            "target_file": report.target_file,
            "functions": [
                {
                    "name": f.name, "file": f.file,
                    "start_line": f.start_line, "end_line": f.end_line,
                    "signature": f.signature,
                    "body_lines": f.end_line - f.start_line + 1,
                }
                for f in report.functions
            ],
            "unsafe_arithmetic": [
                {
                    "file": u.file, "line": u.line, "code": u.code,
                    "issue": u.issue, "type": u.variable_type, "cve_id": u.cve_id,
                }
                for u in report.unsafe_arithmetic
            ],
            "buffer_operations": [
                {
                    "file": b.file, "line": b.line, "operation": b.operation,
                    "size_expr": b.size_expr,
                }
                for b in report.buffer_ops
            ],
            "validation_checks": [
                {
                    "file": v.file, "line": v.line, "check_type": v.check_type,
                    "is_sufficient": v.is_sufficient, "note": v.note,
                }
                for v in report.validation_checks
            ],
            "call_chain": report.call_chain,
            "data_structures_found": list(report.data_structures.keys()),
        }
