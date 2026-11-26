"""Build and run the C/C++ vulnerability reproduction harness."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..config import HARNESS_DIR
from ..database import add_harness_run


@dataclass
class TestResult:
    name: str
    passed: int
    failed: int
    output: str
    asan_output: str = ""


class HarnessBuilder:
    """Manages compilation and execution of the C test harness."""

    TESTS = ["test_cve_2023_40129", "test_cve_2023_35673", "test_regression"]

    def __init__(self, harness_dir: Path = HARNESS_DIR) -> None:
        self.harness_dir = harness_dir
        self.build_dir = harness_dir / "build"

    def check_prerequisites(self) -> dict[str, bool]:
        """Check that gcc and make are available."""
        result = {}
        for tool in ("gcc", "make"):
            try:
                subprocess.run(
                    [tool, "--version"],
                    capture_output=True, timeout=10, check=True,
                )
                result[tool] = True
            except (subprocess.CalledProcessError, FileNotFoundError):
                result[tool] = False
        return result

    def build(self, asan: bool = False) -> tuple[bool, str]:
        """Run make all or make asan. Returns (success, output)."""
        target = "asan" if asan else "all"
        try:
            proc = subprocess.run(
                ["make", target],
                cwd=str(self.harness_dir),
                capture_output=True, text=True, timeout=60,
            )
            output = proc.stdout + proc.stderr
            return proc.returncode == 0, output
        except subprocess.TimeoutExpired:
            return False, "Build timed out after 60s"
        except FileNotFoundError:
            return False, "make not found"

    def clean(self) -> None:
        subprocess.run(
            ["make", "clean"], cwd=str(self.harness_dir),
            capture_output=True, timeout=10,
        )

    def run_test(self, test_name: str, asan: bool = False) -> TestResult:
        """Run a single test binary and parse results."""
        suffix = "_asan" if asan else ""
        binary = self.build_dir / f"{test_name}{suffix}"

        if not binary.exists():
            return TestResult(
                name=test_name, passed=0, failed=0,
                output=f"Binary not found: {binary}",
            )

        try:
            proc = subprocess.run(
                [str(binary)],
                capture_output=True, text=True, timeout=30,
            )
            output = proc.stdout
            asan_output = ""

            # ASan output goes to stderr
            if asan and proc.stderr:
                asan_output = proc.stderr

            passed, failed = self._parse_results(output)

            return TestResult(
                name=test_name,
                passed=passed,
                failed=failed,
                output=output,
                asan_output=asan_output,
            )
        except subprocess.TimeoutExpired:
            return TestResult(
                name=test_name, passed=0, failed=0,
                output="Test timed out after 30s",
            )

    def run_all(self, asan: bool = False) -> list[TestResult]:
        """Build and run all test suites."""
        ok, build_output = self.build(asan=asan)
        if not ok:
            return [
                TestResult(name="build", passed=0, failed=1, output=build_output)
            ]

        results = []
        for test_name in self.TESTS:
            results.append(self.run_test(test_name, asan=asan))
        return results

    def run_and_store(
        self,
        cve_id: str = "all",
        asan: bool = False,
        assessment_id: Optional[str] = None,
    ) -> list[TestResult]:
        """Run tests, parse results, and store in DB."""
        if cve_id == "all":
            results = self.run_all(asan=asan)
        else:
            test_name = self._cve_to_test(cve_id)
            if not test_name:
                return [TestResult(name=cve_id, passed=0, failed=1,
                                  output=f"No test for {cve_id}")]
            ok, _ = self.build(asan=asan)
            if not ok:
                return [TestResult(name="build", passed=0, failed=1, output="Build failed")]
            results = [self.run_test(test_name, asan=asan)]

        for r in results:
            add_harness_run(
                cve_id=cve_id,
                test_name=r.name,
                passed=r.failed == 0 and r.passed > 0,
                output=r.output,
                asan_output=r.asan_output,
                assessment_id=assessment_id,
            )

        return results

    @staticmethod
    def _parse_results(output: str) -> tuple[int, int]:
        """Extract pass/fail counts from test output."""
        # Look for "N passed, M failed" pattern
        m = re.search(r"(\d+)\s+passed,\s+(\d+)\s+failed", output)
        if m:
            return int(m.group(1)), int(m.group(2))

        # Count individual [PASS] and [FAIL] lines
        passed = len(re.findall(r"\[PASS\]", output))
        failed = len(re.findall(r"\[FAIL\]", output))
        return passed, failed

    @staticmethod
    def _cve_to_test(cve_id: str) -> Optional[str]:
        mapping = {
            "CVE-2023-40129": "test_cve_2023_40129",
            "CVE-2023-35673": "test_cve_2023_35673",
        }
        return mapping.get(cve_id)
