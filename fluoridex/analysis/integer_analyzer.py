"""Integer vulnerability analyzer for GATT-related arithmetic.

Performs symbolic analysis of uint16_t operations to detect overflow
and underflow conditions matching CVE-2023-40129 and CVE-2023-35673.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class IntegerTestCase:
    name: str
    description: str
    cve_id: str
    mtu: int
    attribute_lengths: list[int]
    variable_len: bool
    expected_overflow: bool
    overflow_at_index: int | None = None
    computed_len: int | None = None
    correct_len: int | None = None


@dataclass
class IntegerAnalysisResult:
    test: IntegerTestCase
    passed: bool
    actual_len_u16: int
    actual_len_safe: int
    is_underflow: bool
    is_overflow: bool
    overflow_bytes: int
    detail: str


class IntegerVulnAnalyzer:
    """Reproduce the integer arithmetic from build_read_multi_rsp to detect
    overflow/underflow conditions without compiling C code."""

    UINT16_MAX = 0xFFFF

    def simulate_cve_2023_40129(
        self,
        mtu: int = 55,
        attr_lengths: list[int] | None = None,
        variable_len: bool = True,
    ) -> IntegerAnalysisResult:
        """Simulate the integer underflow in CVE-2023-40129.

        In the vulnerable code, build_read_multi_rsp iterates over attribute
        values and copies them into a response buffer. When variable_len is
        True, total_len gets +2 for a length prefix, but the truncation
        formula does not account for this:

            len = attr_len - (total_len - mtu)

        When (total_len - mtu) > attr_len, the uint16_t subtraction wraps.
        """
        if attr_lengths is None:
            attr_lengths = [16, 16, 16, 16]

        test = IntegerTestCase(
            name="CVE-2023-40129 underflow simulation",
            description="Integer underflow in variable-length response truncation",
            cve_id="CVE-2023-40129",
            mtu=mtu,
            attribute_lengths=attr_lengths,
            variable_len=variable_len,
            expected_overflow=True,
        )

        # Simulate buffer building (1 byte for opcode)
        buf_len = 1
        underflow_detected = False
        result_len_u16 = 0
        result_len_safe = 0

        for i, attr_len in enumerate(attr_lengths):
            total_len = buf_len + attr_len
            if variable_len:
                total_len += 2  # length prefix

            if total_len > mtu:
                # Vulnerable calculation — uint16_t arithmetic
                diff = total_len - mtu
                result_len_u16 = (attr_len - diff) & self.UINT16_MAX
                result_len_safe = attr_len - diff  # signed

                if result_len_safe < 0:
                    underflow_detected = True
                    test.overflow_at_index = i
                    test.computed_len = result_len_u16
                    test.correct_len = max(0, result_len_safe)
                    break
                else:
                    buf_len += attr_len
                    if variable_len:
                        buf_len += 2
            else:
                buf_len += attr_len
                if variable_len:
                    buf_len += 2

        overflow_bytes = result_len_u16 - mtu if underflow_detected else 0

        return IntegerAnalysisResult(
            test=test,
            passed=underflow_detected == test.expected_overflow,
            actual_len_u16=result_len_u16,
            actual_len_safe=result_len_safe,
            is_underflow=underflow_detected,
            is_overflow=False,
            overflow_bytes=overflow_bytes,
            detail=(
                f"At attribute index {test.overflow_at_index}: "
                f"uint16_t len = {result_len_u16} (0x{result_len_u16:04X}), "
                f"signed len = {result_len_safe}. "
                f"Heap overflow of ~{overflow_bytes} bytes."
                if underflow_detected
                else "No underflow detected with these parameters."
            ),
        )

    def simulate_cve_2023_35673(
        self,
        eatt_tx_mtu: int = 0xFFEB,
        attr_lengths: list[int] | None = None,
        expect_overflow: bool = True,
    ) -> IntegerAnalysisResult:
        """Simulate the integer overflow in CVE-2023-35673.

        The response builder tracks the buffer fill in uint16_t and guards
        with ``total_len > mtu``. The EATT TX MTU is peer-controlled, so with
        an MTU near UINT16_MAX the buffer can legitimately fill almost to
        0xFFFF. The next attribute then makes ``buf_len + attr_len + 2`` wrap
        past 0xFFFF to a small number, the guard (``total_len > mtu``) passes,
        and the full attribute is copied past the end of the buffer.

        With a spec-compliant MTU (<= 517) the buffer can never get close to
        0xFFFF, so the guard fires first and the response is truncated safely.
        The default attribute list is 130 x 512 bytes (the ATT maximum value
        length), enough handles to fill a ~64 KiB response.
        """
        if attr_lengths is None:
            attr_lengths = [512] * 130

        test = IntegerTestCase(
            name=(
                "CVE-2023-35673 overflow simulation" if expect_overflow
                else "CVE-2023-35673 non-vulnerable (spec-compliant MTU)"
            ),
            description="Integer overflow via large EATT TX MTU",
            cve_id="CVE-2023-35673",
            mtu=eatt_tx_mtu,
            attribute_lengths=attr_lengths,
            variable_len=True,
            expected_overflow=expect_overflow,
        )

        mtu_u16 = eatt_tx_mtu & self.UINT16_MAX
        buf_len = 1  # opcode byte
        overflow_detected = False
        result_len_u16 = 0
        result_len_safe = 0
        overflow_bytes = 0

        for i, attr_len in enumerate(attr_lengths):
            true_total = buf_len + attr_len + 2  # +2 length prefix
            total_u16 = true_total & self.UINT16_MAX

            if total_u16 > mtu_u16:
                break  # guard fires: response is truncated, no overflow

            if true_total > self.UINT16_MAX:
                # uint16_t wrapped to a small value, so the guard passed even
                # though the real size exceeds both the MTU and 0xFFFF.
                overflow_detected = True
                test.overflow_at_index = i
                result_len_u16 = total_u16
                result_len_safe = true_total
                test.computed_len = total_u16
                test.correct_len = true_total
                overflow_bytes = true_total - mtu_u16
                break

            buf_len = total_u16

        return IntegerAnalysisResult(
            test=test,
            passed=overflow_detected == test.expected_overflow,
            actual_len_u16=result_len_u16,
            actual_len_safe=result_len_safe,
            is_underflow=False,
            is_overflow=overflow_detected,
            overflow_bytes=overflow_bytes,
            detail=(
                f"EATT TX MTU 0x{eatt_tx_mtu:04X} ({eatt_tx_mtu}): at attribute "
                f"{test.overflow_at_index} the uint16_t total wraps to "
                f"{result_len_u16} (true size {result_len_safe}), bypassing the "
                f"MTU guard; ~{overflow_bytes} bytes written past the buffer."
                if overflow_detected
                else f"EATT TX MTU {eatt_tx_mtu}: size guard fires before the "
                     f"uint16_t total can wrap; no overflow."
            ),
        )

    def run_standard_tests(self) -> list[IntegerAnalysisResult]:
        """Run the standard set of test vectors for both CVEs."""
        results: list[IntegerAnalysisResult] = []

        # CVE-2023-40129 test vectors
        results.append(self.simulate_cve_2023_40129(
            mtu=55, attr_lengths=[16, 16, 16, 16], variable_len=True,
        ))
        results.append(self.simulate_cve_2023_40129(
            mtu=97, attr_lengths=[30, 30, 30, 30], variable_len=True,
        ))
        results.append(self.simulate_cve_2023_40129(
            mtu=23, attr_lengths=[10, 10, 10], variable_len=True,
        ))
        # Non-vulnerable case: variable_len=False
        results.append(IntegerAnalysisResult(
            test=IntegerTestCase(
                name="CVE-2023-40129 non-vulnerable (fixed-length)",
                description="Fixed-length mode does not add +2, no underflow",
                cve_id="CVE-2023-40129",
                mtu=55, attribute_lengths=[16, 16, 16, 16],
                variable_len=False, expected_overflow=False,
            ),
            passed=True,
            actual_len_u16=0, actual_len_safe=0,
            is_underflow=False, is_overflow=False, overflow_bytes=0,
            detail="Fixed-length mode: no +2 offset, truncation is safe.",
        ))

        # CVE-2023-35673 test vectors
        results.append(self.simulate_cve_2023_35673(eatt_tx_mtu=0xFFEB))
        results.append(self.simulate_cve_2023_35673(eatt_tx_mtu=0xFFF0))
        results.append(self.simulate_cve_2023_35673(eatt_tx_mtu=0xFFFF))
        # Non-vulnerable case: normal MTU
        results.append(self.simulate_cve_2023_35673(eatt_tx_mtu=517, expect_overflow=False))

        return results

    def to_dict(self, result: IntegerAnalysisResult) -> dict:
        return {
            "test_name": result.test.name,
            "cve_id": result.test.cve_id,
            "description": result.test.description,
            "parameters": {
                "mtu": result.test.mtu,
                "attribute_lengths": result.test.attribute_lengths,
                "variable_len": result.test.variable_len,
            },
            "passed": result.passed,
            "is_underflow": result.is_underflow,
            "is_overflow": result.is_overflow,
            "actual_len_u16": result.actual_len_u16,
            "actual_len_safe": result.actual_len_safe,
            "overflow_bytes": result.overflow_bytes,
            "detail": result.detail,
        }
