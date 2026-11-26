from fluoridex.analysis.integer_analyzer import IntegerVulnAnalyzer


def test_standard_vectors():
    results = IntegerVulnAnalyzer().run_standard_tests()
    assert results
    for r in results:
        assert r.passed, r.detail
    by_name = {r.test.name: r for r in results}
    safe = [r for n, r in by_name.items() if "non-vulnerable" in n]
    assert safe and not any(r.is_underflow or r.is_overflow for r in safe)


def test_eatt_mtu_overflow_and_spec_max():
    a = IntegerVulnAnalyzer()
    assert a.simulate_cve_2023_35673(eatt_tx_mtu=0xFFEB).is_overflow
    assert not a.simulate_cve_2023_35673(eatt_tx_mtu=517).is_overflow


def test_oversized_mtu_alone_is_not_an_overflow():
    # A big MTU with few attributes cannot wrap the uint16_t total
    assert not IntegerVulnAnalyzer().simulate_cve_2023_35673(
        eatt_tx_mtu=0xFFEB, attr_lengths=[16], expect_overflow=False
    ).is_overflow


def test_40129_needs_a_nearly_full_buffer():
    a = IntegerVulnAnalyzer()
    assert a.simulate_cve_2023_40129(mtu=97, attr_lengths=[30] * 4).is_underflow
    assert not a.simulate_cve_2023_40129(mtu=100, attr_lengths=[30] * 4).is_underflow
