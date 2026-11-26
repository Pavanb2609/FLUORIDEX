from fluoridex.applicability.cve_checker import CVEChecker

checker = CVEChecker()


def statuses(**kw):
    return {r.cve_id: r for r in checker.check_device(**kw).cve_results}


def test_old_spl_is_potentially_not_confirmed_vulnerable():
    for r in statuses(android_version="13", security_patch_level="2023-08-01").values():
        assert r.status == "POTENTIALLY VULNERABLE"
        assert r.status != "CONFIRMED VULNERABLE"


def test_patched_spl():
    for r in statuses(android_version="13", security_patch_level="2023-11-01").values():
        assert r.status == "PATCHED"


def test_spl_boundaries_differ_per_cve():
    r = statuses(android_version="13", security_patch_level="2023-09-05")
    assert r["CVE-2023-35673"].status == "PATCHED"  # fixed 2023-09-01
    assert r["CVE-2023-40129"].status == "POTENTIALLY VULNERABLE"  # fixed 2023-10-01


def test_unaffected_versions():
    for ver in ("14", "9"):
        for r in statuses(android_version=ver, security_patch_level="2023-01-01").values():
            assert r.status == "NOT AFFECTED"


def test_missing_information_is_inconclusive():
    for kw in ({}, {"android_version": "13"}, {"security_patch_level": "2023-01-01"},
               {"android_version": "13", "security_patch_level": "garbage"}):
        for r in statuses(**kw).values():
            assert r.status == "INCONCLUSIVE", kw
