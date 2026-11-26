import pytest
from click.testing import CliRunner

from fluoridex import cli
from fluoridex.database import get_assessment, list_assessments

ARGS = ["assess", "-t", "AA:BB:CC:DD:EE:FF", "--version", "13", "--spl", "2023-08-01", "--no-harness"]


@pytest.fixture(autouse=True)
def no_hardware(monkeypatch):
    from fluoridex.discovery.scanner import BluetoothScanner
    monkeypatch.setattr(BluetoothScanner, "scan", lambda self, **kw: [])


def test_cves_and_analyze():
    r = CliRunner()
    assert "CVE-2023-40129" in r.invoke(cli.main, ["cves"]).output
    out = r.invoke(cli.main, ["analyze"])
    assert out.exit_code == 0 and "Patch Comparison" in out.output


def test_assess_never_claims_confirmed_without_device_evidence():
    res = CliRunner().invoke(cli.main, ARGS)
    assert res.exit_code == 0, res.output
    assert "POTENTIALLY VULNERABLE" in res.output
    assert "CONFIRMED VULNERABLE" not in res.output
    assert "not seen during discovery" in res.output


def test_failed_assessment_is_not_left_running(monkeypatch):
    from fluoridex.applicability import cve_checker

    def boom(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(cve_checker.CVEChecker, "check_device", boom)
    CliRunner().invoke(cli.main, ARGS)
    latest = list_assessments(limit=1)[0]
    row = get_assessment(latest["id"])
    assert row["status"] == "failed" and "boom" in row["error"]


def test_assess_records_version_and_spl():
    CliRunner().invoke(cli.main, ARGS)
    row = get_assessment(list_assessments(limit=1)[0]["id"])
    assert row["android_version"] == "13" and row["patch_level"] == "2023-08-01"
    assert row["status"] == "completed"


def test_bad_mac_rejected():
    assert CliRunner().invoke(cli.main, ["assess", "-t", "nope"]).exit_code == 1
