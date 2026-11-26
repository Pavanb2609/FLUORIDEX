import pytest
from fastapi.testclient import TestClient

from fluoridex.api.main import app

client = TestClient(app)


def test_read_endpoints():
    for path in ("health", "cves", "analysis/integer", "analysis/patches",
                 "assessments", "reports", "harness"):
        assert client.get(f"/api/{path}").status_code == 200, path


def test_create_then_check_persists_results():
    aid = client.post(
        "/api/assessments", json={"target_mac": "AA:BB:CC:DD:EE:FF", "mode": "analysis"}
    ).json()["assessment_id"]
    res = client.post(f"/api/assessments/{aid}/check", params={"android_version": "13", "spl": "2023-08-01"})
    assert res.status_code == 200
    detail = client.get(f"/api/assessments/{aid}").json()
    assert detail["status"] == "completed"
    assert {r["status"] for r in detail["cve_results"]} == {"POTENTIALLY VULNERABLE"}


def test_unknown_assessment_404():
    assert client.get("/api/assessments/doesnotexist").status_code == 404
    assert client.post("/api/assessments/doesnotexist/check").status_code == 404


def test_post_assessment_actually_runs_and_returns_real_data():
    res = client.post("/api/assessments", json={
        "target_mac": "f4:7d:ef:14:85:5f", "mode": "analysis",
        "android_version": "12", "patch_level": "2023-05-01",
    })
    assert res.status_code == 200
    body = res.json()
    assert body["assessment_id"] == body["id"]

    detail = client.get(f"/api/assessments/{body['id']}").json()
    assert detail["status"] == "completed"          # not stuck at "running"
    assert detail["target_mac"] == "F4:7D:EF:14:85:5F"
    assert detail["android_version"] == "12" and detail["patch_level"] == "2023-05-01"
    assert {r["status"] for r in detail["cve_results"]} == {"POTENTIALLY VULNERABLE"}

    listed = next(a for a in client.get("/api/assessments").json() if a["id"] == body["id"])
    assert listed["findings"]["CVE-2023-40129"] == "POTENTIALLY VULNERABLE"


def test_post_assessment_validates_input():
    assert client.post("/api/assessments", json={"target_mac": "nope"}).status_code == 422
    assert client.post("/api/assessments", json={"target_mac": "AA:BB:CC:DD:EE:FF", "mode": "x"}).status_code == 422
    assert client.post("/api/assessments", json={"target_mac": "AA:BB:CC:DD:EE:FF", "cves": ["CVE-0"]}).status_code == 422


def test_failed_pipeline_is_recorded_not_stuck(monkeypatch):
    from fluoridex.applicability import cve_checker

    monkeypatch.setattr(cve_checker.CVEChecker, "check_device", lambda *a, **k: 1 / 0)
    aid = client.post("/api/assessments", json={"target_mac": "AA:BB:CC:DD:EE:FF", "mode": "analysis"}).json()["id"]
    detail = client.get(f"/api/assessments/{aid}").json()
    assert detail["status"] == "failed" and "ZeroDivisionError" in detail["error"]


def test_reports_listing_is_real_and_deletable():
    aid = client.post("/api/assessments", json={
        "target_mac": "AA:BB:CC:DD:EE:01", "mode": "analysis",
        "android_version": "13", "patch_level": "2023-12-01",
    }).json()["id"]
    rep = next(r for r in client.get("/api/reports").json() if r["id"] == aid)
    assert rep["status"] == "PATCHED" and rep["url"].startswith("/report-files/")
    assert client.delete(f"/api/reports/{rep['report_id']}").status_code == 200
    assert all(r["id"] != aid for r in client.get("/api/reports").json())
    assert client.delete("/api/reports/nope").status_code == 404


def test_spa_fallback_serves_index_for_deep_links():
    # Regression: a browser refresh/bookmark on a client-side route like
    # /assessment/<id> used to 404 at the server, before React Router ever
    # got a chance to handle it -- see fluoridex/api/main.py.
    res = client.get("/assessment/some-id-that-does-not-exist-server-side")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    assert "<div id=\"root\">" in res.text


def test_spa_fallback_still_serves_real_asset_files():
    import re

    index = client.get("/").text
    js_path = re.search(r'src="(/assets/[^"]+\.js)"', index).group(1)
    res = client.get(js_path)
    assert res.status_code == 200
    assert "javascript" in res.headers["content-type"]


def test_spa_fallback_does_not_shadow_the_api_or_reports():
    assert client.get("/api/health").status_code == 200
    # A path that looks like it could be caught by the wildcard route must
    # not win over the /api prefix or the /reports mount registered first.
    assert client.get("/api/does-not-exist").status_code == 404


def test_reports_page_route_not_shadowed_by_report_file_serving():
    # Regression: the dashboard's Reports *page* lives at client-side route
    # "/reports". An earlier version mounted report *file* serving at that
    # same "/reports" prefix, so a refresh (or bookmark/share) landing
    # directly on the Reports page 404'd at the server before React Router
    # ever got a chance to render it. Report files must live elsewhere.
    res = client.get("/reports")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]


def test_report_files_are_served_under_their_own_non_colliding_path():
    aid = client.post("/api/assessments", json={
        "target_mac": "AA:BB:CC:DD:EE:02", "mode": "analysis",
        "android_version": "13", "patch_level": "2023-12-01",
    }).json()["id"]
    rep = next(r for r in client.get("/api/reports").json() if r["id"] == aid)
    assert rep["url"].startswith("/report-files/")
    file_res = client.get(rep["url"])
    assert file_res.status_code == 200
    assert "json" in file_res.headers["content-type"]
