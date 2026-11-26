"""HTML report generator with embedded Jinja2 template."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Template

from ..config import CVE_DATABASE, REPORTS_DIR
from ..database import (
    add_report,
    get_assessment,
    get_cve_results,
    get_evidence,
    get_harness_runs,
)


_HTML_TEMPLATE = Template("""\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FLUORIDEX Report — {{ assessment_id }}</title>
<style>
:root {
  --bg: #0f1117; --surface: #1a1d27; --border: #2a2d3a;
  --text: #e2e8f0; --muted: #94a3b8; --accent: #818cf8;
  --red: #f87171; --green: #4ade80; --yellow: #facc15; --cyan: #22d3ee;
}
* { margin:0; padding:0; box-sizing:border-box; }
body { font-family: 'Inter','Segoe UI',system-ui,sans-serif; background:var(--bg);
       color:var(--text); line-height:1.6; padding:2rem; max-width:1100px; margin:auto; }
h1 { color:var(--accent); font-size:1.8rem; margin-bottom:0.5rem; }
h2 { color:var(--cyan); font-size:1.3rem; margin:2rem 0 1rem; border-bottom:1px solid var(--border); padding-bottom:0.5rem; }
h3 { font-size:1.05rem; margin:1rem 0 0.5rem; }
.meta { color:var(--muted); font-size:0.85rem; margin-bottom:2rem; }
.card { background:var(--surface); border:1px solid var(--border); border-radius:8px; padding:1.2rem; margin-bottom:1rem; }
.badge { display:inline-block; padding:2px 10px; border-radius:4px; font-size:0.8rem; font-weight:600; }
.badge-critical { background:#991b1b; color:#fca5a5; }
.badge-vulnerable { background:#991b1b; color:#fca5a5; }
.badge-patched { background:#14532d; color:#86efac; }
.badge-inconclusive { background:#713f12; color:#fde68a; }
.badge-pass { background:#14532d; color:#86efac; }
.badge-fail { background:#991b1b; color:#fca5a5; }
.risk-critical { color:var(--red); font-size:1.4rem; font-weight:700; }
.risk-high { color:var(--yellow); font-size:1.4rem; font-weight:700; }
.risk-low { color:var(--green); font-size:1.4rem; font-weight:700; }
table { width:100%; border-collapse:collapse; margin:0.5rem 0; font-size:0.9rem; }
th, td { padding:8px 12px; text-align:left; border-bottom:1px solid var(--border); }
th { color:var(--muted); font-weight:600; text-transform:uppercase; font-size:0.75rem; letter-spacing:0.05em; }
.mono { font-family:'JetBrains Mono','Fira Code',monospace; font-size:0.85rem; }
pre { background:#0d0f14; padding:1rem; border-radius:6px; overflow-x:auto; font-size:0.82rem; color:#cbd5e1; }
.grid-2 { display:grid; grid-template-columns:1fr 1fr; gap:1rem; }
.stat { text-align:center; }
.stat-value { font-size:2rem; font-weight:700; }
.stat-label { font-size:0.8rem; color:var(--muted); }
.footer { margin-top:3rem; text-align:center; color:var(--muted); font-size:0.8rem; border-top:1px solid var(--border); padding-top:1rem; }
</style>
</head>
<body>

<h1>FLUORIDEX Security Assessment Report</h1>
<div class="meta">
  Assessment ID: <span class="mono">{{ assessment_id }}</span> &middot;
  Generated: {{ generated_at }} &middot;
  Mode: {{ assessment.mode }}
</div>

<!-- Executive Summary -->
<h2>Executive Summary</h2>
<div class="card">
  <div class="grid-2">
    <div class="stat">
      <div class="stat-value risk-{{ summary.overall_risk | lower }}">{{ summary.overall_risk }}</div>
      <div class="stat-label">Overall Risk</div>
    </div>
    <div class="stat">
      <div class="stat-value" style="color:var(--accent)">{{ summary.vulnerabilities_found }}</div>
      <div class="stat-label">Vulnerabilities Found</div>
    </div>
    <div class="stat">
      <div class="stat-value" style="color:var(--green)">{{ summary.patched_cves }}</div>
      <div class="stat-label">Patched CVEs</div>
    </div>
    <div class="stat">
      <div class="stat-value" style="color:var(--cyan)">{{ summary.harness_tests_passed }}/{{ summary.harness_tests_total }}</div>
      <div class="stat-label">Harness Tests Passed</div>
    </div>
  </div>
</div>

<!-- Target Information -->
<h2>Target Device</h2>
<div class="card">
  <table>
    <tr><th style="width:200px">Property</th><th>Value</th></tr>
    <tr><td>MAC Address</td><td class="mono">{{ target.mac_address }}</td></tr>
    <tr><td>Device Name</td><td>{{ target.device_name or 'Unknown' }}</td></tr>
    <tr><td>Manufacturer</td><td>{{ target.manufacturer or 'Unknown' }}</td></tr>
    <tr><td>Android Version</td><td>{{ target.android_version or 'Unknown' }}</td></tr>
    <tr><td>Security Patch Level</td><td class="mono">{{ target.security_patch_level or 'Unknown' }}</td></tr>
    <tr><td>Build ID</td><td class="mono">{{ target.build_id or 'Unknown' }}</td></tr>
  </table>
</div>

<!-- CVE Findings -->
<h2>Vulnerability Findings</h2>
{% for vuln in vulnerabilities %}
<div class="card">
  <h3>
    {{ vuln.cve_id }}
    {% if 'VULNERABLE' in vuln.status %}
    <span class="badge badge-vulnerable">{{ vuln.status }}</span>
    {% elif vuln.status == 'PATCHED' %}
    <span class="badge badge-patched">{{ vuln.status }}</span>
    {% else %}
    <span class="badge badge-inconclusive">{{ vuln.status }}</span>
    {% endif %}
  </h3>
  {% if vuln.cve_id in cve_db %}
  <table>
    <tr><td style="width:160px;color:var(--muted)">Severity</td><td><span class="badge badge-critical">{{ cve_db[vuln.cve_id].severity }} (CVSS {{ cve_db[vuln.cve_id].cvss_score }})</span></td></tr>
    <tr><td style="color:var(--muted)">Type</td><td>{{ cve_db[vuln.cve_id].vuln_type }}</td></tr>
    <tr><td style="color:var(--muted)">Root Cause</td><td>{{ cve_db[vuln.cve_id].root_cause }}</td></tr>
    <tr><td style="color:var(--muted)">Affected Versions</td><td>Android {{ cve_db[vuln.cve_id].affected_versions | join(', ') }}</td></tr>
    <tr><td style="color:var(--muted)">Patched SPL</td><td class="mono">{{ cve_db[vuln.cve_id].patched_spl }}</td></tr>
  </table>
  {% endif %}
  {% if vuln.details %}
  <p style="margin-top:0.5rem;color:var(--muted)">{{ vuln.details }}</p>
  {% endif %}
</div>
{% endfor %}

{% if not vulnerabilities %}
<div class="card"><p style="color:var(--muted)">No CVE results recorded for this assessment.</p></div>
{% endif %}

<!-- Harness Results -->
<h2>Reproduction Harness</h2>
{% if harness_results %}
<div class="card">
  <table>
    <tr><th>CVE</th><th>Test</th><th>Result</th><th>Time</th></tr>
    {% for r in harness_results %}
    <tr>
      <td class="mono">{{ r.cve_id }}</td>
      <td>{{ r.test_name }}</td>
      <td>
        {% if r.passed %}
        <span class="badge badge-pass">PASS</span>
        {% else %}
        <span class="badge badge-fail">FAIL</span>
        {% endif %}
      </td>
      <td class="mono" style="font-size:0.8rem">{{ r.ran_at }}</td>
    </tr>
    {% endfor %}
  </table>
</div>
{% else %}
<div class="card"><p style="color:var(--muted)">No harness runs recorded.</p></div>
{% endif %}

<!-- Evidence -->
<h2>Collected Evidence</h2>
{% if evidence %}
{% for e in evidence %}
<div class="card">
  <h3 style="font-size:0.9rem;color:var(--cyan)">{{ e.type }} <span style="color:var(--muted);font-weight:400">from {{ e.source or 'unknown' }}</span></h3>
  <pre>{{ e.content_str }}</pre>
  <div style="color:var(--muted);font-size:0.75rem;margin-top:0.3rem">{{ e.timestamp }}</div>
</div>
{% endfor %}
{% else %}
<div class="card"><p style="color:var(--muted)">No evidence collected.</p></div>
{% endif %}

<!-- Recommendations -->
<h2>Recommendations</h2>
<div class="card">
  <ol style="padding-left:1.2rem">
    {% if summary.overall_risk == 'CRITICAL' %}
    <li><strong>Immediate:</strong> Update the device to the latest Android security patch level.</li>
    <li><strong>Mitigation:</strong> Disable Bluetooth when not in use to reduce attack surface.</li>
    <li><strong>Monitoring:</strong> Deploy Bluetooth IDS rules for anomalous MTU negotiations and Read Multiple Variable Length requests.</li>
    {% elif summary.overall_risk == 'HIGH' %}
    <li><strong>Priority:</strong> Verify security patch level and confirm patches are applied.</li>
    <li><strong>Defense:</strong> Restrict Bluetooth discoverability to reduce exposure window.</li>
    {% else %}
    <li>Device appears patched against known Fluoride Bluetooth stack CVEs.</li>
    <li>Continue monitoring Android Security Bulletins for future disclosures.</li>
    {% endif %}
    <li>Review Bluetooth pairing policies and enforce authenticated connections where possible.</li>
    <li>Consider implementing network-level Bluetooth monitoring for enterprise deployments.</li>
  </ol>
</div>

<div class="footer">
  FLUORIDEX v1.0.0 &mdash; Android Bluetooth Security Research Platform<br>
  For authorized security research only. Do not use for unauthorized testing.
</div>

</body>
</html>
""")


def generate_html_report(
    assessment_id: str,
    output_dir: Path = REPORTS_DIR,
) -> Path:
    """Generate a professional HTML assessment report."""
    output_dir.mkdir(parents=True, exist_ok=True)

    assessment = get_assessment(assessment_id)
    if not assessment:
        raise ValueError(f"Assessment {assessment_id} not found")

    cve_results = get_cve_results(assessment_id)
    evidence_raw = get_evidence(assessment_id)
    harness_runs = get_harness_runs(assessment_id)

    # Format evidence for display
    evidence_display = []
    for e in evidence_raw:
        content_str = e.get("content", "")
        if content_str:
            try:
                parsed = json.loads(content_str)
                content_str = json.dumps(parsed, indent=2)
            except (json.JSONDecodeError, TypeError):
                pass
        evidence_display.append({
            "type": e["evidence_type"],
            "source": e.get("source", ""),
            "timestamp": e["timestamp"],
            "content_str": content_str[:2000],  # Truncate very long evidence
        })

    # Build summary
    vuln_count = sum(1 for r in cve_results if "VULNERABLE" in r["status"])
    patched_count = sum(1 for r in cve_results if r["status"] == "PATCHED")
    tests_passed = sum(1 for r in harness_runs if r["passed"])

    summary = {
        "overall_risk": "CRITICAL" if vuln_count > 0 else (
            "HIGH" if any("POTENTIALLY" in r["status"] for r in cve_results) else "LOW"
        ),
        "vulnerabilities_found": vuln_count,
        "patched_cves": patched_count,
        "harness_tests_passed": tests_passed,
        "harness_tests_total": len(harness_runs),
    }

    # Build CVE info dict for template
    cve_db = {}
    for cve_id, rec in CVE_DATABASE.items():
        cve_db[cve_id] = {
            "severity": rec.severity,
            "cvss_score": rec.cvss_score,
            "vuln_type": rec.vuln_type,
            "root_cause": rec.root_cause,
            "affected_versions": list(rec.affected_versions),
            "patched_spl": rec.patched_spl,
        }

    html = _HTML_TEMPLATE.render(
        assessment_id=assessment_id,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        assessment=assessment,
        target={
            "mac_address": assessment["target_mac"],
            "device_name": assessment.get("device_name"),
            "manufacturer": assessment.get("manufacturer"),
            "android_version": assessment.get("android_version"),
            "security_patch_level": assessment.get("patch_level"),
            "build_id": assessment.get("build_id"),
        },
        vulnerabilities=cve_results,
        evidence=evidence_display,
        harness_results=[
            {
                "cve_id": r["cve_id"],
                "test_name": r["test_name"],
                "passed": bool(r["passed"]),
                "ran_at": r["ran_at"],
            }
            for r in harness_runs
        ],
        cve_db=cve_db,
        summary=summary,
    )

    filename = f"fluoridex_{assessment_id}.html"
    out_path = output_dir / filename
    out_path.write_text(html)

    add_report(assessment_id, "html", str(out_path))
    return out_path
