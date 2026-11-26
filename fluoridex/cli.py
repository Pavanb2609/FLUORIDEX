"""FLUORIDEX CLI — Click-based command line interface."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .config import CVE_DATABASE, ASSESSMENT_MODES, REPORTS_DIR
from .database import (
    create_assessment, update_assessment, finish_assessment,
    fail_assessment, get_assessment, list_assessments,
    add_cve_result, add_harness_run,
)

console = Console()

BANNER = r"""
[bold blue]╔═╗╦  ╦ ╦╔═╗╦═╗╦╔╦╗╔═╗═╗ ╦[/]
[bold blue]╠╣ ║  ║ ║║ ║╠╦╝║ ║║║╣ ╔╩╦╝[/]
[bold blue]╚  ╩═╝╚═╝╚═╝╩╚═╩═╩╝╚═╝╩ ╚═[/]
[dim]Android Bluetooth Security Research Platform v1.0.0[/]
"""


def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


@click.group()
@click.version_option("1.0.0", prog_name="fluoridex")
def main():
    """FLUORIDEX — Android Bluetooth Vulnerability Research Platform."""
    pass


@main.command()
@click.option("--target", "-t", required=True, help="Target MAC address (AA:BB:CC:DD:EE:FF)")
@click.option("--mode", "-m", default="full", type=click.Choice(ASSESSMENT_MODES), help="Assessment mode")
@click.option("--interface", "-i", default="hci0", help="Bluetooth HCI interface")
@click.option("--android-version", "--version", "android_version", default="", help="Android version (e.g. 13)")
@click.option("--spl", "--security-patch-level", "spl", default="", help="Security patch level (YYYY-MM-DD)")
@click.option("--cve", "-c", multiple=True, help="Specific CVE(s) to test (default: all)")
@click.option("--output", "-o", default="json", type=click.Choice(["json", "html"]), help="Report format")
@click.option("--output-dir", type=click.Path(), help="Report output directory")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
@click.option("--no-harness", is_flag=True, help="Skip C harness tests")
def assess(target, mode, interface, android_version, spl, cve, output, output_dir, verbose, no_harness):
    """Run a vulnerability assessment against a target device."""
    _setup_logging(verbose)
    console.print(BANNER)

    # Validate MAC
    import re
    if not re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", target):
        console.print("[red]Invalid MAC address format. Use AA:BB:CC:DD:EE:FF[/]")
        sys.exit(1)

    cve_ids = list(cve) if cve else list(CVE_DATABASE.keys())
    for c in cve_ids:
        if c not in CVE_DATABASE:
            console.print(f"[red]Unknown CVE: {c}[/]")
            sys.exit(1)

    console.print(f"[bold]Target:[/]     {target}")
    console.print(f"[bold]Mode:[/]       {mode}")
    console.print(f"[bold]Interface:[/]  {interface}")
    if android_version:
        console.print(f"[bold]Android:[/]    {android_version}")
    if spl:
        console.print(f"[bold]Patch level:[/] {spl}")
    console.print(f"[bold]CVEs:[/]       {', '.join(cve_ids)}")
    console.print()

    # Create assessment
    aid = create_assessment(target, mode)
    update_assessment(
        aid, status="running", android_version=android_version, patch_level=spl,
    )
    console.print(f"[dim]Assessment ID: {aid}[/]")

    # Never leave an assessment stuck at "running": if we exit for any reason
    # (exception, Ctrl-C, sys.exit) before finishing, record it as failed.
    completed = []

    def _mark_failed_if_unfinished() -> None:
        if not completed:
            exc = sys.exc_info()[1]
            fail_assessment(aid, repr(exc) if exc else "Interrupted before completion")

    click.get_current_context().call_on_close(_mark_failed_if_unfinished)

    from .evidence.collector import EvidenceCollector, EvidenceType
    collector = EvidenceCollector(aid)

    results = {}

    devices_found = False

    # --- Discovery phase ---
    if mode in ("full", "discovery"):
        console.print("\n[bold cyan]Phase 1: Discovery[/]")
        with console.status("[cyan]Scanning for target device..."):
            try:
                from .discovery.scanner import BluetoothScanner
                scanner = BluetoothScanner(interface=interface)
                devices = scanner.scan(target_mac=target, timeout=10)
                if devices:
                    devices_found = True
                    collector.add_discovery(devices)
                    console.print(f"  [green]✓[/] Found {len(devices)} device(s)")
                    for d in devices:
                        console.print(f"    {d.get('name', 'Unknown')} ({d.get('address', '')})")
                else:
                    console.print("  [yellow]⚠[/] Device not found in scan range")
            except Exception as e:
                console.print(f"  [yellow]⚠[/] Scanner unavailable: {e}")
                collector.add_log(f"Scanner error: {e}", level="warning")

    # --- Analysis phase ---
    if mode in ("full", "analysis"):
        console.print("\n[bold cyan]Phase 2: CVE Applicability Analysis[/]")
        from .applicability.cve_checker import CVEChecker

        with console.status("[cyan]Checking CVE applicability..."):
            checker = CVEChecker()
            device_assessment = checker.check_device(
                android_version=android_version,
                security_patch_level=spl,
            )

        # Display results table
        table = Table(title="CVE Results", show_header=True, header_style="bold cyan")
        table.add_column("CVE ID", style="bold")
        table.add_column("Status")
        table.add_column("Confidence")
        table.add_column("Risk")

        for r in device_assessment.cve_results:
            status_style = {
                "CONFIRMED VULNERABLE": "bold red",
                "POTENTIALLY VULNERABLE": "bold yellow",
                "PATCHED": "bold green",
                "NOT AFFECTED": "dim",
            }.get(r.status, "yellow")

            table.add_row(
                r.cve_id,
                Text(r.status, style=status_style),
                f"{r.confidence:.0%}",
                r.risk_level.upper(),
            )

            # Store in DB
            add_cve_result(aid, r.cve_id, r.status, details="; ".join(r.reasoning))
            collector.add_cve_check(r.cve_id, r.status, r.to_dict())
            results[r.cve_id] = r.to_dict()

            # Evidence is stored via the collector

        console.print()
        console.print(table)

    # --- Reproduction phase ---
    if mode in ("full", "reproduction") and not no_harness:
        console.print("\n[bold cyan]Phase 3: Harness Reproduction[/]")
        from .reproduction.harness_builder import HarnessBuilder

        builder = HarnessBuilder()
        prereqs = builder.check_prerequisites()
        if all(prereqs.values()):
            for cve_id in cve_ids:
                with console.status(f"[cyan]Running harness for {cve_id}..."):
                    harness_results = builder.run_and_store(
                        cve_id=cve_id, assessment_id=aid,
                    )

                for hr in harness_results:
                    if hr.failed > 0:
                        console.print(f"  [red]✗[/] {hr.name}: {hr.passed} passed, {hr.failed} failed")
                    elif hr.passed > 0:
                        console.print(f"  [green]✓[/] {hr.name}: {hr.passed} passed")
                    else:
                        console.print(f"  [yellow]?[/] {hr.name}: {hr.output[:80]}")

                    if verbose and hr.asan_output:
                        console.print(Panel(hr.asan_output[:500], title="ASan", border_style="red"))

                    collector.add_harness_result(cve_id, {
                        "test": hr.name,
                        "passed": hr.passed,
                        "failed": hr.failed,
                        "asan": hr.asan_output[:500] if hr.asan_output else "",
                    })
        else:
            missing = [k for k, v in prereqs.items() if not v]
            console.print(f"  [yellow]⚠[/] Skipped — missing: {', '.join(missing)}")

    # --- Finalize ---
    console.print("\n[bold cyan]Generating Report[/]")
    finish_assessment(aid, results)
    completed.append(True)

    out_dir = Path(output_dir) if output_dir else REPORTS_DIR
    from .reporting.json_report import generate_json_report
    from .reporting.html_report import generate_html_report

    if output == "html":
        path = generate_html_report(aid, out_dir)
    else:
        path = generate_json_report(aid, out_dir)

    console.print(f"  [green]✓[/] Report saved: {path}")

    # Print summary
    statuses = [r.get("status", "") for r in results.values()]
    if "CONFIRMED VULNERABLE" in statuses:
        overall = "CONFIRMED VULNERABLE"
        style = "bold red"
    elif "POTENTIALLY VULNERABLE" in statuses:
        overall = "POTENTIALLY VULNERABLE"
        style = "bold yellow"
    elif all(s == "PATCHED" for s in statuses) and statuses:
        overall = "PATCHED"
        style = "bold green"
    else:
        overall = "INCONCLUSIVE"
        style = "yellow"

    console.print()
    console.print(Panel(
        f"[{style}]{overall}[/]",
        title="Overall Assessment",
        border_style="blue",
    ))
    if overall == "POTENTIALLY VULNERABLE":
        console.print(
            "[dim]Based on the Android version / patch level supplied; nothing "
            "was verified on the device itself. The harness runs synthetic "
            "inputs only and says nothing about the target.[/]"
        )
    if "full" == mode and not devices_found:
        console.print("[yellow]Note: target was not seen during discovery.[/]")


@main.command()
@click.option("--verbose", "-v", is_flag=True)
def analyze(verbose):
    """Run integer arithmetic analysis and patch comparison."""
    _setup_logging(verbose)
    console.print(BANNER)

    from .analysis.integer_analyzer import IntegerVulnAnalyzer
    from .analysis.patch_comparator import PatchComparator

    # --- Integer arithmetic simulation ---
    console.print("[bold cyan]Integer Arithmetic Simulation[/]")
    analyzer = IntegerVulnAnalyzer()
    results = analyzer.run_standard_tests()

    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("CVE ID", style="bold")
    table.add_column("Scenario")
    table.add_column("Result")
    table.add_column("Detail")

    vulnerable = 0
    for r in results:
        is_vuln = r.is_underflow or r.is_overflow
        vulnerable += 1 if is_vuln else 0
        table.add_row(
            r.test.cve_id,
            r.test.name,
            Text("VULNERABLE", style="bold red") if is_vuln else Text("SAFE", style="green"),
            r.detail,
        )

    console.print(table)
    console.print(
        f"\n[bold]Vulnerable simulations:[/] {vulnerable}/{len(results)}\n"
    )

    # --- Patch comparison ---
    console.print("[bold cyan]Patch Comparison[/]")
    comparator = PatchComparator()
    for report in comparator.analyze_all():
        console.print(f"\n[bold]{report.cve_id}[/] — commit {report.commit_hash or 'unknown'}")
        console.print(f"  Files changed: {', '.join(report.files_changed) or 'n/a'}")
        console.print(f"  Security changes: {len(report.changes)}")
        for change in report.changes:
            console.print(f"    [yellow]•[/] {change.change_type}: {change.description}")
        if verbose and report.unified_diff:
            console.print(Panel(report.unified_diff[:1500], title="Unified diff", border_style="dim"))


@main.command()
@click.option("--limit", "-l", default=20, help="Number of results")
def history(limit):
    """List past assessments."""
    _setup_logging(False)
    assessments = list_assessments(limit=limit)

    if not assessments:
        console.print("[dim]No assessments found.[/]")
        return

    table = Table(title="Assessment History", show_header=True, header_style="bold cyan")
    table.add_column("ID", style="dim")
    table.add_column("Target")
    table.add_column("Mode")
    table.add_column("Status")
    table.add_column("Date")

    for a in assessments:
        table.add_row(
            a["id"],
            a["target_mac"],
            a["mode"],
            a["status"],
            a.get("started_at", "")[:19],
        )

    console.print(table)


@main.command()
@click.argument("assessment_id")
@click.option("--format", "-f", "fmt", default="json", type=click.Choice(["json", "html"]))
@click.option("--output-dir", type=click.Path())
def report(assessment_id, fmt, output_dir):
    """Generate a report for a completed assessment."""
    _setup_logging(False)
    from .reporting.json_report import generate_json_report
    from .reporting.html_report import generate_html_report

    out_dir = Path(output_dir) if output_dir else REPORTS_DIR
    if fmt == "html":
        path = generate_html_report(assessment_id, out_dir)
    else:
        path = generate_json_report(assessment_id, out_dir)

    console.print(f"[green]Report generated:[/] {path}")


@main.command()
@click.option("--cve", "-c", multiple=True, help="Specific CVE(s) to test")
@click.option("--verbose", "-v", is_flag=True)
def harness(cve, verbose):
    """Run the C vulnerability reproduction harness."""
    _setup_logging(verbose)
    console.print(BANNER)
    console.print("[bold]Running vulnerability reproduction harness[/]")
    console.print("[dim]Uses synthetic inputs — no Bluetooth traffic[/]\n")

    from .reproduction.harness_builder import HarnessBuilder

    builder = HarnessBuilder()
    prereqs = builder.check_prerequisites()
    if not all(prereqs.values()):
        missing = [k for k, v in prereqs.items() if not v]
        console.print(f"[red]Missing prerequisites: {', '.join(missing)}[/]")
        sys.exit(1)

    cve_ids = list(cve) if cve else ["all"]

    for cve_id in cve_ids:
        with console.status(f"[cyan]Testing {cve_id}..."):
            results = builder.run_and_store(cve_id=cve_id)

        for r in results:
            if r.failed > 0:
                console.print(f"[red]✗[/] {r.name}: {r.passed} passed, {r.failed} failed")
            elif r.passed > 0:
                console.print(f"[green]✓[/] {r.name}: {r.passed} passed")
            else:
                console.print(f"[yellow]?[/] {r.name}: {r.output[:80]}")

            if verbose and r.output:
                console.print(Panel(r.output[:800], title="stdout", border_style="dim"))
            if verbose and r.asan_output:
                console.print(Panel(r.asan_output[:800], title="ASan output", border_style="red"))


@main.command()
def cves():
    """List tracked CVEs and their details."""
    table = Table(title="Tracked CVEs", show_header=True, header_style="bold cyan")
    table.add_column("CVE ID", style="bold")
    table.add_column("Severity")
    table.add_column("CVSS")
    table.add_column("Type")
    table.add_column("Affected")
    table.add_column("Patch SPL")

    for cve_id, rec in CVE_DATABASE.items():
        sev_style = "bold red" if rec.severity == "Critical" else "yellow"
        table.add_row(
            cve_id,
            Text(rec.severity, style=sev_style),
            str(rec.cvss_score),
            rec.vuln_type,
            ", ".join(rec.affected_versions),
            rec.patched_spl,
        )

    console.print(table)
    for cve_id, rec in CVE_DATABASE.items():
        console.print(f"\n[bold]{cve_id}[/]: {rec.cwe_id} ({rec.cwe_name})")
        console.print(f"  [dim]{rec.root_cause[:200]}[/]")


@main.command()
@click.option("--host", default="127.0.0.1", help="Bind address")
@click.option("--port", "-p", default=8000, help="Port")
@click.option("--reload", is_flag=True, help="Auto-reload on changes")
def serve(host, port, reload):
    """Start the FLUORIDEX API server and dashboard."""
    console.print(BANNER)
    console.print(f"[bold]Starting server on [cyan]http://{host}:{port}[/][/]")
    console.print("[dim]Dashboard: http://localhost:5173 (dev) or served from /[/]\n")

    import uvicorn
    uvicorn.run(
        "fluoridex.api.main:app",
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )


@main.command()
@click.argument("pcap_file", type=click.Path(exists=True))
@click.option("--verbose", "-v", is_flag=True)
def analyze_pcap(pcap_file, verbose):
    """Analyze a PCAP/BTSnoop capture for CVE-relevant traffic."""
    _setup_logging(verbose)
    from .protocol.pcap_analyzer import PCAPAnalyzer

    analyzer = PCAPAnalyzer()
    result = analyzer.analyze(pcap_file)

    if result.errors:
        for err in result.errors:
            console.print(f"[yellow]Warning:[/] {err}")

    console.print(f"[bold]PCAP Analysis: {result.file_path}[/]")
    console.print(f"  Packets: {result.packet_count}")
    console.print(f"  Read Multi Req/Rsp: {len(result.read_multi_requests)}/{len(result.read_multi_responses)}")
    console.print(f"  MTU exchanges: {len(result.mtu_exchanges)}")
    console.print(f"  EATT connections: {len(result.eatt_connections)}")

    if result.negotiated_mtu:
        console.print(f"  Negotiated MTU: {result.negotiated_mtu}")
    if result.max_eatt_mtu:
        console.print(f"  Max EATT MTU: {result.max_eatt_mtu} (0x{result.max_eatt_mtu:04X})")

    if result.cve_40129_indicators:
        console.print("\n[bold red]CVE-2023-40129 Indicators:[/]")
        for ind in result.cve_40129_indicators:
            console.print(f"  [red]•[/] {ind}")

    if result.cve_35673_indicators:
        console.print("\n[bold red]CVE-2023-35673 Indicators:[/]")
        for ind in result.cve_35673_indicators:
            console.print(f"  [red]•[/] {ind}")

    if not result.cve_40129_indicators and not result.cve_35673_indicators:
        console.print("  [dim]No CVE-relevant findings[/]")


@main.command()
@click.argument("target")
@click.option("--interface", "-i", default="hci0")
@click.option("--verbose", "-v", is_flag=True)
def gatt(target, interface, verbose):
    """Enumerate GATT services/characteristics on TARGET — read-only, no
    malformed traffic. Prints real attribute handles, which `fluoridex
    trigger`'s --handles needs for CVE-2023-40129 (the built-in defaults are
    placeholders, not recon from an actual device).
    """
    _setup_logging(verbose)
    console.print(BANNER)

    from .discovery.gatt_enum import GATTEnumerator

    profile = GATTEnumerator(interface=interface).enumerate(target)
    if profile.error:
        console.print(f"[red]{profile.error}[/]")
        sys.exit(1)

    console.print(f"MTU: {profile.mtu or '[dim]unknown[/]'}   "
                  f"EATT: {profile.supports_eatt}   "
                  f"Read Multiple: {profile.supports_read_multiple}")

    readable_handles = []
    for svc in profile.services:
        table = Table(title=f"{svc.name or svc.uuid}", show_header=True, header_style="bold cyan")
        table.add_column("Handle")
        table.add_column("UUID")
        table.add_column("Properties")
        for c in svc.characteristics:
            table.add_row(
                hex(c.handle) if c.handle else "?",
                c.uuid,
                ", ".join(c.properties),
            )
            if c.handle and "read" in [p.lower() for p in c.properties]:
                readable_handles.append(c.handle)
        console.print(table)

    if readable_handles:
        sample = ",".join(hex(h) for h in readable_handles[:4])
        console.print(
            f"\n[green]Readable handles for --handles:[/] {sample}"
        )
    else:
        console.print("\n[yellow]No readable characteristics found.[/]")


@main.command()
@click.argument("target", required=False)
@click.option("--adb-serial", help="adb device serial, if more than one is connected")
@click.option("--no-adb", is_flag=True, help="Skip adb even if it's available")
@click.option("--verbose", "-v", is_flag=True)
def probe(target, adb_serial, no_adb, verbose):
    """Fingerprint a device: exact version/SPL via adb if reachable, plus a
    passive BLE capability check (EATT support, model) either way.

    TARGET is the device's Bluetooth MAC address. It's optional if you only
    want the adb-reachable device's info (adb doesn't need the BLE address).
    """
    _setup_logging(verbose)
    console.print(BANNER)

    from .discovery.fingerprint import DeviceFingerprinter

    fp = DeviceFingerprinter(adb_serial=adb_serial).fingerprint(
        target_mac=target, use_adb=not no_adb,
    )

    table = Table(title="Device Fingerprint", show_header=False)
    table.add_column(style="bold")
    table.add_column()
    table.add_row("Source", fp.source or "none")
    table.add_row("Android version", fp.android_version or "[dim]unknown[/]")
    table.add_row("Security patch level", fp.security_patch_level or "[dim]unknown[/]")
    table.add_row("Model", fp.device_model or "[dim]unknown[/]")
    table.add_row("Brand", fp.device_brand or "[dim]unknown[/]")
    table.add_row("Rooted", "yes" if fp.is_rooted else ("no" if fp.is_rooted is False else "[dim]unknown[/]"))
    table.add_row(
        "EATT supported (Server Supported Features)",
        {True: "yes", False: "no", None: "[dim]not read (needs BLE connection)[/]"}[fp.supports_eatt],
    )
    if fp.software_revision_raw:
        table.add_row("Software Revision (raw, DIS 0x2A28)", fp.software_revision_raw)
    console.print(table)

    if not fp.android_version or not fp.security_patch_level:
        console.print(
            "\n[yellow]Could not get exact version/SPL automatically.[/] "
            "Read them from the phone: Settings → About phone → "
            "Software information, then pass them to `fluoridex assess` "
            "with --version/--spl."
        )
    else:
        console.print(
            f"\n[green]Use these with assess:[/] "
            f"--version {fp.android_version} --spl {fp.security_patch_level}"
        )


@main.command()
@click.option("--target", "-t", required=True, help="Target MAC address (AA:BB:CC:DD:EE:FF)")
@click.option("--cve", "-c", required=True, type=click.Choice(list(CVE_DATABASE)), help="Which CVE to trigger")
@click.option("--interface", "-i", default="hci0")
@click.option("--handles", help="Comma-separated hex handles for CVE-2023-40129 (e.g. 0x0003,0x0005)")
@click.option("--mtu", type=str, help="MTU/TX-MTU override (decimal or 0x-hex)")
@click.option("--execute", is_flag=True, help="Actually send the frame(s). Without this, it's always a dry run.")
@click.option("--verbose", "-v", is_flag=True)
def trigger(target, cve, interface, handles, mtu, execute, verbose):
    """Build, and optionally SEND, the real malformed frames that trigger
    CVE-2023-40129 or CVE-2023-35673 on TARGET.

    Dry run by default — this only prints the plan and exact bytes. Sending
    anything requires --execute AND typing a confirmation phrase, needs root
    (raw HCI socket), and needs TARGET already connected
    (bluetoothctl connect first). Read the warning this prints before using
    --execute: this can crash the target's Bluetooth stack.
    """
    _setup_logging(verbose)
    console.print(BANNER)

    import re as _re

    if not _re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", target):
        console.print("[red]Invalid MAC address format. Use AA:BB:CC:DD:EE:FF[/]")
        sys.exit(1)

    from .exploitation.live_trigger import plan_trigger, run_trigger, save_evidence, TriggerError

    def _parse_int(s):
        return int(s, 0) if s else None

    parsed_handles = (
        [int(h.strip(), 0) for h in handles.split(",")] if handles else None
    )
    parsed_mtu = _parse_int(mtu)

    try:
        plan = plan_trigger(cve, target, handles=parsed_handles, mtu=parsed_mtu)
    except TriggerError as e:
        console.print(f"[red]{e}[/]")
        sys.exit(1)

    console.print(Panel(plan.render(), title="Trigger Plan", border_style="yellow"))

    if not execute:
        console.print(
            "\n[dim]Dry run only — nothing was sent. Pass --execute to send "
            "it for real (you'll be asked to confirm).[/]"
        )
        return

    console.print(Panel(
        "[bold red]This sends a real malformed frame to a real device.[/]\n\n"
        f"CVE-2023-40129 and CVE-2023-35673 are out-of-bounds WRITE bugs "
        f"(CVSS 8.8, rated RCE) in the target's Bluetooth stack. If {target} "
        f"is unpatched, this can crash its Bluetooth process and may require "
        f"a reboot. Only do this against a device you own and have "
        f"permission to test.",
        title="⚠  RISK", border_style="red",
    ))
    typed = click.prompt(f"Type the target MAC ({target}) to confirm")
    if typed.strip().upper() != target.upper():
        console.print("[yellow]Confirmation did not match — aborted. Nothing was sent.[/]")
        sys.exit(1)

    result = run_trigger(
        cve, target, execute=True, confirmed=True, interface=interface,
        handles=parsed_handles, mtu=parsed_mtu,
    )

    if result.error:
        console.print(f"[red]{result.error}[/]")
    if result.executed:
        console.print(f"[green]Sent {len(result.frames_sent)} frame(s).[/]")
        console.print(f"Still connected afterwards: {not result.acl_disconnected}")
        if result.crash_evidence:
            console.print(Panel(result.crash_evidence, title="Crash log (adb logcat -b crash)", border_style="red"))
        console.print(f"\n[bold]Proof strength:[/] {result.proof_strength}")

    path = save_evidence(result, plan, REPORTS_DIR)
    console.print(f"\n[dim]Evidence saved: {path}[/]")

    if result.error:
        sys.exit(1)


if __name__ == "__main__":
    main()
