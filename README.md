<p align="center">
  <img src="frontend/public/shield.svg" alt="FLUORIDEX" width="80" />
</p>

<h1 align="center">FLUORIDEX</h1>

<p align="center">
  <strong>Android Bluetooth Fluoride Stack Security Assessment Platform</strong>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> •
  <a href="#features">Features</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#cli-reference">CLI Reference</a> •
  <a href="#live-triggering">Live Triggering</a> •
  <a href="#api-reference">API Reference</a> •
  <a href="#contributing">Contributing</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License" />
  <img src="https://img.shields.io/badge/version-1.0.0-orange" alt="v1.0.0" />
  <img src="https://img.shields.io/badge/CVEs-2-critical" alt="2 CVEs tracked" />
</p>

---

FLUORIDEX is a comprehensive security research and assessment platform for two critical integer arithmetic vulnerabilities in Android's Fluoride Bluetooth stack GATT server. It provides end-to-end tooling from discovery through proof-of-concept validation, designed for authorized penetration testing and vulnerability research.

### Tracked Vulnerabilities

| CVE | Type | CVSS | CWE | Affected | Patched SPL |
|-----|------|------|-----|----------|-------------|
| **CVE-2023-40129** | Integer Underflow → Heap OOB Write (RCE) | **8.8** Critical | CWE-787 | Android 12, 12L, 13 | 2023-10-01 |
| **CVE-2023-35673** | Integer Overflow → Heap OOB Write (RCE) | **8.8** Critical | CWE-190 | Android 11, 12, 12L, 13 | 2023-09-01 |

Both vulnerabilities reside in `build_read_multi_rsp()` within `system/stack/gatt/gatt_sr.cc` and are reachable over Bluetooth without user interaction or authentication.

---

## Quick Start

```bash
# Clone and install
git clone https://github.com/Pavanb2609/FLUORIDEX.git
cd fluoridex
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'          # add '.[bluetooth]' for BLE scanning via bleak

# View the CVE knowledge base
fluoridex cves

# Run vulnerability analysis (no hardware needed)
fluoridex analyze

# Run the C/C++ reproduction harness (needs gcc)
fluoridex harness

# Fingerprint a device via ADB or passive BLE
fluoridex probe AA:BB:CC:DD:EE:FF

# Assess a target device
fluoridex assess --target AA:BB:CC:DD:EE:FF --version 13 --spl 2023-08-01

# Start the web dashboard
fluoridex serve --port 8000

# Run the test suite
pytest
```

---

## Features

### Discovery & Reconnaissance
- **BLE/BR-EDR Scanning** — Device discovery via BlueZ/bleak with configurable HCI interface
- **Android Fingerprinting** — Exact version and SPL retrieval via ADB; passive BLE fallback using Device Information Service (0x180A) and Server Supported Features (0x2B3A)
- **GATT Enumeration** — Full service/characteristic mapping, handle discovery, EATT support detection, and Read Multiple capability inference

### Analysis & Simulation
- **CVE Applicability Checker** — Determines vulnerability status from Android version and security patch level against the official Android Security Bulletin timeline
- **Integer Arithmetic Simulation** — Pure-Python reproduction of both CVE root causes with configurable test vectors, demonstrating the exact `uint16_t` underflow/overflow conditions
- **AOSP Source Code Analysis** — Static analysis of `gatt_sr.cc` for unsafe integer patterns, type-width mismatches, and missing bounds checks
- **Patch Comparison** — Structured diff analysis of vulnerable vs. patched code with annotated security-relevant changes

### Reproduction
- **C/C++ Harness** — Standalone compiled reproduction of both the vulnerable and patched `build_read_multi_rsp()` logic, with AddressSanitizer support for heap-overflow detection (71 checks across 3 test suites)
- **PCAP Analysis** — Bluetooth HCI capture analysis supporting native Android BTSnoop H4 format and tshark-parsed PCAPs; flags Read Multiple Variable Length requests with 3+ handles and EATT connection requests exceeding 517-byte spec maximum

### Live Proof-of-Concept
- **Protocol-Level Trigger** — Builds and optionally sends the exact malformed Bluetooth frames that trigger CVE-2023-40129 / CVE-2023-35673 on a real target device (see [Live Triggering](#live-triggering))
- **Evidence Collection** — Post-trigger connection state monitoring and crash log analysis (via ADB logcat) with structured proof-strength assessment

### Reporting & Dashboard
- **Report Generation** — Professional HTML and JSON assessment reports with CVE details, evidence chains, and remediation guidance
- **React Dashboard** — Full web UI (Vite + React) with FastAPI backend and SQLite storage for managing assessments, viewing reports, and running analysis interactively

---

## Architecture

```
fluoridex/
├── fluoridex/                     # Python package
│   ├── config.py                  # CVE knowledge base & constants
│   ├── database.py                # SQLite data layer
│   ├── cli.py                     # Click CLI entry point
│   ├── pipeline.py                # Non-interactive assessment pipeline (API)
│   ├── analysis/                  # Static analysis
│   │   ├── aosp_analyzer.py       #   AOSP source pattern matching
│   │   ├── integer_analyzer.py    #   uint16_t simulation engine
│   │   └── patch_comparator.py    #   Vulnerable ↔ patched diff
│   ├── discovery/                 # Bluetooth reconnaissance
│   │   ├── scanner.py             #   BLE/BR-EDR device scanning
│   │   ├── fingerprint.py         #   ADB + BLE fingerprinting
│   │   └── gatt_enum.py           #   GATT service enumeration
│   ├── protocol/                  # Protocol-level analysis
│   │   └── pcap_analyzer.py       #   BTSnoop / PCAP parsing
│   ├── applicability/             # Vulnerability determination
│   │   └── cve_checker.py         #   Version/SPL-based checking
│   ├── evidence/                  # Evidence chain management
│   │   └── collector.py           #   Structured evidence collection
│   ├── reproduction/              # Harness integration
│   │   ├── harness_builder.py     #   C harness build & execution
│   │   └── memory_analyzer.py     #   AddressSanitizer output parser
│   ├── exploitation/              # Live protocol triggers
│   │   ├── packet_builder.py      #   Pure frame construction (no I/O)
│   │   └── live_trigger.py        #   Gated raw HCI socket sender
│   ├── reporting/                 # Output generation
│   │   ├── html_report.py         #   Self-contained HTML reports
│   │   └── json_report.py         #   Structured JSON reports
│   └── api/                       # Web API
│       ├── main.py                #   FastAPI app + SPA fallback
│       └── routes.py              #   REST API routes
├── harness/                       # C/C++ reproduction harness
│   ├── Makefile                   #   Build system (safe + ASan targets)
│   ├── include/gatt_types.h       #   Type definitions from AOSP
│   └── src/
│       ├── build_read_multi_rsp_vulnerable.c   # Vulnerable logic
│       ├── build_read_multi_rsp_patched.c      # Patched logic
│       ├── test_cve_2023_40129.c               # Underflow test suite
│       ├── test_cve_2023_35673.c               # Overflow test suite
│       └── test_regression.c                   # Regression tests
├── frontend/                      # React dashboard (Vite)
│   └── src/
│       ├── App.jsx
│       └── components/
│           ├── Dashboard.jsx      #   Overview & stats
│           ├── Assessment.jsx     #   New assessment form
│           ├── AssessmentReport.jsx  # Assessment detail view
│           ├── Reports.jsx        #   Report listing
│           └── SourceAnalysis.jsx #   AOSP analysis viewer
└── tests/                         # pytest suite (no hardware needed)
    ├── test_api.py
    ├── test_applicability.py
    ├── test_cli.py
    ├── test_fingerprint.py
    ├── test_gatt.py
    ├── test_harness.py
    ├── test_integer_analyzer.py
    ├── test_live_trigger.py
    ├── test_packet_builder.py
    ├── test_pcap.py
    └── test_scanner.py
```

---

## Safety Boundaries

This tool is designed for **authorized security testing on devices you own**.

| Command | Sends BT traffic? | Risk |
|---------|-------------------|------|
| `analyze` | No — pure arithmetic simulation | None |
| `harness` | No — compiled C with synthetic inputs | None |
| `analyze-pcap` | No — reads existing captures | None |
| `cves` | No — displays knowledge base | None |
| `probe` | Passive BLE reads + ADB queries only | None |
| `assess` | Optional BLE scan (passive) | Minimal |
| `gatt` | Standard GATT reads (well-formed) | Minimal |
| `trigger` (dry run) | No — prints plan and hex bytes only | None |
| `trigger --execute` | **Yes** — sends malformed frame | **Can crash target BT stack** |

**Design constraints enforced in code:**
- No shellcode, ROP chains, or code-execution payloads
- No remote shell access or persistence mechanisms
- No scanning-and-firing — every live command requires one explicit target MAC
- One crafted frame per run — no fuzzing, no retries, no second-stage payloads
- Requires pre-established connection — never performs its own pairing
- Requires root (raw HCI socket) — checked upfront with clear messaging
- Dry run by default — `--execute` flag AND typed MAC confirmation required

---

## Vulnerability Details

### CVE-2023-40129: Integer Underflow

**Root cause:** In `build_read_multi_rsp()`, when processing a Read Multiple Variable Length response, `total_len` includes a +2 byte length prefix, but the truncation formula does not account for it:

```c
// VULNERABLE: attr_len does not include the +2 that total_len does
uint16_t len = attr_len - (total_len - mtu);  // underflows when overshoot > attr_len
```

When `(total_len - mtu) > attr_len`, the `uint16_t` subtraction wraps to ~0xFFFE (~64KB), causing a massive heap overflow via `memcpy`.

**Example trigger condition:**
```
MTU = 55, 4 attributes × 16 bytes, variable_len = true
After 3 attrs: p_buf->len = 1 + 3×(16+2) = 55
4th attribute:  total_len = 55 + 16 + 2 = 73
                len = 16 - (73 - 55) = 16 - 18 = (uint16_t)(-2) = 0xFFFE
→ memcpy copies ~64KB past the heap buffer
```

### CVE-2023-35673: Integer Overflow

**Root cause:** All size-tracking variables in the response builder use `uint16_t`. An attacker sets the EATT TX MTU to a large value (e.g., `0xFFEB`) via `L2CAP_CMD_CREDIT_BASED_CONN_REQ`. When the buffer accumulates enough data, adding the +2 length prefix wraps past `0xFFFF`, the `total_len > mtu` guard passes, and the full attribute is copied beyond the buffer boundary.

**Trigger path:**
```
1. Send Credit Based Connection Request with TX MTU = 0xFFEB (> 517 spec max)
2. Server accepts (L2CAP layer doesn't enforce GATT's 517-byte limit)
3. Send Read Multiple Variable Length over the EATT channel
4. Response builder fills buffer near 0xFFFF, +2 wraps to small value
5. Guard (total_len > mtu) passes → out-of-bounds write
```

---

## CLI Reference

### `fluoridex cves`
Display the CVE knowledge base with severity, CVSS scores, affected versions, and patch information.

### `fluoridex analyze [-v]`
Run integer arithmetic simulations and patch comparison analysis. No hardware or device needed.

### `fluoridex harness [--cve CVE-ID] [-v]`
Build and run the C/C++ reproduction harness. Requires `gcc`. Uses synthetic inputs only.

### `fluoridex assess`
```
fluoridex assess --target <MAC> [OPTIONS]

Options:
  -t, --target MAC        Target Bluetooth MAC address (required)
  -m, --mode MODE         Assessment mode: full|discovery|analysis|reproduction
  --version VERSION       Android version (e.g., 13)
  --spl DATE              Security patch level (YYYY-MM-DD)
  -c, --cve CVE           Specific CVE(s) to test (repeatable)
  -i, --interface IF      HCI interface (default: hci0)
  -o, --output FORMAT     Report format: json|html
  --output-dir PATH       Report output directory
  --no-harness            Skip C harness tests
  -v, --verbose           Verbose output
```

### `fluoridex probe [MAC]`
Fingerprint a device. Retrieves exact version/SPL via ADB when available; falls back to passive BLE reads.

### `fluoridex gatt <MAC> [-i IF]`
Enumerate GATT services and characteristics. Prints real attribute handles needed for `trigger --handles`.

### `fluoridex analyze-pcap <FILE> [-v]`
Analyze a Bluetooth HCI capture (BTSnoop or PCAP) for CVE-relevant traffic patterns.

### `fluoridex trigger`
```
fluoridex trigger -t <MAC> -c <CVE> [OPTIONS]

Options:
  -t, --target MAC        Target MAC address (required)
  -c, --cve CVE           CVE-2023-40129 or CVE-2023-35673 (required)
  --handles HANDLES       Comma-separated hex handles for CVE-2023-40129
  --mtu VALUE             MTU override (decimal or 0x hex)
  --execute               Actually send the frame (requires confirmation)
  -i, --interface IF      HCI interface (default: hci0)
  -v, --verbose           Verbose output
```

### `fluoridex serve [--host HOST] [-p PORT] [--reload]`
Start the FastAPI dashboard server.

### `fluoridex history [-l LIMIT]`
List past assessments.

### `fluoridex report <ID> [-f FORMAT] [--output-dir PATH]`
Generate a report for a completed assessment.

---

## Live Triggering

> **This section covers the only command that sends attack traffic to a real device.**

`fluoridex trigger` builds and optionally sends the exact protocol frames that trigger the integer bugs on a target's GATT server. It exists because version/SPL checking can only estimate applicability — only the real trigger can prove a specific device is exploitable.

### How it works

**CVE-2023-40129:**
1. Sends `ATT_EXCHANGE_MTU_REQ` to pin the negotiated MTU to a specific small value
2. Sends `ATT_READ_MULTIPLE_VARIABLE_REQ` with handles whose combined response triggers the underflow
3. If no handles are provided, performs a read-only handle sweep first and computes the precise MTU that guarantees the underflow

**CVE-2023-35673:**
1. Sends an `L2CAP Credit Based Connection Request` for an EATT channel with TX MTU above the 517-byte spec maximum

### Post-trigger evidence collection
- Checks whether the ACL connection dropped (consistent with a Bluetooth process crash)
- If ADB is attached, greps crash logs for Bluetooth process tombstones
- Reports proof strength: `strong` (crash log), `moderate` (disconnect), or `weak` (no observable effect)

### Prerequisites for `--execute`
- **Root access** — raw HCI socket requires `CAP_NET_RAW`
- **Pre-established connection** — `bluetoothctl connect <MAC>` first
- **Real handles** (CVE-2023-40129) — run `fluoridex probe` or `fluoridex gatt` first
- **Explicit confirmation** — must type the target MAC to proceed

### Dry run (default)
Without `--execute`, the command only prints the plan and exact hex bytes. Safe to run freely for analysis.

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Health check |
| `GET` | `/api/cves` | CVE knowledge base |
| `GET` | `/api/assessments` | List all assessments |
| `POST` | `/api/assessments` | Create a new assessment |
| `GET` | `/api/assessments/:id` | Assessment detail |
| `POST` | `/api/assessments/:id/check` | Run CVE check and store result |
| `GET` | `/api/analysis/integer` | Integer simulation results |
| `GET` | `/api/analysis/patches` | Patch comparison analysis |
| `POST` | `/api/harness/run` | Execute C harness |
| `GET` | `/api/reports` | List generated reports |

---

## Understanding Results

| Status | Meaning |
|--------|---------|
| **POTENTIALLY VULNERABLE** | Version and SPL fall in the affected range (lookup, not a device test) |
| **PATCHED** | SPL includes the security fix |
| **NOT AFFECTED** | Android version is outside the affected range |
| **INCONCLUSIVE** | Version or SPL missing/unparseable — supply both |

> The tool **never** reports `CONFIRMED VULNERABLE` from a version check alone. The C harness and Python simulations prove the bug logic using synthetic inputs. Only `fluoridex trigger --execute` produces real proof against a specific device.

---

## Troubleshooting

### "I just get INCONCLUSIVE"

The checker needs **both** Android version and security patch level. This is the most common issue:

```bash
# Get values from the phone:
#   Settings → About phone → Software information
#     Android version       → e.g., 12
#     Security patch level  → e.g., 2023-05-01 (must be YYYY-MM-DD)

# Pass both:
fluoridex assess --target AA:BB:CC:DD:EE:FF --version 12 --spl 2023-05-01
```

In the web dashboard, fill in **both** fields in the New Assessment form.

### ADB shows "unauthorized"

Unlock the phone → tap **Allow** on the USB debugging popup → check "Always allow from this computer":
```bash
adb kill-server && adb start-server
adb devices  # should now show "device" instead of "unauthorized"
```

### No Bluetooth adapter found

Ensure BlueZ is installed and the adapter is up:
```bash
sudo apt install bluez
sudo hciconfig hci0 up
hciconfig  # verify adapter is listed and UP
```

---

## Requirements

| Component | Required | Purpose |
|-----------|----------|---------|
| Python 3.10+ | Yes | Core runtime |
| GCC | For harness | C/C++ reproduction tests |
| Node.js 18+ | For frontend | React dashboard build |
| BlueZ + bleak | Optional | BLE scanning and GATT enumeration |
| ADB | Optional | Device fingerprinting |
| tshark | Optional | Non-BTSnoop PCAP analysis |
| Root + hcitool | For trigger | Raw HCI socket access |

---

## Testing

```bash
# Python test suite (isolated DB, no hardware needed)
pip install -e '.[dev]'
pytest

# C harness — safe mode (arithmetic checks only)
cd harness && make test

# C harness — AddressSanitizer (expects heap-buffer-overflow on vulnerable path)
cd harness && make test-asan

# Frontend build
cd frontend && npm install && npm run build
```

---

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Ensure tests pass (`pytest && cd harness && make test`)
4. Commit with descriptive messages
5. Open a pull request

### Development setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev,bluetooth]'
pytest --tb=short
```

### Code organization conventions
- **Pure functions in `packet_builder.py`** — no I/O, fully unit-testable
- **Gated execution in `live_trigger.py`** — all safety checks enforced in code
- **Isolated tests** — temporary DB and reports directory per test run
- **No hardware in CI** — all tests use synthetic inputs and mocked adapters

---

## Disclaimer

This tool is provided for **authorized security research and penetration testing only**. Use it exclusively on devices you own or have explicit written permission to test. The authors are not responsible for any misuse or damage caused by this tool. Unauthorized access to computer systems is illegal in most jurisdictions.

The live trigger (`fluoridex trigger --execute`) can crash the target device's Bluetooth stack and may require a reboot. CVE-2023-40129 and CVE-2023-35673 are rated CVSS 8.8 (Critical) with RCE potential.

---

## References

- [Android Security Bulletin — October 2023](https://source.android.com/docs/security/bulletin/2023-10-01) (CVE-2023-40129)
- [Android Security Bulletin — September 2023](https://source.android.com/docs/security/bulletin/2023-09-01) (CVE-2023-35673)
- [AOSP Patch: c0151aa](https://android.googlesource.com/platform/packages/modules/Bluetooth/+/c0151aa3ba76c785b32c7f9d16c98febe53017b1) (CVE-2023-40129 fix)
- [AOSP Patch: 8770c07](https://android.googlesource.com/platform/packages/modules/Bluetooth/+/8770c07c102c7fdc74626dc717acc8f6dd1c92cc) (CVE-2023-35673 fix)
- [Bluetooth Core Specification v5.4](https://www.bluetooth.com/specifications/specs/core-specification-5-4/) — ATT/L2CAP protocol references
- [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html)
- [CWE-190: Integer Overflow or Wraparound](https://cwe.mitre.org/data/definitions/190.html)

---

## License

[MIT](LICENSE) — see `LICENSE` for full text.
