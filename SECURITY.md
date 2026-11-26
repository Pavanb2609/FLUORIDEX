# Security Policy

## About This Project

FLUORIDEX is itself a **security research tool**. It analyzes, simulates, and (under tightly gated conditions) reproduces two known, publicly disclosed Android Bluetooth vulnerabilities:

- **CVE-2023-40129** — Integer underflow in `build_read_multi_rsp()` (Android Security Bulletin, October 2023)
- **CVE-2023-35673** — Integer overflow in the same function (Android Security Bulletin, September 2023)

Both are patched upstream. This project does not disclose any new, undisclosed (0-day) vulnerability.

## Intended Use

This tool is intended **only** for:

- Authorized penetration testing on devices you own or are explicitly permitted to test
- Security research and education
- Reproducible vulnerability analysis in controlled laboratory environments

Unauthorized use against devices you do not own or have permission to test is illegal in most jurisdictions and is strictly out of scope for this project.

## Reporting a Vulnerability in FLUORIDEX

If you discover a security issue **in the FLUORIDEX codebase itself** (for example, an unsafe default, a safety gate that can be bypassed, or an injection flaw in the web dashboard), please report it responsibly:

1. **Do not** open a public issue for a security flaw.
2. Open a private security advisory via the repository's **Security → Advisories** tab, or contact the maintainers directly.
3. Include a description, reproduction steps, and the potential impact.

We aim to acknowledge reports within a reasonable timeframe and will coordinate disclosure.

## Safety Design

The live trigger component (`fluoridex trigger`) is intentionally constrained:

- Dry run by default — sending requires an explicit `--execute` flag **and** typed MAC confirmation
- Single target MAC only — no scanning-and-firing, no fuzzing
- One crafted frame per run — no payloads, shellcode, ROP chains, or persistence
- Requires a pre-established connection — never performs its own pairing
- Requires root — raw HCI socket access is checked upfront

These constraints are enforced in code (see `fluoridex/exploitation/live_trigger.py`). Pull requests that weaken them without strong justification will not be accepted.

## Responsible Disclosure Reminder

The upstream Android vulnerabilities reproduced by this tool are already patched. If you are testing a device and find it vulnerable, ensure it receives the relevant security patch level:

- CVE-2023-40129 → Security patch level **2023-10-01** or later
- CVE-2023-35673 → Security patch level **2023-09-01** or later
