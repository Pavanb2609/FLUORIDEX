# Contributing to FLUORIDEX

Thanks for your interest in improving FLUORIDEX. This document covers how to get set up, the project conventions, and what we look for in a pull request.

## Code of Conduct

This is a security research project. Contributions must support **authorized, lawful** testing and research. We will not accept changes that add offensive capabilities beyond what is needed to responsibly demonstrate the two tracked CVEs — no generic fuzzers, no payload delivery, no persistence, and no weakening of the existing safety gates.

## Getting Started

```bash
git clone https://github.com/<your-org>/fluoridex.git
cd fluoridex
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev,bluetooth]'
pytest --tb=short
```

For the C harness:

```bash
cd harness
make test          # safe arithmetic checks
make test-asan     # AddressSanitizer build
```

For the frontend:

```bash
cd frontend
npm install
npm run build
```

## Project Structure

See the [Architecture](README.md#architecture) section of the README for a full tree. Key conventions:

- **`exploitation/packet_builder.py`** — pure functions only. Bytes in, bytes out, no I/O. Everything here must be unit-testable without hardware.
- **`exploitation/live_trigger.py`** — the only module that sends traffic. All safety gates live here and are enforced in code, not documentation.
- **`analysis/`, `applicability/`, `protocol/`** — deterministic logic with no hardware dependency; covered by the pytest suite.
- **`discovery/`** — hardware-touching code (BLE, ADB). Guard optional imports so the core tool runs without `bluetooth` extras installed.

## Development Guidelines

### Tests
- Add or update tests for any behavior change. The suite must pass with no hardware attached (`pytest`).
- Tests use an isolated temporary database and reports directory per run — do not write to the real `fluoridex.db`.
- For harness changes, both `make test` and `make test-asan` must pass.

### Safety
- Do not remove or weaken the `--execute` flag, MAC confirmation prompt, root check, or single-target constraint.
- Keep the dry-run-by-default behavior for anything that touches the radio.
- New protocol constants should be verified against AOSP source or the Bluetooth Core Specification — cite the source in a comment, not from memory.

### Style
- Python: follow the existing style (type hints, dataclasses for structured records, docstrings on public functions).
- Keep functions in `packet_builder.py` free of side effects.
- Prefer clear, well-commented code — this is a research tool and readers are learning from it.

## Pull Request Process

1. Fork and create a feature branch: `git checkout -b feature/my-feature`
2. Make your change with tests.
3. Ensure the full suite passes: `pytest && (cd harness && make test)`
4. Write a clear PR description explaining **what** changed and **why**.
5. Reference any related issue.

## Reporting Issues

- **Bugs / feature requests** → open a GitHub issue using the templates in `.github/ISSUE_TEMPLATE/`.
- **Security flaws in FLUORIDEX itself** → see [SECURITY.md](SECURITY.md); do not open a public issue.

## Questions

Open a discussion or issue if anything is unclear. We're happy to help new contributors get oriented.
