# Testing Guide

## Running the Test Suite

```bash
source venv/bin/activate
pytest -v
```

With coverage:
```bash
pytest --cov=backend --cov-report=term-missing
```

## Test Layout

| File | Covers |
|---|---|
| `tests/conftest.py` | Shared fixtures: test app, test client, in-memory SQLite DB, sample user |
| `tests/test_auth.py` | Registration, login, logout, password hashing, session gating |
| `tests/test_validators.py` | Command-injection rejection, target syntax validation, authorization whitelist (exact + CIDR) |
| `tests/test_risk_engine.py` | Port-based and script-output-based risk scoring |
| `tests/test_parser.py` | Nmap XML parsing against `tests/sample_data/sample_basic.xml` |
| `tests/test_routes.py` | Access control (login-required routes), unauthorized-target rejection at the route layer |

## What's Intentionally Tested Heavily: Security Boundaries

The single most important property of this application is that it
**never scans an unauthorized target and never executes a shell command
built from user input.** `tests/test_validators.py` includes a
parametrized test (`test_command_injection_attempts_rejected`) covering
common injection payloads (`;`, `&&`, `|`, backticks, `$()`, newlines,
quotes) to lock in that behavior as a regression test.

`tests/test_routes.py::test_new_scan_rejects_unauthorized_target` verifies
this enforcement holds at the HTTP route layer too, not just in the
validator unit tests — the actual `/scans/new` endpoint must reject a
target that isn't whitelisted, before Nmap is ever invoked.

## Manual / Integration Testing Against a Real Target

Automated tests use fixture XML and mock the scanning layer; they do not
invoke real Nmap subprocesses (to keep the suite fast and network-free).
To manually verify the live scanning path end-to-end:

1. Add a real, owned target to `scripts/authorized_targets.txt`
   (e.g. a second EC2 instance in the same VPC, or a local VM).
2. Run the app locally (`python backend/app.py`).
3. Register/login, then run each of the 8 scan profiles once against that
   target and confirm results appear correctly on the Scan Details page.
4. Generate reports and confirm all four formats download and open
   correctly.

## Adding New Tests

- Follow the existing fixture pattern in `conftest.py` (`app`, `client`,
  `db`, `test_user`).
- For anything touching `scanner.py`, prefer testing `build_command()`
  (pure function, no subprocess call) over `run_scan()` directly, unless
  you're deliberately writing a slower integration test against a real
  Nmap binary.
- Keep security-boundary tests (injection payloads, whitelist bypass
  attempts) in `test_validators.py` / `test_routes.py` so they're easy to
  audit as a group.

## Continuous Integration (suggested)

A minimal GitHub Actions workflow:

```yaml
# .github/workflows/tests.yml
name: Tests
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -r requirements.txt
      - run: pytest -v
```
