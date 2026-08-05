# Architecture

## Overview

The Cloud-Based Vulnerability Assessment Lab is a monolithic Flask
application with a clear separation between the web layer, the scanning
engine, and data persistence. It is designed to run identically in three
environments: local development (SQLite), Docker Compose (PostgreSQL +
Nginx), and AWS EC2 (Gunicorn + systemd + Nginx + Let's Encrypt).

## Layers

| Layer | Files | Responsibility |
|---|---|---|
| Presentation | `frontend/templates/*`, `frontend/static/*` | Bootstrap 5 UI, Chart.js dashboards, dark mode |
| Web / Routing | `backend/routes.py`, `backend/auth.py` | Flask blueprints, request handling, session-based auth |
| Validation | `backend/validators.py` | Target syntax validation, authorization whitelist enforcement |
| Scanning | `backend/scanner.py` | Secure, non-shell subprocess execution of Nmap |
| Parsing | `backend/parser.py` | Nmap XML → structured Python dicts (defusedxml) |
| Risk Scoring | `backend/risk_engine.py`, `backend/cve_lookup.py` | Rule-based severity classification + CVE/CVSS enrichment |
| Persistence | `backend/models.py`, `backend/database.py` | SQLAlchemy ORM over SQLite/PostgreSQL |
| Reporting | `backend/report.py` | TXT/XML/HTML/PDF export generation |
| Cross-cutting | `backend/logger.py`, `backend/decorators.py` | Audit logging, access control decorators |

## Request Lifecycle — New Scan

1. User submits target + profile from `New Scan` form (CSRF-protected).
2. `validators.validate_target()` rejects anything with shell metacharacters
   or invalid IP/hostname syntax.
3. `validators.is_authorized_target()` checks the target against
   `scripts/authorized_targets.txt` — unlisted targets are rejected here,
   **before** any subprocess call.
4. `scanner.run_scan()` builds a fixed argument list per profile and calls
   `subprocess.run(args, shell=False, timeout=...)`. Output is written to
   Nmap's native XML format (`-oX`).
5. `parser.parse_nmap_xml()` converts the XML into Python dicts using
   `defusedxml` to prevent XXE.
6. `risk_engine.score_port()` / `score_script_output()` assign a risk level
   to each port and NSE script finding; `cve_lookup.py` optionally enriches
   CVE-referencing findings with CVSS scores from the NVD API.
7. Results are persisted as `ScanResult` and `Vulnerability` rows tied to
   the `Scan` and `User`.
8. The dashboard and scan-details pages query this data via SQLAlchemy;
   Chart.js renders risk/port-state charts from a small JSON API endpoint.
9. On demand, `report.generate_all_reports()` produces TXT/XML/HTML/PDF
   exports, referenced by `Report` rows for download tracking.

## Security Boundaries

- **No shell execution**: every `subprocess.run()` call in `scanner.py`
  uses a list of arguments and `shell=False`. There is no string
  concatenation of user input into a command line.
- **Authorization whitelist**: `scripts/authorized_targets.txt` is the
  single source of truth for what may be scanned. This is enforced in
  `routes.py` before `scanner.run_scan()` is ever invoked, and again
  defensively inside `scanner.run_scan()` itself.
- **Least privilege**: the application runs as a dedicated non-root
  `vulnlab` user. Nmap's raw-socket features (SYN scan, OS detection) are
  enabled via `setcap cap_net_raw,cap_net_admin+eip` on the nmap binary
  rather than running the whole process as root.
- **XXE protection**: `defusedxml` is used instead of the standard
  library's `xml.etree.ElementTree` for all XML parsing.
- **CSRF protection**: Flask-WTF's `CSRFProtect` is applied globally; all
  state-changing forms include a CSRF token.
- **Password hashing**: PBKDF2-SHA256 with 600,000 iterations via
  `werkzeug.security`.
- **Secrets**: `SECRET_KEY`, database credentials, and the NVD API key are
  read from environment variables (`.env`), never hardcoded.

## Deployment Topologies

### A. AWS EC2, bare metal (no Docker)
```
Browser → Nginx (TLS, :443) → Gunicorn (systemd, :8000) → Flask → SQLite/PostgreSQL
```

### B. Docker Compose
```
Browser → Nginx container (:80) → web container (Gunicorn, :8000) → db container (PostgreSQL)
```

## Known Limitations & Future Enhancements

- Scans run synchronously within the request/worker process. For higher
  concurrency or very long scans, migrate to a task queue (Celery/RQ +
  Redis) with a `Scan.status` polling UI — the schema already supports
  `pending`/`running`/`completed`/`failed` states for this.
- `MAX_CONCURRENT_SCANS` is defined in config but enforcement (a semaphore
  or queue) is a natural next step for a multi-user deployment.
- CVE enrichment depends on NVD API availability and rate limits; findings
  are still stored and risk-scored even if enrichment fails.
