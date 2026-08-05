# Installation Guide

## Prerequisites

- Python 3.12
- Nmap (`sudo apt install nmap` on Debian/Ubuntu, `brew install nmap` on macOS)
- Git
- (Optional) Docker + Docker Compose for containerized setup
- (Optional) PostgreSQL, if not using the default SQLite dev database

> **Nmap privileges**: some scan profiles (`-O` OS detection, `-A`
> aggressive, SYN-based scans) need raw-socket access. On Linux, either
> run as root (not recommended for the whole app) or grant the capability
> to the nmap binary itself:
> ```bash
> sudo setcap cap_net_raw,cap_net_admin+eip $(which nmap)
> ```
> This lets a non-root user run these scan types without full root.

## 1. Clone the repository

```bash
git clone <your-repo-url> cloud-vuln-assessment-lab
cd cloud-vuln-assessment-lab
```

## 2. Create a virtual environment

```bash
python3.12 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
```

## 3. Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

> `WeasyPrint` (an optional PDF backend referenced in requirements) needs
> system libraries (Pango/Cairo) on some platforms. The default PDF export
> path in `backend/report.py` uses **ReportLab**, which has no system
> dependencies and works out of the box.

## 4. Configure environment variables

```bash
cp .env.example .env
```

Edit `.env` and set at minimum:
```
SECRET_KEY=<a long random string>
```

Generate a strong secret key:
```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

## 5. Authorize your scan targets

**This step is mandatory.** Edit `scripts/authorized_targets.txt` and add
the IP address(es), hostname(s), or CIDR range(s) of systems you own or
have explicit written authorization to scan. The application refuses to
scan anything not listed here.

```
# scripts/authorized_targets.txt
10.0.1.25
10.0.1.0/24
scanme.nmap.org
```

## 6. Initialize the database

The database and tables are created automatically on first run via
`backend/database.py`'s `init_db()`. No manual migration step is required
for a fresh SQLite setup.

## 7. Run the application (development)

```bash
export FLASK_ENV=development
python backend/app.py
```

Visit **http://127.0.0.1:5000**, register an account, and start scanning
authorized targets.

## 8. Run the test suite

```bash
pytest -v
```

## Running with Docker Compose (alternative to steps 2–7)

```bash
cd docker
cp ../.env.example ../.env   # edit SECRET_KEY etc.
docker compose up --build
```

This starts three containers: `web` (Flask/Gunicorn), `db` (PostgreSQL),
and `nginx` (reverse proxy on port 80). Visit **http://localhost**.

## Troubleshooting

See [`docs/TROUBLESHOOTING.md`](TROUBLESHOOTING.md) for common issues
(permission errors on Nmap, port conflicts, PDF generation errors, etc.).
