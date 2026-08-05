<<<<<<< HEAD
# 🛡️ Cloud-Based Vulnerability Assessment Lab

A production-quality web application that automates authorized network
vulnerability assessments using **Nmap**, stores structured results in a
database, visualizes findings on an interactive dashboard, and generates
professional exportable reports. Built as a portfolio-ready, final-year
cybersecurity project — deployable end-to-end on **AWS Free Tier**.

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Flask](https://img.shields.io/badge/Flask-3.0-black)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

---

## ⚠️ Authorized Use Only

This tool performs real network scans using Nmap. **Only scan systems you
own or have explicit written authorization to test.** Every scan target
must be pre-registered in `scripts/authorized_targets.txt`; the
application refuses to scan anything not on that whitelist. Unauthorized
scanning of third-party systems may violate computer-misuse laws in your
jurisdiction.

---

## ✨ Features

- 🔐 **Authentication** — registration, login, session management, PBKDF2
  password hashing, CSRF protection, rate limiting
- 📊 **Dashboard** — open/closed/filtered port counts, risk distribution
  and port-state charts (Chart.js), recent scans
- 🔍 **8 Scan Profiles** — Basic, Version Detection, OS Detection,
  Aggressive, Full Port, Vulnerability (`--script vuln`), HTTP Enumeration
  (`--script http-enum`), SSL Enumeration (`--script ssl-enum-ciphers`)
- 🧠 **Risk Engine** — rule-based Critical/High/Medium/Low/Info scoring
  with plain-language remediation recommendations
- 🌐 **CVE Enrichment** — optional NVD API lookup for CVSS scores
- 📄 **Reports** — export as TXT, XML, HTML, and PDF
- 🔎 **Search, filter, and pagination** on scan history
- 🌙 **Dark mode**
- 🐳 **Docker & Docker Compose** support
- ☁️ **AWS EC2 deployment** guide (Nginx + Gunicorn + systemd + Let's
  Encrypt)
- 🧪 **Test suite** — unit + integration tests, including dedicated
  command-injection and unauthorized-target regression tests

---

## 🏗️ Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.12, Flask, SQLAlchemy |
| Database | SQLite (dev) / PostgreSQL (production) |
| Frontend | HTML5, CSS3, Bootstrap 5, vanilla JavaScript, Chart.js |
| Scanning | Nmap + NSE scripts |
| Reports | ReportLab (PDF), Jinja2 (HTML), native XML |
| Infra | Docker, Docker Compose, Nginx, Gunicorn, systemd |
| Cloud | AWS EC2 (Ubuntu), Let's Encrypt |

---

## 📁 Project Structure

```
cloud-vuln-assessment-lab/
├── backend/          # Flask app, models, auth, scanner, parser, risk engine, reports
├── frontend/          # Templates (Jinja2/Bootstrap) and static assets
├── database/          # SQL schema reference + seed data
├── reports/            # Generated TXT/XML/HTML/PDF reports (gitignored contents)
├── scripts/            # EC2 bootstrap, authorized-targets whitelist, helper scripts
├── docker/             # Dockerfile, docker-compose.yml, Nginx & Gunicorn configs
├── systemd/            # systemd unit for bare-metal EC2 deployment
├── docs/                # Architecture, installation, deployment, API, user, testing docs
├── tests/               # Pytest unit + integration tests
├── screenshots/         # UI screenshots for this README
├── requirements.txt
└── README.md
```

---

## 🚀 Quick Start

```bash
git clone <your-repo-url> cloud-vuln-assessment-lab
cd cloud-vuln-assessment-lab
python3.12 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # then set SECRET_KEY
echo "10.0.1.25" >> scripts/authorized_targets.txt   # your authorized target
python backend/app.py
```

Visit **http://127.0.0.1:5000**, register, and run your first scan.

Full step-by-step instructions: [`docs/INSTALLATION.md`](docs/INSTALLATION.md)

### Or with Docker Compose

```bash
cd docker
cp ../.env.example ../.env
docker compose up --build
```

---

## ☁️ AWS Deployment

See [`docs/AWS_DEPLOYMENT.md`](docs/AWS_DEPLOYMENT.md) for the full guide
covering VPC/Security Group setup, EC2 bootstrap, Gunicorn + systemd,
Nginx reverse proxy, and HTTPS via Let's Encrypt — all Free Tier eligible.

---

## 🔒 Security Design Highlights

- **No shell execution**: Nmap is invoked via `subprocess.run(list, shell=False)` with a fixed, hardcoded argument set per profile — user input is never concatenated into a shell command.
- **Authorization whitelist**: every scan target is checked against `scripts/authorized_targets.txt` before execution.
- **XXE-safe XML parsing** via `defusedxml`.
- **Least privilege**: the app runs as a dedicated non-root system user; Nmap gets raw-socket capability via `setcap`, not full root.
- **CSRF protection, hashed passwords, secure session cookies, environment-based secrets, rate limiting, structured audit logging.**

Full details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

---

## 📸 Screenshots

_Add screenshots to `screenshots/` and reference them here, e.g.:_

```markdown
![Dashboard](screenshots/dashboard.png)
![New Scan](screenshots/new_scan.png)
![Scan History](screenshots/history.png)
![Reports](screenshots/reports.png)
```

---

## 🧪 Testing

```bash
pytest -v
pytest --cov=backend --cov-report=term-missing
```

See [`docs/TESTING_GUIDE.md`](docs/TESTING_GUIDE.md).

---

## 📚 Documentation

| Doc | Purpose |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | System design, data flow, security boundaries |
| [Installation Guide](docs/INSTALLATION.md) | Local setup, Docker setup |
| [AWS Deployment Guide](docs/AWS_DEPLOYMENT.md) | EC2 + Nginx + Gunicorn + HTTPS |
| [API Documentation](docs/API_DOCUMENTATION.md) | Route reference |
| [User Manual](docs/USER_MANUAL.md) | How to use the app |
| [Testing Guide](docs/TESTING_GUIDE.md) | Running and extending the test suite |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Common issues and fixes |

---

## 🤝 Contributing

Contributions are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md).

## 📄 License

MIT License — see [`LICENSE`](LICENSE).

---

*Built as a demonstration of secure application design, cloud
architecture, and authorized security-testing tooling. Not intended for,
and must not be used for, unauthorized scanning or exploitation.*
=======
# cloud-vuln-assessment-lab
>>>>>>> 8c310983a7dc397abfd442576ebe67cd9318f849
