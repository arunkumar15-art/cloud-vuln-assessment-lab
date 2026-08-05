#!/usr/bin/env bash
# ============================================================================
# AWS EC2 (Ubuntu 22.04/24.04) bootstrap script for the
# Cloud-Based Vulnerability Assessment Lab.
#
# Run as: sudo bash setup_ec2.sh
#
# What this does:
#   1. Updates system packages
#   2. Installs Python 3.12, pip, venv, Nmap, Nginx, build deps
#   3. Creates a dedicated non-root `vulnlab` system user (least privilege)
#   4. Grants nmap raw-socket capability WITHOUT running the app as root
#   5. Clones/prepares the app directory and Python virtualenv
#   6. Leaves systemd/Nginx config for the operator to install (see
#      docs/AWS_DEPLOYMENT.md for the remaining manual steps: certbot, etc.)
# ============================================================================
set -euo pipefail

APP_USER="vulnlab"
APP_DIR="/opt/vuln-lab"

echo "[1/6] Updating system packages..."
apt-get update -y
apt-get upgrade -y

echo "[2/6] Installing system dependencies..."
apt-get install -y \
    python3.12 python3.12-venv python3-pip \
    nmap nginx git \
    build-essential libpq-dev \
    libpango-1.0-0 libpangocairo-1.0-0 libcairo2 \
    certbot python3-certbot-nginx

echo "[3/6] Creating dedicated system user '${APP_USER}' (least privilege)..."
if ! id -u "${APP_USER}" >/dev/null 2>&1; then
    useradd --system --create-home --shell /usr/sbin/nologin "${APP_USER}"
fi

echo "[4/6] Granting nmap raw-socket capability (avoids running the app as root)..."
# Allows the non-root app user's nmap process to perform SYN scans / OS
# detection, which normally require root, without granting full root.
setcap cap_net_raw,cap_net_admin+eip "$(command -v nmap)"

echo "[5/6] Preparing application directory..."
mkdir -p "${APP_DIR}"
chown -R "${APP_USER}:${APP_USER}" "${APP_DIR}"

echo "-----------------------------------------------------------------"
echo "Next manual steps (run as ${APP_USER} or via deploy pipeline):"
echo "  1. git clone <your-repo-url> ${APP_DIR}"
echo "  2. cd ${APP_DIR} && python3.12 -m venv venv"
echo "  3. source venv/bin/activate && pip install -r requirements.txt"
echo "  4. cp .env.example .env   # then edit with real SECRET_KEY etc."
echo "  5. Copy systemd/vuln-lab.service to /etc/systemd/system/"
echo "  6. Copy docker/nginx/vuln-lab.conf to /etc/nginx/sites-available/"
echo "     and symlink into sites-enabled, then: nginx -t && systemctl reload nginx"
echo "  7. systemctl enable --now vuln-lab"
echo "  8. certbot --nginx -d yourdomain.com   # enable HTTPS"
echo "-----------------------------------------------------------------"
echo "[6/6] Base EC2 bootstrap complete."
