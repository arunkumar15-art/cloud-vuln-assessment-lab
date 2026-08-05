#!/usr/bin/env bash
# Simple SQLite backup helper. For PostgreSQL, use pg_dump instead.
set -euo pipefail

DB_PATH="${1:-database/vuln_lab.db}"
BACKUP_DIR="${2:-backups}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

mkdir -p "${BACKUP_DIR}"
cp "${DB_PATH}" "${BACKUP_DIR}/vuln_lab_${TIMESTAMP}.db"
echo "[*] Backup written to ${BACKUP_DIR}/vuln_lab_${TIMESTAMP}.db"

# Keep only the last 14 backups
ls -1t "${BACKUP_DIR}"/vuln_lab_*.db | tail -n +15 | xargs -r rm --
