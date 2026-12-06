#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-./backups}"
TIMESTAMP="$(date -u +%Y%m%d_%H%M%S)"
mkdir -p "$BACKUP_DIR"

echo "Creating AI SOC INTELLIGENCE backup at ${BACKUP_DIR}/soc_backup_${TIMESTAMP}..."

if docker ps --format '{{.Names}}' | grep -q '^ai-soc-postgres$'; then
  docker exec ai-soc-postgres pg_dump -U "${POSTGRES_USER:-socadmin}" "${POSTGRES_DB:-aisoc}" \
    | gzip > "${BACKUP_DIR}/postgres_${TIMESTAMP}.sql.gz"
  echo "PostgreSQL backup saved: ${BACKUP_DIR}/postgres_${TIMESTAMP}.sql.gz"
fi

if [ -f "./data/soc_intelligence.db" ]; then
  cp ./data/soc_intelligence.db "${BACKUP_DIR}/soc_intelligence_${TIMESTAMP}.db"
  echo "SQLite backup saved: ${BACKUP_DIR}/soc_intelligence_${TIMESTAMP}.db"
fi
