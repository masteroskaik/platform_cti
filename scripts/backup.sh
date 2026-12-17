#!/bin/sh
# Sauvegarde locale : ./scripts/backup.sh "postgresql://..."   (pg_dump doit avoir la même version majeure que le serveur)
set -eu
URL="${1:-${DATABASE_URL:?Indiquez l'URL de la base en argument ou dans DATABASE_URL}}"
OUT="backup-$(date +%Y%m%d-%H%M).dump"
pg_dump "$URL" -Fc -f "$OUT"
echo "Sauvegarde écrite : $OUT"
