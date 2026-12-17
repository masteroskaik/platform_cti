#!/bin/sh
# Restauration : ./scripts/restore.sh fichier.dump "postgresql://..."   (écrase les objets existants : à utiliser sur une base vide)
set -eu
pg_restore --clean --if-exists --no-owner -d "$2" "$1"
echo "Restauration terminée."
