#!/bin/bash
# Copie cohérente et vérifiée de la base SQLite. Les copies de plus de 30 jours sont supprimées.
set -euo pipefail

ICI="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=commun.sh
. "$ICI/commun.sh"

fichier="$(sauvegarder_base "$(chemin_base)" "$SAUVEGARDES")"
find "$SAUVEGARDES" -maxdepth 1 -type f -name 'glpi-maj-*.db' -mtime +30 -delete
# Anciennes bases mises de côté lors d'un changement de version : gardées 90 jours.
find "$(dirname "$(chemin_base)")" -maxdepth 1 -type f -name '*-avant-version-simple-*.db*' -mtime +90 -delete
if [ -n "$fichier" ]; then
    echo "Sauvegarde écrite : ${fichier}"
fi
