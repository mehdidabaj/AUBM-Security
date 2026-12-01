#!/bin/bash
# Restaure une sauvegarde quotidienne. Le service est arrêté puis redémarré.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Lancez restore.sh avec les droits root." >&2
    exit 1
fi

archive="${1:-}"
if [ -z "$archive" ] || [ ! -f "$archive" ]; then
    echo "Indiquez le fichier de sauvegarde, par exemple /var/backups/glpi-maj-web/glpi-maj-20261201-020000.db" >&2
    exit 1
fi

config="${GLPI_MAJ_CONFIG:-/etc/glpi-maj-web/config.env}"
database="/var/lib/glpi-maj-web/glpi-maj.db"
if [ -f "$config" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$config"
    set +a
    if [ -n "${DATABASE_URL:-}" ]; then
        case "$DATABASE_URL" in
            sqlite:////*) database="/${DATABASE_URL#sqlite:////}" ;;
            sqlite:///*) database="${DATABASE_URL#sqlite:///}" ;;
        esac
    fi
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl stop glpi-maj-web-taches || true
    systemctl stop glpi-maj-web || true
fi

mkdir -p "$(dirname "$database")"
if [ -f "$database" ]; then
    cp -a "$database" "${database}.avant-restauration"
fi
rm -f "${database}-wal" "${database}-shm"
cp -a "$archive" "$database"
chown glpimaj:glpimaj "$database" 2>/dev/null || true

if command -v systemctl >/dev/null 2>&1; then
    systemctl start glpi-maj-web || true
    systemctl start glpi-maj-web-taches || true
fi
echo "Base restaurée depuis ${archive}"
