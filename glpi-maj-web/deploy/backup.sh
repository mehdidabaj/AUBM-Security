#!/bin/bash
# Copie cohérente de la base SQLite, contrôle d'intégrité et rotation à 30 jours.
set -euo pipefail

config="${GLPI_MAJ_CONFIG:-/etc/glpi-maj-web/config.env}"
destination="${BACKUP_DIR:-/var/backups/glpi-maj-web}"
database="/var/lib/glpi-maj-web/glpi-maj.db"
copie=""

if [ -f "$config" ]; then
    # shellcheck disable=SC1090
    set -a
    # Ne charge que les affectations simples, pas les commentaires.
    . "$config"
    set +a
    if [ -n "${DATABASE_URL:-}" ]; then
        case "$DATABASE_URL" in
            sqlite:////*) database="/${DATABASE_URL#sqlite:////}" ;;
            sqlite:///*) database="${DATABASE_URL#sqlite:///}" ;;
        esac
    fi
    copie="${BACKUP_COPY_DIR:-}"
fi
if [ -n "${BACKUP_DIR:-}" ]; then
    destination="$BACKUP_DIR"
fi

signaler() {
    local msg="$1"
    local python="/opt/glpi-maj-web/.venv/bin/python"
    echo "ÉCHEC : ${msg}" >&2
    if [ -x "$python" ]; then
        (cd /opt/glpi-maj-web && "$python" -m app.cli sauvegarde-echec "$msg") || true
    fi
}

mkdir -p "$destination"
stamp="$(date +%Y%m%d-%H%M%S)"
fichier="${destination}/glpi-maj-${stamp}.db"
if ! sqlite3 "$database" ".backup '${fichier}'"; then
    signaler "La copie de la base a échoué."
    exit 1
fi
controle="$(sqlite3 "$fichier" "PRAGMA integrity_check;" | head -1 || true)"
if [ "$controle" != "ok" ]; then
    signaler "La sauvegarde ne passe pas le contrôle d'intégrité."
    exit 1
fi
if [ -n "$copie" ]; then
    mkdir -p "$copie"
    cp -a "$fichier" "${copie}/"
    controle_copie="$(sqlite3 "${copie}/$(basename "$fichier")" "PRAGMA integrity_check;" | head -1 || true)"
    if [ "$controle_copie" != "ok" ]; then
        signaler "La copie facultative est illisible."
        exit 1
    fi
    find "$copie" -type f -name 'glpi-maj-*.db' -mtime +30 -delete
fi
find "$destination" -type f -name 'glpi-maj-*.db' -mtime +30 -delete
echo "Sauvegarde écrite dans ${fichier}"
