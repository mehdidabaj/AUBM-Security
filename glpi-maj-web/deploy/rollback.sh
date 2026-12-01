#!/bin/bash
# Ramène le code et la base à la version demandée. Ne modifie pas config.env.
# Sans argument : commit et sauvegarde de dernier-deploiement.json.
# Avec un tag ou un commit : ce code, et la sauvegarde la plus récente qui ne lui est pas postérieure.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Lancez rollback.sh avec les droits root." >&2
    exit 1
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=retour.sh
. "$HERE/retour.sh"
# shellcheck source=layout.sh
. "$HERE/layout.sh"

if [ ! -f /etc/glpi-maj-web/repo_root ]; then
    echo "Clone d'origine introuvable (/etc/glpi-maj-web/repo_root)." >&2
    exit 1
fi

depot="$(cat /etc/glpi-maj-web/repo_root)"
hint=""
if [ -s /etc/glpi-maj-web/app_dir ]; then
    hint="$(cat /etc/glpi-maj-web/app_dir)"
fi
demande="${1:-}"
journal="${JOURNAL_DEPLOIEMENT:-/var/lib/glpi-maj-web/dernier-deploiement.json}"
sauvegardes="${SAUVEGARDES:-/var/backups/glpi-maj-web}"
config=/etc/glpi-maj-web/config.env

lignes="$(resoudre_cible "$depot" "$journal" "$demande" "$sauvegardes")"
commit="$(printf '%s\n' "$lignes" | sed -n '1p')"
sauvegarde="$(printf '%s\n' "$lignes" | sed -n '2p')"

systemctl stop glpi-maj-web-taches.service || true
systemctl stop glpi-maj-web.service || true
systemctl stop glpi-maj-web-verif.timer || true

stamp="$(date +%Y%m%d-%H%M%S)"
courant="$(git -C "$depot" rev-parse HEAD)"
base="/var/lib/glpi-maj-web/glpi-maj.db"
if [ -f "$config" ]; then
    url="$(grep -E '^DATABASE_URL=' "$config" | tail -1 | cut -d= -f2- | tr -d "\"'" || true)"
    case "$url" in
        sqlite:////*) base="/${url#sqlite:////}" ;;
        sqlite:///*) base="${url#sqlite:///}" ;;
    esac
fi
copie="${sauvegardes}/glpi-maj-avant-retour-${stamp}.db"
if [ -f "$base" ]; then
    sqlite3 "$base" ".backup '${copie}'"
    memoriser_avant_retour "$courant" "$copie" /var/lib/glpi-maj-web/avant-retour.json
fi

git -C "$depot" checkout --detach "$commit"
application="$(resolve_app_dir "$depot" "$hint")"
rsync -a --delete \
    --exclude '.venv' \
    --exclude '__pycache__' \
    --exclude '.pytest_cache' \
    --exclude '*.db' \
    --exclude 'config.env' \
    "$application/" /opt/glpi-maj-web/
/opt/glpi-maj-web/.venv/bin/pip install --disable-pip-version-check -r /opt/glpi-maj-web/requirements.txt
chown -R glpimaj:glpimaj /opt/glpi-maj-web
restaurer_base "$sauvegarde" "$base"
chown glpimaj:glpimaj "$base"
install -m 0644 /opt/glpi-maj-web/deploy/glpi-maj-web.service /etc/systemd/system/glpi-maj-web.service
systemctl daemon-reload
systemctl restart glpi-maj-web
if [ -f /opt/glpi-maj-web/deploy/glpi-maj-web-taches.service ]; then
    install -m 0644 /opt/glpi-maj-web/deploy/glpi-maj-web-taches.service /etc/systemd/system/glpi-maj-web-taches.service
    systemctl daemon-reload
    systemctl enable --now glpi-maj-web-taches.service || true
fi
if [ -f /opt/glpi-maj-web/deploy/verif-timer.sh ]; then
    # shellcheck source=verif-timer.sh
    . /opt/glpi-maj-web/deploy/verif-timer.sh
    install_verif_timer "$config"
fi
if [ -f /opt/glpi-maj-web/deploy/check.sh ]; then
    bash /opt/glpi-maj-web/deploy/check.sh
fi
echo "Retour effectué vers ${commit}."
echo "Sauvegarde restaurée : ${sauvegarde}."
