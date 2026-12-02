#!/bin/bash
# Revient à une version précise du code, et éventuellement à une sauvegarde de la base.
#   sudo bash /opt/glpi-maj-web/deploy/retour.sh <commit-ou-tag> [/var/backups/glpi-maj-web/fichier.db]
# La base actuelle est d'abord sauvegardée. config.env n'est pas modifié.
set -euo pipefail

ICI="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=commun.sh
. "$ICI/commun.sh"

if [ "$(id -u)" -ne 0 ]; then
    echo "Lancez retour.sh avec sudo." >&2
    exit 1
fi
if [ $# -lt 1 ]; then
    echo "Usage : sudo bash $0 <commit-ou-tag> [sauvegarde.db]" >&2
    exit 1
fi
cible="$1"
restauration="${2:-}"
depot="$(cat /etc/glpi-maj-web/repo_root)"
if [ -n "$restauration" ] && [ ! -s "$restauration" ]; then
    echo "Sauvegarde introuvable : ${restauration}" >&2
    exit 1
fi

base="$(chemin_base)"
copie="$(sauvegarder_base "$base" "$SAUVEGARDES" "-avant-retour")"
echo "Base actuelle sauvegardée : ${copie:-aucune}"

git -C "$depot" fetch -q origin --tags || true
git -C "$depot" checkout -q --detach "$cible"
source_app="$(app_dans_depot "$depot")"

systemctl stop glpi-maj-web.service 2>/dev/null || true
if [ -n "$restauration" ]; then
    rm -f "${base}-wal" "${base}-shm"
    install -o glpimaj -g glpimaj -m 0640 "$restauration" "$base"
    echo "Base restaurée depuis ${restauration}"
fi
donner_les_droits
copier_application "$source_app"
if [ -f "$OPT/app/db.py" ] && grep -q "def upgrade" "$OPT/app/db.py"; then
    commande_app upgrade
fi
installer_services
systemctl restart glpi-maj-web.service
controler_sante
echo "Retour effectué : code ${cible}. Pour revenir ensuite à la dernière version : sudo bash ${OPT}/deploy/update.sh"
