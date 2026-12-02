#!/bin/bash
# Met à jour l'application depuis la branche main, après une sauvegarde vérifiée de la base.
# Utilisable aussi pour passer d'une ancienne version (même celle qui plantait) à la version simple :
#   - les anciens services (file de tâches, vérification automatique) sont arrêtés et retirés ;
#   - l'ancienne base est mise de côté, les comptes sont repris ;
#   - /etc/glpi-maj-web/config.env et la configuration Apache ne sont jamais modifiés.
# Option : --force-reset copie les modifications locales du dépôt dans une archive, puis les écarte.
set -euo pipefail

ICI="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=commun.sh
. "$ICI/commun.sh"

if [ "$(id -u)" -ne 0 ]; then
    echo "Lancez update.sh avec sudo." >&2
    exit 1
fi
force_reset=0
for argument in "$@"; do
    case "$argument" in
        --force-reset) force_reset=1 ;;
        *) echo "Option inconnue : ${argument}." >&2; exit 1 ;;
    esac
done
if [ ! -s /etc/glpi-maj-web/repo_root ]; then
    echo "Clone d'origine introuvable (/etc/glpi-maj-web/repo_root). Utilisez install.sh." >&2
    exit 1
fi
depot="$(cat /etc/glpi-maj-web/repo_root)"
indice=""
if [ -s /etc/glpi-maj-web/app_dir ]; then
    indice="$(cat /etc/glpi-maj-web/app_dir)"
fi

echo "1/6 Sauvegarde de la base"
base="$(chemin_base)"
sauvegarde="$(sauvegarder_base "$base" "$SAUVEGARDES" "-avant-mise-a-jour")"
if [ -n "$sauvegarde" ]; then
    echo "    Sauvegarde vérifiée : ${sauvegarde}"
fi

echo "2/6 Récupération du code"
modifications="$(git -C "$depot" status --short --untracked-files=all)"
if [ -n "$modifications" ]; then
    if [ "$force_reset" -eq 1 ]; then
        archive="${SAUVEGARDES}/code-local-$(date +%Y%m%d-%H%M%S).tar.gz"
        tar -czf "$archive" -C "$depot" .
        git -C "$depot" reset --hard -q
        git -C "$depot" clean -fdq
        echo "    Modifications locales copiées dans ${archive}, puis écartées."
    else
        echo "Mise à jour arrêtée : le dépôt ${depot} a des modifications locales :" >&2
        echo "$modifications" >&2
        echo "Relancez avec --force-reset pour les copier dans une archive puis les écarter." >&2
        exit 1
    fi
fi
commit_avant="$(git -C "$depot" rev-parse --short HEAD)"
git -C "$depot" fetch -q origin
git -C "$depot" checkout -q -B main origin/main
commit_apres="$(git -C "$depot" rev-parse --short HEAD)"
source_app="$(app_dans_depot "$depot" "$indice")"
echo "    Code : ${commit_avant} -> ${commit_apres}"

echo "3/6 Arrêt du service et retrait des anciens services"
systemctl stop glpi-maj-web.service 2>/dev/null || true
retirer_anciens_services

echo "4/6 Installation du code et des dépendances"
donner_les_droits
copier_application "$source_app"

echo "5/6 Mise à jour de la base"
commande_app upgrade
commande_app create-admin

echo "6/6 Démarrage et contrôle"
installer_services
systemctl restart glpi-maj-web.service
if ! controler_sante; then
    echo "" >&2
    echo "La mise à jour est installée mais l'application ne répond pas." >&2
    echo "Pour revenir à la version précédente : sudo bash ${OPT}/deploy/retour.sh ${commit_avant} ${sauvegarde:-}" >&2
    exit 1
fi
echo ""
echo "Mise à jour terminée. Version ${commit_apres}."
echo "Application : http://195.200.200.16:$(lire_reglage "$CONFIG" WEB_PORT 8090)/"
echo "La vérification se lance à la main depuis le tableau de bord (compte administrateur)."
