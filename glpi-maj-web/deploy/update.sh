#!/bin/bash
# Met à jour le code depuis main, après une sauvegarde vérifiée.
# --force-reset copie les modifications locales puis les écarte.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mise-a-jour.sh
. "$HERE/mise-a-jour.sh"
# shellcheck source=layout.sh
. "$HERE/layout.sh"

if [ "$(id -u)" -ne 0 ]; then
    echo "Lancez update.sh avec les droits root." >&2
    exit 1
fi

force_reset=0
for argument in "$@"; do
    case "$argument" in
        --force-reset) force_reset=1 ;;
        *)
            echo "Option inconnue : ${argument}." >&2
            exit 1
            ;;
    esac
done

if [ ! -f /etc/glpi-maj-web/repo_root ]; then
    echo "Clone d'origine introuvable (/etc/glpi-maj-web/repo_root)." >&2
    exit 1
fi

depot="$(cat /etc/glpi-maj-web/repo_root)"
config=/etc/glpi-maj-web/config.env
# shellcheck source=acces.sh
. "$HERE/acces.sh"
if ! reseaux_autorises "$config" >/dev/null; then
    echo "Mise à jour arrêtée : ALLOWED_NETWORKS est refusé. config.env n'a pas été modifié." >&2
    exit 1
fi
hint=""
if [ -s /etc/glpi-maj-web/app_dir ]; then
    hint="$(cat /etc/glpi-maj-web/app_dir)"
fi

if [ -n "${SAUVEGARDE_COMMANDE:-}" ]; then
    bash -c "$SAUVEGARDE_COMMANDE"
else
    systemctl start glpi-maj-web-backup.service
fi
sauvegarde="$(sauvegarde_du_jour "${SAUVEGARDES:-/var/backups/glpi-maj-web}")"

if [ "$force_reset" -eq 1 ]; then
    if [ -n "$(modifications_locales "$depot")" ]; then
        ecarter_modifications_locales "$depot" "${SAUVEGARDES:-/var/backups/glpi-maj-web}" >/dev/null
    fi
else
    exiger_depot_propre "$depot"
fi

espace_suffisant "${SAUVEGARDES:-/var/backups/glpi-maj-web}"
espace_suffisant /opt

base="/var/lib/glpi-maj-web/glpi-maj.db"
if [ -f "$config" ]; then
    url="$(lire_reglage "$config" DATABASE_URL "")"
    case "$url" in
        sqlite:////*) base="/${url#sqlite:////}" ;;
        sqlite:///*) base="${url#sqlite:///}" ;;
    esac
fi
attendre_fin_verification "$base" "${ATTENTE_VERIFICATION:-600}" "${PAUSE_VERIFICATION:-15}"

commit_avant="$(git -C "$depot" rev-parse HEAD)"
memoriser_deploiement "$commit_avant" "$sauvegarde" "${JOURNAL_DEPLOIEMENT:-/var/lib/glpi-maj-web/dernier-deploiement.json}"

git -C "$depot" fetch origin
git -C "$depot" checkout -B main origin/main
git -C "$depot" branch --set-upstream-to=origin/main main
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
migration="sudo -u glpimaj env GLPI_MAJ_CONFIG=$(printf '%q' "$config") bash -c 'cd /opt/glpi-maj-web && .venv/bin/python -m app.cli upgrade'"
if ! migrer_ou_revenir "$migration" /opt/glpi-maj-web/deploy/rollback.sh; then
    echo "Mise à jour annulée : l'application a été ramenée à la version précédente." >&2
    exit 1
fi
install -m 0644 /opt/glpi-maj-web/deploy/glpi-maj-web.service /etc/systemd/system/glpi-maj-web.service
install -m 0644 /opt/glpi-maj-web/deploy/glpi-maj-web-taches.service /etc/systemd/system/glpi-maj-web-taches.service
install -m 0644 /opt/glpi-maj-web/deploy/glpi-maj-web-backup.service /etc/systemd/system/glpi-maj-web-backup.service
install -m 0644 /opt/glpi-maj-web/deploy/glpi-maj-web-backup.timer /etc/systemd/system/glpi-maj-web-backup.timer
systemctl daemon-reload
systemctl restart glpi-maj-web
systemctl enable --now glpi-maj-web-taches.service
systemctl enable --now glpi-maj-web-backup.timer
# shellcheck source=verif-timer.sh
. /opt/glpi-maj-web/deploy/verif-timer.sh
install_verif_timer "$config"
# shellcheck source=acces.sh
. /opt/glpi-maj-web/deploy/acces.sh
appliquer_apache "$config"

if ! controler_sante_ou_revenir /opt/glpi-maj-web/deploy/check.sh /opt/glpi-maj-web/deploy/rollback.sh; then
    echo "Mise à jour annulée : l'application a été ramenée à la version précédente." >&2
    exit 1
fi
annoncer_mise_a_jour "$depot" "$config"
