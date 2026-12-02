#!/bin/bash
# Première installation sur Debian 12, à lancer en root depuis un clone du dépôt :
#   sudo bash glpi-maj-web/deploy/install.sh
# Ne modifie ni GLPI ni l'application du port 8080. Pour une mise à jour, utilisez update.sh.
set -euo pipefail

ICI="$(cd "$(dirname "$0")" && pwd)"
SOURCE="$(cd "$ICI/.." && pwd)"
# shellcheck source=commun.sh
. "$ICI/commun.sh"

if [ "$(id -u)" -ne 0 ]; then
    echo "Lancez install.sh avec sudo." >&2
    exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3-venv python3-pip git sqlite3 curl ca-certificates rsync openssl

if ! id glpimaj >/dev/null 2>&1; then
    useradd --system --home-dir "$OPT" --shell /usr/sbin/nologin glpimaj
fi
install -d -o glpimaj -g glpimaj -m 0750 "$OPT" /var/lib/glpi-maj-web "$SAUVEGARDES"
install -d -o root -g glpimaj -m 0750 /etc/glpi-maj-web
if [ ! -s /etc/glpi-maj-web/repo_root ]; then
    git -C "$SOURCE" rev-parse --show-toplevel > /etc/glpi-maj-web/repo_root 2>/dev/null || echo "$SOURCE" > /etc/glpi-maj-web/repo_root
fi
if [ ! -f "$CONFIG" ]; then
    install -o glpimaj -g glpimaj -m 0600 "$SOURCE/config.env.example" "$CONFIG"
fi

retirer_anciens_services
donner_les_droits
copier_application "$SOURCE"
commande_app upgrade
commande_app create-admin
installer_services
systemctl restart glpi-maj-web.service

# Apache : site du port 8090, limité aux réseaux de ALLOWED_NETWORKS.
if command -v apache2ctl >/dev/null 2>&1; then
    reseaux="$(lire_reglage "$CONFIG" ALLOWED_NETWORKS "195.200.200.0/24 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.1")"
    if ! printf '%s' "$reseaux" | grep -Eq '^[0-9A-Fa-f.:/ ]+$' || printf '%s' "$reseaux" | grep -Eq '(^| )0\.0\.0\.0/0( |$)'; then
        echo "ALLOWED_NETWORKS refusé (${reseaux}) : site Apache non installé." >&2
        exit 1
    fi
    install -m 0644 "$ICI/apache-listen-8090.conf" /etc/apache2/conf-available/glpi-maj-listen-8090.conf
    sed "s#__RESEAUX__#${reseaux}#" "$ICI/apache-glpi-maj.conf" > /etc/apache2/sites-available/glpi-maj.conf
    a2enmod proxy proxy_http headers >/dev/null
    a2enconf glpi-maj-listen-8090 >/dev/null
    a2ensite glpi-maj >/dev/null
    apache2ctl configtest
    systemctl reload apache2
else
    echo "Apache n'est pas installé : l'application reste accessible seulement sur 127.0.0.1:8001." >&2
fi

controler_sante
echo "Installation terminée : http://195.200.200.16:8090/"
