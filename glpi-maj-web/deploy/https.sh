#!/bin/bash
# Génère un certificat auto-signé pour le port 8090. Ne modifie pas config.env.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Lancez https.sh avec les droits root." >&2
    exit 1
fi

dest="${1:-/etc/glpi-maj-web/tls}"
install -d -m 0750 "$dest"
openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes \
    -keyout "$dest/cle.pem" \
    -out "$dest/certificat.pem" \
    -subj "/CN=195.200.200.16" \
    -addext "subjectAltName=IP:195.200.200.16,IP:127.0.0.1"
chmod 0644 "$dest/certificat.pem"
if getent group www-data >/dev/null 2>&1; then
    chgrp www-data "$dest/cle.pem"
fi
chmod 0640 "$dest/cle.pem"

echo "Certificat : $dest/certificat.pem"
echo "Clé : $dest/cle.pem"
echo "Pour l'activer, ajoutez ces lignes dans /etc/glpi-maj-web/config.env, puis relancez update.sh :"
echo "HTTPS_ENABLED=oui"
echo "HTTPS_CERT=$dest/certificat.pem"
echo "HTTPS_KEY=$dest/cle.pem"
