#!/bin/bash
# Applique l'accès Apache du port 8090 (Require ip, HTTPS facultatif, en-têtes).
set -euo pipefail

DEFAUT_RESEAUX="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.1"
POLITIQUE_CONTENU="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'"

lire_cle() {
    local fichier="$1"
    local cle="$2"
    local valeur=""
    if [ -f "$fichier" ]; then
        valeur="$(grep -E "^${cle}=" "$fichier" | tail -n 1 | cut -d= -f2- || true)"
        valeur="$(printf '%s' "$valeur" | tr -d '"' | tr -d "'" | tr -d '\r')"
    fi
    printf '%s' "$valeur" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

_oui() {
    local valeur
    valeur="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
    case "$valeur" in
        1|oui|yes|true|on) return 0 ;;
        *) return 1 ;;
    esac
}

reseaux_autorises() {
    local config="$1"
    local brut=""
    if [ -f "$config" ] && grep -qE '^ALLOWED_NETWORKS=' "$config"; then
        brut="$(lire_cle "$config" ALLOWED_NETWORKS)"
        brut="$(printf '%s' "$brut" | tr -s '[:space:]' ' ')"
        if [ -z "$brut" ]; then
            echo "ALLOWED_NETWORKS est vide : réseaux privés par défaut." >&2
            printf '%s\n' "$DEFAUT_RESEAUX"
            return 0
        fi
        if ! printf '%s' "$brut" | grep -qE '^[0-9A-Fa-f.:/ ]+$'; then
            echo "ALLOWED_NETWORKS contient des caractères refusés : réseaux privés par défaut." >&2
            printf '%s\n' "$DEFAUT_RESEAUX"
            return 0
        fi
        printf '%s\n' "$brut"
        return 0
    fi
    echo "ALLOWED_NETWORKS n'est pas renseigné : réseaux privés par défaut (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.1)." >&2
    printf '%s\n' "$DEFAUT_RESEAUX"
}

https_demande() {
    local config="$1"
    _oui "$(lire_cle "$config" HTTPS_ENABLED)"
}

chemin_sur() {
    case "$1" in
        ""|*[!A-Za-z0-9_./-]*) return 1 ;;
    esac
    return 0
}

ecrire_vhost() {
    local config="$1"
    local dest="$2"
    local reseaux proto="http" ssl="" hsts=""
    reseaux="$(reseaux_autorises "$config")"
    if https_demande "$config"; then
        local cert cle
        cert="$(lire_cle "$config" HTTPS_CERT)"
        cle="$(lire_cle "$config" HTTPS_KEY)"
        if [ -n "$cert" ] && [ -n "$cle" ] && [ -f "$cert" ] && [ -f "$cle" ] && chemin_sur "$cert" && chemin_sur "$cle"; then
            proto="https"
            ssl="$(printf '    SSLEngine on\n    SSLCertificateFile %s\n    SSLCertificateKeyFile %s\n' "$cert" "$cle")"
            hsts='    Header always set Strict-Transport-Security "max-age=31536000"'
        else
            echo "HTTPS_ENABLED est actif, mais HTTPS_CERT ou HTTPS_KEY est absent ou illisible : le port 8090 reste en HTTP." >&2
        fi
    fi
    cat > "$dest" <<EOF
<VirtualHost *:8090>
    ServerName 195.200.200.16
    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:8001/
    ProxyPassReverse / http://127.0.0.1:8001/
    RequestHeader set X-Forwarded-Proto "${proto}"
${ssl}
    <Location />
        Require ip ${reseaux}
    </Location>

    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "DENY"
    Header always set Referrer-Policy "same-origin"
    Header always set Content-Security-Policy "${POLITIQUE_CONTENU}"
${hsts}
    ErrorLog \${APACHE_LOG_DIR}/glpi-maj-error.log
    CustomLog \${APACHE_LOG_DIR}/glpi-maj-access.log combined
</VirtualHost>
EOF
}

appliquer_apache() {
    local config="${1:-/etc/glpi-maj-web/config.env}"
    local here
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if ! command -v apache2ctl >/dev/null 2>&1; then
        echo "Apache n'est pas installé : le contrôle d'accès du port 8090 n'est pas appliqué." >&2
        return 0
    fi
    install -m 0644 "$here/apache-listen-8090.conf" /etc/apache2/conf-available/glpi-maj-listen-8090.conf
    local tmp dest backup=""
    dest=/etc/apache2/sites-available/glpi-maj.conf
    tmp="$(mktemp)"
    ecrire_vhost "$config" "$tmp"
    a2enmod proxy proxy_http headers >/dev/null
    if grep -q "SSLEngine on" "$tmp"; then
        a2enmod ssl >/dev/null
    fi
    if [ -f "$dest" ]; then
        backup="$(mktemp)"
        cp -a "$dest" "$backup"
    fi
    install -m 0644 "$tmp" "$dest"
    rm -f "$tmp"
    a2enconf glpi-maj-listen-8090 >/dev/null
    a2ensite glpi-maj >/dev/null
    if ! apache2ctl configtest; then
        echo "Configuration Apache refusée : l'ancienne configuration est conservée." >&2
        if [ -n "$backup" ] && [ -f "$backup" ]; then
            cp -a "$backup" "$dest"
            rm -f "$backup"
        fi
        return 1
    fi
    rm -f "$backup"
    systemctl reload apache2
}
