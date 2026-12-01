#!/bin/bash
# Installe le minuteur de vérification. Une heure vide le désactive.
set -euo pipefail

install_verif_timer() {
    local config="${1:-/etc/glpi-maj-web/config.env}"
    local here
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    install -m 0644 "$here/glpi-maj-web-verif.service" /etc/systemd/system/glpi-maj-web-verif.service
    install -m 0644 "$here/glpi-maj-web-verif.timer" /etc/systemd/system/glpi-maj-web-verif.timer
    local heure=""
    if [ -f "$config" ]; then
        heure="$(grep -E '^AUTO_CHECK_TIME=' "$config" | tail -1 | cut -d= -f2- | tr -d '"' | tr -d "'" | tr -d '[:space:]')"
    fi
    if [ -z "$heure" ]; then
        systemctl disable --now glpi-maj-web-verif.timer >/dev/null 2>&1 || true
        echo "Vérification automatique désactivée."
        return 0
    fi
    mkdir -p /etc/systemd/system/glpi-maj-web-verif.timer.d
    printf '[Timer]\nOnCalendar=*-*-* %s:00\n' "$heure" > /etc/systemd/system/glpi-maj-web-verif.timer.d/heure.conf
    systemctl daemon-reload
    systemctl enable --now glpi-maj-web-verif.timer
    echo "Vérification automatique à ${heure} GMT."
}
