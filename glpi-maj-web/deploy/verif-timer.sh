#!/bin/bash
# Installe le minuteur de vérification. 0 ou vide le désactive.
set -euo pipefail

install_verif_timer() {
    local config="${1:-/etc/glpi-maj-web/config.env}"
    local here
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    install -m 0644 "$here/glpi-maj-web-verif.service" /etc/systemd/system/glpi-maj-web-verif.service
    install -m 0644 "$here/glpi-maj-web-verif.timer" /etc/systemd/system/glpi-maj-web-verif.timer
    local heures="1"
    if [ -f "$config" ] && grep -qE '^AUTO_CHECK_HOURS=' "$config"; then
        heures="$(grep -E '^AUTO_CHECK_HOURS=' "$config" | tail -1 | cut -d= -f2- | tr -d '"' | tr -d "'" | tr -d '[:space:]')"
    elif [ -f "$config" ] && grep -qE '^AUTO_CHECK_TIME=$' "$config"; then
        heures="0"
    fi
    case "$heures" in
        ''|0)
            systemctl disable --now glpi-maj-web-verif.timer >/dev/null 2>&1 || true
            echo "Vérification automatique désactivée."
            return 0
            ;;
        *[!0-9]*) heures="1" ;;
    esac
    mkdir -p /etc/systemd/system/glpi-maj-web-verif.timer.d
    printf '[Timer]\nOnCalendar=\nOnBootSec=\nOnUnitInactiveSec=\nOnBootSec=1min\nOnUnitInactiveSec=%sh\n' "$heures" > /etc/systemd/system/glpi-maj-web-verif.timer.d/heure.conf
    systemctl daemon-reload
    systemctl enable --now glpi-maj-web-verif.timer
    echo "Vérification automatique au démarrage du serveur, puis toutes les ${heures} h."
}
