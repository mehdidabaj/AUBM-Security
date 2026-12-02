#!/bin/bash
# Contrôle après déploiement. Sortie non nulle s'il y a au moins un ÉCHEC.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
APP="$(cd "$HERE/.." && pwd)"
echecs=0

dire() {
    printf '%s — %s\n' "$1" "$2"
    if [ "$1" = "ÉCHEC" ]; then
        echecs=$((echecs + 1))
    fi
}

if systemctl is-active --quiet glpi-maj-web; then
    dire OK "service glpi-maj-web actif."
else
    dire ÉCHEC "service glpi-maj-web inactif."
fi
if systemctl is-active --quiet glpi-maj-web-taches; then
    dire OK "service des tâches glpi-maj-web-taches actif."
else
    dire ÉCHEC "service des tâches glpi-maj-web-taches inactif."
fi
if systemctl is-active --quiet glpi-maj-web-verif.timer; then
    dire OK "minuteur de vérification actif."
    prochaine="$(systemctl list-timers glpi-maj-web-verif.timer --no-pager 2>/dev/null | awk 'NR==2 {print $1, $2}')"
    dire OK "prochaine exécution du minuteur : ${prochaine:-inconnue}."
else
    dire ÉCHEC "minuteur de vérification inactif."
fi

code_page="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8001/connexion || true)"
if [ "$code_page" = "200" ]; then
    dire OK "page de connexion en 200."
else
    dire ÉCHEC "page de connexion en ${code_page:-injoignable}, 200 attendu."
fi
for chemin in /docs /openapi.json; do
    code_doc="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:8001${chemin}" || true)"
    if [ "$code_doc" = "404" ]; then
        dire OK "${chemin} en 404."
    else
        dire ÉCHEC "${chemin} en ${code_doc:-injoignable}, 404 attendu."
    fi
done

python=""
if [ -x "$APP/.venv/bin/python" ]; then
    python="$APP/.venv/bin/python"
else
    python="python3"
fi
while IFS= read -r ligne; do
    [ -n "$ligne" ] || continue
    printf '%s\n' "$ligne"
    case "$ligne" in
        ÉCHEC*) echecs=$((echecs + 1)) ;;
    esac
done < <(cd "$APP" && "$python" -m app.controle || true)

vhost="${CHECK_VHOST:-/etc/apache2/sites-available/glpi-maj.conf}"
if [ -f "$vhost" ] && grep -q "Require ip" "$vhost"; then
    dire OK "accès Apache limité par Require ip."
else
    dire ÉCHEC "accès Apache non limité (Require ip absent)."
fi

sauvegardes="${CHECK_SAUVEGARDES:-/var/backups/glpi-maj-web}"
derniere="$(find "$sauvegardes" -type f -name 'glpi-maj-*.db' -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1 | cut -d' ' -f2-)"
if [ -n "$derniere" ] && [ -s "$derniere" ]; then
    taille="$(wc -c < "$derniere" | tr -d ' ')"
    controle="$(sqlite3 "$derniere" "PRAGMA integrity_check;" 2>/dev/null | head -1 || true)"
    if [ "$controle" = "ok" ]; then
        dire OK "dernière sauvegarde $(basename "$derniere"), ${taille} octets, intégrité ok."
    else
        dire ÉCHEC "dernière sauvegarde illisible ($(basename "$derniere"))."
    fi
else
    dire ÉCHEC "aucune sauvegarde exploitable dans ${sauvegardes}."
fi

if [ "$echecs" -gt 0 ]; then
    echo "${echecs} ÉCHEC."
    exit 1
fi
echo "Aucun ÉCHEC."
exit 0
