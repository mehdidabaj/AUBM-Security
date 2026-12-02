#!/bin/bash
# Fonctions partagées par install.sh, update.sh, backup.sh et retour.sh.

CONFIG="${GLPI_MAJ_CONFIG:-/etc/glpi-maj-web/config.env}"
SAUVEGARDES="${SAUVEGARDES:-/var/backups/glpi-maj-web}"
OPT=/opt/glpi-maj-web

lire_reglage() {
    local fichier="$1" cle="$2" defaut="$3" valeur=""
    if [ -f "$fichier" ]; then
        valeur="$(grep -E "^${cle}=" "$fichier" | tail -n 1 | cut -d= -f2- | tr -d "\"'\r" || true)"
        valeur="$(printf '%s' "$valeur" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    fi
    if [ -z "$valeur" ]; then
        printf '%s\n' "$defaut"
    else
        printf '%s\n' "$valeur"
    fi
}

chemin_base() {
    local url
    url="$(lire_reglage "$CONFIG" DATABASE_URL "")"
    case "$url" in
        sqlite:////*) printf '/%s\n' "${url#sqlite:////}" ;;
        sqlite:///*) printf '%s\n' "${url#sqlite:///}" ;;
        *) printf '%s/glpi-maj.db\n' "$(lire_reglage "$CONFIG" DATA_DIR /var/lib/glpi-maj-web)" ;;
    esac
}

# Copie cohérente de la base, vérifiée. Affiche le chemin de la copie.
sauvegarder_base() {
    local base="$1" destination="$2" etiquette="${3:-}" fichier controle
    if [ ! -s "$base" ]; then
        echo "Aucune base à sauvegarder (${base} absent ou vide)." >&2
        return 0
    fi
    mkdir -p "$destination"
    fichier="${destination}/glpi-maj-$(date +%Y%m%d-%H%M%S)${etiquette}.db"
    # Toujours avec le compte du service, pour ne jamais laisser de fichier de la base appartenant à root.
    local executer=()
    if [ "$(id -u)" -eq 0 ] && id glpimaj >/dev/null 2>&1; then
        chown glpimaj:glpimaj "$destination"
        executer=(runuser -u glpimaj --)
    fi
    "${executer[@]}" sqlite3 "$base" ".timeout 30000" ".backup '${fichier}'"
    controle="$("${executer[@]}" sqlite3 "$fichier" "PRAGMA integrity_check;" | head -1 || true)"
    if [ "$controle" != "ok" ]; then
        echo "La sauvegarde ${fichier} ne passe pas le contrôle d'intégrité (${controle})." >&2
        return 1
    fi
    printf '%s\n' "$fichier"
}

app_dans_depot() {
    local depot="$1" indice="${2:-}" candidat
    for candidat in "$indice" "$depot/glpi-maj-web" "$depot"; do
        if [ -n "$candidat" ] && [ -f "$candidat/app/main.py" ] && [ -f "$candidat/requirements.txt" ]; then
            printf '%s\n' "$candidat"
            return 0
        fi
    done
    echo "Dossier de l'application introuvable dans ${depot}." >&2
    return 1
}

# Les services des anciennes versions (file de tâches, vérification automatique) n'existent plus.
retirer_anciens_services() {
    local unite
    for unite in glpi-maj-web-verif.timer glpi-maj-web-verif.service glpi-maj-web-taches.service; do
        systemctl disable --now "$unite" >/dev/null 2>&1 || true
        if [ -f "/etc/systemd/system/${unite}" ]; then
            rm -f "/etc/systemd/system/${unite}"
            echo "Ancien service retiré : ${unite}"
        fi
    done
}

donner_les_droits() {
    install -d -o glpimaj -g glpimaj -m 0750 /var/lib/glpi-maj-web "$SAUVEGARDES"
    chown -R glpimaj:glpimaj /var/lib/glpi-maj-web
}

copier_application() {
    local source="$1"
    # Les caches Python ne sont pas copiés : on les supprime pour que rsync puisse retirer les anciens dossiers.
    if [ -d "$OPT" ]; then
        find "$OPT" -path "$OPT/.venv" -prune -o -type d -name '__pycache__' -prune -exec rm -rf {} +
    fi
    rsync -a --delete \
        --exclude '.venv' \
        --exclude '__pycache__' \
        --exclude '.pytest_cache' \
        --exclude '*.db' \
        --exclude 'config.env' \
        "$source/" "$OPT/"
    if [ ! -x "$OPT/.venv/bin/python" ]; then
        python3 -m venv "$OPT/.venv"
    fi
    "$OPT/.venv/bin/pip" install --disable-pip-version-check -q -r "$OPT/requirements.txt"
    chown -R glpimaj:glpimaj "$OPT"
}

commande_app() {
    sudo -u glpimaj env GLPI_MAJ_CONFIG="$CONFIG" bash -c "cd $OPT && .venv/bin/python -m app.cli $*"
}

installer_services() {
    install -m 0644 "$OPT/deploy/glpi-maj-web.service" /etc/systemd/system/glpi-maj-web.service
    install -m 0644 "$OPT/deploy/glpi-maj-web-backup.service" /etc/systemd/system/glpi-maj-web-backup.service
    install -m 0644 "$OPT/deploy/glpi-maj-web-backup.timer" /etc/systemd/system/glpi-maj-web-backup.timer
    systemctl daemon-reload
    systemctl enable glpi-maj-web.service >/dev/null
    systemctl enable --now glpi-maj-web-backup.timer >/dev/null
}

# La page de connexion doit répondre dans les 30 secondes.
controler_sante() {
    local port essai
    port="$(lire_reglage "$CONFIG" APP_PORT 8001)"
    for essai in $(seq 1 30); do
        if curl -fs -o /dev/null "http://127.0.0.1:${port}/connexion"; then
            return 0
        fi
        sleep 1
    done
    echo "L'application ne répond pas sur http://127.0.0.1:${port}/connexion. Derniers messages du service :" >&2
    journalctl -u glpi-maj-web -n 40 --no-pager >&2 || true
    return 1
}
