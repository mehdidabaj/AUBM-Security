#!/bin/bash
# Contrôles et étapes de update.sh. Les chemins réels sont ceux du serveur.
set -euo pipefail

ESPACE_MIN_KO="${ESPACE_MIN_KO:-204800}"

lire_reglage() {
    local fichier="$1"
    local cle="$2"
    local defaut="$3"
    local valeur=""
    if [ -f "$fichier" ]; then
        valeur="$(grep -E "^${cle}=" "$fichier" | tail -n 1 | cut -d= -f2- | tr -d "\"'" || true)"
        valeur="$(printf '%s' "$valeur" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    fi
    if [ -z "$valeur" ]; then
        printf '%s\n' "$defaut"
    else
        printf '%s\n' "$valeur"
    fi
}

espace_suffisant() {
    local chemin="$1"
    local libre
    libre="$(df -Pk "$chemin" | awk 'NR==2 {print $4}')"
    if [ -z "$libre" ] || [ "$libre" -lt "$ESPACE_MIN_KO" ]; then
        echo "Espace disque insuffisant pour ${chemin} : ${libre:-0} Ko libres, ${ESPACE_MIN_KO} Ko exigés." >&2
        return 1
    fi
}

modifications_locales() {
    git -C "$1" status --short --untracked-files=all
}

exiger_depot_propre() {
    local depot="$1"
    local sale
    sale="$(modifications_locales "$depot")"
    if [ -n "$sale" ]; then
        echo "Mise à jour arrêtée : le dépôt a des modifications locales." >&2
        echo "$sale" >&2
        echo "Relancez avec --force-reset pour les copier puis les écarter." >&2
        return 1
    fi
}

ecarter_modifications_locales() {
    local depot="$1"
    local destination="$2"
    local stamp archive
    stamp="$(date +%Y%m%d-%H%M)"
    archive="${destination}/code-local-${stamp}.tar.gz"
    mkdir -p "$destination"
    tar -czf "$archive" -C "$depot" .
    git -C "$depot" reset --hard
    git -C "$depot" clean -fd
    echo "Modifications locales copiées dans ${archive}."
    printf '%s\n' "$archive"
}

sauvegarde_du_jour() {
    local destination="$1"
    local jour fichier
    jour="$(date +%Y%m%d)"
    fichier="$(find "$destination" -type f -name "glpi-maj-${jour}-*.db" -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1 | cut -d' ' -f2-)"
    if [ -z "$fichier" ] || [ ! -s "$fichier" ]; then
        echo "Mise à jour arrêtée : aucune sauvegarde du jour exploitable dans ${destination}." >&2
        return 1
    fi
    local integrite
    integrite="$(sqlite3 "$fichier" "PRAGMA integrity_check;" 2>&1 || true)"
    if [ "$integrite" != "ok" ]; then
        echo "Mise à jour arrêtée : la sauvegarde ${fichier} est illisible (${integrite})." >&2
        return 1
    fi
    printf '%s\n' "$fichier"
}

verification_en_cours() {
    local base="$1"
    if [ ! -f "$base" ]; then
        echo "0"
        return 0
    fi
    sqlite3 "$base" "SELECT COUNT(*) FROM check_runs WHERE status = 'running';"
}

attendre_fin_verification() {
    local base="$1"
    local attente="${2:-600}"
    local pause="${3:-15}"
    local debut=$SECONDS
    while true; do
        local nombre
        nombre="$(verification_en_cours "$base")"
        if [ "$nombre" = "0" ]; then
            return 0
        fi
        if [ $((SECONDS - debut)) -ge "$attente" ]; then
            echo "Mise à jour arrêtée : une vérification est encore en cours après ${attente} s." >&2
            return 1
        fi
        sleep "$pause"
    done
}

memoriser_deploiement() {
    local commit="$1"
    local sauvegarde="$2"
    local dest="$3"
    mkdir -p "$(dirname "$dest")"
    COMMIT="$commit" SAUVEGARDE="$sauvegarde" DEST="$dest" python3 - <<'PY'
import json, os
with open(os.environ["DEST"], "w", encoding="utf-8") as fichier:
    json.dump(
        {"commit": os.environ["COMMIT"], "sauvegarde": os.environ["SAUVEGARDE"]},
        fichier,
        ensure_ascii=False,
        indent=2,
    )
    fichier.write("\n")
PY
}

migrer_ou_revenir() {
    local commande="$1"
    local retour="$2"
    if bash -c "$commande"; then
        return 0
    fi
    echo "Migration en échec. Retour en arrière." >&2
    if [ -f "$retour" ]; then
        bash "$retour" || echo "Le retour en arrière a échoué." >&2
    else
        echo "Retour en arrière introuvable (${retour})." >&2
    fi
    return 1
}

controler_sante_ou_revenir() {
    local check="$1"
    local retour="$2"
    if [ ! -f "$check" ]; then
        echo "Contrôle de santé introuvable (${check})." >&2
        return 1
    fi
    if bash "$check"; then
        return 0
    fi
    echo "Contrôle de santé en échec. Retour en arrière." >&2
    if [ -f "$retour" ]; then
        bash "$retour"
    else
        echo "Retour en arrière introuvable (${retour})." >&2
    fi
    return 1
}

annoncer_mise_a_jour() {
    local depot="$1"
    local config="$2"
    local commit tag heures certfr kev debian msrc epss github winget
    commit="$(git -C "$depot" rev-parse --short HEAD)"
    tag="$(git -C "$depot" describe --tags --exact-match 2>/dev/null || git -C "$depot" describe --tags --abbrev=0 2>/dev/null || echo "sans tag")"
    heures="$(lire_reglage "$config" AUTO_CHECK_HOURS 1)"
    certfr="$(lire_reglage "$config" REFRESH_CERTFR_HOURS 4)"
    kev="$(lire_reglage "$config" REFRESH_KEV_HOURS 6)"
    debian="$(lire_reglage "$config" REFRESH_DEBIAN_HOURS 12)"
    msrc="$(lire_reglage "$config" REFRESH_MSRC_HOURS 24)"
    epss="$(lire_reglage "$config" REFRESH_EPSS_HOURS 24)"
    github="$(lire_reglage "$config" REFRESH_GITHUB_HOURS 24)"
    winget="$(lire_reglage "$config" WINGET_MAX_AGE_HOURS 24)"
    echo "Mise à jour terminée."
    echo "Version : ${commit} (${tag})."
    echo "Parc : toutes les ${heures} h. Sources : CERT-FR ${certfr} h, KEV ${kev} h, Debian ${debian} h, MSRC ${msrc} h, EPSS ${epss} h, winget ${winget} h, GitHub ${github} h."
    echo "Adresse : http://195.200.200.16:8090/"
}
