#!/bin/bash
# Choisit la version et la sauvegarde d'un retour en arrière. Ne touche pas à config.env.
set -euo pipefail

lire_journal() {
    local journal="$1"
    if [ ! -f "$journal" ]; then
        echo "Retour arrêté : ${journal} est absent." >&2
        return 1
    fi
    JOURNAL="$journal" python3 - <<'PY'
import json, os, sys
donnees = json.load(open(os.environ["JOURNAL"], encoding="utf-8"))
commit = str(donnees.get("commit") or "").strip()
sauvegarde = str(donnees.get("sauvegarde") or "").strip()
if not commit or not sauvegarde:
    sys.exit(1)
print(commit)
print(sauvegarde)
PY
}

epoch_sauvegarde() {
    local nom epoch
    nom="$(basename "$1")"
    nom="${nom#glpi-maj-}"
    nom="${nom%.db}"
    epoch="$(date -u -d "${nom:0:4}-${nom:4:2}-${nom:6:2} ${nom:9:2}:${nom:11:2}:${nom:13:2}" +%s 2>/dev/null || echo 0)"
    printf '%s\n' "$epoch"
}

sauvegarde_precedente() {
    local dossier="$1"
    local limite="$2"
    local meilleur="" meilleur_epoch=0 fichier epoch
    shopt -s nullglob
    for fichier in "$dossier"/glpi-maj-[0-9]*.db; do
        case "$(basename "$fichier")" in
            glpi-maj-avant-retour-*) continue ;;
        esac
        epoch="$(epoch_sauvegarde "$fichier")"
        if [ "$epoch" -le "$limite" ] && [ "$epoch" -gt "$meilleur_epoch" ] && [ -s "$fichier" ]; then
            meilleur="$fichier"
            meilleur_epoch="$epoch"
        fi
    done
    shopt -u nullglob
    if [ -z "$meilleur" ]; then
        echo "Retour arrêté : aucune sauvegarde n'est antérieure à cette version." >&2
        return 1
    fi
    printf '%s\n' "$meilleur"
}

resoudre_cible() {
    local depot="$1"
    local journal="$2"
    local demande="${3:-}"
    local sauvegardes="$4"
    local commit sauvegarde
    if [ -z "$demande" ]; then
        local lignes
        lignes="$(lire_journal "$journal")" || return 1
        commit="$(printf '%s\n' "$lignes" | sed -n '1p')"
        sauvegarde="$(printf '%s\n' "$lignes" | sed -n '2p')"
    else
        if ! commit="$(git -C "$depot" rev-parse --verify "${demande}^{commit}" 2>/dev/null)"; then
            echo "Retour arrêté : version inconnue (${demande})." >&2
            return 1
        fi
        local limite
        limite="$(git -C "$depot" show -s --format=%ct "$commit")"
        sauvegarde="$(sauvegarde_precedente "$sauvegardes" "$limite")"
    fi
    if [ ! -s "$sauvegarde" ]; then
        echo "Retour arrêté : sauvegarde absente ou vide (${sauvegarde})." >&2
        return 1
    fi
    local integrite
    integrite="$(sqlite3 "$sauvegarde" "PRAGMA integrity_check;" 2>&1 || true)"
    if [ "$integrite" != "ok" ]; then
        echo "Retour arrêté : sauvegarde illisible (${sauvegarde})." >&2
        return 1
    fi
    printf '%s\n%s\n' "$commit" "$sauvegarde"
}

restaurer_base() {
    local source="$1"
    local destination="$2"
    sqlite3 "$destination" ".restore '${source}'"
}

memoriser_avant_retour() {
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
