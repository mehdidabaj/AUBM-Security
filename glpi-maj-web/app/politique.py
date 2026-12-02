"""Logiciels interdits, versions minimales et liste autorisée.

Les exemples sont proposés et désactivés. Rien n'est exigé tant que l'administrateur
ne coche pas une ligne.
"""

from __future__ import annotations

import re

from sqlalchemy.orm import Session

from app.actions.versions import compare_versions
from app.glpi.normalize import normalize_name

EXEMPLES = {
    "interdits": [
        {"nom": "uTorrent", "actif": False},
        {"nom": "BitTorrent", "actif": False},
    ],
    "minimums": [
        {"nom": "Google Chrome", "version": "131", "actif": False},
    ],
    "autorises": [
        {"nom": "7-Zip", "actif": False},
    ],
    "liste_autorisee": False,
}


def regles(db: Session) -> dict:
    from app.settings_store import get_setting

    cache = db.info.get("politique_cache")
    if cache is not None:
        return cache
    brut = get_setting(db, "politique_logiciels", None)
    if not isinstance(brut, dict):
        resultat = _copier(EXEMPLES)
        db.info["politique_cache"] = resultat
        return resultat
    resultat = {
        "interdits": _lignes(brut.get("interdits"), version=False),
        "minimums": _lignes(brut.get("minimums"), version=True),
        "autorises": _lignes(brut.get("autorises"), version=False),
        "liste_autorisee": bool(brut.get("liste_autorisee")),
    }
    db.info["politique_cache"] = resultat
    return resultat


def pour_formulaire(db: Session) -> dict:
    """Exemples toujours visibles, complétés par ce que l'administrateur a ajouté."""
    sauve = regles(db)
    return {
        "interdits": _fusion(EXEMPLES["interdits"], sauve["interdits"], version=False),
        "minimums": _fusion(EXEMPLES["minimums"], sauve["minimums"], version=True),
        "autorises": _fusion(EXEMPLES["autorises"], sauve["autorises"], version=False),
        "liste_autorisee": sauve["liste_autorisee"],
    }


def enregistrer(db: Session, form) -> None:
    from app.settings_store import set_setting

    db.info.pop("politique_cache", None)
    set_setting(
        db,
        "politique_logiciels",
        {
            "interdits": _depuis_formulaire(form, "interdit", version=False),
            "minimums": _depuis_formulaire(form, "minimum", version=True),
            "autorises": _depuis_formulaire(form, "autorise", version=False),
            "liste_autorisee": "liste_autorisee" in form,
        },
    )


def actions_politique(db: Session, run, computer, existantes: list) -> list:
    """Désinstallation ou version minimale. La liste autorisée ne crée pas d'action."""
    from app.actions.engine import _make

    regle = regles(db)
    creees = []
    vus = set()
    for logiciel in computer.software:
        nom = normalize_name(getattr(logiciel, "name", ""))
        if not nom:
            continue
        cle = _cle(nom)
        if cle in vus:
            continue
        for interdit in regle["interdits"]:
            if not interdit["actif"] or not _correspond(nom, interdit["nom"]):
                continue
            creees.append(
                _make(
                    run,
                    computer,
                    cle,
                    "politique",
                    "important",
                    f"Désinstaller {nom}",
                    getattr(logiciel, "version", "") or "",
                    "",
                    [],
                    "",
                    "Ce logiciel est interdit sur le parc.",
                )
            )
            vus.add(cle)
            break
        if cle in vus:
            continue
        if _deja_couvert(nom, existantes):
            continue
        for mini in regle["minimums"]:
            if not mini["actif"] or not _correspond(nom, mini["nom"]):
                continue
            version = getattr(logiciel, "version", "") or ""
            comparatif = compare_versions(version, mini["version"])
            if comparatif is not None and comparatif >= 0:
                break
            gravite = "important" if comparatif is not None else "a_verifier"
            creees.append(
                _make(
                    run,
                    computer,
                    cle,
                    "minimum",
                    gravite,
                    f"Version minimale : {nom}",
                    version,
                    mini["version"],
                    [],
                    "",
                    "La version imposée n'est pas atteinte." if comparatif is not None else "La version installée n'est pas lisible.",
                )
            )
            vus.add(cle)
            break
    return creees


def hors_liste(db: Session, computers) -> list[dict]:
    regle = regles(db)
    if not regle["liste_autorisee"]:
        return []
    actifs = [ligne["nom"] for ligne in regle["autorises"] if ligne["actif"]]
    trouves = []
    vus = set()
    for computer in computers:
        for logiciel in computer.software:
            nom = normalize_name(getattr(logiciel, "name", ""))
            if not nom or nom.lower() in vus:
                continue
            if any(_correspond(nom, autorise) for autorise in actifs):
                continue
            vus.add(nom.lower())
            trouves.append({"nom": nom, "poste": computer.name, "glpi_id": computer.glpi_id})
    trouves.sort(key=lambda ligne: ligne["nom"].lower())
    return trouves


def _copier(regle: dict) -> dict:
    return {
        "interdits": [dict(ligne) for ligne in regle["interdits"]],
        "minimums": [dict(ligne) for ligne in regle["minimums"]],
        "autorises": [dict(ligne) for ligne in regle["autorises"]],
        "liste_autorisee": bool(regle["liste_autorisee"]),
    }


def _lignes(brut, *, version: bool) -> list[dict]:
    if not isinstance(brut, list):
        return []
    lignes = []
    for item in brut:
        if not isinstance(item, dict):
            continue
        nom = normalize_name(str(item.get("nom") or ""))
        if not nom:
            continue
        ligne = {"nom": nom[:255], "actif": bool(item.get("actif"))}
        if version:
            ligne["version"] = normalize_name(str(item.get("version") or ""))[:80]
        lignes.append(ligne)
    return lignes


def _fusion(exemples: list[dict], sauves: list[dict], *, version: bool) -> list[dict]:
    index = {ligne["nom"].lower(): dict(ligne) for ligne in sauves}
    ordre = []
    for exemple in exemples:
        cle = exemple["nom"].lower()
        if cle in index:
            ordre.append(index.pop(cle))
        else:
            ligne = {"nom": exemple["nom"], "actif": False}
            if version:
                ligne["version"] = exemple.get("version", "")
            ordre.append(ligne)
    ordre.extend(index[cle] for cle in index)
    return ordre


def _depuis_formulaire(form, prefixe: str, *, version: bool) -> list[dict]:
    noms = [normalize_name(str(nom)) for nom in form.getlist(f"{prefixe}_nom")]
    nouveau = normalize_name(str(form.get(f"{prefixe}_nouveau") or ""))
    if nouveau:
        noms.append(nouveau)
    actifs = {normalize_name(str(nom)).lower() for nom in form.getlist(f"{prefixe}_actif")}
    if nouveau:
        actifs.add(nouveau.lower())
    versions = list(form.getlist(f"{prefixe}_version")) if version else []
    if version and nouveau:
        versions.append(str(form.get(f"{prefixe}_nouvelle_version") or ""))
    lignes = []
    vus = set()
    for index, nom in enumerate(noms):
        if not nom or nom.lower() in vus:
            continue
        vus.add(nom.lower())
        ligne = {"nom": nom[:255], "actif": nom.lower() in actifs}
        if version:
            ligne["version"] = normalize_name(versions[index] if index < len(versions) else "")[:80]
        lignes.append(ligne)
    return lignes


def _correspond(nom: str, attendu: str) -> bool:
    return normalize_name(attendu).lower() in nom.lower()


def _deja_couvert(nom: str, existantes: list) -> bool:
    cherche = nom.lower()
    for action in existantes:
        if cherche in (action.title or "").lower() or cherche in (action.product_slug or "").lower():
            return True
    return False


def _cle(nom: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", nom.lower()).strip("-")[:40] or "logiciel"
