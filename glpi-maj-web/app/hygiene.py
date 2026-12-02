"""Qualité de l'inventaire et fil des changements entre deux vérifications."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.actions.engine import windows_feature
from app.actions.rules import inventory_is_old
from app.actions.versions import compare_versions
from app.glpi.normalize import normalize_name
from app.models.history import SoftwareChange
from app.models.inventory import CheckRun, ComputerRecord
from app.timeutils import utcnow

_LINUX = ("linux", "debian", "ubuntu")


def qualite(db: Session, run: CheckRun | None) -> dict:
    if run is None:
        return _vide()
    postes = list(
        db.scalars(
            select(ComputerRecord)
            .where(ComputerRecord.check_run_id == run.id)
            .options(selectinload(ComputerRecord.software), selectinload(ComputerRecord.agent))
            .order_by(ComputerRecord.name)
        )
    )
    moment = utcnow()
    versions = [poste.agent.version for poste in postes if poste.agent is not None and poste.agent.version]
    reference = _plus_recente(versions)
    return {
        "contacts": [_ligne(poste, "Relancer l'inventaire GLPI.") for poste in postes if inventory_is_old(poste, moment)],
        "sans": [
            _ligne(poste, "Activer l'inventaire des logiciels, ou des paquets pour un système Debian ou Linux.")
            for poste in postes
            if not poste.software and not (poste.os_name or "").strip()
        ],
        "doublons": _doublons(postes),
        "systemes": [
            _ligne(poste, "Préciser le système d'exploitation dans GLPI.")
            for poste in postes
            if _systeme_inconnu(poste)
        ],
        "agents": [
            _ligne(poste, "Mettre à jour l'agent GLPI.")
            for poste in postes
            if _agent_ancien(poste, reference)
        ],
    }


def changements(db: Session) -> dict:
    runs = list(
        db.scalars(select(CheckRun).where(CheckRun.status == "success").order_by(CheckRun.id.desc()).limit(2))
    )
    if len(runs) < 2:
        return {"pret": False, "lignes": []}
    courant, precedent = runs[0], runs[1]
    avant = _index(db, precedent.id)
    apres = _index(db, courant.id)
    lignes = []
    for glpi_id, poste in apres.items():
        if glpi_id not in avant:
            lignes.append(_changement("Nouveau poste", poste.name, glpi_id))
    for glpi_id, poste in avant.items():
        if glpi_id not in apres:
            lignes.append(_changement("Poste disparu", poste.name, None))
    logiciels_avant = _logiciels(avant)
    for nom in sorted(_logiciels(apres) - logiciels_avant):
        lignes.append({"genre": "Nouveau logiciel", "texte": f"Logiciel {nom}", "lien": ""})
    for glpi_id, poste in apres.items():
        ancien = avant.get(glpi_id)
        if ancien is None:
            continue
        if _systeme(ancien) != _systeme(poste) and (_systeme(ancien) or _systeme(poste)):
            lignes.append(_changement("Changement de système", poste.name, glpi_id))
    if precedent.finished_at is not None:
        retours = db.scalars(
            select(SoftwareChange)
            .where(
                SoftwareChange.note.like("Version inférieure%"),
                SoftwareChange.detected_at >= precedent.finished_at,
            )
            .order_by(SoftwareChange.id)
        )
        for retour in retours:
            lignes.append(
                {
                    "genre": "Retour de version",
                    "texte": f"Poste {retour.computer_name} — Logiciel {retour.software_name}",
                    "lien": f"/postes/{retour.glpi_computer_id}",
                }
            )
    return {"pret": True, "lignes": lignes}


def _vide() -> dict:
    return {"contacts": [], "sans": [], "doublons": [], "systemes": [], "agents": []}


def _ligne(poste: ComputerRecord, conseil: str) -> dict:
    return {
        "glpi_id": poste.glpi_id,
        "nom": poste.name or str(poste.glpi_id),
        "service": poste.group_name or "",
        "conseil": conseil,
    }


def _doublons(postes: list[ComputerRecord]) -> list[dict]:
    par_nom: dict[str, list[ComputerRecord]] = {}
    par_serie: dict[str, list[ComputerRecord]] = {}
    for poste in postes:
        nom = normalize_name(poste.name).lower()
        if nom:
            par_nom.setdefault(nom, []).append(poste)
        serie = normalize_name(getattr(poste, "serial", "")).lower()
        if serie:
            par_serie.setdefault(serie, []).append(poste)
    lignes = []
    vus = set()
    for groupe in list(par_nom.values()) + list(par_serie.values()):
        if len(groupe) < 2:
            continue
        identifiants = tuple(sorted(poste.glpi_id for poste in groupe))
        if identifiants in vus:
            continue
        vus.add(identifiants)
        lignes.append(
            {
                "noms": ", ".join(poste.name or str(poste.glpi_id) for poste in groupe),
                "serie": next((poste.serial for poste in groupe if poste.serial), ""),
                "conseil": "Vérifier s'il s'agit du même poste.",
                "postes": [_ligne(poste, "") for poste in groupe],
            }
        )
    return lignes


def _systeme_inconnu(poste: ComputerRecord) -> bool:
    nom = (poste.os_name or "").strip()
    if not nom:
        return bool(poste.software)
    bas = nom.lower()
    if any(jeton in bas for jeton in _LINUX):
        return False
    fonction = windows_feature(poste.os_name, poste.os_version, poste.os_build)
    if fonction == "server-inconnu":
        return True
    return "windows" in bas and fonction is None


def _agent_ancien(poste: ComputerRecord, reference: str) -> bool:
    if not reference or poste.agent is None or not poste.agent.version:
        return False
    comparatif = compare_versions(poste.agent.version, reference)
    return comparatif is not None and comparatif < 0


def _plus_recente(versions: list[str]) -> str:
    meilleure = ""
    for version in versions:
        if not meilleure or (compare_versions(version, meilleure) or 0) > 0:
            meilleure = version
    return meilleure


def _index(db: Session, run_id: int) -> dict[int, ComputerRecord]:
    return {
        poste.glpi_id: poste
        for poste in db.scalars(
            select(ComputerRecord)
            .where(ComputerRecord.check_run_id == run_id)
            .options(selectinload(ComputerRecord.software))
        )
    }


def _logiciels(index: dict[int, ComputerRecord]) -> set[str]:
    noms = set()
    for poste in index.values():
        for logiciel in poste.software:
            nom = normalize_name(logiciel.name)
            if nom:
                noms.add(nom)
    return noms


def _systeme(poste: ComputerRecord) -> str:
    return " ".join(part for part in (poste.os_name, poste.os_version, poste.os_build) if part).strip().lower()


def _changement(genre: str, nom: str, glpi_id: int | None) -> dict:
    return {"genre": genre, "texte": f"Poste {nom}", "lien": f"/postes/{glpi_id}" if glpi_id else ""}
