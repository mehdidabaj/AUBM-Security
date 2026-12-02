"""Score 0-100, délais et campagnes. Le calcul est refait à chaque vérification."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.actions.engine import done_action_keys, priority_of
from app.actions.rules import SEVERITY_RANK, inventory_is_old
from app.models.actions import ComputedAction
from app.models.inventory import CheckRun, ComputerRecord
from app.models.risque import Assignation, Campagne, Echeance, Ouverture, Portee, ScorePoste
from app.settings_store import get_setting, set_setting
from app.timeutils import utcnow

POIDS = {
    "faille": 25,
    "kev": 15,
    "certfr": 10,
    "cvss": 10,
    "epss": 5,
    "nombre": 5,
    "fin": 10,
    "criticite": 5,
    "exposition": 5,
    "anciennete": 5,
    "inventaire": 5,
}
DELAIS = {"kev": 3, "critique": 7, "important": 30, "faible": 90}
CRITICITES = ("basse", "normale", "haute", "vitale")
EXPOSITIONS = ("interne", "exterieur", "nomade")
LIBELLES_CRITICITE = {"basse": "Basse", "normale": "Normale", "haute": "Haute", "vitale": "Vitale"}
LIBELLES_EXPOSITION = {
    "interne": "Interne",
    "exterieur": "Accessible depuis l'extérieur",
    "nomade": "Nomade",
}
LIBELLES_ETAT = {
    "dans_les_delais": "Dans les délais",
    "bientot": "Bientôt en retard",
    "en_retard": "En retard",
}
_FACTEUR_FAILLE = {5: 1.0, 4: 0.64, 3: 0.32, 2: 0.16, 1: 0.08}
_FACTEUR_CRITICITE = {"basse": 0.0, "normale": 0.4, "haute": 0.8, "vitale": 1.0}
_FACTEUR_EXPOSITION = {"interne": 0.0, "nomade": 0.6, "exterieur": 1.0}
_FIN = {"eol", "windows_migration", "windows_server", "office_migration"}
_LIBELLES_POINTS = {
    "faille": "Pire faille",
    "kev": "Faille exploitée (KEV)",
    "certfr": "Alerte CERT-FR",
    "cvss": "CVSS",
    "epss": "EPSS",
    "nombre": "Nombre de failles",
    "fin": "Fin de support",
    "criticite": "Criticité",
    "exposition": "Exposition",
    "anciennete": "Ancienneté",
    "inventaire": "Inventaire ancien",
}


def poids_de(db: Session) -> dict[str, int]:
    brut = get_setting(db, "risk_weights", {}) or {}
    valeurs = {}
    for cle, defaut in POIDS.items():
        try:
            valeurs[cle] = max(0, min(100, int(brut.get(cle, defaut))))
        except (TypeError, ValueError):
            valeurs[cle] = defaut
    return valeurs


def delais_de(db: Session) -> dict[str, int]:
    brut = get_setting(db, "deadline_days", {}) or {}
    valeurs = {}
    for cle, defaut in DELAIS.items():
        try:
            valeurs[cle] = max(1, min(365, int(brut.get(cle, defaut))))
        except (TypeError, ValueError):
            valeurs[cle] = defaut
    return valeurs


def enregistrer_reglages(db: Session, poids: dict, delais: dict) -> None:
    set_setting(db, "risk_weights", poids_de_dict(poids))
    set_setting(db, "deadline_days", delais_de_dict(delais))


def poids_de_dict(brut: dict) -> dict[str, int]:
    return {cle: max(0, min(100, int(brut.get(cle, defaut)))) for cle, defaut in POIDS.items()}


def delais_de_dict(brut: dict) -> dict[str, int]:
    return {cle: max(1, min(365, int(brut.get(cle, defaut)))) for cle, defaut in DELAIS.items()}


def criticite_par_defaut(computer_type: str) -> str:
    if "serveur" in (computer_type or "").lower():
        return "haute"
    return "normale"


def profil_de(computer, index: dict[tuple[str, str], Portee]) -> tuple[str, str, str]:
    """Criticité, exposition, responsable. Le poste l'emporte sur le service."""
    service = index.get(("service", computer.group_name or ""))
    poste = index.get(("poste", str(computer.glpi_id)))
    criticite = _choisir(poste, service, "criticite") or criticite_par_defaut(getattr(computer, "computer_type", ""))
    exposition = _choisir(poste, service, "exposition") or "interne"
    responsable = _choisir(poste, service, "responsable")
    if criticite not in CRITICITES:
        criticite = criticite_par_defaut(getattr(computer, "computer_type", ""))
    if exposition not in EXPOSITIONS:
        exposition = "interne"
    return criticite, exposition, responsable


def delai_jours(action, criticite: str, exposition: str, delais: dict[str, int]) -> int | None:
    """Jours accordés. Vital ou accessible depuis l'extérieur : le délai est divisé par deux."""
    cves = _cves(action)
    if any(item.get("kev") or item.get("certfr_alert") for item in cves):
        base = delais["kev"]
    elif action.severity in {"critique", "important", "faible"}:
        base = delais[action.severity]
    else:
        return None
    if criticite == "vitale" or exposition == "exterieur":
        return max(1, base // 2)
    return base


def etat_delai(opened: datetime, jours: int, maintenant: datetime | None = None) -> tuple[str, int]:
    moment = maintenant or utcnow()
    age = max(0, int((moment - opened).total_seconds() // 86400))
    if age >= jours:
        return "en_retard", age
    if age >= (jours * 3) / 4:
        return "bientot", age
    return "dans_les_delais", age


def score_poste(actions, criticite: str, exposition: str, poids: dict[str, int], ouvertures: dict, maintenant: datetime, inventaire_ancien: bool) -> tuple[int, str]:
    """Score plafonné à 100 et le détail des points."""
    utiles = [action for action in actions if action.severity != "autre"]
    if not utiles:
        return 0, "Aucune action ouverte."
    pire = max(SEVERITY_RANK.get(action.severity, 0) for action in utiles)
    cves = [item for action in utiles for item in _cves(action)]
    cvss = [float(item["cvss"]) for item in cves if isinstance(item.get("cvss"), (int, float))]
    epss = [float(item["epss"]) for item in cves if isinstance(item.get("epss"), (int, float))]
    ages = []
    for action in utiles:
        opened = ouvertures.get(action.action_key)
        if opened is not None:
            ages.append(max(0, (maintenant - opened).total_seconds() / 86400))
    points = {
        "faille": poids["faille"] * _FACTEUR_FAILLE.get(pire, 0),
        "kev": poids["kev"] if any(item.get("kev") for item in cves) else 0,
        "certfr": poids["certfr"] if any(item.get("certfr_alert") for item in cves) else 0,
        "cvss": poids["cvss"] * (min(10, max(cvss)) / 10 if cvss else 0),
        "epss": poids["epss"] * (min(1, max(epss)) if epss else 0),
        "nombre": poids["nombre"] * (min(len(utiles), 10) / 10),
        "fin": poids["fin"] if any(_fin_de_support(action) for action in utiles) else 0,
        "criticite": poids["criticite"] * _FACTEUR_CRITICITE.get(criticite, 0),
        "exposition": poids["exposition"] * _FACTEUR_EXPOSITION.get(exposition, 0),
        "anciennete": poids["anciennete"] * (min(max(ages) if ages else 0, 90) / 90),
        "inventaire": poids["inventaire"] if inventaire_ancien else 0,
    }
    total = min(100, int(round(sum(points.values()))))
    morceaux = [f"{_LIBELLES_POINTS[cle]} : {round(valeur)} point(s)" for cle, valeur in points.items() if round(valeur)]
    morceaux.append(f"Total : {total} / 100")
    return total, ". ".join(morceaux) + "."


def enregistrer_risque(db: Session, run: CheckRun, computers, actions: list) -> None:
    """Recalcule les scores, les échéances et les campagnes automatiques de cette vérification."""
    faites = done_action_keys(db)
    ouvertes = [action for action in actions if action.action_key not in faites]
    par_poste: dict[int, list] = defaultdict(list)
    for action in ouvertes:
        par_poste[action.glpi_computer_id].append(action)
    index = _index_portees(db)
    poids = poids_de(db)
    delais = delais_de(db)
    ouvertures = {cle: moment for cle, moment in db.execute(select(Ouverture.action_key, Ouverture.opened_at))}
    moment = run.finished_at or utcnow()
    db.execute(delete(ScorePoste))
    db.execute(delete(Echeance))
    for computer in computers:
        liste = par_poste.get(computer.glpi_id, [])
        criticite, exposition, _responsable = profil_de(computer, index)
        for action in liste:
            if action.action_key not in ouvertures:
                debut = computer.last_inventory_at or moment
                db.add(Ouverture(action_key=action.action_key, opened_at=debut))
                ouvertures[action.action_key] = debut
        note, texte = score_poste(
            liste,
            criticite,
            exposition,
            poids,
            ouvertures,
            moment,
            inventory_is_old(computer, moment),
        )
        db.add(
            ScorePoste(
                check_run_id=run.id,
                glpi_id=computer.glpi_id,
                score=note,
                priorite=priority_of(liste),
                explication=texte,
            )
        )
        for action in liste:
            jours = delai_jours(action, criticite, exposition, delais)
            if jours is None:
                continue
            db.add(
                Echeance(
                    check_run_id=run.id,
                    glpi_id=computer.glpi_id,
                    computer_name=computer.name or "",
                    action_key=action.action_key,
                    title=action.title or "",
                    opened_at=ouvertures[action.action_key],
                    delai_jours=jours,
                )
            )
    _campagnes_auto(db, run, ouvertes)
    db.flush()


def assurer_risque(db: Session, run: CheckRun) -> None:
    """Calcule le score si cette vérification n'en a pas encore."""
    existe = db.scalar(select(ScorePoste.id).where(ScorePoste.check_run_id == run.id))
    if existe is not None:
        return
    from sqlalchemy.orm import selectinload

    computers = list(
        db.scalars(
            select(ComputerRecord)
            .where(ComputerRecord.check_run_id == run.id)
            .options(selectinload(ComputerRecord.agent))
        )
    )
    actions = list(db.scalars(select(ComputedAction).where(ComputedAction.check_run_id == run.id)))
    enregistrer_risque(db, run, computers, actions)
    db.commit()


def scores_du_run(db: Session, run_id: int) -> dict[int, int]:
    return {
        int(glpi_id): int(note)
        for glpi_id, note in db.execute(select(ScorePoste.glpi_id, ScorePoste.score).where(ScorePoste.check_run_id == run_id))
    }


def top_par_score(db: Session, run_id: int, limite: int = 10) -> list[dict]:
    lignes = []
    requete = (
        select(ScorePoste, ComputerRecord.name, ComputerRecord.group_name)
        .join(ComputerRecord, ComputerRecord.glpi_id == ScorePoste.glpi_id)
        .where(ScorePoste.check_run_id == run_id, ComputerRecord.check_run_id == run_id, ScorePoste.priorite != "a_jour")
        .order_by(ScorePoste.score.desc(), ComputerRecord.name)
        .limit(limite)
    )
    for score, nom, service in db.execute(requete):
        lignes.append(
            {
                "glpi_id": score.glpi_id,
                "nom": nom,
                "service": service or "Sans service",
                "priorite": score.priorite,
                "score": score.score,
            }
        )
    return lignes


def compter_retards(db: Session, run_id: int, maintenant: datetime | None = None) -> int:
    moment = maintenant or utcnow()
    age = func.julianday(moment) - func.julianday(Echeance.opened_at)
    return int(
        db.scalar(
            select(func.count()).select_from(Echeance).where(Echeance.check_run_id == run_id, age >= Echeance.delai_jours)
        )
        or 0
    )


def lister_echeances(db: Session, run_id: int, maintenant: datetime | None = None) -> list[dict]:
    moment = maintenant or utcnow()
    lignes = []
    for echeance in db.scalars(select(Echeance).where(Echeance.check_run_id == run_id)):
        code, age = etat_delai(echeance.opened_at, echeance.delai_jours, moment)
        lignes.append(
            {
                "glpi_id": echeance.glpi_id,
                "nom": echeance.computer_name,
                "titre": echeance.title,
                "action_key": echeance.action_key,
                "limite": echeance.opened_at + timedelta(days=echeance.delai_jours),
                "etat": code,
                "libelle": LIBELLES_ETAT[code],
                "age": age,
                "jours": echeance.delai_jours,
            }
        )
    ordre = {"en_retard": 0, "bientot": 1, "dans_les_delais": 2}
    lignes.sort(key=lambda ligne: (ordre[ligne["etat"]], -ligne["age"], ligne["nom"].lower()))
    return lignes


def sauver_portee(db: Session, genre: str, cle: str, criticite: str, exposition: str, responsable: str) -> None:
    if genre not in {"service", "poste"}:
        raise ValueError("La portée est un service ou un poste.")
    if criticite and criticite not in CRITICITES:
        raise ValueError("Criticité inconnue.")
    if exposition and exposition not in EXPOSITIONS:
        raise ValueError("Exposition inconnue.")
    ligne = db.scalar(select(Portee).where(Portee.genre == genre, Portee.cle == cle))
    if ligne is None:
        ligne = Portee(genre=genre, cle=cle)
        db.add(ligne)
    ligne.criticite = criticite
    ligne.exposition = exposition
    ligne.responsable = (responsable or "").strip()
    ligne.updated_at = utcnow()


def sauver_assignation(db: Session, genre: str, cle: str, assignee: str) -> None:
    if genre not in {"action", "poste"}:
        raise ValueError("On assigne une action ou un poste.")
    assignee = (assignee or "").strip()
    ligne = db.scalar(select(Assignation).where(Assignation.genre == genre, Assignation.cle == cle))
    if not assignee:
        if ligne is not None:
            db.delete(ligne)
        return
    if ligne is None:
        ligne = Assignation(genre=genre, cle=cle)
        db.add(ligne)
    ligne.assignee = assignee
    ligne.updated_at = utcnow()


def creer_campagne(db: Session, titre: str, responsable: str, date_cible: datetime | None, cles: list[str], acteur: str) -> Campagne:
    from app.auditlog import record_audit

    reference = f"manuelle-{utcnow().strftime('%Y%m%d%H%M%S')}-{len(cles)}"
    ligne = Campagne(
        titre=(titre or "Campagne").strip()[:255] or "Campagne",
        origine="manuelle",
        reference=reference,
        responsable=(responsable or "").strip(),
        date_cible=date_cible,
        cles_json=json.dumps(sorted(set(cles))),
        created_at=utcnow(),
    )
    db.add(ligne)
    record_audit(db, category="campagne", account=acteur or "système", summary=f"Campagne {ligne.titre}")
    return ligne


def progression(campagne: Campagne, cles_ouvertes: set[str]) -> dict:
    cles = set(json.loads(campagne.cles_json or "[]"))
    postes = {_poste_de(cle) for cle in cles if _poste_de(cle)}
    restants = {_poste_de(cle) for cle in cles if cle in cles_ouvertes and _poste_de(cle)}
    return {"postes": len(postes), "restants": len(restants), "faites": len(postes) - len(restants)}


def _campagnes_auto(db: Session, run: CheckRun, actions: list) -> None:
    from app.auditlog import record_audit

    moment = run.finished_at or utcnow()
    nouvelles = False
    windows = [action.action_key for action in actions if action.kind == "windows_update"]
    if windows:
        nouvelles = _joindre_campagne(
            db,
            reference=f"msrc-{moment.strftime('%Y-%m')}",
            titre=f"Correctif Windows {moment.strftime('%Y-%m')}",
            origine="msrc",
            date_cible=moment + timedelta(days=7),
            cles=windows,
        ) or nouvelles
    par_alerte: dict[str, list[str]] = defaultdict(list)
    for action in actions:
        for item in _cves(action):
            if not item.get("certfr_alert"):
                continue
            reference = str(item.get("reference") or item.get("id") or "").strip()
            if reference:
                par_alerte[reference].append(action.action_key)
    for reference, cles in par_alerte.items():
        nouvelles = _joindre_campagne(
            db,
            reference=f"certfr-{reference}"[:160],
            titre=f"Alerte CERT-FR {reference}"[:255],
            origine="certfr",
            date_cible=moment + timedelta(days=3),
            cles=cles,
        ) or nouvelles
    if nouvelles:
        record_audit(db, category="campagne", account="système", summary="Campagne automatique ouverte")


def _joindre_campagne(db: Session, *, reference: str, titre: str, origine: str, date_cible: datetime, cles: list[str]) -> bool:
    ligne = db.scalar(select(Campagne).where(Campagne.reference == reference))
    if ligne is None:
        db.add(
            Campagne(
                titre=titre,
                origine=origine,
                reference=reference,
                date_cible=date_cible,
                cles_json=json.dumps(sorted(set(cles))),
                created_at=utcnow(),
            )
        )
        return True
    if ligne.cloturee:
        return False
    deja = set(json.loads(ligne.cles_json or "[]"))
    deja.update(cles)
    ligne.cles_json = json.dumps(sorted(deja))
    return False


def _index_portees(db: Session) -> dict[tuple[str, str], Portee]:
    return {(ligne.genre, ligne.cle): ligne for ligne in db.scalars(select(Portee))}


def _choisir(poste: Portee | None, service: Portee | None, champ: str) -> str:
    for ligne in (poste, service):
        if ligne is None:
            continue
        valeur = (getattr(ligne, champ) or "").strip()
        if valeur:
            return valeur
    return ""


def _cves(action) -> list[dict]:
    try:
        data = json.loads(action.cves_json or "[]")
    except json.JSONDecodeError:
        return []
    return [item for item in data if isinstance(item, dict)]


def _fin_de_support(action) -> bool:
    if action.kind in _FIN:
        return True
    return "fin de support" in (action.title or "").lower()


def _poste_de(cle: str) -> str:
    morceau = cle.split(":", 1)[0]
    return morceau if morceau.isdigit() else ""
