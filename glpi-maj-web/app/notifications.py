"""Centre de notifications et mode crise.

Les événements partent du passage de vérification. Il n'y a pas d'autre horloge.
Le message ne porte que le poste, le service, le logiciel, la CVE et un lien interne.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.auth.security import ROLE_RANK
from app.models.actions import AlertDisposition, ComputedAction
from app.models.auth import User
from app.models.inventory import CheckRun, ComputerRecord
from app.models.notifications import CourrielEnvoi, Crise, Lecture, Notification, PreferenceCourriel
from app.models.risque import Campagne, Echeance, Portee, ScorePoste
from app.models.sources import SourceRun
from app.timeutils import utcnow

logger = logging.getLogger(__name__)

_ROLES = {"lecture", "technicien", "admin"}
_CONSERVATION = timedelta(days=90)
_SOURCE_ECHEC = timedelta(hours=24)
_RISQUE_JOURS = 90
_RISQUE_PREVENANCE = 14


def centre_actif(db: Session) -> bool:
    from app.settings_store import get_setting

    valeur = get_setting(db, "notifications_actives", True)
    if isinstance(valeur, str):
        return valeur.strip().lower() not in {"0", "false", "non", "off", ""}
    return bool(valeur)


def poser(
    db: Session,
    *,
    empreinte: str,
    kind: str,
    titre: str,
    message: str = "",
    lien: str = "/",
    cible_role: str = "lecture",
    cible_service: str = "",
    cible_compte: str = "",
) -> Notification | None:
    """Crée une notification une seule fois. Ne valide pas la session."""
    if not centre_actif(db):
        return None
    empreinte = empreinte[:300]
    if db.scalar(select(Notification.id).where(Notification.empreinte == empreinte)) is not None:
        return None
    if cible_role not in _ROLES:
        cible_role = "lecture"
    ligne = Notification(
        empreinte=empreinte,
        created_at=utcnow(),
        kind=kind[:30],
        cible_role=cible_role,
        cible_service=(cible_service or "")[:255],
        cible_compte=(cible_compte or "")[:80],
        titre=(titre or "Notification")[:255],
        message=(message or "")[:500],
        lien=_lien(lien),
    )
    db.add(ligne)
    db.flush()
    return ligne


def purger(db: Session, moment: datetime | None = None) -> int:
    limite = (moment or utcnow()) - _CONSERVATION
    identifiants = list(db.scalars(select(Notification.id).where(Notification.created_at < limite)))
    if not identifiants:
        return 0
    db.execute(delete(Lecture).where(Lecture.notification_id.in_(identifiants)))
    db.execute(delete(Notification).where(Notification.id.in_(identifiants)))
    return len(identifiants)


def visibles(db: Session, user: User) -> list[Notification]:
    services = _services_de(user.username, db)
    lignes = list(db.scalars(select(Notification).order_by(Notification.id.desc()).limit(300)))
    return [ligne for ligne in lignes if _visible(ligne, user, services)]


def compteur(db: Session, user: User) -> int:
    lues = _lues(db, user.username)
    return sum(1 for ligne in visibles(db, user) if ligne.id not in lues)


def lister(db: Session, user: User) -> list[dict]:
    if purger(db):
        db.commit()
    lues = _lues(db, user.username)
    return [_dicter(ligne, ligne.id in lues) for ligne in visibles(db, user)]


def marquer_lu(db: Session, user: User, notification_id: int) -> bool:
    ligne = db.get(Notification, notification_id)
    if ligne is None or not _visible(ligne, user, _services_de(user.username, db)):
        return False
    if db.scalar(
        select(Lecture.id).where(Lecture.notification_id == ligne.id, Lecture.username == user.username)
    ) is not None:
        return True
    db.add(Lecture(notification_id=ligne.id, username=user.username, read_at=utcnow()))
    db.commit()
    return True


def tout_lu(db: Session, user: User) -> int:
    lues = _lues(db, user.username)
    nombre = 0
    for ligne in visibles(db, user):
        if ligne.id in lues:
            continue
        db.add(Lecture(notification_id=ligne.id, username=user.username, read_at=utcnow()))
        nombre += 1
    db.commit()
    return nombre


def preference_de(db: Session, username: str) -> PreferenceCourriel:
    ligne = db.get(PreferenceCourriel, username)
    if ligne is None:
        ligne = PreferenceCourriel(username=username)
        db.add(ligne)
        db.flush()
    return ligne


def sauver_preference(db: Session, username: str, email: str, immediat: bool, synthese: bool, rapport: bool) -> None:
    ligne = preference_de(db, username)
    ligne.email = (email or "").strip()[:200]
    ligne.immediat = 1 if immediat else 0
    ligne.synthese = 1 if synthese else 0
    ligne.rapport = 1 if rapport else 0
    db.commit()


def signaler_assignation(db: Session, glpi_id: int, genre: str, cle: str, assignee: str) -> None:
    assignee = (assignee or "").strip()
    if not assignee:
        return
    try:
        poste, service = _poste_courant(db, glpi_id)
        poser(
            db,
            empreinte=f"assignation:{genre}:{cle}:{assignee}"[:300],
            kind="assignation",
            titre="Action assignée",
            message=_message(poste, service),
            lien=_lien(f"/postes/{glpi_id}"),
            cible_role="lecture",
            cible_compte=assignee,
        )
    except Exception:
        logger.exception("Notification d'assignation non créée")


def signaler_rapport(db: Session, kind: str) -> None:
    try:
        jour = utcnow().strftime("%Y-%m-%d")
        poser(
            db,
            empreinte=f"rapport:{kind}:{jour}",
            kind="rapport",
            titre="Rapport prêt",
            lien="/",
            cible_role="admin",
        )
        db.commit()
    except Exception:
        logger.exception("Notification de rapport non créée")


def signaler_echec(db: Session, run: CheckRun | None) -> None:
    if run is None or run.status != "error":
        return
    try:
        poser(
            db,
            empreinte=f"verif:{run.id}",
            kind="verification",
            titre="Vérification en échec",
            lien="/",
            cible_role="lecture",
        )
        db.commit()
    except Exception:
        logger.exception("Notification d'échec non créée")


def publier_evenements(
    db: Session,
    run: CheckRun,
    computers,
    actions: list,
    previous: CheckRun | None = None,
    moment: datetime | None = None,
    settings=None,
) -> None:
    """Événements du passage. Ne valide pas : l'appelant le fait."""
    moment = moment or utcnow()
    if settings is None:
        from app.config import load_settings

        settings = load_settings()
    purger(db, moment)
    par_poste = {computer.glpi_id: computer for computer in computers}
    par_cle = {action.action_key: action for action in actions}
    _failles_nouvelles(db, actions, previous, par_poste)
    _postes_critiques(db, actions, par_poste)
    _echeances(db, par_cle, par_poste, moment)
    _risques_acceptes(db, moment)
    _sources_en_echec(db, moment)
    _crises(db, run, actions, par_poste, moment)
    _synthese(db, settings, moment)


def crise_bandeau(db: Session) -> dict | None:
    nombre = 0
    titre = ""
    for crise in db.scalars(select(Crise).where(Crise.cloturee == 0).order_by(Crise.id.desc())):
        nombre += 1
        if not titre:
            titre = crise.titre
    if not nombre:
        return None
    return {"nombre": nombre, "titre": titre}


def etat_crises(db: Session) -> list[dict]:
    from app.actions.guides import decrire

    actions = _actions_courantes(db)
    vues = []
    for crise in db.scalars(select(Crise).where(Crise.cloturee == 0).order_by(Crise.id.desc())):
        concernées = [action for action in actions if _concerne(crise, action)]
        cles = set(json.loads(crise.cles_json or "[]"))
        cles.update(action.action_key for action in concernées)
        postes = _postes_tries(db, concernées)
        guide = decrire(db, concernées[0]) if concernées else None
        total = len({_poste_de(cle) for cle in cles if _poste_de(cle)})
        restants = len({action.glpi_computer_id for action in concernées})
        vues.append(
            {
                "id": crise.id,
                "titre": crise.titre,
                "cve": crise.cve,
                "resume": crise.resume,
                "contournement": _contournement(crise.resume),
                "origine": crise.origine,
                "postes": postes,
                "guide": guide,
                "total": total,
                "restants": restants,
                "faits": max(0, total - restants),
            }
        )
    return vues


def ouvrir_crise_manuelle(db: Session, titre: str, cve: str, acteur: str) -> Crise:
    from app.auditlog import record_audit

    moment = utcnow()
    jeton = (cve or "").strip()[:40]
    reference = f"crise-manuelle-{moment.strftime('%Y%m%d%H%M%S')}"
    crise = Crise(
        reference=reference,
        titre=(titre or "Crise").strip()[:255] or "Crise",
        cve=jeton,
        resume="",
        origine="manuelle",
        cles_json="[]",
        opened_at=moment,
        cloturee=0,
    )
    db.add(crise)
    db.flush()
    _campagne_crise(db, reference, crise.titre, [], moment, renouveler=True)
    record_audit(db, category="crise", account=acteur or "admin", summary=f"Crise ouverte : {crise.titre}")
    poser(
        db,
        empreinte=f"crise:{reference}",
        kind="crise",
        titre="Mode crise",
        message=_message(cve=jeton),
        lien="/crise",
        cible_role="lecture",
    )
    db.commit()
    return crise


def cloturer_crise(db: Session, crise_id: int, acteur: str, automatique: bool = False) -> None:
    from app.auditlog import record_audit

    crise = db.get(Crise, crise_id)
    if crise is None or crise.cloturee:
        return
    crise.cloturee = 1
    crise.closed_at = utcnow()
    crise.closed_by = (acteur or "système")[:80]
    if automatique:
        record_audit(db, category="crise", account="système", summary="crise terminée : tout est corrigé")
        poser(
            db,
            empreinte=f"crise-fin:{crise.reference}:{crise.closed_at.strftime('%Y%m%d%H%M%S')}",
            kind="crise",
            titre="Crise terminée",
            message=_message(cve=crise.cve),
            lien="/crise",
        )
    else:
        record_audit(db, category="crise", account=acteur or "admin", summary=f"Crise clôturée : {crise.titre}")


def _failles_nouvelles(db: Session, actions: list, previous: CheckRun | None, par_poste: dict) -> None:
    deja = _identifiants(previous, db) if previous is not None else set()
    vues = set()
    for action in actions:
        poste = par_poste.get(action.glpi_computer_id)
        for item in _failles(action):
            identifiant = str(item.get("id") or "")
            if not identifiant or identifiant in deja or identifiant in vues:
                continue
            vues.add(identifiant)
            alerte = bool(item.get("certfr_alert")) and not item.get("kev")
            poser(
                db,
                empreinte=f"{'alerte' if alerte else 'kev'}:{identifiant}",
                kind="faille",
                titre="Alerte CERT-FR" if alerte else "Faille exploitée",
                message=_message(
                    getattr(poste, "name", ""),
                    getattr(poste, "group_name", ""),
                    action.product_slug,
                    identifiant,
                ),
                lien=_lien(f"/postes/{action.glpi_computer_id}"),
            )


def _postes_critiques(db: Session, actions: list, par_poste: dict) -> None:
    from app.actions.engine import priority_of
    from app.actions.risque import _index_portees, profil_de

    index = _index_portees(db)
    par_id: dict[int, list] = {}
    for action in actions:
        par_id.setdefault(action.glpi_computer_id, []).append(action)
    for glpi_id, liste in par_id.items():
        if priority_of(liste) != "critique":
            continue
        poste = par_poste.get(glpi_id)
        if poste is None:
            continue
        criticite, exposition, _responsable = profil_de(poste, index)
        if criticite != "vitale" and exposition != "exterieur":
            continue
        poser(
            db,
            empreinte=f"vital:{glpi_id}",
            kind="critique",
            titre="Poste vital ou exposé en critique",
            message=_message(poste.name, poste.group_name),
            lien=_lien(f"/postes/{glpi_id}"),
            cible_role="technicien",
            cible_service=poste.group_name or "",
        )


def _echeances(db: Session, par_cle: dict, par_poste: dict, moment: datetime) -> None:
    from app.actions.risque import etat_delai

    for echeance in db.scalars(select(Echeance)):
        code, _age = etat_delai(echeance.opened_at, echeance.delai_jours, moment)
        if code not in {"bientot", "en_retard"}:
            continue
        action = par_cle.get(echeance.action_key)
        poste = par_poste.get(echeance.glpi_id)
        service = getattr(poste, "group_name", "") if poste is not None else ""
        logiciel = action.product_slug if action is not None else ""
        poser(
            db,
            empreinte=f"{code}:{echeance.action_key}"[:300],
            kind=code,
            titre="Échéance dépassée" if code == "en_retard" else "Échéance bientôt dépassée",
            message=_message(echeance.computer_name, service, logiciel),
            lien=_lien(f"/postes/{echeance.glpi_id}"),
            cible_role="technicien",
            cible_service=service,
        )


def _risques_acceptes(db: Session, moment: datetime) -> None:
    seuil = moment - timedelta(days=_RISQUE_JOURS - _RISQUE_PREVENANCE)
    for ligne in db.scalars(select(AlertDisposition).where(AlertDisposition.status == "risque_accepte")):
        if ligne.updated_at is None or ligne.updated_at > seuil:
            continue
        poser(
            db,
            empreinte=f"expire:{ligne.fingerprint}"[:300],
            kind="risque",
            titre="Risque accepté bientôt expiré",
            message=_message(logiciel=ligne.product_slug, cve=ligne.cve_id),
            lien="/securite",
            cible_role="technicien",
        )


def _sources_en_echec(db: Session, moment: datetime) -> None:
    sources = list(db.scalars(select(SourceRun.source).distinct()))
    for source in sources:
        dernier = db.scalar(select(SourceRun).where(SourceRun.source == source).order_by(SourceRun.id.desc()))
        if dernier is None or dernier.status != "error" or dernier.finished_at is None:
            continue
        if moment - dernier.finished_at < _SOURCE_ECHEC:
            continue
        poser(
            db,
            empreinte=f"source:{source}:{moment.strftime('%Y-%m-%d')}",
            kind="source",
            titre="Source en échec",
            lien="/sources",
            cible_role="technicien",
        )


def _crises(db: Session, run: CheckRun, actions: list, par_poste: dict, moment: datetime) -> None:
    presentes: dict[str, dict] = {}
    cles: dict[str, list[str]] = {}
    toutes: set[str] = set()
    for action in actions:
        for item in _charger(action.cves_json):
            if item.get("id"):
                toutes.add(str(item["id"]))
        for item in _failles(action):
            identifiant = str(item.get("id") or "")
            if not identifiant:
                continue
            presentes[identifiant] = item
            cles.setdefault(identifiant, []).append(action.action_key)
    for identifiant, item in presentes.items():
        _assurer_crise(db, identifiant, item, cles.get(identifiant, []), moment)
    for crise in list(db.scalars(select(Crise).where(Crise.cloturee == 0))):
        if not crise.cve or crise.cve in toutes or crise.cve in presentes:
            continue
        if crise.origine == "manuelle" and (crise.cles_json or "[]") == "[]":
            continue
        cloturer_crise(db, crise.id, "système", automatique=True)


def _assurer_crise(db: Session, identifiant: str, item: dict, cles: list[str], moment: datetime) -> None:
    from app.auditlog import record_audit

    reference = f"crise-{identifiant}"[:160]
    crise = db.scalar(select(Crise).where(Crise.reference == reference))
    titre = ("Faille exploitée " if item.get("kev") else "Alerte CERT-FR ") + identifiant
    resume = str(item.get("summary") or "")[:500]
    if crise is None or crise.cloturee:
        rouverte = crise is not None
        if crise is None:
            crise = Crise(reference=reference, opened_at=moment)
            db.add(crise)
        crise.titre = titre[:255]
        crise.cve = identifiant[:40]
        crise.resume = resume
        crise.origine = "auto"
        crise.cles_json = json.dumps(sorted(set(cles)))
        crise.cloturee = 0
        crise.closed_at = None
        crise.closed_by = ""
        crise.opened_at = moment
        db.flush()
        _campagne_crise(db, reference, titre, cles, moment, renouveler=True)
        if rouverte:
            record_audit(db, category="crise", account="système", summary=f"Crise rouverte : {identifiant}")
        else:
            record_audit(db, category="crise", account="système", summary=f"Crise ouverte : {identifiant}")
        poste = ""
        poser(
            db,
            empreinte=f"crise:{reference}:{moment.strftime('%Y%m%d%H%M%S')}",
            kind="crise",
            titre="Mode crise",
            message=_message(poste, cve=identifiant),
            lien="/crise",
        )
        return
    deja = set(json.loads(crise.cles_json or "[]"))
    deja.update(cles)
    crise.cles_json = json.dumps(sorted(deja))
    if resume and not crise.resume:
        crise.resume = resume
    _campagne_crise(db, reference, titre, cles, moment, renouveler=False)


def _campagne_crise(db: Session, reference: str, titre: str, cles: list[str], moment: datetime, renouveler: bool) -> None:
    from app.actions.risque import _joindre_campagne

    ref = reference[:160]
    if renouveler:
        ligne = db.scalar(select(Campagne).where(Campagne.reference == ref))
        if ligne is not None:
            ligne.cloturee = 0
            ligne.date_cible = moment + timedelta(days=1)
    _joindre_campagne(
        db,
        reference=ref,
        titre=f"Crise {titre}"[:255],
        origine="crise",
        date_cible=moment + timedelta(days=1),
        cles=cles,
    )


def _synthese(db: Session, settings, moment: datetime) -> None:
    if not settings.smtp_enabled or moment.hour < int(settings.smtp_digest_hour):
        return
    jour = moment.strftime("%Y-%m-%d")
    empreinte = f"synthese-{jour}"
    poser(
        db,
        empreinte=empreinte,
        kind="synthese",
        titre="Synthèse quotidienne",
        lien="/",
    )
    _file_courriel(db, settings, "synthese", empreinte, "Synthèse quotidienne", "Lien : /")


def _file_courriel(db: Session, settings, kind: str, empreinte: str, sujet: str, corps: str, email: str = "") -> None:
    if not settings.smtp_enabled or not settings.smtp_host:
        return
    if db.scalar(select(CourrielEnvoi.id).where(CourrielEnvoi.empreinte == empreinte)) is not None:
        return
    db.add(CourrielEnvoi(empreinte=empreinte[:300], kind=kind[:20], statut="en_file", sent_at=utcnow()))
    from app.taches import poser as poser_tache

    poser_tache(
        db,
        "courriel",
        {"kind": kind, "empreinte": empreinte, "sujet": sujet, "corps": corps, "email": email, "essai": 1},
    )


def file_test(db: Session, settings, acteur: str) -> str:
    """Met un essai en file, ou explique que le courriel est éteint. N'ouvre aucune connexion."""
    if not settings.smtp_enabled:
        return "Envoi d'e-mails désactivé. Le centre de notifications reste actif."
    moment = utcnow()
    empreinte = f"test-{acteur}-{moment.strftime('%Y%m%d%H%M%S')}"
    pref = db.get(PreferenceCourriel, acteur)
    email = pref.email if pref is not None else ""
    _file_courriel(db, settings, "test", empreinte, "Essai de courriel", "Lien : /", email)
    if not settings.smtp_host:
        return "Serveur SMTP incomplet."
    return "Test mis en file d'envoi."


def _actions_courantes(db: Session) -> list[ComputedAction]:
    from app.glpi.service import visible_run

    run = visible_run(db)
    if run is None:
        return []
    return list(db.scalars(select(ComputedAction).where(ComputedAction.check_run_id == run.id)))


def _postes_tries(db: Session, actions: list) -> list[dict]:
    if not actions:
        return []
    identifiants = {action.glpi_computer_id for action in actions}
    run_id = actions[0].check_run_id
    notes = {
        int(glpi_id): int(note)
        for glpi_id, note in db.execute(
            select(ScorePoste.glpi_id, ScorePoste.score).where(ScorePoste.check_run_id == run_id)
        )
    }
    postes = []
    vus = set()
    for action in actions:
        if action.glpi_computer_id in vus:
            continue
        vus.add(action.glpi_computer_id)
        ordinateur = db.scalar(
            select(ComputerRecord).where(
                ComputerRecord.check_run_id == run_id,
                ComputerRecord.glpi_id == action.glpi_computer_id,
            )
        )
        postes.append(
            {
                "glpi_id": action.glpi_computer_id,
                "nom": ordinateur.name if ordinateur is not None else str(action.glpi_computer_id),
                "service": ordinateur.group_name if ordinateur is not None else "",
                "score": notes.get(action.glpi_computer_id, 0),
                "logiciel": action.product_slug,
            }
        )
    postes.sort(key=lambda ligne: (-ligne["score"], ligne["nom"].lower()))
    return [ligne for ligne in postes if ligne["glpi_id"] in identifiants]


def _concerne(crise: Crise, action: ComputedAction) -> bool:
    if not crise.cve:
        return False
    for item in _charger(action.cves_json):
        if item.get("id") == crise.cve or item.get("reference") == crise.cve:
            return True
    return False


def _contournement(resume: str) -> str:
    """Aucun bulletin ne porte aujourd'hui de contournement distinct du résumé."""
    return "Aucun contournement n'est indiqué dans le bulletin."


def _identifiants(run: CheckRun, db: Session) -> set[str]:
    trouves = set()
    for brut in db.scalars(select(ComputedAction.cves_json).where(ComputedAction.check_run_id == run.id)):
        for item in _charger(brut):
            if item.get("kev") or item.get("certfr_alert"):
                if item.get("id"):
                    trouves.add(str(item["id"]))
    return trouves


def _failles(action) -> list[dict]:
    return [item for item in _charger(action.cves_json) if item.get("kev") or item.get("certfr_alert")]


def _charger(brut: str) -> list[dict]:
    try:
        data = json.loads(brut or "[]")
    except json.JSONDecodeError:
        return []
    return [item for item in data if isinstance(item, dict)]


def _poste_courant(db: Session, glpi_id: int) -> tuple[str, str]:
    from app.glpi.service import latest_successful

    run = latest_successful(db)
    if run is None:
        return "", ""
    ordinateur = db.scalar(
        select(ComputerRecord).where(ComputerRecord.check_run_id == run.id, ComputerRecord.glpi_id == glpi_id)
    )
    if ordinateur is None:
        return "", ""
    return ordinateur.name or "", ordinateur.group_name or ""


def _services_de(username: str, db: Session) -> set[str]:
    return set(
        db.scalars(select(Portee.cle).where(Portee.genre == "service", Portee.responsable == username))
    )


def _lues(db: Session, username: str) -> set[int]:
    return set(db.scalars(select(Lecture.notification_id).where(Lecture.username == username)))


def _visible(ligne: Notification, user: User, services: set[str]) -> bool:
    if user.role == "admin":
        return True
    if ligne.cible_compte:
        return ligne.cible_compte == user.username
    if ligne.cible_service and user.role == "lecture":
        return ligne.cible_service in services
    return ROLE_RANK.get(user.role, 0) >= ROLE_RANK.get(ligne.cible_role, 1)


def _dicter(ligne: Notification, lue: bool) -> dict:
    return {
        "id": ligne.id,
        "titre": ligne.titre,
        "message": ligne.message,
        "lien": ligne.lien,
        "lue": lue,
        "kind": ligne.kind,
    }


def _message(poste: str = "", service: str = "", logiciel: str = "", cve: str = "") -> str:
    morceaux = []
    if poste:
        morceaux.append(f"Poste {poste}")
    if service:
        morceaux.append(f"Service {service}")
    if logiciel:
        morceaux.append(f"Logiciel {logiciel}")
    if cve:
        morceaux.append(cve)
    return " — ".join(morceaux)[:500]


def _lien(chemin: str) -> str:
    if not chemin.startswith("/") or chemin.startswith("//"):
        return "/"
    return chemin[:255]


def _poste_de(cle: str) -> str:
    morceau = cle.split(":", 1)[0]
    return morceau if morceau.isdigit() else ""
