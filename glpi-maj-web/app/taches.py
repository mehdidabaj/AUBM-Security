"""File des tâches longues, exécutée par un service séparé en production.

Le processus web pose la tâche et répond tout de suite lorsque TACHES_EXTERNE
est oui. Sans ce réglage (les tests, un lancement manuel), la vérification
continue dans le fil déjà en place : les deux ne tournent pas ensemble.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.inventory import CheckRun
from app.models.taches import Tache
from app.timeutils import utcnow

logger = logging.getLogger(__name__)

GENRES = ("verification", "source", "forcage", "export", "msrc", "courriel")
SILENCE = timedelta(minutes=15)
SILENCE_ARRET = timedelta(seconds=90)
_ACTIVES = ("en_attente", "en_cours")


def poser(db: Session, genre: str, charge: dict | None = None, acteur: str = "") -> Tache:
    """Enregistre une tâche. Une vérification déjà active n'est pas doublée."""
    if genre not in GENRES:
        raise ValueError(f"Genre de tâche inconnu : {genre}")
    if genre == "verification":
        deja = _verification_active(db)
        if deja is not None:
            return deja
    tache = Tache(
        genre=genre,
        etat="en_attente",
        charge=json.dumps(charge or {}, ensure_ascii=False),
        acteur=acteur or "",
        message="",
        creee_at=utcnow(),
    )
    db.add(tache)
    db.commit()
    db.refresh(tache)
    return tache


def annuler_genre(db: Session, genre: str) -> int:
    """Marque les tâches encore actives de ce genre comme annulées. Ne valide pas."""
    rows = list(db.scalars(select(Tache).where(Tache.genre == genre, Tache.etat.in_(_ACTIVES))))
    moment = utcnow()
    for tache in rows:
        tache.etat = "annulee"
        tache.terminee_at = moment
        tache.message = "Vérification annulée." if genre == "verification" else "Tâche annulée."
    return len(rows)


def battre(db: Session, run_id: int) -> None:
    """Signale qu'une vérification en file avance. Ne valide pas."""
    moment = utcnow()
    for tache in db.scalars(select(Tache).where(Tache.genre == "verification", Tache.etat == "en_cours")):
        try:
            charge = json.loads(tache.charge or "{}")
        except json.JSONDecodeError:
            continue
        if charge.get("run_id") == run_id:
            tache.battement_at = moment


def nettoyer_orphelines(db: Session) -> int:
    """Au redémarrage, une tâche en cours ne tourne plus."""
    from app.glpi.service import abandon_running

    abandon_running(db)
    rows = list(db.scalars(select(Tache).where(Tache.etat == "en_cours")))
    moment = utcnow()
    for tache in rows:
        tache.etat = "echec"
        tache.terminee_at = moment
        tache.message = "Tâche interrompue par un redémarrage."
    if rows:
        db.commit()
    return len(rows)


def expirer_bloquees(db: Session) -> int:
    """Quinze minutes sans battement : la tâche est un échec."""
    from app.glpi.service import _expire_if_stale

    limite = utcnow() - SILENCE
    nombre = 0
    for tache in list(db.scalars(select(Tache).where(Tache.etat == "en_cours"))):
        battement = tache.battement_at or tache.demarree_at or tache.creee_at
        if battement < limite:
            tache.etat = "echec"
            tache.terminee_at = utcnow()
            tache.message = "Tâche bloquée depuis plus de 15 minutes."
            nombre += 1
    if nombre:
        db.commit()
    for run in list(db.scalars(select(CheckRun).where(CheckRun.status == "running"))):
        _expire_if_stale(db, run)
    return nombre


def _clore_arret_sans_reponse(db: Session) -> None:
    """Ferme un passage dont l'arrêt est demandé et qui ne publie plus rien."""
    limite = utcnow() - SILENCE_ARRET
    runs = list(db.scalars(select(CheckRun).where(CheckRun.status == "running", CheckRun.cancel_requested == 1)))
    for run in runs:
        battement = run.heartbeat_at or run.started_at
        if battement >= limite:
            continue
        run.status = "annulee"
        run.finished_at = utcnow()
        run.message = "Vérification arrêtée : le passage ne répondait plus."
        db.commit()


def executer_suivante(db: Session, settings: Settings) -> bool:
    """Prend la plus ancienne tâche en attente. Faux s'il n'y a rien à faire."""
    expirer_bloquees(db)
    _clore_arret_sans_reponse(db)
    tache = db.scalar(select(Tache).where(Tache.etat == "en_attente").order_by(Tache.id).limit(1))
    if tache is None:
        return False
    if tache.genre == "verification" and _attend_la_fin(db, tache):
        return False
    if tache.genre == "verification" and _autre_verification(db, tache.id):
        return False
    moment = utcnow()
    tache.etat = "en_cours"
    tache.demarree_at = moment
    tache.battement_at = moment
    db.commit()
    try:
        _faire(db, settings, tache)
    except Exception as exc:
        logger.exception("La tâche %s a échoué", tache.id)
        db.rollback()
        tache = db.get(Tache, tache.id)
        if tache is not None and tache.etat == "en_cours":
            tache.etat = "echec"
            tache.terminee_at = utcnow()
            tache.message = str(exc)[:300] or "La tâche a échoué."
            db.commit()
        return True
    if tache.etat == "en_cours":
        tache.etat = "terminee"
    if tache.etat != "en_attente" and tache.terminee_at is None:
        tache.terminee_at = utcnow()
    db.commit()
    return True


def boucle(settings: Settings, sommeil: float = 0.4) -> None:
    """Tourne jusqu'à l'arrêt du service."""
    from app.database import make_engine, make_session_factory

    factory = make_session_factory(make_engine(settings.database_url))
    db = factory()
    try:
        nettoyer_orphelines(db)
    finally:
        db.close()
    while True:
        db = factory()
        try:
            fait = executer_suivante(db, settings)
        except Exception:
            logger.exception("La file de tâches a rencontré une erreur")
            fait = False
        finally:
            db.close()
        if not fait:
            time.sleep(sommeil)


def _verification_active(db: Session) -> Tache | None:
    tache = db.scalar(
        select(Tache).where(Tache.genre == "verification", Tache.etat.in_(_ACTIVES)).order_by(Tache.id.desc())
    )
    if tache is None:
        return None
    run = _run_de(db, tache)
    if run is not None and run.status == "running":
        return tache
    if run is None and _charge(tache).get("apres_automatique"):
        return tache
    tache.etat = "echec"
    tache.terminee_at = utcnow()
    tache.message = "Remplacée : la vérification n'était plus en cours."
    db.commit()
    return None


def _attend_la_fin(db: Session, tache: Tache) -> bool:
    """La vérification manuelle attend que le passage automatique se soit arrêté."""
    charge = _charge(tache)
    if not charge.get("apres_automatique") or isinstance(charge.get("run_id"), int):
        return False
    return db.scalar(select(CheckRun.id).where(CheckRun.status == "running").limit(1)) is not None


def _charge(tache: Tache) -> dict:
    try:
        charge = json.loads(tache.charge or "{}")
    except json.JSONDecodeError:
        return {}
    return charge if isinstance(charge, dict) else {}


def _autre_verification(db: Session, tache_id: int) -> bool:
    return (
        db.scalar(
            select(Tache.id).where(
                Tache.genre == "verification",
                Tache.etat == "en_cours",
                Tache.id != tache_id,
            )
        )
        is not None
    )


def _run_de(db: Session, tache: Tache) -> CheckRun | None:
    run_id = _charge(tache).get("run_id")
    if not isinstance(run_id, int):
        return None
    return db.get(CheckRun, run_id)


def _faire(db: Session, settings: Settings, tache: Tache) -> None:
    charge = _charge(tache)
    if tache.genre == "verification":
        from app.glpi.service import _open_run, run_verification

        if not isinstance(charge.get("run_id"), int):
            origine = "demo" if settings.demo_active else "glpi"
            nouveau = _open_run(db, origine)
            charge["run_id"] = nouveau.id
            tache.charge = json.dumps(charge, ensure_ascii=False)
            db.commit()
        run = run_verification(
            db,
            settings,
            run_id=int(charge["run_id"]),
            remplacer_bulletins=bool(charge.get("remplacer", True)),
        )
        if run.status == "annulee":
            tache.etat = "annulee"
            tache.message = "Vérification annulée."
        elif run.status != "success":
            tache.etat = "echec"
            tache.message = (run.error or run.message or "Vérification non terminée.")[:300]
        else:
            tache.message = run.message or "Vérification terminée."
        return
    if tache.genre == "source" and charge.get("puis_verification"):
        from app.glpi.service import run_verification
        from app.sources.service import update_sources

        update_sources(db, settings)
        run_verification(db, settings)
        tache.message = "Sources relues, vérification relancée."
        return
    if tache.genre in {"source", "msrc"}:
        from app.sources.schedule import actualiser_sources_dues

        source = "msrc" if tache.genre == "msrc" else charge.get("source")
        bilan = actualiser_sources_dues(db, settings, force_source=source)
        faites = bilan.get("actualisees") or bilan.get("cache") or []
        tache.message = "Sources : " + ", ".join(faites)[:240]
        return
    if tache.genre == "forcage":
        from app.sources.service import force_bulletin_replacement

        force_bulletin_replacement(db, settings, tache.acteur or "système")
        tache.message = "Remplacement forcé terminé."
        return
    if tache.genre == "export":
        tache.message = "Export enregistré. Le téléchargement direct reste disponible."
        return
    if tache.genre == "courriel":
        from app.courriel import traiter

        traiter(db, settings, tache)
        return
    raise ValueError(f"Genre de tâche inconnu : {tache.genre}")
