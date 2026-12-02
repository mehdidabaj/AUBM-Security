"""Indicateurs du jour. Les agrégats restent après l'effacement des anciennes vérifications."""

from __future__ import annotations

import json
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.actions import ComputedAction
from app.models.auth import AppSetting
from app.models.history import SoftwareChange
from app.models.indicateurs import IndicateurJour
from app.models.inventory import CheckRun
from app.models.risque import Ouverture, ScorePoste
from app.timeutils import utcnow


def enregistrer_jour(db: Session, run: CheckRun, moment: datetime | None = None) -> IndicateurJour:
    moment = moment or run.finished_at or utcnow()
    jour = moment.strftime("%Y-%m-%d")
    comptes = {
        priorite: int(nombre)
        for priorite, nombre in db.execute(
            select(ScorePoste.priorite, func.count()).where(ScorePoste.check_run_id == run.id).group_by(ScorePoste.priorite)
        )
    }
    analyses = sum(comptes.values())
    conformes = comptes.get("a_jour", 0)
    non_evalues = comptes.get("non_evalue", 0)
    conformite = _pourcent(conformes, analyses)
    couverture = _pourcent(analyses - non_evalues, analyses)
    age = _age_moyen(db, run, moment)
    from app.actions.risque import compter_retards

    retards = compter_retards(db, run.id, moment)
    debut = moment.replace(hour=0, minute=0, second=0, microsecond=0)
    corrections = int(
        db.scalar(
            select(func.count())
            .select_from(SoftwareChange)
            .where(SoftwareChange.note.like("Corrigé automatiquement%"), SoftwareChange.detected_at >= debut)
        )
        or 0
    )
    mttr = _mttr(db)
    ligne = db.scalar(select(IndicateurJour).where(IndicateurJour.jour == jour))
    if ligne is None:
        ligne = IndicateurJour(jour=jour)
        db.add(ligne)
    ligne.analyses = analyses
    ligne.conformes = conformes
    ligne.conformite = conformite
    ligne.couverture = couverture
    ligne.age_moyen = age
    ligne.retards = retards
    ligne.corrections = corrections
    ligne.mttr_critique = mttr.get("critique")
    ligne.mttr_important = mttr.get("important")
    ligne.mttr_faible = mttr.get("faible")
    _rapport_du_mois(db, moment)
    db.flush()
    return ligne


def vue(db: Session, run: CheckRun | None) -> dict:
    courant = None
    if run is not None:
        courant = db.scalar(select(IndicateurJour).where(IndicateurJour.jour == (run.finished_at or utcnow()).strftime("%Y-%m-%d")))
        if courant is None:
            courant = enregistrer_jour(db, run)
            db.commit()
    return {"courant": courant, "mois": _mois(db)}


def _mois(db: Session) -> list[dict]:
    limite = (utcnow().replace(day=1) - timedelta(days=334)).strftime("%Y-%m")
    groupes: dict[str, list[IndicateurJour]] = {}
    for ligne in db.scalars(select(IndicateurJour).where(IndicateurJour.jour >= limite).order_by(IndicateurJour.jour)):
        groupes.setdefault(ligne.jour[:7], []).append(ligne)
    mois = []
    for cle in sorted(groupes):
        lignes = groupes[cle]
        mois.append(
            {
                "mois": cle,
                "conformite": _moyenne(ligne.conformite for ligne in lignes),
                "couverture": _moyenne(ligne.couverture for ligne in lignes),
                "retards": _moyenne(ligne.retards for ligne in lignes),
                "corrections": sum(ligne.corrections for ligne in lignes),
                "age": _moyenne(ligne.age_moyen for ligne in lignes),
            }
        )
    return mois


def _age_moyen(db: Session, run: CheckRun, moment: datetime) -> int:
    cles = set(
        db.scalars(
            select(ComputedAction.action_key).where(
                ComputedAction.check_run_id == run.id,
                ComputedAction.severity != "autre",
            )
        )
    )
    durees = []
    for cle, opened in db.execute(select(Ouverture.action_key, Ouverture.opened_at)):
        if cle not in cles or opened is None:
            continue
        durees.append(max(0, int((moment - opened).total_seconds() // 86400)))
    if not durees:
        return 0
    return int(round(sum(durees) / len(durees)))


def _mttr(db: Session) -> dict[str, int | None]:
    ouvertures = {cle: opened for cle, opened in db.execute(select(Ouverture.action_key, Ouverture.opened_at))}
    durees: dict[str, list[int]] = {"critique": [], "important": [], "faible": []}
    changements = db.scalars(select(SoftwareChange).where(SoftwareChange.note.like("Corrigé%"), SoftwareChange.severity != ""))
    for changement in changements:
        if changement.severity not in durees or changement.detected_at is None:
            continue
        prefixe = f"{changement.glpi_computer_id}:"
        candidats = [
            opened
            for cle, opened in ouvertures.items()
            if cle.startswith(prefixe) and changement.software_key and changement.software_key in cle and opened is not None
        ]
        if not candidats:
            continue
        debut = min(candidats)
        if changement.detected_at < debut:
            continue
        durees[changement.severity].append(int((changement.detected_at - debut).total_seconds() // 86400))
    return {cle: (int(round(sum(valeurs) / len(valeurs))) if valeurs else None) for cle, valeurs in durees.items()}


def _rapport_du_mois(db: Session, moment: datetime) -> None:
    mois = moment.strftime("%Y-%m")
    ligne = db.get(AppSetting, "rapport_direction_mois")
    actuel = ""
    if ligne is not None:
        try:
            actuel = json.loads(ligne.value)
        except json.JSONDecodeError:
            actuel = ""
    if actuel == mois:
        return
    payload = json.dumps(mois)
    if ligne is None:
        db.add(AppSetting(key="rapport_direction_mois", value=payload))
    else:
        ligne.value = payload
    from app.notifications import poser

    poser(
        db,
        empreinte=f"rapport:direction:{mois}",
        kind="rapport",
        titre="Rapport de direction prêt",
        lien="/exports/direction.pdf",
        cible_role="admin",
    )


def _pourcent(part: int, total: int) -> int:
    if total <= 0:
        return 0
    return int(round(100 * part / total))


def _moyenne(valeurs) -> int:
    liste = list(valeurs)
    if not liste:
        return 0
    return int(round(sum(liste) / len(liste)))
