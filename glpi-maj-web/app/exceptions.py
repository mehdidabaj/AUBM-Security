"""Risque accepté et faux positif : délai, rappel, réactivation."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.actions import AlertDisposition
from app.timeutils import utcnow

_PREVENANCE = 14


def appliquer_echeance(row: AlertDisposition, status: str, responsable: str, jours: int | None, moment: datetime | None = None) -> None:
    """Pose la date de fin. Un risque accepté ne dépasse pas le plafond configuré."""
    from app.config import load_settings

    moment = moment or utcnow()
    settings = load_settings()
    if status == "risque_accepte":
        plafond = max(1, int(settings.risque_max_jours))
        duree = plafond if jours is None or jours < 1 else min(int(jours), plafond)
        row.expires_at = moment + timedelta(days=duree)
        row.responsable = (responsable or row.technician or "")[:120]
        return
    if status == "faux_positif":
        row.expires_at = moment + timedelta(days=max(1, int(settings.faux_positif_revue_jours)))
        row.responsable = (responsable or row.technician or "")[:120]
        return
    row.expires_at = None


def reactiver_exceptions(db: Session, moment: datetime | None = None) -> int:
    """Un risque échu redevient une faille. Un faux positif reste écarté, il est seulement à revoir."""
    from app.auditlog import record_alert_change
    from app.config import load_settings

    moment = moment or utcnow()
    settings = load_settings()
    nombre = 0
    lignes = list(
        db.scalars(select(AlertDisposition).where(AlertDisposition.status.in_(("risque_accepte", "faux_positif"))))
    )
    for ligne in lignes:
        if ligne.expires_at is None:
            duree = settings.risque_max_jours if ligne.status == "risque_accepte" else settings.faux_positif_revue_jours
            base = ligne.updated_at or moment
            ligne.expires_at = base + timedelta(days=max(1, int(duree)))
            if not ligne.responsable:
                ligne.responsable = ligne.technician or ""
        if ligne.status == "risque_accepte" and ligne.expires_at <= moment:
            record_alert_change(
                db,
                fingerprint=ligne.fingerprint,
                product_slug=ligne.product_slug,
                installed_version=ligne.installed_version,
                cve_id=ligne.cve_id,
                old_status="risque_accepte",
                new_status="nouveau",
                comment=ligne.comment,
                account="système",
            )
            ligne.status = "nouveau"
            ligne.expires_at = None
            ligne.updated_at = moment
            nombre += 1
    if lignes:
        db.flush()
    return nombre


def rappel_exceptions(db: Session, moment: datetime) -> None:
    """Avertit dès 14 jours avant l'échéance. Ne valide pas la session."""
    from app.notifications import poser

    for ligne in db.scalars(select(AlertDisposition).where(AlertDisposition.status.in_(("risque_accepte", "faux_positif")))):
        if ligne.expires_at is None or ligne.expires_at - timedelta(days=_PREVENANCE) > moment:
            continue
        jour = ligne.expires_at.strftime("%Y-%m-%d")
        if ligne.status == "risque_accepte":
            poser(
                db,
                empreinte=f"expire:{ligne.fingerprint}:{jour}"[:300],
                kind="risque",
                titre="Risque accepté bientôt expiré",
                message=_message(ligne),
                lien="/exceptions",
                cible_role="technicien",
            )
        else:
            poser(
                db,
                empreinte=f"revue:{ligne.fingerprint}:{jour}"[:300],
                kind="revue",
                titre="Faux positif à revoir",
                message=_message(ligne),
                lien="/exceptions",
                cible_role="technicien",
            )


def lister_exceptions(db: Session, moment: datetime | None = None) -> dict:
    moment = moment or utcnow()
    risques = []
    revues = []
    for ligne in db.scalars(select(AlertDisposition).where(AlertDisposition.status.in_(("risque_accepte", "faux_positif"))).order_by(AlertDisposition.expires_at)):
        reste = None
        if ligne.expires_at is not None:
            reste = int((ligne.expires_at - moment).total_seconds() // 86400)
        fiche = {
            "logiciel": ligne.product_slug,
            "version": ligne.installed_version,
            "cve": ligne.cve_id,
            "motif": ligne.comment,
            "responsable": ligne.responsable or ligne.technician,
            "echeance": ligne.expires_at,
            "reste": reste,
        }
        if ligne.status == "risque_accepte":
            risques.append(fiche)
        else:
            revues.append(fiche)
    return {"risques": risques, "revues": revues}


def _message(ligne: AlertDisposition) -> str:
    morceaux = []
    if ligne.product_slug:
        morceaux.append(f"Logiciel {ligne.product_slug}")
    if ligne.cve_id:
        morceaux.append(ligne.cve_id)
    return " — ".join(morceaux)[:500]
