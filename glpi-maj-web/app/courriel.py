"""Envoi SMTP interne. Désactivé par défaut : aucun appel réseau."""

from __future__ import annotations

import json
import smtplib
from email.message import EmailMessage

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.notifications import CourrielEnvoi, PreferenceCourriel
from app.models.taches import Tache
from app.timeutils import utcnow

_CHAMP = {"immediat": "immediat", "synthese": "synthese", "rapport": "rapport", "test": "immediat"}


def traiter(db: Session, settings: Settings, tache: Tache) -> None:
    """Exécute une tâche courriel. Sans SMTP, le message reste celui déjà testé."""
    if not settings.smtp_enabled:
        tache.message = "Envoi d'e-mails désactivé."
        return
    try:
        charge = json.loads(tache.charge or "{}")
    except json.JSONDecodeError:
        charge = {}
    if not settings.smtp_host or not settings.smtp_from:
        tache.etat = "echec"
        tache.terminee_at = utcnow()
        tache.message = "Serveur SMTP incomplet."
        return
    empreinte = str(charge.get("empreinte") or f"tache-{tache.id}")
    deja = db.scalar(select(CourrielEnvoi).where(CourrielEnvoi.empreinte == empreinte))
    if deja is not None and deja.statut == "envoye":
        tache.message = "Déjà envoyé."
        return
    kind = str(charge.get("kind") or "immediat")
    destinataires = _destinataires(db, settings, kind, str(charge.get("email") or ""))
    if not destinataires:
        tache.message = "Aucune adresse de destination."
        return
    try:
        envoyer(
            settings,
            destinataires,
            str(charge.get("sujet") or "Suivi des mises à jour"),
            str(charge.get("corps") or ""),
        )
    except Exception:
        essai = int(charge.get("essai") or 1)
        if essai < 3:
            charge["essai"] = essai + 1
            tache.charge = json.dumps(charge, ensure_ascii=False)
            tache.etat = "en_attente"
            tache.terminee_at = None
            tache.message = f"Nouvel essai {charge['essai']}."
            return
        if deja is not None:
            deja.statut = "echec"
        tache.etat = "echec"
        tache.terminee_at = utcnow()
        tache.message = "Envoi abandonné après 3 essais."
        return
    if deja is None:
        db.add(CourrielEnvoi(empreinte=empreinte, kind=kind, statut="envoye", sent_at=utcnow()))
    else:
        deja.statut = "envoye"
        deja.sent_at = utcnow()
    tache.message = "Message envoyé."


def envoyer(settings: Settings, destinataires: list[str], sujet: str, corps: str) -> None:
    """Ouvre une session SMTP. N'est appelé que lorsque l'envoi est activé."""
    message = EmailMessage()
    message["From"] = settings.smtp_from
    message["To"] = ", ".join(destinataires)
    message["Subject"] = sujet[:200]
    message.set_content(corps)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
        if settings.smtp_tls:
            smtp.starttls()
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(message)


def _destinataires(db: Session, settings: Settings, kind: str, email_test: str) -> list[str]:
    if kind == "test" and email_test.strip():
        return [email_test.strip()]
    champ = _CHAMP.get(kind, "immediat")
    adresses = []
    for pref in db.scalars(select(PreferenceCourriel)):
        if kind != "test" and not getattr(pref, champ):
            continue
        if pref.email.strip():
            adresses.append(pref.email.strip())
    if not adresses and settings.smtp_to.strip():
        adresses.append(settings.smtp_to.strip())
    vus = []
    for adresse in adresses:
        if adresse not in vus:
            vus.append(adresse)
    return vus
