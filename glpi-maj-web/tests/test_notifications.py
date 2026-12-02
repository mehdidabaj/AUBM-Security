"""Centre de notifications, crise et courriel désactivé."""

from __future__ import annotations

import json
from datetime import datetime

from sqlalchemy import func, select

from tests.conftest import csrf_from, login


def test_doublon_roles_et_lecture(client, app, admin):
    from app.auth.service import create_user
    from app.models.notifications import Notification
    from app.notifications import poser

    db = app.state.SessionLocal()
    try:
        create_user(db, "lecteur", "motdepasse-lecteur", "lecture")
        assert poser(db, empreinte="dedup-test", kind="info", titre="Une fois") is not None
        assert poser(db, empreinte="dedup-test", kind="info", titre="Une fois") is None
        poser(
            db,
            empreinte="assignation:action:secrete:autre",
            kind="assignation",
            titre="Action assignée",
            message="Poste PC-001",
            lien="/postes/1",
            cible_compte="autre",
        )
        db.commit()
        assert db.scalar(select(func.count()).select_from(Notification).where(Notification.empreinte == "dedup-test")) == 1
    finally:
        db.close()

    login(client, "lecteur", "motdepasse-lecteur")
    page = client.get("/notifications")
    assert page.status_code == 200
    assert "Action assignée" not in page.text
    assert "Une fois" in page.text

    login(client, "admin", "motdepasse-admin")
    page = client.get("/notifications")
    assert "Action assignée" in page.text
    assert "Une fois" in page.text


def test_cloche_et_marquer_lu(client, admin):
    login(client, "admin", "motdepasse-admin")
    cloche = client.get("/notifications/compteur")
    assert cloche.status_code == 200
    assert 'id="cloche"' in cloche.text
    assert 'hx-get="/notifications/compteur"' in cloche.text
    assert "every 30s" in cloche.text
    assert "<!DOCTYPE html>" not in cloche.text

    page = client.get("/notifications")
    token = csrf_from(page.text)
    suivi = client.post("/notifications/lu", data={"csrf_token": token}, follow_redirects=True)
    assert suivi.status_code == 200
    cloche = client.get("/notifications/compteur")
    assert "aucune non lue" in cloche.text
    assert ">0<" in cloche.text


def test_crise_ouvree_par_kev_puis_fermee(client, app, admin):
    from app.glpi.service import latest_successful
    from app.models.actions import ComputedAction
    from app.models.audit import AuditEvent
    from app.models.notifications import Crise
    from app.models.risque import Campagne
    from app.notifications import publier_evenements
    from app.settings_store import set_setting

    login(client, "admin", "motdepasse-admin")
    accueil = client.get("/")
    assert "Mode crise" in accueil.text
    page = client.get("/crise")
    assert page.status_code == 200
    assert "CVE-" in page.text
    assert "Aucun contournement" in page.text
    assert "every 15s" in page.text

    db = app.state.SessionLocal()
    try:
        set_setting(db, "notifications_actives", False)
        run = latest_successful(db)
        action = ComputedAction(
            check_run_id=run.id,
            glpi_computer_id=1,
            product_slug="chrome",
            action_key="essai:crise",
            kind="software",
            severity="critique",
            title="Essai",
            cves_json=json.dumps([{"id": "CVE-2026-9999", "kev": True, "summary": ""}]),
        )
        db.add(action)
        db.flush()
        avant = db.scalar(select(func.count()).select_from(Crise).where(Crise.cve == "CVE-2026-9999")) or 0
        publier_evenements(db, run, [], [action], run)
        db.commit()
        crise = db.scalar(select(Crise).where(Crise.cve == "CVE-2026-9999"))
        assert crise is not None and crise.cloturee == 0
        assert avant == 0
        campagne = db.scalar(select(Campagne).where(Campagne.reference == "crise-CVE-2026-9999"))
        assert campagne is not None
        assert campagne.date_cible is not None
        ecart = (campagne.date_cible - datetime.utcnow()).total_seconds()
        assert 0 < ecart < 2 * 86400
        publier_evenements(db, run, [], [], None)
        db.commit()
        db.refresh(crise)
        assert crise.cloturee == 1
        assert db.scalar(select(AuditEvent.id).where(AuditEvent.summary == "crise terminée : tout est corrigé")) is not None
    finally:
        db.close()

    suivi = client.get("/")
    assert "Mode crise" not in suivi.text


def test_courriel_desactive_ne_contacte_pas(client, app, admin, settings):
    from app.courriel import traiter
    from app.models.taches import Tache
    from app.notifications import file_test
    from app.taches import executer_suivante, poser

    login(client, "admin", "motdepasse-admin")
    page = client.get("/parametres")
    token = csrf_from(page.text)
    rendu = client.post("/parametres/courriel-test", data={"csrf_token": token}, follow_redirects=True)
    assert "centre de notifications reste actif" in rendu.text
    assert "Mot de passe non renseigné" in page.text

    db = app.state.SessionLocal()
    try:
        assert file_test(db, settings, "admin").endswith("reste actif.")
        assert db.scalar(select(Tache.id).where(Tache.genre == "courriel")) is None
        tache = poser(db, "courriel", {"kind": "test", "empreinte": "desactive"})
        traiter(db, settings, tache)
        assert tache.message == "Envoi d'e-mails désactivé."
        executer_suivante(db, settings)
        db.refresh(tache)
        assert "Envoi d'e-mails désactivé." in (tache.message or "")
    finally:
        db.close()


def test_synthese_et_nouvel_essai(app, settings, monkeypatch):
    from app.models.notifications import CourrielEnvoi
    from app.models.taches import Tache
    from app.notifications import _synthese
    from app.taches import executer_suivante, poser

    reglages = type(settings)(
        **{
            **settings.__dict__,
            "smtp_enabled": True,
            "smtp_host": "192.0.2.1",
            "smtp_port": 25,
            "smtp_from": "maj@exemple.invalid",
            "smtp_to": "direction@exemple.invalid",
            "smtp_digest_hour": 7,
        }
    )
    db = app.state.SessionLocal()
    try:
        _synthese(db, reglages, datetime(2026, 12, 2, 6, 0, 0))
        db.commit()
        assert db.scalar(select(Tache.id).where(Tache.genre == "courriel")) is None
        _synthese(db, reglages, datetime(2026, 12, 2, 8, 0, 0))
        _synthese(db, reglages, datetime(2026, 12, 2, 9, 0, 0))
        assert db.scalar(select(func.count()).select_from(Tache).where(Tache.genre == "courriel")) == 1
        assert db.scalar(select(func.count()).select_from(CourrielEnvoi).where(CourrielEnvoi.kind == "synthese")) == 1

        def refuser(*_args, **_kwargs):
            raise OSError("réseau refusé")

        monkeypatch.setattr("app.courriel.envoyer", refuser)
        poser(db, "courriel", {"kind": "test", "empreinte": "essai-reseau", "sujet": "Essai", "corps": "Lien : /", "essai": 1, "email": "a@exemple.invalid"})
        executer_suivante(db, reglages)
        tache = db.scalar(select(Tache).where(Tache.genre == "courriel", Tache.etat == "en_attente"))
        assert tache is not None
        assert tache.etat == "en_attente"
        assert "2" in tache.message
    finally:
        db.close()
