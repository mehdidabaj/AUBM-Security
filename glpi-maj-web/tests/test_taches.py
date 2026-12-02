"""File des tâches longues : une vérification à la fois, arrêt, blocage, orphelines."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, select

from app.models.inventory import CheckRun
from app.models.taches import Tache
from app.taches import executer_suivante, expirer_bloquees, nettoyer_orphelines, poser
from app.timeutils import utcnow
from tests.conftest import csrf_from, login


def _externe(app):
    app.state.settings = type(app.state.settings)(**{**app.state.settings.__dict__, "taches_externe": True})


def test_verification_en_file_puis_executee(client, app, admin):
    _externe(app)
    login(client, "admin", "motdepasse-admin")
    jeton = csrf_from(client.get("/").text)
    lance = client.post(
        "/verification",
        data={"csrf_token": jeton},
        headers={"HX-Request": "true"},
    )
    assert lance.status_code == 200
    assert "<html" not in lance.text.lower()
    db = app.state.SessionLocal()
    try:
        assert db.scalar(select(func.count()).select_from(Tache).where(Tache.genre == "verification")) == 1
        encore = client.post(
            "/verification",
            data={"csrf_token": jeton},
            headers={"HX-Request": "true"},
        )
        assert encore.status_code == 200
        assert db.scalar(select(func.count()).select_from(Tache).where(Tache.genre == "verification")) == 1
        assert executer_suivante(db, app.state.settings) is True
        terminee = db.scalar(select(Tache).where(Tache.genre == "verification"))
        assert terminee is not None
        assert terminee.etat == "terminee"
        run = db.scalar(select(CheckRun).where(CheckRun.status == "success").order_by(CheckRun.id.desc()))
        assert run is not None
    finally:
        db.close()


def test_lancement_manuel_arrete_l_automatique(client, app, admin):
    _externe(app)
    login(client, "admin", "motdepasse-admin")
    db = app.state.SessionLocal()
    try:
        automatique = CheckRun(
            started_at=utcnow(),
            status="running",
            origin="automatique",
            computer_count=0,
            summary_json="{}",
            message="Lecture du parc",
            heartbeat_at=utcnow(),
            cancel_requested=0,
        )
        db.add(automatique)
        db.commit()
        identifiant = automatique.id
    finally:
        db.close()
    page = client.get("/")
    assert 'hx-confirm="La vérification automatique en cours sera arrêtée."' in page.text
    assert "disabled>Lancer une vérification" not in page.text
    jeton = csrf_from(page.text)
    lance = client.post("/verification", data={"csrf_token": jeton}, headers={"HX-Request": "true"})
    assert lance.status_code == 200
    assert "Arrêt demandé" in lance.text
    encore = client.post("/verification", data={"csrf_token": jeton}, headers={"HX-Request": "true"})
    assert encore.status_code == 200
    db = app.state.SessionLocal()
    try:
        cours = db.get(CheckRun, identifiant)
        assert cours is not None
        assert cours.cancel_requested == 1
        assert cours.status == "running"
        taches = list(db.scalars(select(Tache).where(Tache.genre == "verification")))
        assert len(taches) == 1
        assert "apres_automatique" in taches[0].charge
        assert executer_suivante(db, app.state.settings) is False
        db.refresh(taches[0])
        assert taches[0].etat == "en_attente"
        cours.status = "annulee"
        cours.finished_at = utcnow()
        db.commit()
        assert executer_suivante(db, app.state.settings) is True
        manuel = db.scalar(select(CheckRun).where(CheckRun.origin == "demo", CheckRun.status == "success"))
        assert manuel is not None
        assert manuel.id != identifiant
    finally:
        db.close()


def test_arret_sans_reponse_debloque_la_manuelle(app):
    _externe(app)
    db = app.state.SessionLocal()
    try:
        automatique = CheckRun(
            started_at=utcnow() - timedelta(minutes=3),
            status="running",
            origin="automatique",
            computer_count=0,
            summary_json="{}",
            message="Arrêt demandé pour lancer une vérification manuelle.",
            heartbeat_at=utcnow() - timedelta(minutes=2),
            cancel_requested=1,
        )
        db.add(automatique)
        db.commit()
        identifiant = automatique.id
        poser(db, "verification", {"remplacer": True, "apres_automatique": True}, acteur="interface")
        assert executer_suivante(db, app.state.settings) is True
        cours = db.get(CheckRun, identifiant)
        assert cours is not None
        assert cours.status == "annulee"
        manuel = db.scalar(select(CheckRun).where(CheckRun.origin == "demo", CheckRun.status == "success"))
        assert manuel is not None
    finally:
        db.close()


def test_arret_annule_la_tache(client, app, admin):
    _externe(app)
    login(client, "admin", "motdepasse-admin")
    jeton = csrf_from(client.get("/").text)
    client.post("/verification", data={"csrf_token": jeton}, headers={"HX-Request": "true"})
    arret = client.post("/verification/annuler", data={"csrf_token": jeton}, headers={"HX-Request": "true"})
    assert arret.status_code == 200
    assert "Vérification annulée" in arret.text
    db = app.state.SessionLocal()
    try:
        tache = db.scalar(select(Tache).where(Tache.genre == "verification"))
        assert tache is not None
        assert tache.etat == "annulee"
        assert executer_suivante(db, app.state.settings) is False
    finally:
        db.close()


def test_tache_bloquee_et_orpheline(app):
    db = app.state.SessionLocal()
    try:
        moment = utcnow() - timedelta(minutes=16)
        bloquee = Tache(
            genre="export",
            etat="en_cours",
            charge="{}",
            creee_at=moment,
            demarree_at=moment,
            battement_at=moment,
        )
        db.add(bloquee)
        db.commit()
        assert expirer_bloquees(db) == 1
        db.refresh(bloquee)
        assert bloquee.etat == "echec"
        assert "15 minutes" in bloquee.message

        cours = CheckRun(
            started_at=utcnow(),
            status="running",
            origin="demo",
            computer_count=0,
            summary_json="{}",
            message="en cours",
            heartbeat_at=utcnow(),
        )
        orpheline = Tache(genre="source", etat="en_cours", charge="{}", creee_at=utcnow(), demarree_at=utcnow(), battement_at=utcnow())
        db.add(cours)
        db.add(orpheline)
        db.commit()
        assert nettoyer_orphelines(db) >= 1
        db.refresh(cours)
        db.refresh(orpheline)
        assert cours.status == "error"
        assert "redémarrage" in (cours.error or "")
        assert orpheline.etat == "echec"
        assert "redémarrage" in orpheline.message
    finally:
        db.close()


def test_poser_refuse_un_genre_inconnu(app):
    db = app.state.SessionLocal()
    try:
        try:
            poser(db, "inconnu", {})
        except ValueError as exc:
            assert "inconnu" in str(exc)
        else:
            raise AssertionError("un genre inconnu doit être refusé")
    finally:
        db.close()
