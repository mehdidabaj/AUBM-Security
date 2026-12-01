from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.models.audit import AuditEvent
from app.sources.cache import put_cache
from app.sources.schedule import actualiser_sources_dues, sources_planifiees
from app.timeutils import utcnow
from tests.conftest import csrf_from, login


def _remplir(db, moment, ages: dict[str, int]) -> None:
    for source in sources_planifiees():
        put_cache(db, source, "catalogue", {"ok": True}, now=moment - timedelta(hours=ages.get(source, 0)))


def test_passage_horaire_sans_actualisation_si_caches_valides(app):
    db = app.state.SessionLocal()
    moment = utcnow()
    appels: list[str] = []
    try:
        _remplir(db, moment, {})

        def collecteur(_db, _settings, source, _moment):
            appels.append(source)

        bilan = actualiser_sources_dues(
            db,
            app.state.settings,
            now=moment + timedelta(hours=1),
            collecteur=collecteur,
        )
    finally:
        db.close()
    assert appels == []
    assert set(bilan["cache"]) == set(sources_planifiees())
    assert bilan["actualisees"] == []


def test_certfr_apres_4h_mais_pas_msrc(app):
    db = app.state.SessionLocal()
    moment = utcnow()
    appels: list[str] = []
    try:
        _remplir(db, moment, {"certfr": 5, "msrc": 5})

        def collecteur(_db, _settings, source, _moment):
            appels.append(source)

        actualiser_sources_dues(db, app.state.settings, now=moment, collecteur=collecteur)
    finally:
        db.close()
    assert appels == ["certfr"]


def test_echec_retente_puis_plafonne_a_trois(app):
    db = app.state.SessionLocal()
    moment = utcnow()
    appels: list[str] = []
    try:
        _remplir(db, moment, {"certfr": 5})

        def collecteur(_db, _settings, source, _moment):
            appels.append(source)
            if source == "certfr":
                raise RuntimeError("source injoignable")

        for decalage in range(4):
            actualiser_sources_dues(
                db,
                app.state.settings,
                now=moment + timedelta(hours=decalage),
                collecteur=collecteur,
            )
    finally:
        db.close()
    assert appels.count("certfr") == 3


def test_demarrage_saute_une_verification_recente(client, app):
    from app.glpi.service import latest_successful, run_scheduled_verification

    db = app.state.SessionLocal()
    try:
        precedente = latest_successful(db)
        assert precedente is not None
        precedente.finished_at = utcnow()
        db.commit()
        assert run_scheduled_verification(db, app.state.settings, demarrage=True) == "recente"
    finally:
        db.close()


def test_bouton_actualiser_maintenant(client, app, monkeypatch):
    from app.auth.service import create_user
    from app.models.audit import AuditEvent

    appels: list[str] = []

    def collecteur(_db, _settings, source, _moment):
        appels.append(source)

    monkeypatch.setattr("app.sources.schedule.collecteur_reel", collecteur)
    db = app.state.SessionLocal()
    try:
        create_user(db, "tech", "motdepasse-tech", "technicien")
        create_user(db, "lecteur", "motdepasse-lecteur", "lecture")
        put_cache(db, "certfr", "catalogue", {"ok": True}, now=utcnow())
    finally:
        db.close()

    assert login(client, "lecteur", "motdepasse-lecteur").status_code == 303
    page = client.get("/sources")
    jeton = csrf_from(page.text)
    refuse = client.post("/sources/certfr/actualiser", data={"csrf_token": jeton}, follow_redirects=False)
    assert refuse.status_code == 403

    client.cookies.clear()
    assert login(client, "tech", "motdepasse-tech").status_code == 303
    page = client.get("/sources")
    assert "Actualiser maintenant" in page.text
    assert "Prochaine actualisation (heure GMT)" in page.text
    jeton = csrf_from(page.text)
    fait = client.post("/sources/certfr/actualiser", data={"csrf_token": jeton}, follow_redirects=False)
    assert fait.status_code == 303
    assert appels == ["certfr"]
    db = app.state.SessionLocal()
    try:
        lignes = db.scalars(select(AuditEvent)).all()
        assert any(ligne.summary == "Actualisation manuelle de certfr." for ligne in lignes)
    finally:
        db.close()
