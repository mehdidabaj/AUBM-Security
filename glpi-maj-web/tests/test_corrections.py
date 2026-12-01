"""Correction constatée à l'inventaire, retour de version, document périmé."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.actions.engine import follow_up_for, set_follow_up
from app.glpi.service import save_check
from app.glpi.types import AgentItem, ComputerItem, SoftwareItem
from app.models.actions import AlertDisposition, ComputedAction
from app.models.history import DocumentGenere, SoftwareChange
from app.models.inventory import CheckRun
from app.sources.cache import put_cache
from app.sources.service import load_fallback_if_needed
from app.timeutils import utcnow
from app.web.queries import actions_by_computer, dashboard
from tests.conftest import login


def _machine(version: str) -> ComputerItem:
    now = utcnow()
    return ComputerItem(
        glpi_id=40,
        name="PC-CORRECT",
        group_name="Informatique",
        location="Labo",
        computer_type="Portable",
        os_name="Windows 11",
        os_version="26H2",
        os_build="26300.9974",
        last_inventory_at=now - timedelta(hours=2),
        software=[SoftwareItem("Google Chrome", "Google", version)],
        agent=AgentItem(glpi_id=40, last_contact=now - timedelta(hours=2), version="1.21"),
    )


def _cache(db) -> None:
    load_fallback_if_needed(db)
    put_cache(
        db,
        "certfr",
        "catalog",
        {
            "cves": {
                "CVE-2026-1000": {
                    "id": "CVE-2026-1000",
                    "products": ["chrome"],
                    "cvss": 9.8,
                    "ranges": [{"kind": "lt", "high": "130.0"}],
                },
                "CVE-2026-2000": {
                    "id": "CVE-2026-2000",
                    "products": ["chrome"],
                    "cvss": 8.0,
                    "ranges": [{"kind": "lt", "high": "200.0"}],
                },
            }
        },
        origin="live",
    )


def _action(db, run: CheckRun) -> ComputedAction | None:
    return db.scalar(
        select(ComputedAction).where(
            ComputedAction.check_run_id == run.id,
            ComputedAction.glpi_computer_id == 40,
            ComputedAction.product_slug == "chrome",
        )
    )


def test_correction_confirmee_puis_reapparition(app):
    db = app.state.SessionLocal()
    try:
        _cache(db)
        premier = save_check(db, [_machine("120.0.1")], "demo")
        action = _action(db, premier)
        assert action is not None
        cle = action.action_key
        set_follow_up(db, cle, status="en_cours", technician="Nina", comment="En cours")
        deuxieme = save_check(db, [_machine("210.0.1")], "demo")
        note = db.scalar(
            select(SoftwareChange)
            .where(SoftwareChange.software_key == "chrome", SoftwareChange.note.like("Corrigé %"))
            .order_by(SoftwareChange.id.desc())
        )
        assert note is not None
        assert note.actor == "système"
        assert note.note.startswith("Corrigé et confirmé")
        assert "Inventaire du" in note.note
        assert note.previous_version.startswith("120")
        assert note.new_version.startswith("210")
        assert follow_up_for(db, cle).status == "fait"
        assert _action(db, deuxieme) is None
        assert cle not in {row.action_key for row in actions_by_computer(db, deuxieme).get(40, [])}
        indicateurs = dashboard(db, app.state.settings)
        assert indicateurs["corrections"]["dernieres"] >= 1
        assert indicateurs["corrections"]["jours"] >= 1

        troisieme = save_check(db, [_machine("120.0.1")], "demo")
        revenu = _action(db, troisieme)
        assert revenu is not None
        assert "Réapparue après correction." in revenu.explanation
        assert follow_up_for(db, cle).status == "a_faire"
        assert "réapparue après correction" in follow_up_for(db, cle).comment
    finally:
        db.close()


def test_correction_partielle_ferme_seulement_la_cve(app):
    db = app.state.SessionLocal()
    try:
        _cache(db)
        premier = save_check(db, [_machine("120.0.1")], "demo")
        action = _action(db, premier)
        assert "CVE-2026-1000" in action.cves_json
        assert "CVE-2026-2000" in action.cves_json
        db.add(
            AlertDisposition(
                fingerprint="partiel-chrome",
                product_slug="chrome",
                installed_version="120.0.1",
                cve_id="CVE-2026-1000",
                status="confirme",
            )
        )
        db.commit()
        second = save_check(db, [_machine("140.0.1")], "demo")
        reste = _action(db, second)
        assert reste is not None
        assert "CVE-2026-1000" not in reste.cves_json
        assert "CVE-2026-2000" in reste.cves_json
        assert db.scalar(select(AlertDisposition).where(AlertDisposition.cve_id == "CVE-2026-1000")).status == "corrige"
        partiel = db.scalar(select(SoftwareChange).where(SoftwareChange.note.like("Correction partielle%")))
        assert partiel is not None
        assert "CVE-2026-1000" in partiel.note
        assert partiel.actor == "système"
    finally:
        db.close()


def test_document_perime_propose_de_regenerer(client, app, admin):
    login(client, "admin", "motdepasse-admin")
    script = client.get("/postes/9/script")
    assert script.status_code == 200
    db = app.state.SessionLocal()
    try:
        ligne = db.scalar(select(DocumentGenere).where(DocumentGenere.cible == "poste:9", DocumentGenere.genre == "script"))
        assert ligne is not None
        ligne.empreinte = "perime"
        db.commit()
    finally:
        db.close()
    page = client.get("/postes/9")
    assert "Le document déjà généré ne correspond plus au plan." in page.text
    assert "Régénérer." in page.text
