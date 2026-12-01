from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.actions.engine import priority_of, set_alert_disposition
from app.actions.rules import PARTITION
from app.glpi.service import latest_successful, save_check
from app.sources.service import load_fallback_if_needed
from app.glpi.types import AgentItem, ComputerItem, SoftwareItem
from app.models.actions import AlertDisposition
from app.models.audit import AlertDecision
from app.timeutils import utcnow
from app.web.queries import dashboard
from tests.conftest import login


def _poste(**overrides) -> ComputerItem:
    now = utcnow()
    data = dict(
        glpi_id=1,
        name="PC-A",
        group_name="Informatique",
        location="",
        computer_type="Portable",
        os_name="Windows 11",
        os_version="26H2",
        os_build="26300.9974",
        last_inventory_at=now - timedelta(days=1),
        software=[SoftwareItem("Mozilla Firefox", "Mozilla", "160.0.1")],
        agent=AgentItem(glpi_id=1, last_contact=now - timedelta(days=1), version="1.21"),
    )
    data.update(overrides)
    return ComputerItem(**data)


def test_repartition_somme_debian_et_poste_vide(app):
    db = app.state.SessionLocal()
    try:
        load_fallback_if_needed(db)
        machines = [
            _poste(glpi_id=1, name="PC-COURANT"),
            _poste(
                glpi_id=2,
                name="SRV-DEBIAN",
                computer_type="Serveur",
                os_name="Debian",
                os_version="12",
                os_build="",
                software=[],
            ),
            _poste(glpi_id=3, name="PC-VIDE", software=[], os_name="Windows 11", os_version="26H2", os_build="26300.9974"),
        ]
        save_check(db, machines, "demo")
        board = dashboard(db, app.state.settings)
        parts = board["repartition"]
        assert sum(parts[key] for key in PARTITION) == board["analyses"] == 3
        assert parts["non_evalue"] == 2
        assert parts["a_jour"] == 1
        run = latest_successful(db)
        by_name = {computer.name: computer.glpi_id for computer in run.computers}
        grouped = {}
        from app.models.actions import ComputedAction

        for row in db.scalars(select(ComputedAction).where(ComputedAction.check_run_id == run.id)):
            grouped.setdefault(row.glpi_computer_id, []).append(row)
        assert priority_of(grouped[by_name["SRV-DEBIAN"]]) == "non_evalue"
        assert priority_of(grouped[by_name["PC-VIDE"]]) == "non_evalue"
        assert priority_of(grouped.get(by_name["PC-COURANT"], [])) == "a_jour"
    finally:
        db.close()


def test_trois_decisions_successives_sont_conservees(app):
    db = app.state.SessionLocal()
    try:
        set_alert_disposition(
            db,
            product_slug="firefox",
            installed_version="115.0",
            cve_id="CVE-2024-0001",
            status="confirme",
            comment="vu",
            technician="nina",
        )
        set_alert_disposition(
            db,
            product_slug="firefox",
            installed_version="115.0",
            cve_id="CVE-2024-0001",
            status="a_verifier",
            comment="à recouper",
            technician="nina",
        )
        set_alert_disposition(
            db,
            product_slug="firefox",
            installed_version="115.0",
            cve_id="CVE-2024-0001",
            status="risque_accepte",
            comment="accepté",
            technician="nina",
        )
        rows = list(db.scalars(select(AlertDecision).order_by(AlertDecision.id)))
        assert [(row.old_status, row.new_status, row.account) for row in rows] == [
            ("", "confirme", "nina"),
            ("confirme", "a_verifier", "nina"),
            ("a_verifier", "risque_accepte", "nina"),
        ]
        current = db.scalar(select(AlertDisposition))
        assert current.status == "risque_accepte"
    finally:
        db.close()


def test_correction_automatique_est_signee_systeme(app):
    db = app.state.SessionLocal()
    try:
        set_alert_disposition(
            db,
            product_slug="firefox",
            installed_version="115.0",
            cve_id="CVE-2024-0002",
            status="confirme",
            technician="nina",
        )
        save_check(db, [_poste(software=[SoftwareItem("Mozilla Firefox", "Mozilla", "160.0.1")])], "demo")
        rows = list(db.scalars(select(AlertDecision).order_by(AlertDecision.id)))
        assert rows[-1].new_status == "corrige"
        assert rows[-1].account == "système"
        assert rows[-1].old_status == "confirme"
    finally:
        db.close()


def test_journal_audit_reserve_a_l_admin(client, app):
    from app.auth.service import create_user

    db = app.state.SessionLocal()
    try:
        create_user(db, "admin", "motdepasse-admin", "admin")
        create_user(db, "tech", "motdepasse-tech", "technicien")
    finally:
        db.close()
    login(client, "tech", "motdepasse-tech")
    refused = client.get("/audit")
    assert refused.status_code == 403
    login(client, "admin", "motdepasse-admin")
    page = client.get("/audit")
    assert page.status_code == 200
    assert "Compte créé" in page.text
