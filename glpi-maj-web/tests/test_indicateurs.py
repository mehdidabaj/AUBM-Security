"""Exceptions, indicateurs et rapport de direction."""

from __future__ import annotations

from datetime import timedelta
from io import BytesIO

from openpyxl import load_workbook
from sqlalchemy import func, select

from tests.conftest import login


def test_duree_plafonnee_et_reactivation(app):
    from app.actions.engine import set_alert_disposition
    from app.exceptions import reactiver_exceptions
    from app.models.actions import AlertDisposition
    from app.models.audit import AlertDecision
    from app.timeutils import utcnow

    db = app.state.SessionLocal()
    try:
        long = set_alert_disposition(
            db,
            product_slug="firefox",
            installed_version="1",
            cve_id="CVE-2099-0001",
            status="risque_accepte",
            comment="motif long",
            technician="nina",
            responsable="direction",
            jours=200,
        )
        assert long.responsable == "direction"
        assert (long.expires_at - long.updated_at).days == 90
        court = set_alert_disposition(
            db,
            product_slug="chrome",
            installed_version="1",
            cve_id="CVE-2099-0002",
            status="risque_accepte",
            comment="motif court",
            technician="nina",
            jours=30,
        )
        assert (court.expires_at - court.updated_at).days == 30
        court.expires_at = utcnow() - timedelta(days=1)
        db.commit()
        assert reactiver_exceptions(db) == 1
        db.refresh(court)
        assert court.status == "nouveau"
        decisions = list(db.scalars(select(AlertDecision).where(AlertDecision.cve_id == "CVE-2099-0002")))
        assert decisions[-1].account == "système"
        assert decisions[-1].old_status == "risque_accepte"
        assert decisions[-1].new_status == "nouveau"
        faux = set_alert_disposition(
            db,
            product_slug="winrar",
            installed_version="1",
            cve_id="CVE-2099-0003",
            status="faux_positif",
            comment="pas une faille",
            technician="nina",
        )
        assert (faux.expires_at - faux.updated_at).days == 180
        faux.expires_at = utcnow() - timedelta(days=1)
        db.commit()
        reactiver_exceptions(db)
        db.refresh(faux)
        assert faux.status == "faux_positif"
        assert db.scalar(select(AlertDisposition).where(AlertDisposition.cve_id == "CVE-2099-0001")).status == "risque_accepte"
    finally:
        db.close()


def test_indicateurs_exceptions_et_rapport_direction(client, admin, app):
    from app.models.indicateurs import IndicateurJour

    login(client, "admin", "motdepasse-admin")
    page = client.get("/indicateurs")
    assert page.status_code == 200
    assert "Conformité" in page.text
    exceptions = client.get("/exceptions")
    assert exceptions.status_code == 200
    assert "CVE-2016-2001" in exceptions.text
    pdf = client.get("/exports/direction.pdf")
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")
    assert "rapport-direction-" in pdf.headers["content-disposition"]
    assert "-GMT.pdf" in pdf.headers["content-disposition"]
    from app.exports.direction import story_direction
    from app.exports.model import build_model

    db = app.state.SessionLocal()
    try:
        story = story_direction(build_model(db, app.state.settings))
    finally:
        db.close()
    textes = [item.getPlainText() for item in story if hasattr(item, "getPlainText")]
    assert any("Rapport de direction" in ligne for ligne in textes)
    assert "DONNÉES D'EXEMPLE" in textes
    assert "winget" not in " ".join(textes).lower()
    classeur = client.get("/exports/excel")
    book = load_workbook(BytesIO(classeur.content))
    assert "Indicateurs" in book.sheetnames
    valeurs = [cell.value for row in book["Indicateurs"].iter_rows() for cell in row]
    assert "Conformité (%)" in valeurs
    db = app.state.SessionLocal()
    try:
        assert db.scalar(select(func.count()).select_from(IndicateurJour)) >= 1
    finally:
        db.close()
