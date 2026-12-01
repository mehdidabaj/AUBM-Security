from __future__ import annotations

from io import BytesIO

from openpyxl import load_workbook
from reportlab.platypus import Paragraph, Table

from app.exports.pdf import SECTIONS, story_for
from tests.conftest import login


def test_export_sans_bandeau_quand_les_jetons_sont_remplis(client, admin, app):
    from io import BytesIO

    from openpyxl import load_workbook

    from app.exports.model import build_model
    from app.exports.pdf import story_for

    login(client, "admin", "motdepasse-admin")
    app.state.settings.glpi_app_token = "jeton-app"
    app.state.settings.glpi_user_token = "jeton-user"
    classeur = client.get("/exports/excel")
    book = load_workbook(BytesIO(classeur.content))
    valeurs = [cell.value for row in book["Résumé"].iter_rows() for cell in row]
    assert "DONNÉES D'EXEMPLE" not in valeurs
    db = app.state.SessionLocal()
    try:
        story = story_for(build_model(db, app.state.settings))
    finally:
        db.close()
    textes = [item.getPlainText() for item in story if hasattr(item, "getPlainText")]
    assert "DONNÉES D'EXEMPLE" not in textes


def test_fiche_non_evalue_explique_l_action(client, admin, app):
    from sqlalchemy import select

    from app.models.inventory import ComputerRecord

    login(client, "admin", "motdepasse-admin")
    db = app.state.SessionLocal()
    try:
        poste = db.scalar(select(ComputerRecord).where(ComputerRecord.name == "PC-STOCK-01").order_by(ComputerRecord.id.desc()))
        assert poste is not None
        identifiant = poste.glpi_id
    finally:
        db.close()
    page = client.get(f"/postes/{identifiant}")
    assert page.status_code == 200
    assert "n'est pas à jour" in page.text
    assert "activer l'inventaire des logiciels dans l'agent GLPI" in page.text


def test_classeur_formules_liens_et_couleurs(client, admin):
    login(client, "admin", "motdepasse-admin")
    response = client.get("/exports/excel")
    assert response.status_code == 200
    assert "-GMT.xlsx" in response.headers["content-disposition"]
    book = load_workbook(BytesIO(response.content))
    assert book.sheetnames[:2] == ["PC – actions à faire", "Plan d'action par PC"]
    pc = book["PC – actions à faire"]
    assert pc.freeze_panes == "B2"
    assert pc.auto_filter.ref.startswith("A1:")
    assert pc["A1"].value == "Poste"
    assert "Tout est à jour ?" in [cell.value for cell in pc[1]]
    assert any(cell.hyperlink is not None and "computer.form.php?id=" in cell.hyperlink.target for row in pc.iter_rows(min_row=2) for cell in row)
    plan = book["Plan d'action par PC"]
    formula_row = next(
        row
        for row in range(2, plan.max_row + 1)
        if str(plan.cell(row, 1).value).startswith("='PC – actions à faire'!A")
    )
    headers = [cell.value for cell in plan[1]]
    assert "Dernier contact agent" in headers
    assert "Dernière mise à jour inventaire" in headers
    assert any(str(cell.value).startswith("Service :") for row in pc.iter_rows(min_col=1, max_col=1, min_row=2) for cell in row)
    todo = plan.cell(formula_row, headers.index("À faire") + 1).value
    assert "TEXTJOIN" in str(todo)
    assert "CHAR(10)" in str(todo)
    assert "Lieu" not in headers
    assert "Version agent" not in headers
    validations = list(plan.data_validations.dataValidation)
    assert validations
    assert "Listes" in validations[0].formula1
    assert book["Listes"].sheet_state == "hidden"


def test_pdf_sections_et_pied_de_page(client, admin, app):
    login(client, "admin", "motdepasse-admin")
    db = app.state.SessionLocal()
    try:
        from app.exports.model import build_model

        model = build_model(db, app.state.settings)
        story = story_for(model)
    finally:
        db.close()
    text = _plain(story)
    for title in SECTIONS:
        assert title in text
    assert "Fiche GLPI" in text
    assert "Service :" in text
    assert model["postes"]
    assert {poste["priorite"] for poste in model["postes"]} <= {"critique", "important", "faible"}
    services = [poste["service"] for poste in model["postes"]]
    assert services == sorted(services, key=str.casefold)

    response = client.get("/exports/pdf")
    assert response.status_code == 200
    assert response.content.startswith(b"%PDF")
    assert b"/Page" in response.content
    assert len(response.content) > 2000


def test_export_refuse_sans_session(client):
    response = client.get("/exports/excel", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/connexion"


def _plain(story) -> str:
    parts = []
    for item in story:
        if isinstance(item, Paragraph):
            parts.append(item.getPlainText())
        elif isinstance(item, Table):
            for row in item._cellvalues:
                for cell in row:
                    if isinstance(cell, Paragraph):
                        parts.append(cell.getPlainText())
    return "\n".join(parts)
