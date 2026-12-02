from __future__ import annotations

from io import BytesIO

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation
from sqlalchemy.orm import Session

from app.config import Settings
from app.exports.model import build_model
from app.presentation import FONDS, texte_badge

SHEET_PC = "PC – actions à faire"
SHEET_PLAN = "Plan d'action par PC"

HEADER_FILL = PatternFill("solid", fgColor="1B2832")
HEADER_FONT = Font(color="FFFFFF", bold=True, name="Calibri")
FILLS = {cle: PatternFill("solid", fgColor=fond) for cle, fond in FONDS.items()}
LINK_FONT = Font(color="0F6E6B", underline="single", name="Calibri")
WRAP = Alignment(wrap_text=True, vertical="center")

FIXED = [
    "Poste",
    "Service",
    "Dernière modification GLPI",
    "Dernière mise à jour inventaire",
    "Dernier contact agent",
    "Tout est à jour ?",
    "Priorité",
    "Nombre d'actions",
    "Autres actions",
    "Inventaire ancien",
    "Raison",
    "Lien GLPI",
]
SERVICE_FILL = PatternFill("solid", fgColor="E7EEF3")
SERVICE_FONT = Font(bold=True, color="1B2832", name="Calibri")


def build_workbook(db: Session, settings: Settings) -> bytes:
    model = build_model(db, settings)
    book = Workbook()
    sheet = book.active
    sheet.title = SHEET_PC
    labels = [item["label"] for item in model["produits"]]
    headers = FIXED + labels
    sheet.append(headers)
    pc_rows = _write_postes(sheet, model, headers)
    _decorate(sheet, len(headers), pc_rows[-1] if pc_rows else 1)
    _extra(sheet, "À vérifier", model.get("a_verifier") or [], model)
    _extra(sheet, "Non évalué", model.get("non_evalue") or [], model)
    _plan(book, model, pc_rows)
    _resume(book, model)
    _indicateurs(book, db)
    _lists(book)
    buffer = BytesIO()
    book.save(buffer)
    return buffer.getvalue()


def _extra(sheet, title: str, postes: list[dict], model: dict) -> None:
    sheet.append([])
    sheet.append([title])
    banner = sheet.cell(sheet.max_row, 1)
    banner.font = SERVICE_FONT
    banner.fill = SERVICE_FILL
    if not postes:
        sheet.append(["Aucun poste."])
        return
    _write_group(sheet, postes, model)


def _resume(book: Workbook, model: dict) -> None:
    sheet = book.create_sheet("Résumé")
    chiffres = model["chiffres"]
    if model.get("exemple"):
        sheet.append(["DONNÉES D'EXEMPLE"])
    sheet.append(["Indicateur", "Nombre"])
    for label, key in (
        ("Postes analysés", "analyses"),
        ("Critiques", "critiques"),
        ("Importants", "importants"),
        ("Faibles", "faibles"),
        ("À vérifier", "a_verifier"),
        ("Non évalués", "non_evalue"),
        ("À jour", "a_jour"),
        ("Actions", "actions"),
    ):
        sheet.append([label, chiffres.get(key, 0)])


def _indicateurs(book: Workbook, db: Session) -> None:
    from sqlalchemy import select

    from app.glpi.service import latest_successful
    from app.indicateurs import enregistrer_jour
    from app.models.indicateurs import IndicateurJour
    from app.timeutils import utcnow

    sheet = book.create_sheet("Indicateurs")
    sheet.append(["Indicateur", "Valeur"])
    run = latest_successful(db)
    if run is None:
        sheet.append(["Aucune vérification", ""])
        return
    jour = (run.finished_at or utcnow()).strftime("%Y-%m-%d")
    ligne = db.scalar(select(IndicateurJour).where(IndicateurJour.jour == jour))
    if ligne is None:
        ligne = enregistrer_jour(db, run)
        db.commit()
    for libelle, valeur in (
        ("Jour GMT", ligne.jour),
        ("Postes analysés", ligne.analyses),
        ("Conformité (%)", ligne.conformite),
        ("Couverture (%)", ligne.couverture),
        ("Âge moyen des failles (jours)", ligne.age_moyen),
        ("Retards", ligne.retards),
        ("Corrections automatiques du jour", ligne.corrections),
        ("MTTR critique (jours)", ligne.mttr_critique if ligne.mttr_critique is not None else "—"),
        ("MTTR important (jours)", ligne.mttr_important if ligne.mttr_important is not None else "—"),
        ("MTTR faible (jours)", ligne.mttr_faible if ligne.mttr_faible is not None else "—"),
    ):
        sheet.append([libelle, valeur])


def _write_group(sheet, postes: list[dict], model: dict) -> None:
    last_service = None
    width = len(FIXED) + len(model["produits"])
    for poste in postes:
        if poste["service"] != last_service:
            sheet.append([f"Service : {poste['service']}"])
            row = sheet.max_row
            sheet.merge_cells(start_row=row, start_column=1, end_row=row, end_column=width)
            banner = sheet.cell(row, 1)
            banner.font = SERVICE_FONT
            banner.fill = SERVICE_FILL
            last_service = poste["service"]
        values = [
            poste["nom"],
            poste["service"],
            poste["inventaire"],
            poste["inventaire_maj"],
            poste["agent"],
            poste["a_jour"],
            texte_badge(poste["priorite"]),
            poste["nombre"],
            poste["autres"],
            poste["inventaire_ancien"],
            poste["raison"],
            poste["lien"],
        ]
        for product in model["produits"]:
            cell = poste["cellules"].get(product["slug"])
            values.append(cell["texte"] if cell else "")
        sheet.append(values)


def _write_postes(sheet, model: dict, headers: list[str]) -> list[int]:
    row = 2
    pc_rows: list[int] = []
    last_service = None
    for poste in model["postes"]:
        if poste["service"] != last_service:
            sheet.append([f"Service : {poste['service']}"])
            sheet.merge_cells(start_row=row, start_column=1, end_row=row, end_column=len(headers))
            banner = sheet.cell(row, 1)
            banner.font = SERVICE_FONT
            banner.fill = SERVICE_FILL
            row += 1
            last_service = poste["service"]
        values = [
            poste["nom"],
            poste["service"],
            poste["inventaire"],
            poste["inventaire_maj"],
            poste["agent"],
            poste["a_jour"],
            texte_badge(poste["priorite"]),
            poste["nombre"],
            poste["autres"],
            poste["inventaire_ancien"],
            poste["raison"],
            poste["lien"],
        ]
        for product in model["produits"]:
            cell = poste["cellules"].get(product["slug"])
            values.append(cell["texte"] if cell else "")
        sheet.append(values)
        _paint(sheet, row, poste, len(FIXED), model["produits"])
        link = sheet.cell(row, FIXED.index("Lien GLPI") + 1)
        link.hyperlink = poste["lien"]
        link.font = LINK_FONT
        pc_rows.append(row)
        row += 1
    return pc_rows


def _paint(sheet, row: int, poste: dict, fixed: int, produits: list[dict]) -> None:
    priority = sheet.cell(row, FIXED.index("Priorité") + 1)
    fill = FILLS.get(poste["priorite"])
    if fill is not None:
        priority.fill = fill
    up = sheet.cell(row, FIXED.index("Tout est à jour ?") + 1)
    up.fill = FILLS["a_jour"] if poste["a_jour"] == "Oui" else FILLS["important"]
    for offset, product in enumerate(produits, start=fixed + 1):
        cell_data = poste["cellules"].get(product["slug"])
        if not cell_data:
            continue
        cell = sheet.cell(row, offset)
        cell.fill = FILLS.get(cell_data["severite"], FILLS["a_jour"])
        cell.alignment = WRAP
        if cell_data["url"]:
            cell.hyperlink = cell_data["url"]
            cell.font = LINK_FONT


def _decorate(sheet, columns: int, rows: int) -> None:
    for cell in sheet[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(wrap_text=True, vertical="center")
    sheet.freeze_panes = "B2"
    sheet.auto_filter.ref = f"A1:{get_column_letter(columns)}{max(rows + 1, 2)}"
    sheet.row_dimensions[1].height = 30
    for index in range(1, columns + 1):
        sheet.column_dimensions[get_column_letter(index)].width = 22
    sheet.column_dimensions["A"].width = 18
    sheet.column_dimensions["J"].width = 36


def _plan(book: Workbook, model: dict, pc_rows: list[int]) -> None:
    sheet = book.create_sheet(SHEET_PLAN)
    headers = FIXED + ["À faire", "État", "Technicien", "Date"]
    sheet.append(headers)
    product_count = len(model["produits"])
    first_product = len(FIXED) + 1
    plan_row = 2
    data_rows: list[int] = []
    last_service = None
    for source_row, poste in zip(pc_rows, model["postes"]):
        if poste["service"] != last_service:
            sheet.append([f"Service : {poste['service']}"])
            sheet.merge_cells(start_row=plan_row, start_column=1, end_row=plan_row, end_column=len(headers))
            banner = sheet.cell(plan_row, 1)
            banner.font = SERVICE_FONT
            banner.fill = SERVICE_FILL
            plan_row += 1
            last_service = poste["service"]
        for column in range(1, len(FIXED) + 1):
            letter = get_column_letter(column)
            cell = sheet.cell(plan_row, column)
            cell.value = f"='{SHEET_PC}'!{letter}{source_row}"
            if column == FIXED.index("Lien GLPI") + 1:
                cell.value = f'=HYPERLINK(\'{SHEET_PC}\'!{letter}{source_row},\'{SHEET_PC}\'!{letter}{source_row})'
                cell.font = LINK_FONT
        todo = sheet.cell(plan_row, len(FIXED) + 1)
        todo.value = _textjoin(source_row, first_product, product_count)
        todo.alignment = WRAP
        sheet.cell(plan_row, len(FIXED) + 2).value = "À faire"
        data_rows.append(plan_row)
        plan_row += 1
    _decorate(sheet, len(headers), plan_row - 1)
    sheet.column_dimensions[get_column_letter(len(FIXED) + 1)].width = 42
    if data_rows:
        validation = DataValidation(type="list", formula1="=Listes!$A$1:$A$3", allow_blank=False)
        validation.error = "Choisissez À faire, En cours ou Fait."
        validation.errorTitle = "État"
        column = get_column_letter(len(FIXED) + 2)
        for row in data_rows:
            validation.add(f"{column}{row}")
        sheet.add_data_validation(validation)


def _textjoin(row: int, first: int, count: int) -> str:
    if count == 0:
        return '=""'
    parts = []
    for offset in range(count):
        letter = get_column_letter(first + offset)
        ref = f"'{SHEET_PC}'!{letter}{row}"
        header = f"'{SHEET_PC}'!{letter}$1"
        parts.append(f'IF({ref}="","",{header}&" : "&{ref})')
    return "=TEXTJOIN(CHAR(10),TRUE," + ",".join(parts) + ")"


def _lists(book: Workbook) -> None:
    sheet = book.create_sheet("Listes")
    for index, value in enumerate(("À faire", "En cours", "Fait"), start=1):
        sheet.cell(index, 1).value = value
    sheet.sheet_state = "hidden"
