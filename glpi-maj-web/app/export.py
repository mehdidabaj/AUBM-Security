"""Export Excel : une ligne par couple bulletin / poste."""

from __future__ import annotations

import io

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

HEADERS = [
    "Référence",
    "Titre",
    "Date (GMT)",
    "Type",
    "Exploitée (KEV)",
    "CVE",
    "État",
    "Poste",
    "Service",
    "Logiciel",
    "Version installée",
    "Versions vulnérables",
    "Remarque",
    "Lien CERT-FR",
]
WIDTHS = [24, 50, 12, 8, 14, 30, 12, 22, 22, 32, 18, 50, 40, 45]
FILLS = {"Touché": "F8D7DA", "À vérifier": "FFF3CD"}


def _safe(value: object) -> str:
    """Empêche Excel d'interpréter une cellule comme une formule."""
    text = "" if value is None else str(value)
    if text[:1] in {"=", "+", "-", "@"}:
        return "'" + text
    return text


def workbook(rows: list[list[str]]) -> bytes:
    book = Workbook()
    sheet = book.active
    sheet.title = "Bulletins et postes"
    sheet.append(HEADERS)
    for cell in sheet[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F3A5F")
        cell.alignment = Alignment(vertical="center")
    for row in rows:
        sheet.append([_safe(value) for value in row])
        fill = FILLS.get(row[6])
        if fill:
            sheet.cell(row=sheet.max_row, column=7).fill = PatternFill("solid", fgColor=fill)
    for index, width in enumerate(WIDTHS, start=1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    sheet.freeze_panes = "A2"
    if rows:
        sheet.auto_filter.ref = f"A1:{get_column_letter(len(HEADERS))}{len(rows) + 1}"
    buffer = io.BytesIO()
    book.save(buffer)
    return buffer.getvalue()
