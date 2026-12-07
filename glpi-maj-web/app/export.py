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
    "Version à installer",
    "Versions vulnérables",
    "Remarque",
    "Lien CERT-FR",
]
WIDTHS = [24, 50, 12, 8, 14, 30, 12, 22, 22, 32, 18, 18, 50, 40, 45]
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


SERVICE_HEADERS = [
    "Service",
    "Poste",
    "État",
    "Exploitée (KEV)",
    "Bulletin",
    "Type",
    "Date",
    "Titre",
    "Logiciel",
    "Version installée",
    "Version à installer",
    "Versions vulnérables",
    "Remarque",
    "Lien CERT-FR",
]
SERVICE_WIDTHS = [22, 22, 12, 14, 24, 8, 12, 50, 32, 18, 18, 50, 40, 45]


def _header(sheet, labels: list[str]) -> None:
    sheet.append(labels)
    for cell in sheet[sheet.max_row]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F3A5F")


def workbook_by_service(report: dict) -> bytes:
    """Classeur par service : une feuille de résumé, puis le détail poste / bulletin trié par service."""
    book = Workbook()
    summary = book.active
    summary.title = "Résumé par service"
    _header(summary, ["Service", "Postes", "Touchés", "Touchés par une faille exploitée", "À vérifier"])
    for item in report["services"]:
        summary.append([_safe(item["service"]), item["postes"], item["touches"], item["exploites"], item["a_verifier"]])
    totals = report["totals"]
    summary.append(["Total", totals["postes"], totals["touches"], totals["exploites"], totals["a_verifier"]])
    for cell in summary[summary.max_row]:
        cell.font = Font(bold=True)
    for letter, width in zip("ABCDE", (30, 10, 10, 30, 12)):
        summary.column_dimensions[letter].width = width
    summary.freeze_panes = "A2"

    from app.queries import consolidate

    synthesis = book.create_sheet("Synthèse par poste")
    _header(synthesis, ["Service", "Poste", "État", "Logiciel", "Version installée", "Version à installer", "Bulletins", "Dont exploités", "Références", "Remarque"])
    for item in report["services"]:
        for row in consolidate(report["groups"].get(item["service"], [])):
            synthesis.append([
                _safe(value) for value in (
                    item["service"], row["poste"], row["etat"], row["software"], row["version"], row["target"],
                    len(row["references"]), row["exploitees"], ", ".join(row["references"]), " ; ".join(row["reasons"]),
                )
            ])
            fill = FILLS.get(row["etat"])
            if fill:
                synthesis.cell(row=synthesis.max_row, column=3).fill = PatternFill("solid", fgColor=fill)
    for index, width in enumerate([22, 26, 12, 32, 18, 24, 10, 14, 60, 50], start=1):
        synthesis.column_dimensions[get_column_letter(index)].width = width
    synthesis.freeze_panes = "C2"
    if synthesis.max_row > 1:
        synthesis.auto_filter.ref = f"A1:J{synthesis.max_row}"

    detail = book.create_sheet("Détail par service")
    _header(detail, SERVICE_HEADERS)
    count = 0
    for item in report["services"]:
        for row in report["groups"].get(item["service"], []):
            detail.append(
                [
                    _safe(value)
                    for value in (
                        item["service"],
                        row["poste"],
                        row["etat"],
                        "Oui" if row["exploitee"] else "",
                        row["reference"],
                        row["kind"],
                        row["date"],
                        row["title"],
                        row["software"],
                        row["version"],
                        row["target"],
                        row["ranges"],
                        row["reason"],
                        row["url"],
                    )
                ]
            )
            count += 1
            fill = FILLS.get(row["etat"])
            if fill:
                detail.cell(row=detail.max_row, column=3).fill = PatternFill("solid", fgColor=fill)
            if row["exploitee"]:
                detail.cell(row=detail.max_row, column=4).font = Font(bold=True, color="5C0B0B")
    for index, width in enumerate(SERVICE_WIDTHS, start=1):
        detail.column_dimensions[get_column_letter(index)].width = width
    detail.freeze_panes = "C2"
    if count:
        detail.auto_filter.ref = f"A1:{get_column_letter(len(SERVICE_HEADERS))}{count + 1}"
    buffer = io.BytesIO()
    book.save(buffer)
    return buffer.getvalue()


HISTORY_HEADERS = ["Date (GMT)", "Changement", "Poste", "Service", "Logiciel", "Ancienne version", "Nouvelle version", "Bulletin", "Titre", "Exploitée (KEV)", "Détail"]


def workbook_history(rows, labels: dict[str, str], report: dict | None = None) -> bytes:
    """Historique : résumé par service, changements groupés par service puis par poste, et détail filtrable."""
    from openpyxl.styles import Border, Side

    from app.queries import history_report

    report = report or history_report(rows)
    colors_by_kind = {"corrige": "E3F4E8", "nouveau": "F8D7DA", "insuffisant": "FFF3CD"}
    font_by_kind = {"corrige": "1A7F37", "nouveau": "B42318", "insuffisant": "A15C00"}
    book = Workbook()

    summary = book.active
    summary.title = "Résumé par service"
    _header(summary, ["Service", "Postes concernés", "Corrigés", "Nouveaux", "Mises à jour insuffisantes", "Postes avec faille exploitée"])
    for item in report["services"]:
        summary.append([_safe(item["service"]), item["postes"], item["corrige"], item["nouveau"], item["insuffisant"], item["exploitees"]])
    totals = report["totals"]
    summary.append(["Total", totals["postes"], totals["corrige"], totals["nouveau"], totals["insuffisant"], sum(item["exploitees"] for item in report["services"])])
    for cell in summary[summary.max_row]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="EEF0F3")
    for index, width in enumerate([34, 18, 12, 12, 26, 28], start=1):
        summary.column_dimensions[get_column_letter(index)].width = width
    summary.freeze_panes = "A2"

    grouped = book.create_sheet("Changements par service")
    headers = ["Poste", "Date (GMT)", "Changement", "Logiciel", "Ancienne version", "Nouvelle version", "Bulletins CERT-FR", "Exploités (KEV)", "Détail"]
    _header(grouped, headers)
    thin = Side(style="thin", color="C9D3DF")
    for item in report["services"]:
        grouped.append([_safe(f"{item['service']}  ·  {item['postes']} poste(s) - {item['corrige']} corrigé(s), {item['nouveau']} nouveau(x), {item['insuffisant']} insuffisant(s)")])
        band = grouped.max_row
        grouped.merge_cells(start_row=band, start_column=1, end_row=band, end_column=len(headers))
        grouped.cell(row=band, column=1).font = Font(bold=True, size=12, color="FFFFFF")
        grouped.cell(row=band, column=1).fill = PatternFill("solid", fgColor="2F5D8A")
        grouped.row_dimensions[band].height = 20
        for block in item["blocks"]:
            for position, line in enumerate(block["lines"]):
                grouped.append([
                    _safe(block["poste"]) if position == 0 else "",
                    _safe(line["at"][:16]),
                    _safe(line["label"]),
                    _safe(line["software"]),
                    _safe(line["old_version"]),
                    _safe(line["new_version"]),
                    _safe(", ".join(line["references"])),
                    line["exploitees"] or "",
                    _safe(" ; ".join(line["details"])),
                ])
                current = grouped.max_row
                if position == 0:
                    grouped.cell(row=current, column=1).font = Font(bold=True)
                    for column_index in range(1, len(headers) + 1):
                        grouped.cell(row=current, column=column_index).border = Border(top=thin)
                kind_cell = grouped.cell(row=current, column=3)
                kind_cell.fill = PatternFill("solid", fgColor=colors_by_kind.get(line["kind"], "FFFFFF"))
                kind_cell.font = Font(bold=True, color=font_by_kind.get(line["kind"], "000000"))
                if line["exploitees"]:
                    grouped.cell(row=current, column=8).font = Font(bold=True, color="5C0B0B")
                for column_index in (7, 9):
                    grouped.cell(row=current, column=column_index).alignment = Alignment(wrap_text=True, vertical="top")
        grouped.append([])
    for index, width in enumerate([24, 17, 24, 32, 18, 18, 34, 14, 50], start=1):
        grouped.column_dimensions[get_column_letter(index)].width = width
    grouped.freeze_panes = "B2"

    sheet = book.create_sheet("Détail (filtrable)")
    _header(sheet, HISTORY_HEADERS)
    ordered = sorted(rows, key=lambda row: ((row["grp"] or "Sans service").lower(), row["poste"].lower(), row["at"]), reverse=False)
    for row in ordered:
        sheet.append(
            [
                _safe(value)
                for value in (
                    row["at"],
                    labels.get(row["kind"], row["kind"]),
                    row["poste"],
                    row["grp"] or "Sans service",
                    row["software"],
                    row["old_version"],
                    row["new_version"],
                    row["reference"],
                    row["title"],
                    "Oui" if row["exploitee"] else "",
                    row["detail"],
                )
            ]
        )
        fill = colors_by_kind.get(row["kind"])
        if fill:
            sheet.cell(row=sheet.max_row, column=2).fill = PatternFill("solid", fgColor=fill)
    for index, width in enumerate([19, 24, 22, 22, 32, 18, 18, 24, 50, 14, 45], start=1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    sheet.freeze_panes = "A2"
    if rows:
        sheet.auto_filter.ref = f"A1:K{len(rows) + 1}"
    buffer = io.BytesIO()
    book.save(buffer)
    return buffer.getvalue()


def workbook_coverage(items: list[dict]) -> bytes:
    """Logiciels non couverts par les sources, pour choisir les sites d'éditeurs à ajouter."""
    book = Workbook()
    sheet = book.active
    sheet.title = "Logiciels non couverts"
    _header(sheet, ["Logiciel", "Éditeur", "Postes", "Versions installées", "Noms dans GLPI", "Connu du catalogue"])
    for item in items:
        sheet.append(
            [
                _safe(item["software"]),
                _safe(item["publisher"]),
                item["postes"],
                _safe(", ".join(item["versions"][:10]) + (" …" if len(item["versions"]) > 10 else "")),
                _safe(" | ".join(item["names"][:5])),
                "Oui" if item["catalogue"] else "",
            ]
        )
    for index, width in enumerate([34, 26, 9, 40, 50, 18], start=1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    sheet.freeze_panes = "A2"
    if items:
        sheet.auto_filter.ref = f"A1:F{len(items) + 1}"
    buffer = io.BytesIO()
    book.save(buffer)
    return buffer.getvalue()
