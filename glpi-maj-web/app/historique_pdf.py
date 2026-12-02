"""Historique des changements en PDF : résumé par service, puis un bloc par poste dans chaque service."""

from __future__ import annotations

import io
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.rapport_pdf import BLEU, EXPLOITEE, GRIS, _gmt, _text

VERT = colors.HexColor("#1A7F37")
ROUGE = colors.HexColor("#B42318")
ORANGE = colors.HexColor("#A15C00")
KIND_COLORS = {"corrige": VERT, "nouveau": ROUGE, "insuffisant": ORANGE}
KIND_TINTS = {"corrige": colors.HexColor("#E3F4E8"), "nouveau": colors.HexColor("#FDE8E7"), "insuffisant": colors.HexColor("#FFF1DB")}
PERIODS = {7: "7 derniers jours", 30: "30 derniers jours", 90: "90 derniers jours", 365: "12 derniers mois"}


def _plural(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count <= 1 else plural}"


def build(report: dict, filters: dict) -> bytes:
    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    normal = ParagraphStyle("normal", parent=styles["Normal"], fontName="Helvetica", fontSize=8, leading=10, alignment=TA_LEFT)
    small = ParagraphStyle("small", parent=normal, fontSize=7, leading=8.5, textColor=colors.HexColor("#5F6B7A"))
    title = ParagraphStyle("title", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=16, textColor=BLEU, alignment=TA_LEFT, spaceAfter=4)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12, textColor=BLEU, spaceBefore=6, spaceAfter=4)
    service_title = ParagraphStyle("service", parent=h2, fontSize=15, spaceBefore=0, spaceAfter=2)
    poste_title = ParagraphStyle("poste", parent=normal, fontName="Helvetica-Bold", fontSize=9.5, textColor=colors.white, leading=12)
    poste_info = ParagraphStyle("posteinfo", parent=normal, fontSize=8, textColor=colors.HexColor("#DDE6F2"), leading=10, alignment=2)
    column = ParagraphStyle("column", parent=normal, fontName="Helvetica-Bold", fontSize=7.5, textColor=BLEU, leading=9)
    now = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M GMT")

    def on_page(canvas, document) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#5F6B7A"))
        canvas.drawString(12 * mm, 7 * mm, f"Suivi des mises à jour du parc - historique des changements - édité le {now}")
        canvas.drawRightString(document.pagesize[0] - 12 * mm, 7 * mm, f"Page {document.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(
        buffer, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm, topMargin=12 * mm, bottomMargin=14 * mm,
        title="Historique des changements par service", author="Suivi des mises à jour du parc",
    )
    story = []
    heading = "Historique des changements par service"
    if filters.get("service"):
        heading += f" : {filters['service']}"
    story.append(Paragraph(_text(heading), title))
    scope = [f"Période : {PERIODS.get(filters.get('jours'), str(filters.get('jours')) + ' jours')}"]
    if filters.get("type"):
        scope.append(f"changements : {filters['type']}")
    if filters.get("q"):
        scope.append(f"recherche : « {filters['q']} »")
    story.append(Paragraph(
        _text(" - ".join(scope) + ". ")
        + _text("À chaque vérification, le résultat est comparé au précédent. Corrigé : le poste n'est plus vulnérable "
                "(mise à jour manuelle ou automatique remontée par GLPI). Nouveau : le poste vient d'être touché. "
                "Mise à jour insuffisante : la version a changé mais reste vulnérable."),
        small,
    ))
    story.append(Spacer(1, 4 * mm))

    totals = report["totals"]
    rows = [["Service", "Postes concernés", "Corrigés", "Nouveaux", "Mises à jour insuffisantes", "Postes avec faille exploitée"]]
    for item in report["services"]:
        rows.append([Paragraph(_text(item["service"]), normal), item["postes"], item["corrige"], item["nouveau"], item["insuffisant"], item["exploitees"]])
    rows.append(["Total", totals["postes"], totals["corrige"], totals["nouveau"], totals["insuffisant"], sum(item["exploitees"] for item in report["services"])])
    summary = Table(rows, colWidths=[85 * mm, 30 * mm, 25 * mm, 25 * mm, 45 * mm, 45 * mm], repeatRows=1, hAlign="LEFT")
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BLEU),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
        ("BACKGROUND", (0, -1), (-1, -1), GRIS),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#DDE3EA")),
        ("TEXTCOLOR", (2, 1), (2, -1), VERT),
        ("TEXTCOLOR", (3, 1), (3, -1), ROUGE),
        ("TEXTCOLOR", (4, 1), (4, -1), ORANGE),
        ("TEXTCOLOR", (5, 1), (5, -1), EXPLOITEE),
    ]))
    story.append(Paragraph("Résumé par service", h2))
    story.append(summary)

    widths = [24 * mm, 36 * mm, 55 * mm, 50 * mm, 52 * mm, 56 * mm]
    for item in report["services"]:
        story.append(PageBreak())
        story.append(Paragraph(_text(item["service"]), service_title))
        chips = Table([[
            Paragraph(f"<b>{item['postes']}</b> poste(s) concerné(s)", normal),
            Paragraph(f'<font color="#1A7F37"><b>{item["corrige"]}</b> corrigé(s)</font>', normal),
            Paragraph(f'<font color="#B42318"><b>{item["nouveau"]}</b> nouveau(x)</font>', normal),
            Paragraph(f'<font color="#A15C00"><b>{item["insuffisant"]}</b> mise(s) à jour insuffisante(s)</font>', normal),
        ]], colWidths=[50 * mm, 35 * mm, 35 * mm, 60 * mm], hAlign="LEFT")
        chips.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), GRIS),
            ("BOX", (0, 0), (-1, -1), 0.3, colors.HexColor("#DDE3EA")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(chips)
        story.append(Spacer(1, 4 * mm))
        for block in item["blocks"]:
            summary_parts = []
            if block["corrige"]:
                summary_parts.append(_plural(block["corrige"], "corrigé", "corrigés"))
            if block["nouveau"]:
                summary_parts.append(_plural(block["nouveau"], "nouveau", "nouveaux"))
            if block["insuffisant"]:
                summary_parts.append(_plural(block["insuffisant"], "mise à jour insuffisante", "mises à jour insuffisantes"))
            if block["exploitees"]:
                header_color = EXPLOITEE
            elif block["nouveau"] or block["insuffisant"]:
                header_color = ROUGE if block["nouveau"] else ORANGE
            else:
                header_color = VERT
            data = [
                [Paragraph(_text(block["poste"]), poste_title), "", "", Paragraph(_text(" · ".join(summary_parts)), poste_info), "", ""],
                [Paragraph(label, column) for label in ("Date (GMT)", "Changement", "Logiciel", "Version", "Bulletins CERT-FR", "Détail")],
            ]
            style = [
                ("SPAN", (0, 0), (2, 0)),
                ("SPAN", (3, 0), (5, 0)),
                ("BACKGROUND", (0, 0), (-1, 0), header_color),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#E8EEF6")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("VALIGN", (0, 0), (-1, 0), "MIDDLE"),
                ("LINEBELOW", (0, 1), (-1, -1), 0.3, colors.HexColor("#DDE3EA")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#C9D3DF")),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, 0), 5),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 5),
            ]
            for position, line in enumerate(block["lines"], start=2):
                old, new = line["old_version"], line["new_version"]
                if old and new and old != new:
                    version = f'{_text(old)} <font color="#5F6B7A">→</font> <b>{_text(new)}</b>'
                else:
                    version = _text(new or old or "-")
                count = len(line["references"])
                bulletins = f"<b>{count} bulletin{'s' if count > 1 else ''}</b>"
                if line["exploitees"]:
                    bulletins += f' dont <font color="#5C0B0B"><b>{line["exploitees"]} exploité{"s" if line["exploitees"] > 1 else ""}</b></font>'
                shown = line["references"][:3]
                bulletins += "<br/>" + ", ".join(_text(reference) for reference in shown)
                if count > len(shown):
                    bulletins += f" et {count - len(shown)} autre(s)"
                color = KIND_COLORS.get(line["kind"], BLEU).hexval()[2:]
                data.append([
                    Paragraph(_text(_gmt(line["at"]).replace(" GMT", "")), normal),
                    Paragraph(f'<font color="#{color}"><b>{_text(line["label"])}</b></font>', normal),
                    Paragraph(_text(line["software"]), normal),
                    Paragraph(version, normal),
                    Paragraph(bulletins, small),
                    Paragraph(_text(" ; ".join(line["details"])), small),
                ])
                style.append(("BACKGROUND", (1, position), (1, position), KIND_TINTS.get(line["kind"], GRIS)))
            table = Table(data, colWidths=widths, repeatRows=2, hAlign="LEFT")
            table.setStyle(TableStyle(style))
            story.append(KeepTogether([table, Spacer(1, 3.5 * mm)]))
    if not report["services"]:
        story.append(Spacer(1, 6 * mm))
        story.append(Paragraph("Aucun changement sur cette période. Les changements sont enregistrés à partir de la deuxième vérification.", normal))
    document.build(story, onFirstPage=on_page, onLaterPages=on_page)
    return buffer.getvalue()
