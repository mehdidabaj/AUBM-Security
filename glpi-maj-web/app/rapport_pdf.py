"""Rapport PDF regroupé par service : résumé, puis postes touchés et à vérifier de chaque service."""

from __future__ import annotations

import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

BLEU = colors.HexColor("#1F3A5F")
ROUGE = colors.HexColor("#B42318")
ROUGE_CLAIR = colors.HexColor("#FDE8E7")
ORANGE_CLAIR = colors.HexColor("#FFF1DB")
EXPLOITEE = colors.HexColor("#5C0B0B")
GRIS = colors.HexColor("#EEF0F3")


def _text(value: object) -> str:
    """Texte sûr pour Paragraph et pour les polices standard (accents français conservés)."""
    raw = "" if value is None else str(value)
    raw = raw.replace("’", "'").replace("–", "-").replace("—", "-").replace(" ", " ")
    raw = raw.encode("cp1252", "replace").decode("cp1252")
    return escape(raw)


def _gmt(value: str) -> str:
    try:
        return datetime.strptime(value[:19], "%Y-%m-%d %H:%M:%S").strftime("%d/%m/%Y %H:%M GMT")
    except (TypeError, ValueError):
        return value or "-"


def _jour(value: str) -> str:
    try:
        return datetime.strptime(value[:10], "%Y-%m-%d").strftime("%d/%m/%Y")
    except (TypeError, ValueError):
        return value or ""


def build(report: dict) -> bytes:
    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    normal = ParagraphStyle("normal", parent=styles["Normal"], fontName="Helvetica", fontSize=8, leading=10, alignment=TA_LEFT)
    small = ParagraphStyle("small", parent=normal, fontSize=7, leading=8.5, textColor=colors.HexColor("#5F6B7A"))
    title = ParagraphStyle("title", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=16, textColor=BLEU, alignment=TA_LEFT, spaceAfter=4)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12, textColor=BLEU, spaceBefore=6, spaceAfter=4)
    header_cell = ParagraphStyle("header", parent=normal, fontName="Helvetica-Bold", textColor=colors.white)

    now = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M GMT")

    def on_page(canvas, document) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#5F6B7A"))
        canvas.drawString(12 * mm, 7 * mm, f"Suivi des mises à jour du parc - rapport par service - édité le {now}")
        canvas.drawRightString(document.pagesize[0] - 12 * mm, 7 * mm, f"Page {document.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        leftMargin=12 * mm,
        rightMargin=12 * mm,
        topMargin=12 * mm,
        bottomMargin=14 * mm,
        title="Rapport des vulnérabilités par service",
        author="Suivi des mises à jour du parc",
    )
    story = []
    heading = "Vulnérabilités du parc par service"
    if report.get("filtre_service"):
        heading += f" : {report['filtre_service']}"
    story.append(Paragraph(_text(heading), title))
    story.append(
        Paragraph(
            _text(
                f"Résultats de la vérification du {_gmt(report.get('resultats_du', ''))} - "
                f"bulletins CERT-FR du {_gmt(report.get('certfr_mis_a_jour', ''))}. "
                "Une ligne par poste et par logiciel : les bulletins concernés sont regroupés et la version à installer "
                "est la plus récente demandée. « Exploité » : CVE présente dans le catalogue CISA KEV des failles activement exploitées."
            ),
            small,
        )
    )
    story.append(Spacer(1, 4 * mm))

    totals = report["totals"]
    summary_rows = [["Service", "Postes", "Touchés", "Touchés par une faille exploitée", "À vérifier"]]
    for item in report["services"]:
        summary_rows.append([Paragraph(_text(item["service"]), normal), item["postes"], item["touches"], item["exploites"], item["a_verifier"]])
    summary_rows.append(["Total", totals["postes"], totals["touches"], totals["exploites"], totals["a_verifier"]])
    summary = Table(summary_rows, colWidths=[95 * mm, 25 * mm, 25 * mm, 55 * mm, 25 * mm], repeatRows=1)
    summary.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), BLEU),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
                ("BACKGROUND", (0, -1), (-1, -1), GRIS),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ALIGN", (1, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#DDE3EA")),
            ]
        )
    )
    story.append(Paragraph("Résumé par service", h2))
    story.append(summary)

    from app.queries import consolidate

    widths = [40 * mm, 18 * mm, 46 * mm, 30 * mm, 38 * mm, 56 * mm, 45 * mm]
    any_detail = False
    for item in report["services"]:
        rows = consolidate(report["groups"].get(item["service"], []))
        if not rows:
            continue
        any_detail = True
        story.append(PageBreak())
        story.append(
            Paragraph(
                _text(
                    f"{item['service']} - {item['touches']} poste(s) touché(s) dont {item['exploites']} par une faille exploitée, "
                    f"{item['a_verifier']} à vérifier, sur {item['postes']}"
                ),
                h2,
            )
        )
        data = [[Paragraph(label, header_cell) for label in ("Poste", "État", "Logiciel", "Version installée", "À installer", "Bulletins CERT-FR", "Remarque")]]
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), BLEU),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#DDE3EA")),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]
        for position, row in enumerate(rows, start=1):
            count = len(row["references"])
            bulletins = f"<b>{count} bulletin{'s' if count > 1 else ''}</b>"
            if row["exploitees"]:
                bulletins += f' dont <font color="#5C0B0B"><b>{row["exploitees"]} EXPLOITÉ{"S" if row["exploitees"] > 1 else ""}</b></font>'
            shown = row["references"][:4]
            bulletins += "<br/>" + "<br/>".join(_text(reference) for reference in shown)
            if count > len(shown):
                bulletins += f"<br/>et {count - len(shown)} autre(s)"
            target = row["target"]
            data.append(
                [
                    Paragraph(_text(row["poste"]), normal),
                    Paragraph(_text(row["etat"]), normal),
                    Paragraph(_text(row["software"]), normal),
                    Paragraph(_text(row["version"] or "-"), normal),
                    Paragraph(f'<font color="#1A7F37"><b>{_text(target)}{"" if target.startswith("Windows") else " ou plus"}</b></font>' if target else "-", normal),
                    Paragraph(bulletins, small),
                    Paragraph(_text(" ; ".join(row["reasons"])), small),
                ]
            )
            style.append(("BACKGROUND", (1, position), (1, position), ROUGE_CLAIR if row["status"] == "touche" else ORANGE_CLAIR))
            if row["exploitees"] and row["status"] == "touche":
                style.append(("LINEBEFORE", (0, position), (0, position), 2, EXPLOITEE))
        table = Table(data, colWidths=widths, repeatRows=1)
        table.setStyle(TableStyle(style))
        story.append(table)
    if not any_detail:
        story.append(Spacer(1, 6 * mm))
        story.append(KeepTogether(Paragraph("Aucun poste touché ni à vérifier.", normal)))
    document.build(story, onFirstPage=on_page, onLaterPages=on_page)
    return buffer.getvalue()
