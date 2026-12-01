"""Fiche d'intervention PDF : cases, durée, redémarrages, signature."""

from __future__ import annotations

from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from xml.sax.saxutils import escape

from app.exports.pdf import _register_fonts


def build_fiche(titre: str, sous_titre: str, lignes: list[dict], date: str) -> bytes:
    _register_fonts()
    buffer = BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=1.6 * cm, rightMargin=1.6 * cm, topMargin=1.6 * cm, bottomMargin=1.6 * cm, title=titre)
    document.pageCompression = 0
    styles = {
        "titre": ParagraphStyle("titre", fontName="DejaVu-Bold", fontSize=16, leading=20),
        "meta": ParagraphStyle("meta", fontName="DejaVu", fontSize=9, leading=12, textColor=colors.HexColor("#5C6B76")),
        "corps": ParagraphStyle("corps", fontName="DejaVu", fontSize=9, leading=12),
        "entete": ParagraphStyle("entete", fontName="DejaVu-Bold", fontSize=8, leading=10, textColor=colors.white),
    }
    story = [
        Paragraph(escape(titre), styles["titre"]),
        Paragraph(escape(sous_titre), styles["meta"]),
        Paragraph(f"Éditée le {escape(date)} (heure GMT)", styles["meta"]),
        Spacer(1, 0.4 * cm),
    ]
    entete = ["Case", "Action", "Durée", "Redémarrage"]
    rows = [entete]
    total = 0
    for ligne in lignes:
        rows.append(["☐", ligne.get("titre") or "", ligne.get("duree") or "", ligne.get("redemarrage") or ""])
        duree = str(ligne.get("duree") or "")
        if duree.endswith(" min") and duree.split()[0].isdigit():
            total += int(duree.split()[0])
    if len(rows) == 1:
        rows.append(["—", "Aucune action", "—", "—"])
    prepared = []
    for index, row in enumerate(rows):
        style = styles["entete"] if index == 0 else styles["corps"]
        prepared.append([Paragraph(escape(str(value)), style) for value in row])
    table = Table(prepared, colWidths=[1.6 * cm, 10 * cm, 3 * cm, 3 * cm], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1B2832")),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D5DEE6")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    story.append(table)
    story.append(Spacer(1, 0.5 * cm))
    story.append(Paragraph(f"Durée estimée : {total} min." if total else "Durée estimée : à planifier.", styles["corps"]))
    story.append(Paragraph("Redémarrages : voir la colonne. Ne pas enchaîner deux redémarrages sans contrôle.", styles["corps"]))
    story.append(Spacer(1, 1.2 * cm))
    story.append(Paragraph("Signature du technicien : ______________________________", styles["corps"]))
    story.append(Paragraph("Date : ____________________", styles["corps"]))
    document.build(story)
    return buffer.getvalue()
