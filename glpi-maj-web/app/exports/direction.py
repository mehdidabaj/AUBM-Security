"""Rapport de direction : une ou deux pages, sans commande ni détail de faille."""

from __future__ import annotations

from io import BytesIO

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
from sqlalchemy.orm import Session

from app.config import Settings
from app.exports.model import build_model
from app.exports.pdf import _register_fonts, _styles, _table
from app.timeutils import format_gmt, utcnow


def build_direction(db: Session, settings: Settings) -> bytes:
    model = build_model(db, settings)
    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
        title="Rapport de direction",
    )
    _register_fonts()
    document.build(story_direction(model))
    return buffer.getvalue()


def story_direction(model: dict) -> list:
    chiffres = model["chiffres"]
    analyses = int(chiffres.get("analyses") or 0)
    en_ordre = int(chiffres.get("a_jour") or 0)
    prioritaires = int(chiffres.get("critiques") or 0) + int(chiffres.get("importants") or 0)
    a_voir = int(chiffres.get("a_verifier") or 0) + int(chiffres.get("non_evalue") or 0)
    _register_fonts()
    styles = _styles()
    story = [
        Paragraph("Rapport de direction", styles["title"]),
        Paragraph(f"Situation du parc au {format_gmt(utcnow())} heure GMT", styles["meta"]),
    ]
    if model.get("exemple"):
        story.append(Paragraph("DONNÉES D'EXEMPLE", styles["h"]))
    story.append(Spacer(1, 0.3 * cm))
    story.append(
        Paragraph(
            f"Sur {analyses} poste(s) analysé(s), {en_ordre} sont en ordre. "
            f"{prioritaires} demandent une action prioritaire. "
            f"{a_voir} restent à vérifier ou ne peuvent pas encore être évalués.",
            styles["body"],
        )
    )
    story.append(Spacer(1, 0.3 * cm))
    story.append(
        _table(
            [
                ["Situation", "Postes"],
                ["En ordre", str(en_ordre)],
                ["Action prioritaire", str(prioritaires)],
                ["Faible", str(chiffres.get("faibles") or 0)],
                ["À vérifier", str(chiffres.get("a_verifier") or 0)],
                ["Non évalué", str(chiffres.get("non_evalue") or 0)],
            ],
            styles,
        )
    )
    story.append(Paragraph("Ce qu'il faut retenir", styles["h"]))
    story.append(
        Paragraph(
            "Les postes en ordre n'ont aucune action ouverte. "
            "Les actions prioritaires sont celles classées critiques ou importantes. "
            "Un poste non évalué n'est pas en ordre : il manque une information.",
            styles["body"],
        )
    )
    services = _services(model)
    if services:
        story.append(Paragraph("Services les plus concernés", styles["h"]))
        lignes = [["Service", "Postes prioritaires"]]
        lignes.extend(services)
        story.append(_table(lignes, styles))
    story.append(Paragraph("Fraîcheur des sources", styles["h"]))
    fraicheur = [["Source", "Dernière donnée"]]
    for source in (model.get("fraicheur") or [])[:8]:
        fraicheur.append([source["libelle"], source["fraicheur"]])
    if len(fraicheur) == 1:
        fraicheur.append(["Aucune source", "—"])
    story.append(_table(fraicheur, styles))
    return story


def _services(model: dict) -> list[list[str]]:
    comptes: dict[str, int] = {}
    for poste in (model.get("postes") or []):
        if poste.get("priorite") not in {"critique", "important"}:
            continue
        service = poste.get("service") or "Sans service"
        comptes[service] = comptes.get(service, 0) + 1
    ordre = sorted(comptes.items(), key=lambda item: (-item[1], item[0].lower()))
    return [[nom, str(nombre)] for nom, nombre in ordre[:6]]
