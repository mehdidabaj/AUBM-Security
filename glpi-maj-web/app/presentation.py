"""Identité visuelle partagée par l'interface, le PDF et l'Excel."""

from __future__ import annotations

BADGES = (
    {"cle": "critique", "libelle": "Critique", "icone": "▲", "fond": "FECACA", "encre": "9F1239"},
    {"cle": "important", "libelle": "Important", "icone": "●", "fond": "FED7AA", "encre": "C2410C"},
    {"cle": "faible", "libelle": "Faible", "icone": "○", "fond": "BFDBFE", "encre": "1D4ED8"},
    {"cle": "a_verifier", "libelle": "À vérifier", "icone": "?", "fond": "FDE68A", "encre": "92400E"},
    {"cle": "non_evalue", "libelle": "Non évalué", "icone": "–", "fond": "E2E8F0", "encre": "334155"},
    {"cle": "a_jour", "libelle": "À jour", "icone": "✓", "fond": "A7F3D0", "encre": "047857"},
    {"cle": "lecture", "libelle": "Lecture", "icone": "…", "fond": "E2E8F0", "encre": "475569"},
)

ICONES = {item["cle"]: item["icone"] for item in BADGES}
LIBELLES = {item["cle"]: item["libelle"] for item in BADGES}
FONDS = {item["cle"]: item["fond"] for item in BADGES}


def texte_badge(cle: str) -> str:
    """Texte et icône identiques dans l'interface, le PDF et l'Excel."""
    icone = ICONES.get(cle, "•")
    libelle = LIBELLES.get(cle, cle)
    return f"{icone} {libelle}"
