from __future__ import annotations

from sqlalchemy.orm import Session

from app.actions.engine import is_up_to_date, priority_of
from app.actions.mapping import resolve_slug
from app.actions.rules import include_low, inventory_is_old
from app.actions.versions import highest_version, parse_version
from app.config import Settings
from app.glpi.service import glpi_computer_url, latest_successful
from app.sources.catalog import PRODUCTS
from app.timeutils import format_gmt, utcnow
from app.web.queries import SEVERITY_LABELS, _computers, actions_by_computer, dashboard, software_rows
from app.sources.cache import source_freshness, source_overview


_PRIORITE = {"critique": 0, "important": 1, "faible": 2}


def now_gmt() -> str:
    return format_gmt(utcnow())


def build_model(db: Session, settings: Settings) -> dict:
    """Données communes à l'Excel et au PDF."""
    board = dashboard(db, settings)
    run = latest_successful(db)
    produits: dict[str, str] = {}
    all_postes = []
    postes = []
    a_verifier = []
    non_evalue = []
    vigilance = []
    if run is not None:
        grouped = actions_by_computer(db, run)
        count_low = include_low(db)
        for computer in _computers(db, run):
            actions = grouped.get(computer.glpi_id, [])
            cellules = _cells(db, computer, actions, produits)
            autres = [item.title for item in actions if item.severity == "autre"]
            priority = priority_of(actions)
            contact = computer.agent.last_contact if computer.agent is not None else None
            all_postes.append(
                {
                    "nom": computer.name,
                    "service": computer.group_name or "—",
                    "inventaire": format_gmt(computer.last_inventory_at),
                    "inventaire_maj": format_gmt(computer.inventory_updated_at),
                    "agent": format_gmt(contact),
                    "a_jour": "Oui" if is_up_to_date(actions, count_low) else "Non",
                    "priorite": priority,
                    "priorite_libelle": SEVERITY_LABELS.get(priority, priority),
                    "nombre": len([item for item in actions if item.severity != "autre"]),
                    "autres": " ; ".join(autres),
                    "lien": glpi_computer_url(settings, computer.glpi_id),
                    "inventaire_ancien": "Oui" if inventory_is_old(computer) else "Non",
                    "raison": " ".join(item.explanation for item in actions if item.explanation),
                    "cellules": cellules,
                    "actions": [
                        {
                            "titre": item.title,
                            "detail": item.detail,
                            "severite": item.severity,
                            "url": item.source_url,
                            "cves": item.cves_json,
                        }
                        for item in actions
                    ],
                }
            )
        def _take(keys: set[str]) -> list[dict]:
            chosen = [item for item in all_postes if item["priorite"] in keys]
            chosen.sort(key=lambda item: (item["service"].casefold(), _PRIORITE.get(item["priorite"], 9), item["nom"].casefold()))
            return chosen

        postes = _take({"critique", "important", "faible"})
        a_verifier = _take({"a_verifier"})
        non_evalue = _take({"non_evalue"})
        critiques = [item["nom"] for item in postes if item["priorite"] == "critique"]
        if critiques:
            vigilance.append("Postes critiques : " + ", ".join(critiques))
    fraicheur = source_freshness(db)
    for source in fraicheur:
        if source["erreur"]:
            vigilance.append(f"{source['libelle']} : {source['erreur']}")
    for source in source_overview(db):
        if source["etat"] != "ok":
            vigilance.append(f"{source['libelle']} : {source['etat']}")
    if not vigilance:
        vigilance.append("Aucun point de vigilance.")
    ordre = sorted(produits, key=lambda slug: produits[slug].lower())
    parts = board.get("repartition") or {}
    return {
        "date": now_gmt(),
        "exemple": not (settings.glpi_app_token.strip() and settings.glpi_user_token.strip()),
        "chiffres": {
            "analyses": board.get("analyses", 0),
            "a_jour": parts.get("a_jour", board.get("a_jour", 0)),
            "a_mettre_a_jour": board.get("a_mettre_a_jour", 0),
            "critiques": parts.get("critique", board.get("critiques", 0)),
            "importants": parts.get("important", 0),
            "faibles": parts.get("faible", 0),
            "a_verifier": parts.get("a_verifier", 0),
            "non_evalue": parts.get("non_evalue", 0),
            "actions": board.get("actions", 0),
        },
        "a_verifier": a_verifier if run is not None else [],
        "non_evalue": non_evalue if run is not None else [],
        "logiciels": software_rows(db),
        "vigilance": vigilance,
        "fraicheur": fraicheur,
        "postes": postes,
        "produits": [{"slug": slug, "label": produits[slug]} for slug in ordre],
    }


def _cells(db: Session, computer, actions, produits: dict[str, str]) -> dict[str, dict]:
    installed: dict[str, list[str]] = {}
    for software in computer.software:
        slug = resolve_slug(db, software.name)
        if not slug or not parse_version(software.version):
            continue
        installed.setdefault(slug, []).append(software.version)
        produits.setdefault(slug, PRODUCTS[slug].label if slug in PRODUCTS else slug)
    by_slug = {}
    rank = {"a_jour": 0, "faible": 1, "important": 2, "critique": 3}
    for action in actions:
        if not action.product_slug or action.severity == "autre":
            continue
        current = by_slug.get(action.product_slug)
        if current is None or rank.get(action.severity, 0) >= rank.get(current.severity, 0):
            by_slug[action.product_slug] = action
        produits.setdefault(
            action.product_slug,
            PRODUCTS[action.product_slug].label if action.product_slug in PRODUCTS else action.title,
        )
    cells = {}
    for slug in set(installed) | set(by_slug):
        action = by_slug.get(slug)
        current = highest_version(installed.get(slug, [])) or (action.installed_version if action else "")
        target = action.target_version if action else ""
        if current and target:
            texte = f"{current} → {target}"
        else:
            texte = current or target
        if not texte:
            continue
        cells[slug] = {
            "texte": texte,
            "url": action.source_url if action else "",
            "severite": action.severity if action else "a_jour",
        }
    return cells
