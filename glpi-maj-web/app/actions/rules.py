from __future__ import annotations

from sqlalchemy.orm import Session

DEFAULT_FIXED_RULES = {
    "required_feature": "26H2",
    "windows_10_title": "Migrer vers Windows 11 26H2",
    "windows_10_severity": "critique",
    "windows_upgrade_title": "Mise à niveau vers 26H2",
    "windows_upgrade_severity": "important",
    "windows_update_title": "Installer le dernier correctif Windows Update",
    "windows_update_severity": "critique",
    "office_title": "Migrer vers Microsoft 365 Apps",
    "office_severity": "critique",
    "advanced_ip_title": "Désinstaller ou réserver aux administrateurs",
    "advanced_ip_severity": "important",
}

OFFICE_SLUGS = ("office-2013", "office-2016", "office-2019", "office-2021")
SEVERITY_RANK = {
    "a_jour": 0,
    "autre": 0,
    "non_evalue": 1,
    "a_verifier": 2,
    "faible": 3,
    "important": 4,
    "critique": 5,
}
PARTITION = ("critique", "important", "faible", "a_verifier", "non_evalue", "a_jour")


def fixed_rules(db: Session) -> dict:
    """Titres et sévérités intégrés. Ils ne se règlent pas dans l'interface."""
    return dict(DEFAULT_FIXED_RULES)


def threshold(db: Session, key: str, default: float) -> float:
    """Critique à partir de 9, Important à partir de 7."""
    return float(default)


def include_low(db: Session) -> bool:
    return False


def stale_days(db: Session) -> int:
    """Un poste sans modification GLPI depuis ce délai n'est plus considéré comme connecté."""
    return 3


def inventory_is_old(computer, now=None) -> bool:
    """Vrai si le contact agent ou la mise à jour d'inventaire dépasse le délai configuré."""
    from datetime import timedelta

    from app.config import load_settings
    from app.timeutils import utcnow

    moment = now or utcnow()
    limit = moment - timedelta(days=load_settings().inventory_stale_days)
    stamps = []
    agent = getattr(computer, "agent", None)
    contact = getattr(agent, "last_contact", None) if agent is not None else None
    if contact is not None:
        stamps.append(contact)
    updated = getattr(computer, "inventory_updated_at", None) or getattr(computer, "last_inventory_at", None)
    if updated is not None:
        stamps.append(updated)
    if not stamps:
        return True
    return any(stamp < limit for stamp in stamps)
