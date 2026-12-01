"""Budget GitHub sans jeton : 60 appels par heure, ETag, et aucun appel inutile."""

from __future__ import annotations

from datetime import datetime, timedelta

from app.timeutils import utcnow

from sqlalchemy.orm import Session

from app.config import Settings
from app.settings_store import get_setting, set_setting
from app.sources.cache import get_cache, payload_of
from app.sources.catalog import Product

CLE = "github_quota"
LIMITE_SANS_JETON = 60
_ANCIEN = datetime(1970, 1, 1)


def lire(db: Session) -> dict:
    brut = get_setting(db, CLE, {}) or {}
    return brut if isinstance(brut, dict) else {}


def restants(db: Session, settings: Settings, maintenant: datetime | None = None) -> int:
    """Appels encore possibles avant la réinitialisation annoncée."""
    info = _courant(db, maintenant or utcnow())
    if isinstance(info.get("remaining"), int):
        return max(0, int(info["remaining"]))
    plafond = 5000 if settings.github_token.strip() else LIMITE_SANS_JETON
    return max(0, plafond - int(info.get("used") or 0))


def peut_appeler(db: Session, settings: Settings, maintenant: datetime) -> bool:
    return restants(db, settings, maintenant) > 0


def noter_reponse(db: Session, response, maintenant: datetime) -> None:
    info = _courant(db, maintenant)
    info["used"] = int(info.get("used") or 0) + 1
    restant = response.headers.get("X-RateLimit-Remaining")
    reprise = response.headers.get("X-RateLimit-Reset")
    if restant is not None and str(restant).isdigit():
        info["remaining"] = int(restant)
    if reprise is not None and str(reprise).isdigit():
        info["reset"] = int(reprise)
    set_setting(db, CLE, info)


def planifier(db: Session, settings: Settings, produits: list[Product], maintenant: datetime, *, force: bool = False) -> list[Product]:
    """Plus de postes d'abord, puis le cache le plus ancien. Une source fraîche évite l'appel."""
    utiles = [
        produit
        for produit in produits
        if produit.github and (force or not couvert_ailleurs(db, settings, produit, maintenant))
    ]
    effectifs = _postes(db)

    def cle(produit: Product):
        cache = get_cache(db, "github", produit.slug)
        age = cache.checked_at if cache is not None and cache.checked_at is not None else _ANCIEN
        return (-effectifs.get(produit.slug, 0), age)

    return sorted(utiles, key=cle)


def couvert_ailleurs(db: Session, settings: Settings, produit: Product, maintenant: datetime) -> bool:
    """Vrai si Winget, MSRC, CERT-FR ou Debian a déjà une donnée fraîche pour ce logiciel."""
    if produit.winget_id and _frais(db, "winget", produit.slug, maintenant, settings.winget_max_age_hours):
        return True
    if _debian_couvre(db, produit, maintenant, settings.refresh_debian_hours):
        return True
    if produit.slug.startswith("windows") and _frais(db, "msrc", produit.slug, maintenant, settings.refresh_msrc_hours):
        return True
    return _certfr_couvre(db, produit, maintenant, settings.refresh_certfr_hours)


def _courant(db: Session, maintenant: datetime) -> dict:
    info = dict(lire(db))
    reset = int(info.get("reset") or 0)
    if reset and maintenant.timestamp() >= reset:
        return {"remaining": None, "reset": 0, "used": 0}
    return info


def _frais(db: Session, source: str, cle: str, maintenant: datetime, heures: int) -> bool:
    cache = get_cache(db, source, cle)
    if cache is None or cache.checked_at is None or cache.last_error:
        return False
    if not payload_of(cache):
        return False
    return maintenant - cache.checked_at < timedelta(hours=max(1, int(heures or 1)))


def _debian_couvre(db: Session, produit: Product, maintenant: datetime, heures: int) -> bool:
    cache = get_cache(db, "debian", "tracker")
    if cache is None or cache.checked_at is None or cache.last_error:
        return False
    if maintenant - cache.checked_at >= timedelta(hours=max(1, int(heures or 1))):
        return False
    paquets = (payload_of(cache) or {}).get("packages") or {}
    return produit.slug in paquets or produit.label.lower() in {str(nom).lower() for nom in paquets}


def _certfr_couvre(db: Session, produit: Product, maintenant: datetime, heures: int) -> bool:
    cache = get_cache(db, "certfr", "catalog") or get_cache(db, "certfr", "catalogue")
    if cache is None or cache.checked_at is None or cache.last_error:
        return False
    if maintenant - cache.checked_at >= timedelta(hours=max(1, int(heures or 1))):
        return False
    charge = payload_of(cache) or {}
    cves = charge.get("cves") or {}
    if isinstance(cves, dict):
        for fiche in cves.values():
            if isinstance(fiche, dict) and produit.slug in (fiche.get("products") or []):
                return True
    return False


def _postes(db: Session) -> dict[str, int]:
    from sqlalchemy import select
    from sqlalchemy.orm import selectinload

    from app.actions.mapping import resolve_slug
    from app.glpi.service import latest_successful
    from app.models.inventory import ComputerRecord

    run = latest_successful(db)
    if run is None:
        return {}
    comptes: dict[str, int] = {}
    vus: set[tuple[int, str]] = set()
    ordinateurs = db.scalars(
        select(ComputerRecord)
        .where(ComputerRecord.check_run_id == run.id)
        .options(selectinload(ComputerRecord.software))
    )
    for ordinateur in ordinateurs:
        for logiciel in ordinateur.software:
            slug = resolve_slug(db, logiciel.name)
            if not slug:
                continue
            marque = (ordinateur.glpi_id, slug)
            if marque in vus:
                continue
            vus.add(marque)
            comptes[slug] = comptes.get(slug, 0) + 1
    return comptes
