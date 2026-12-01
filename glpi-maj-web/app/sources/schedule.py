"""Décide quelles sources relire pendant un passage automatique."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.sources import SourceCache
from app.settings_store import get_setting, set_setting
from app.sources.cache import put_cache
from app.timeutils import format_gmt, utcnow

ESSAIS_RAPIDES = 3
CLE_ECHECS = "source_echecs"

# source, attribut de Settings, libellé affiché
PLAN = (
    ("certfr", "refresh_certfr_hours", "Avis de sécurité (CERT-FR)"),
    ("kev", "refresh_kev_hours", "Vulnérabilités exploitées (CISA KEV)"),
    ("debian", "refresh_debian_hours", "Paquets Debian (Security Tracker)"),
    ("msrc", "refresh_msrc_hours", "Correctifs Microsoft (MSRC)"),
    ("epss", "refresh_epss_hours", "Scores EPSS"),
    ("winget", "winget_max_age_hours", "Versions Windows (winget)"),
    ("github", "refresh_github_hours", "Logiciels libres (GitHub Releases)"),
)


def disjoncteur_ouvert(db: Session, settings: Settings, source: str, moment: datetime) -> bool:
    """Après trois échecs, la source reste coupée pendant son délai normal."""
    echecs, derniere = _compteur(db, source)
    if echecs < ESSAIS_RAPIDES:
        return False
    reference = derniere or _dernier_succes(db, source)
    if reference is None:
        return False
    return moment - reference < timedelta(hours=heures_de(settings, source))


def heures_de(settings: Settings, source: str) -> int:
    for cle, attribut, _libelle in PLAN:
        if cle == source:
            return max(1, int(getattr(settings, attribut)))
    return 24


def sources_planifiees() -> list[str]:
    return [cle for cle, _attribut, _libelle in PLAN]


def doit_actualiser(
    db: Session,
    settings: Settings,
    source: str,
    moment: datetime,
    *,
    force: bool = False,
) -> bool:
    """Vrai si le cache a dépassé sa durée, ou si un échec récent doit être retenté."""
    if force:
        return True
    echecs, derniere = _compteur(db, source)
    succes = _dernier_succes(db, source)
    delai = timedelta(hours=heures_de(settings, source))
    if 0 < echecs < ESSAIS_RAPIDES:
        return True
    if echecs >= ESSAIS_RAPIDES:
        return not disjoncteur_ouvert(db, settings, source, moment)
    if succes is None:
        return True
    return moment - succes >= delai


def actualiser_sources_dues(
    db: Session,
    settings: Settings,
    *,
    now: datetime | None = None,
    collecteur=None,
    force_source: str | None = None,
) -> dict[str, list[str]]:
    """Actualise les sources dues. Un échec conserve le cache et compte un essai."""
    moment = now or utcnow()
    bilan: dict[str, list[str]] = {"actualisees": [], "cache": [], "echecs": []}
    if settings.demo_active and collecteur is None and force_source is None:
        bilan["cache"] = sources_planifiees()
        return bilan
    appel = collecteur or collecteur_reel
    for source, _attribut, _libelle in PLAN:
        if force_source is not None and source != force_source:
            continue
        if not doit_actualiser(db, settings, source, moment, force=force_source == source):
            bilan["cache"].append(source)
            continue
        try:
            appel(db, settings, source, moment)
        except Exception as exc:
            _noter_echec(db, source, moment, str(exc))
            bilan["echecs"].append(source)
        else:
            _noter_succes(db, source, moment)
            bilan["actualisees"].append(source)
    return bilan


def completer_apercu(db: Session, settings: Settings, lignes: list[dict], moment: datetime | None = None) -> list[dict]:
    """Ajoute la dernière et la prochaine actualisation, et les sources hors de la liste principale."""
    maintenant = moment or utcnow()
    par_cle = {ligne["source"]: ligne for ligne in lignes}
    ordre = []
    for source, _attribut, libelle in PLAN:
        ligne = par_cle.get(source)
        if ligne is None:
            ligne = {
                "source": source,
                "libelle": libelle,
                "etat": "secours",
                "derniere_donnee": None,
                "erreur": "",
                "journal": "",
                "elements": 0,
            }
        suivante = _prochaine(db, settings, source, maintenant)
        ligne["derniere_actualisation"] = format_gmt(_derniere_donnee(db, source)) or ""
        ligne["prochaine_actualisation"] = format_gmt(suivante)
        ordre.append(ligne)
    return ordre


def collecteur_reel(db: Session, settings: Settings, source: str, moment: datetime) -> None:
    """Relit une source en ignorant son propre délai : le planning a déjà décidé."""
    from app.sources.catalog import match_products
    from app.sources.debian import refresh_debian_tracker
    from app.sources.http import make_client
    from app.sources.service import (
        _collect_certfr,
        _collect_github,
        _collect_msrc,
        _collect_winget,
        _epss_scores,
        _kev_ids,
        names_from_inventory,
    )

    products = match_products(names_from_inventory(db))
    sommeil = lambda _secondes: None
    with make_client() as client:
        if source == "certfr":
            _collect_certfr(db, client, products, sommeil, moment, force=True, quick=True)
        elif source == "kev":
            _kev_ids(db, client, sommeil, moment, None, force=True)
        elif source == "debian":
            if not refresh_debian_tracker(db, settings, client, moment, force=True):
                raise RuntimeError("Debian Security Tracker non actualisé.")
        elif source == "msrc":
            _collect_msrc(db, client, products, sommeil, moment, force=True, quick=True)
        elif source == "epss":
            _epss_scores(db, client, [], sommeil, None)
        elif source == "winget":
            _collect_winget(db, settings, products, None, moment, force=True)
        elif source == "github":
            _collect_github(db, settings, client, products, sommeil, moment, force=True)
        else:
            raise RuntimeError(f"Source inconnue : {source}.")


def _compteur(db: Session, source: str) -> tuple[int, datetime | None]:
    brut = get_setting(db, CLE_ECHECS, {}) or {}
    if not isinstance(brut, dict):
        return 0, None
    info = brut.get(source) or {}
    if not isinstance(info, dict):
        return 0, None
    try:
        echecs = int(info.get("echecs") or 0)
    except (TypeError, ValueError):
        echecs = 0
    derniere = _lire_moment(info.get("derniere"))
    return echecs, derniere


def _enregistrer_compteur(db: Session, source: str, echecs: int, moment: datetime, message: str = "") -> None:
    brut = get_setting(db, CLE_ECHECS, {}) or {}
    if not isinstance(brut, dict):
        brut = {}
    brut[source] = {"echecs": echecs, "derniere": moment.isoformat(timespec="seconds"), "message": message[:180]}
    set_setting(db, CLE_ECHECS, brut)


def _noter_succes(db: Session, source: str, moment: datetime) -> None:
    rows = list(db.scalars(select(SourceCache).where(SourceCache.source == source)))
    if not rows:
        put_cache(db, source, "catalogue", {"ok": True}, now=moment)
    else:
        for row in rows:
            row.checked_at = moment
            row.last_error = None
        db.commit()
    _enregistrer_compteur(db, source, 0, moment)


def _noter_echec(db: Session, source: str, moment: datetime, message: str) -> None:
    from app.sources.cache import mark_error

    precedent, _derniere = _compteur(db, source)
    if precedent >= ESSAIS_RAPIDES:
        precedent = 0
    rows = list(db.scalars(select(SourceCache).where(SourceCache.source == source)))
    if rows:
        for row in rows:
            row.last_error = "source non actualisée"
        db.commit()
    else:
        mark_error(db, source, "catalogue", "source non actualisée")
    _enregistrer_compteur(db, source, precedent + 1, moment, message)


def _derniere_donnee(db: Session, source: str) -> datetime | None:
    rows = list(db.scalars(select(SourceCache).where(SourceCache.source == source)))
    moments = [row.checked_at for row in rows if row.checked_at]
    if not moments:
        return None
    return max(moments)


def _dernier_succes(db: Session, source: str) -> datetime | None:
    rows = list(db.scalars(select(SourceCache).where(SourceCache.source == source)))
    bons = [row.checked_at for row in rows if row.checked_at and not row.last_error]
    if not bons:
        return None
    return min(bons)


def _prochaine(db: Session, settings: Settings, source: str, moment: datetime) -> datetime:
    echecs, derniere = _compteur(db, source)
    succes = _dernier_succes(db, source)
    if 0 < echecs < ESSAIS_RAPIDES:
        base = derniere or moment
        return base + timedelta(hours=max(settings.auto_check_hours, 1))
    if echecs >= ESSAIS_RAPIDES:
        base = derniere or succes or moment
        return base + timedelta(hours=heures_de(settings, source))
    if succes is None:
        return moment
    return succes + timedelta(hours=heures_de(settings, source))


def _lire_moment(value: object) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None
