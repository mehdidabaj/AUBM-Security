"""Comparaison des paquets Debian au Security Tracker, avec cache de 24 heures."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta

import httpx
from sqlalchemy.orm import Session

from app.actions.versions import compare_versions
from app.config import Settings
from app.sources.cache import get_cache, payload_of, put_cache
from app.sources.http import get_with_retries
from app.timeutils import utcnow

logger = logging.getLogger(__name__)

CODENAMES = {
    "10": "buster",
    "11": "bullseye",
    "12": "bookworm",
    "13": "trixie",
    "buster": "buster",
    "bullseye": "bullseye",
    "bookworm": "bookworm",
    "trixie": "trixie",
}


def debian_codename(os_name: str, os_version: str) -> str | None:
    blob = f"{os_name} {os_version}".lower()
    for token, codename in CODENAMES.items():
        if token.isalpha() and token in blob:
            return codename
    digits = ""
    for char in os_version:
        if char.isdigit():
            digits += char
        elif digits:
            break
    return CODENAMES.get(digits)


def refresh_debian_tracker(
    db: Session,
    settings: Settings,
    client: httpx.Client,
    now: datetime | None = None,
    force: bool = False,
) -> bool:
    """Met le cache à jour. Un échec conserve l'ancien cache et n'interrompt pas l'appelant."""
    moment = now or utcnow()
    current = get_cache(db, "debian", "tracker")
    if (
        not force
        and current is not None
        and current.checked_at
        and moment - current.checked_at < timedelta(hours=settings.debian_tracker_hours)
    ):
        return True
    try:
        response = get_with_retries(client, settings.debian_tracker_url, sleep=lambda _seconds: None)
        if response.status_code >= 400:
            raise RuntimeError(f"Debian Security Tracker a répondu HTTP {response.status_code}.")
        compact = compact_tracker(response.json())
    except Exception:
        logger.exception("Le Debian Security Tracker n'a pas pu être lu")
        if current is not None:
            current.last_error = "Debian Security Tracker non actualisé. Le cache précédent est conservé."
            db.commit()
        return False
    put_cache(db, "debian", "tracker", compact, origin="live", now=moment)
    return True


def compact_tracker(payload: dict) -> dict:
    """Ne garde que les paquets qui ont un correctif pour une version de Debian."""
    packages: dict[str, dict[str, list[dict]]] = {}
    if not isinstance(payload, dict):
        return {"packages": {}}
    for name, advisories in payload.items():
        if not isinstance(advisories, dict):
            continue
        by_release: dict[str, list[dict]] = {}
        for cve_id, advisory in advisories.items():
            if not isinstance(advisory, dict):
                continue
            releases = advisory.get("releases") or {}
            if not isinstance(releases, dict):
                continue
            for release, detail in releases.items():
                if not isinstance(detail, dict):
                    continue
                fixed = str(detail.get("fixed_version") or "").strip()
                if fixed in {"0", "0.0"}:
                    fixed = ""
                if not fixed and str(detail.get("status") or "") != "open":
                    continue
                noted = {
                    "id": str(cve_id),
                    "fixed": fixed,
                    "urgency": str(detail.get("urgency") or ""),
                }
                if isinstance(detail.get("cvss"), (int, float)):
                    noted["cvss"] = float(detail["cvss"])
                by_release.setdefault(str(release), []).append(noted)
        if by_release:
            packages[str(name).lower()] = by_release
    return {"packages": packages}


def vulnerable_packages(db: Session, os_name: str, os_version: str, software: list) -> list[dict] | None:
    """None si le poste ne peut pas être évalué. Liste vide s'il n'y a pas de paquet en retard."""
    codename = debian_codename(os_name, os_version)
    cache = payload_of(get_cache(db, "debian", "tracker"))
    packages = cache.get("packages") if isinstance(cache, dict) else None
    if not codename or not isinstance(packages, dict) or not packages:
        return None
    found = []
    for item in software:
        name = str(getattr(item, "name", "") or "").strip().lower()
        version = str(getattr(item, "version", "") or "").strip()
        advisories = packages.get(name, {}).get(codename) or []
        late = []
        for advisory in advisories:
            fixed = advisory.get("fixed") or ""
            if not fixed:
                late.append(advisory)
                continue
            compared = compare_versions(version, fixed)
            if compared is not None and compared < 0:
                late.append(advisory)
        if late:
            found.append({"paquet": name, "version": version, "correctif": late[0]["fixed"], "cves": late})
    return found
