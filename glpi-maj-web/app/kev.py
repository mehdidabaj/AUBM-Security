"""Catalogue CISA KEV : CVE activement exploitées. Il sert seulement à signaler les bulletins CERT-FR
dont une CVE est exploitée ; il n'ajoute ni bulletin ni poste."""

from __future__ import annotations

from app import http
from app.http import HttpError
from app.versions import clean

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MIN_ENTRIES = 500


class KevError(Exception):
    pass


def _http_get(url: str):
    body, _ = http.request_json("GET", url, timeout=60, attempts=3, pause=1.0)
    return body


def fetch(get=None) -> dict[str, dict]:
    """CVE exploitées, par identifiant. Lève KevError si le catalogue est indisponible ou incomplet."""
    get = get or _http_get
    try:
        payload = get(URL)
    except HttpError as error:
        raise KevError(f"Catalogue CISA KEV indisponible ({error}).") from error
    items = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        raise KevError("Le catalogue CISA KEV n'est pas au format attendu.")
    found: dict[str, dict] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        cve = clean(item.get("cveID")).upper()
        if not cve.startswith("CVE-"):
            continue
        found[cve] = {
            "date_added": clean(item.get("dateAdded"))[:10],
            "ransomware": clean(item.get("knownRansomwareCampaignUse")).lower() == "known",
            "name": clean(item.get("vulnerabilityName")),
        }
    if len(found) < MIN_ENTRIES:
        raise KevError(f"Catalogue CISA KEV incomplet ({len(found)} entrées) : l'ancien catalogue est conservé.")
    return found
