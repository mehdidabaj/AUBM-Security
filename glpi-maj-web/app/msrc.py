"""Correctifs mensuels Microsoft (MSRC) : build Windows corrigé, par mois.

Sert uniquement aux postes Windows cités par un bulletin CERT-FR : le build remonté par GLPI
est comparé au build corrigé du mois du bulletin. Le numéro de build (19045, 22631, 26100,
20348…) identifie la version de Windows ; la révision (après le point) identifie le correctif.
"""

from __future__ import annotations

import re
from datetime import datetime

from app import http
from app.http import HttpError
from app.versions import clean

UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
DOCUMENT_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{month}"
_MONTH = re.compile(r"^\d{4}-[A-Z][a-z]{2}$")
_BUILD = re.compile(r"\b(?:10\.0|6\.[0-3])\.(\d{4,5})\.(\d{1,6})\b")
_KB = re.compile(r"\b(?:KB)?(\d{7})\b")


class MsrcError(Exception):
    pass


def _http_get(url: str):
    body, _ = http.request_json("GET", url, timeout=180, attempts=2, pause=2.0)
    return body


def parse_date(value: object) -> datetime | None:
    try:
        return datetime.strptime(clean(value)[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def months(get=None) -> list[dict]:
    """Bulletins mensuels publiés (ex. 2026-Nov), du plus récent au plus ancien."""
    get = get or _http_get
    try:
        payload = get(UPDATES_URL)
    except HttpError as error:
        raise MsrcError(f"Liste des correctifs Microsoft indisponible ({error}).") from error
    items = payload.get("value") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        raise MsrcError("La liste des correctifs Microsoft n'est pas au format attendu.")
    found = []
    for item in items:
        if not isinstance(item, dict):
            continue
        month = clean(item.get("ID"))
        released = parse_date(item.get("InitialReleaseDate")) or parse_date(item.get("CurrentReleaseDate"))
        if _MONTH.fullmatch(month) and released:
            found.append({"month": month, "released": released, "revised": clean(item.get("CurrentReleaseDate"))})
    found.sort(key=lambda item: item["released"], reverse=True)
    return found


def parse_document(document: object) -> dict[int, tuple[int, str]]:
    """Build Windows corrigé du mois : {numéro de build: (révision, KB)}. La révision la plus haute l'emporte."""
    if not isinstance(document, dict):
        raise MsrcError("Bulletin Microsoft illisible.")
    fixes: dict[int, tuple[int, str]] = {}
    for vulnerability in document.get("Vulnerability") or []:
        if not isinstance(vulnerability, dict):
            continue
        for remediation in vulnerability.get("Remediations") or []:
            if not isinstance(remediation, dict):
                continue
            description = remediation.get("Description")
            description = clean(description.get("Value") if isinstance(description, dict) else description)
            if "preview" in description.lower():
                continue
            text = " ".join([clean(remediation.get("FixedBuild")), description])
            kb_match = _KB.search(description) or _KB.search(clean(remediation.get("URL")))
            kb = f"KB{kb_match.group(1)}" if kb_match else ""
            for match in _BUILD.finditer(text):
                build, revision = int(match.group(1)), int(match.group(2))
                current = fixes.get(build)
                if current is None or revision > current[0]:
                    fixes[build] = (revision, kb or (current[1] if current else ""))
    return fixes


def document(month: str, get=None) -> dict[int, tuple[int, str]]:
    get = get or _http_get
    try:
        payload = get(DOCUMENT_URL.format(month=month))
    except HttpError as error:
        raise MsrcError(f"Bulletin Microsoft {month} indisponible ({error}).") from error
    return parse_document(payload)


def installed_build(os_build: object) -> tuple[int, int | None] | None:
    """« 26100.4061 », « 10.0.26100.4061 » ou « 6.3.9600.21620 » donnent (build, révision)."""
    numbers = [int(value) for value in re.findall(r"\d+", clean(os_build))]
    if len(numbers) >= 4 and numbers[0] in (10, 6):
        return numbers[2], numbers[3]
    if len(numbers) == 3 and numbers[0] in (10, 6):
        return numbers[2], None
    if len(numbers) == 2 and numbers[0] >= 7600:
        return numbers[0], numbers[1]
    if len(numbers) == 1 and numbers[0] >= 7600:
        return numbers[0], None
    return None


def month_for(published: datetime | None, available: list[dict], tolerance_days: int = 5) -> dict | None:
    """Bulletin mensuel Microsoft correspondant à un bulletin CERT-FR : le plus récent publié au plus
    tard quelques jours après lui (CERT-FR publie le jour même ou le lendemain du Patch Tuesday)."""
    if published is None:
        return available[0] if available else None
    for item in available:
        if (item["released"] - published).days <= tolerance_days:
            return item
    return None
