"""Microsoft Office (Microsoft 365 Apps, Office LTSC 2024…) : builds corrigés publiés par Microsoft.

GLPI remonte Office « Démarrer en un clic » sous la forme 16.0.20527.20196 : 20527 identifie la version
(ex. 2610) et donc le canal, 20196 le correctif. Les bulletins CERT-FR sur Office ne donnent en général
pas de version pour Microsoft 365 Apps : Microsoft publie, à chaque Patch Tuesday, la liste des builds
qui contiennent les correctifs de sécurité, canal par canal. C'est cette page publique qui est lue.
"""

from __future__ import annotations

import html
import re
from datetime import date, datetime

from app import http
from app.http import HttpError
from app.versions import clean

SECURITY_URL = "https://learn.microsoft.com/en-us/officeupdates/microsoft365-apps-security-updates"

MONTHS = {
    name: number
    for number, name in enumerate(
        ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"],
        start=1,
    )
}
_DATE = re.compile(r"^(january|february|march|april|may|june|july|august|september|october|november|december) (\d{1,2}), (\d{4})$", re.I)
_LINE = re.compile(r"^(?P<channel>[^:]{3,120}):\s*Version (?P<version>\d{4}) \(Build (?P<major>\d{4,6})\.(?P<minor>\d{1,6})\)", re.I)
_VERSION = re.compile(r"^16\.0\.(\d{4,6})\.(\d{1,6})$")

# Fin de support : plus aucun correctif de sécurité après ces dates.
END_OF_SUPPORT = {
    "2010": date(2020, 10, 13),
    "2013": date(2023, 4, 11),
    "2016": date(2025, 10, 14),
    "2019": date(2025, 10, 14),
    "2021": date(2026, 10, 13),
    "ltsc2021": date(2026, 10, 13),
}
LABELS = {
    "m365": "Microsoft 365 Apps",
    "ltsc2024": "Office LTSC 2024",
    "2024": "Office 2024",
    "ltsc2021": "Office LTSC 2021",
    "2021": "Office 2021",
    "2019": "Office 2019",
    "2016": "Office 2016",
    "2013": "Office 2013",
    "2010": "Office 2010",
}
MIGRATION = "Microsoft 365 Apps ou Office LTSC 2024 (migration)"

# Composants installés avec Office : ils ne sont pas Office lui-même.
_COMPONENTS = re.compile(
    r"\b(proofing|verification|linguistique|mui|shared|partage|composants?|components?|language|langue|pack|"
    r"click.to.run|copilot|defender|companion|extensibility|licensing|localization|runtime|visio|project|sharepoint|web|online|"
    r"deployment|outils|tools|interop|primary|connector|add in|addin|viewer|validation|onenote|skype|lync|teams)\b"
)


class OfficeError(Exception):
    pass


def fetch(get=None) -> list[dict]:
    """Liste des Patch Tuesday : [{"date": date, "builds": [(canal, version, build, révision)]}], du plus récent au plus ancien."""
    get = get or (lambda url: http.request_text(url, timeout=90))
    try:
        page = get(SECURITY_URL)
    except HttpError as error:
        raise OfficeError(f"Page des correctifs Office indisponible ({error}).") from error
    releases = parse(page)
    if not releases:
        raise OfficeError("La page des correctifs Office n'est pas au format attendu.")
    return releases


def parse(page: str) -> list[dict]:
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", page or "")
    text = re.sub(r"(?i)<br\s*/?>|</(p|h[1-6]|li|div|tr|td)>", "\n", text)
    text = html.unescape(re.sub(r"<[^>]+>", " ", text))
    releases: list[dict] = []
    current: dict | None = None
    for raw in text.splitlines():
        line = " ".join(raw.split())
        if not line:
            continue
        found = _DATE.match(line)
        if found:
            month, day, year = found.groups()
            try:
                current = {"date": date(int(year), MONTHS[month.lower()], int(day)), "builds": []}
            except ValueError:
                current = None
                continue
            releases.append(current)
            continue
        found = _LINE.match(line)
        if found and current is not None:
            current["builds"].append((found["channel"].strip(), found["version"], int(found["major"]), int(found["minor"])))
    releases = [release for release in releases if release["builds"]]
    releases.sort(key=lambda release: release["date"], reverse=True)
    return releases


def edition(name: object, version: object) -> str | None:
    """Édition d'Office d'après le nom GLPI, None si ce n'est pas la suite Office (composants exclus)."""
    from app.matching import normalize_name

    text = normalize_name(name)
    if not re.match(r"^(microsoft )?(office|365)\b|^microsoft 365\b", text):
        return None
    if _COMPONENTS.search(text):
        return None
    number = clean(version)
    if number and re.match(r"^\d", number) and not re.match(r"^(12|14|15|16)\.", number):
        return None  # Office : 16.0 (2016 et plus récents), 15.0 (2013), 14.0 (2010)
    if "365" in text:
        return "m365"
    for year in ("2024", "2021"):
        if year in text:
            return f"ltsc{year}" if "ltsc" in text else year
    for year in ("2019", "2016", "2013", "2010"):
        if year in text:
            return year
    build = installed_build(version)
    if build and build[0] >= 10000:
        return "m365"
    return None


def installed_build(version: object) -> tuple[int, int] | None:
    found = _VERSION.match(clean(version))
    return (int(found.group(1)), int(found.group(2))) if found else None


def cited_editions(description: str) -> set[str]:
    """Éditions d'Office citées par une ligne de bulletin CERT-FR."""
    from app.matching import normalize_name

    text = normalize_name(description)
    if re.search(r"\b(mac|macos|android|ios|iphone|ipad|sharepoint|server|online|web)\b", text):
        return set()
    found = set()
    if "365" in text:
        found.add("m365")
    if "2024" in text:
        found.update({"ltsc2024"} if "ltsc" in text else {"2024", "ltsc2024"})
    if "2021" in text:
        found.update({"ltsc2021"} if "ltsc" in text else {"2021", "ltsc2021"})
    for year in ("2019", "2016", "2013", "2010"):
        if year in text:
            found.add(year)
    return found


def is_office_system(vendor: str, product: str, description: str) -> bool:
    from app.matching import normalize_name

    if "microsoft" not in normalize_name(vendor) and "microsoft" not in normalize_name(description):
        return False
    name = normalize_name(product)
    return name in {"office", "microsoft office", "365 apps", "microsoft 365 apps", "microsoft 365", "office 365"} or bool(
        re.match(r"^(microsoft )?(office|365 apps)\b", name)
    )


def release_for(published: date, releases: list[dict]) -> dict | None:
    """Patch Tuesday d'un bulletin : la dernière publication Microsoft parue au plus tard le jour du bulletin."""
    for release in releases:
        if release["date"] <= published:
            return release
    return None


def as_date(value: object) -> date | None:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return datetime.strptime(clean(value)[:10], "%Y-%m-%d").date()
    except ValueError:
        return None
