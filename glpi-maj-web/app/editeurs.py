"""Sites officiels des éditeurs : dernier bulletin TeamViewer et dernière version de Microsoft Teams.

- TeamViewer (Trust Center) : deux lectures par vérification, la liste des bulletins puis la page du plus
  récent. Les anciens bulletins ne sont pas importés : le dernier indique la version minimale à avoir.
- Microsoft Teams : une lecture, la page Microsoft de l'historique des versions
  (https://learn.microsoft.com/en-us/officeupdates/teams-app-versioning, tableau Windows du nouveau
  Teams). Ce n'est pas un bulletin de sécurité : il ne rend aucun poste « touché » à lui seul. Quand un
  bulletin de sécurité touche la version de Teams d'un poste, la version conseillée devient la dernière
  de la page (première ligne, même « en cours de déploiement »).

Rien du parc n'est envoyé. Ces avis servent quand CERT-FR ne signale pas déjà le logiciel, ou quand
l'éditeur demande une version plus récente.
"""

from __future__ import annotations

import re
from datetime import datetime

from app import http
from app.http import HttpError

SOURCE = "editeur"
TEAMVIEWER_SITE = "https://www.teamviewer.com"
TEAMVIEWER_LIST = TEAMVIEWER_SITE + "/en/resources/trust-center/security-bulletins/"
TEAMS_VERSIONS = "https://learn.microsoft.com/en-us/officeupdates/teams-app-versioning"


def refresh(previous: list[dict] | None = None, now: datetime | None = None, get_text=None) -> tuple[list[dict], list[str]]:
    """Dernier bulletin TeamViewer et dernière version de Teams. Renvoie (avis, sites en échec) ;
    pour un site en échec, l'avis précédent est gardé."""
    now = now or datetime.now()
    previous = previous or []
    found: list[dict] = []
    failed: list[str] = []
    try:
        latest = teamviewer(now, get_text)
        found += [latest] if latest else []
    except HttpError:
        known = {item["reference"]: item for item in previous if item.get("reference", "").startswith("TV-")}
        last = latest_reference(" ".join(known))
        found += [known[last]] if last else []
        failed.append("TeamViewer Trust Center")
    try:
        latest = teams(get_text)
        found += [latest] if latest else []
    except HttpError:
        found += [item for item in previous if item.get("reference", "").startswith("TEAMS-")][:1]
        failed.append("Microsoft Teams (historique des versions)")
    return found, failed


_TEAMS_ROW = re.compile(
    r"(?is)<tr[^>]*>\s*<td[^>]*>\s*(\d{4})\s*</td>\s*<td[^>]*>(.*?)</td>\s*<td[^>]*>\s*(\d{5}\.\d+\.\d+\.\d+)\s*</td>"
)


def teams_releases(page: str) -> list[dict]:
    """Versions du tableau « Windows » du nouveau Teams (cloud public), de la plus récente à la plus ancienne.

    Le tableau Windows est le premier qui suit le titre « Windows » (après Mac, VDI et Web)."""
    heading = re.search(r"(?is)<h\d[^>]*>\s*Windows\s*</h\d>", page or "")
    if not heading:
        return []
    table = re.search(r"(?is)<table.*?</table>", page[heading.end():])
    if not table:
        return []
    releases = []
    for year, when, version in _TEAMS_ROW.findall(table.group(0)):
        text = " ".join(_strip_tags(when).split())
        day = re.match(r"([A-Za-z]+)\s+(\d{1,2})", text)
        try:
            published = datetime.strptime(f"{day.group(1)} {day.group(2)} {year}", "%B %d %Y") if day else None
        except ValueError:
            published = None
        releases.append({"version": version, "published": published, "rolling": "rolling" in text.lower()})
    return releases


def teams(get_text=None) -> dict | None:
    """Avis « Microsoft Teams (Windows) versions antérieures à <dernière version de la page Microsoft> »."""
    get_text = get_text or (lambda url: http.request_text(url, timeout=60))
    releases = teams_releases(get_text(TEAMS_VERSIONS))
    if not releases:
        return None
    latest = releases[0]
    rolling = " Microsoft la déploie encore progressivement : un poste peut la recevoir quelques jours plus tard." if latest["rolling"] else ""
    return {
        "reference": f"TEAMS-{latest['version']}",
        "kind": "avis",
        "title": f"Microsoft Teams : dernière version {latest['version']}",
        "summary": "Version la plus récente du nouveau Teams pour Windows sur la page Microsoft de l'historique des versions."
        + rolling
        + " Information seulement : un poste n'est touché que si un bulletin de sécurité concerne sa version de Teams ;"
        " la version conseillée est alors celle-ci.",
        "url": TEAMS_VERSIONS,
        "published": latest["published"],
        "revised": latest["published"],
        "closed": None,
        "cves": [],
        "systems": [
            {"vendor": "Microsoft", "product": "Teams", "description": f"Microsoft Teams (Windows) versions antérieures à {latest['version']}"}
        ],
        "detail_ok": True,
    }


_TV_REFERENCE = re.compile(r"\b(TV-(\d{4})-\d{3,5})\b", re.I)


def _strip_tags(fragment: str) -> str:
    import html as html_module

    fragment = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", fragment)
    fragment = re.sub(r"(?i)</t[dh]>", " | ", fragment)
    fragment = re.sub(r"(?i)</tr>|<br\s*/?>|</p>|</li>|</h\d>", "\n", fragment)
    fragment = re.sub(r"<[^>]+>", " ", fragment)
    return html_module.unescape(fragment)


_TV_PLATFORM = re.compile(
    r"\b(Windows(?:\s+ARM)?|Linux|macOS|MacOS|Mac|ChromeOS|Android|iOS|iPadOS)\b"
    r"(\s*\d{1,2}(?![\d.])(?:\s*(?:,|and|&)\s*\d{1,2}(?![\d.]))*)?",
    re.I,
)
_TV_VERSION = re.compile(r"(?<![\w.])(?:<\s*)?(\d+\.\d+(?:\.\d+)*)(?![\w.])")
_TV_MOBILE = re.compile(r"(?i)android|\bios\b|ipados|iphone|smartglasses|\bsdk\b|assist ar|chromeos")


def teamviewer_lines(page: str) -> list[str]:
    """Lignes « produit (plateformes) versions antérieures à X » des tableaux d'un bulletin TeamViewer.

    Les pages du Trust Center sont faites de blocs (div/span) plutôt que de vrais tableaux : tout le texte
    est mis bout à bout, cellules séparées par « | », puis découpé à chaque « TeamViewer … ». Pour chaque
    morceau : le produit (première cellule courte, « v15.64 » retiré), les plateformes, puis la première
    version (« 15.84.7 » ou « < 15.82 »). Applications mobiles ignorées."""
    import html as html_module

    text = re.sub(r"(?is)<(script|style|noscript)\b.*?</\1>", " ", page or "")
    text = re.sub(r"(?i)</(t[dh]|div|p|li|span|h\d|tr|a|strong|b)>|<br\s*/?>", " | ", text)
    text = html_module.unescape(re.sub(r"<[^>]+>", " ", text)).replace("\u200b", "")
    text = re.sub(r"\s+", " ", text)
    text = re.sub(r"(\s*\|\s*)+", " | ", text)
    lines: list[str] = []
    for segment in re.split(r"(?=\bTeamViewer\b)", text):
        if not segment.startswith("TeamViewer"):
            continue
        cells = [cell.strip() for cell in segment.split("|") if cell.strip()]
        product = cells[0]
        rest = cells[1:8]
        inside = re.search(r"\(([^)]*)\)", product)  # « TeamViewer Full Client (Windows) »
        if inside:
            rest = [inside.group(1)] + rest
            product = (product[: inside.start()] + product[inside.end():]).strip()
        # Ligne non découpée en cellules : le produit s'arrête à la première plateforme ou version.
        cut = re.search(r"\s(?=(Windows|Linux|macOS|MacOS|Android|iOS)\b|(?:<\s*)?\d+\.\d)", product)
        if cut:
            rest = [product[cut.start():]] + rest
            product = product[: cut.start()]
        product = re.sub(r"\s+[vV]\s?\d+(?:\.\d+)*\b.*$", "", product).strip(" -–:")
        if not re.fullmatch(r"TeamViewer(?:\s+[A-Za-z][\w&/-]*){0,4}", product):
            continue  # phrase du texte, pas une ligne de tableau
        version = None
        platforms: list[str] = []
        for cell in rest:
            for found in _TV_PLATFORM.finditer(cell):
                label = (found.group(1) + (found.group(2) or "")).strip()
                if label not in platforms:
                    platforms.append(label)
            found = _TV_VERSION.search(_TV_PLATFORM.sub(" ", cell))
            if found:
                version = found.group(1)
                break
            if re.search(r"[a-z]{4,}", _TV_PLATFORM.sub(" ", cell), re.I) and not platforms:
                break  # texte sans rapport (phrase) avant toute plateforme ou version
        if not version or _TV_MOBILE.search(product) or (platforms and all(_TV_MOBILE.search(item) for item in platforms)):
            continue
        desktop = [item for item in platforms if not _TV_MOBILE.search(item)]
        label = f"{product} ({', '.join(desktop)})" if desktop else product
        line = f"{label} versions antérieures à {version}"
        if line not in lines:
            lines.append(line)
    return lines


def latest_reference(listing: str) -> str | None:
    """Référence la plus récente de la liste (« TV-2026-1017 »), d'après l'année puis le numéro."""
    references = {match.group(1).upper() for match in _TV_REFERENCE.finditer(listing or "")}
    return max(references, key=lambda item: tuple(int(part) for part in item.split("-")[1:]), default=None)


def teamviewer(now: datetime, get_text=None) -> dict | None:
    """Lit la liste du Trust Center puis la page du bulletin le plus récent."""
    get_text = get_text or (lambda url: http.request_text(url, timeout=60))
    reference = latest_reference(get_text(TEAMVIEWER_LIST))
    if not reference:
        return None
    url = f"{TEAMVIEWER_LIST}{reference.lower()}/"
    page = get_text(url)
    text = " ".join(_strip_tags(page).split())
    title = re.search(r"(?is)<h1[^>]*>(.*?)</h1>", page)
    title_text = " ".join(_strip_tags(title.group(1)).split()) if title else reference
    issued = re.search(r"Issue Date\s*:?\s*([A-Z][a-z]{2,8}\.? \d{1,2}, \d{4}|\d{1,2} [A-Z][a-z]{2,8}\.? \d{4})", text)
    published = None
    if issued:
        for pattern in ("%b %d, %Y", "%B %d, %Y", "%d %b %Y", "%d %B %Y"):
            try:
                published = datetime.strptime(issued.group(1).replace(".", ""), pattern)
                break
            except ValueError:
                continue
    return {
        "reference": reference,
        "kind": "avis",
        "title": f"TeamViewer : {title_text}" if not title_text.startswith("TeamViewer") else title_text,
        "summary": "Bulletin publié par l'éditeur (TeamViewer Trust Center).",
        "url": url,
        "published": published or now,
        "revised": published or now,
        "closed": None,
        "cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", text))),
        "systems": [{"vendor": "TeamViewer", "product": "N/A", "description": line} for line in teamviewer_lines(page)],
        "detail_ok": True,
    }
