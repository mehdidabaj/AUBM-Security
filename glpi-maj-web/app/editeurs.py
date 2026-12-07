"""Avis de sécurité publiés par les éditeurs eux-mêmes, quand ils les publient dans un format lisible.

Pour l'instant : les avis GitHub (« security advisories ») des logiciels libres installés dans le parc,
dont le dépôt est indiqué dans le catalogue (champ « github » de produits.json). Une requête par dépôt
et par vérification, sur l'API publique de GitHub ; rien du parc n'est envoyé.

Comme la source CCCS, ces avis ne servent que pour ce que CERT-FR ne signale pas déjà.
"""

from __future__ import annotations

import re
from datetime import datetime

from app import http
from app.http import HttpError

SOURCE = "editeur"
API = "https://api.github.com/repos/{repo}/security-advisories"
_VERSION = re.compile(r"^v?\d+(?:\.[0-9A-Za-z]+)*$")


class EditeursError(Exception):
    pass


def _date(value: object) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def _clean(version: str) -> str:
    return version.strip().lstrip("vV")


def bounds_text(vulnerable_range: str, patched: str) -> str:
    """Plage GitHub (« < 8.8.2 », patched « 8.8.2, 7.9.5 ») → texte lu par l'application."""
    fixed = [_clean(item) for item in re.split(r"[,;]\s*", patched or "") if _VERSION.match(_clean(item) or "-")]
    if fixed:
        return "versions antérieures à " + " et ".join(fixed)
    text = (vulnerable_range or "").replace(" ", "")
    found = re.search(r"<=([0-9][0-9A-Za-z.]*)", text)
    if found:
        return f"versions antérieures ou égales à {found.group(1)}"
    found = re.search(r"<([0-9][0-9A-Za-z.]*)", text)
    if found:
        return f"versions antérieures à {found.group(1)}"
    return ""


def advisories(repo: str, product, get_json=None) -> list[dict]:
    """Avis publiés d'un dépôt, au format des bulletins de l'application."""
    get_json = get_json or (
        lambda url: http.request_json(
            "GET", url, params={"state": "published", "per_page": 100}, headers={"Accept": "application/vnd.github+json"}, timeout=30, attempts=2
        )[0]
    )
    body = get_json(API.format(repo=repo))
    found = []
    for item in body if isinstance(body, list) else []:
        if not isinstance(item, dict) or not item.get("ghsa_id"):
            continue
        lines = []
        for vulnerability in item.get("vulnerabilities") or []:
            if not isinstance(vulnerability, dict):
                continue
            text = bounds_text(str(vulnerability.get("vulnerable_version_range") or ""), str(vulnerability.get("patched_versions") or ""))
            if text and text not in lines:
                lines.append(text)
        systems = [
            {"vendor": product.label, "product": product.certfr[0] if product.certfr else product.label, "description": f"{product.label} {line}"}
            for line in lines
        ]
        cves = [item["cve_id"]] if item.get("cve_id") else []
        found.append(
            {
                "reference": str(item["ghsa_id"]),
                "kind": "avis",
                "title": f"{product.label} : {str(item.get('summary') or 'avis de sécurité').strip()}",
                "summary": f"Avis publié par l'éditeur sur GitHub ({repo}), gravité : {item.get('severity') or 'non précisée'}.",
                "url": str(item.get("html_url") or f"https://github.com/{repo}/security/advisories"),
                "published": _date(item.get("published_at")),
                "revised": _date(item.get("updated_at") or item.get("published_at")),
                "closed": None,
                "cves": cves,
                "systems": systems,
                "detail_ok": True,
            }
        )
    return found


def refresh(
    catalog, get_json=None, *, known: dict[str, dict] | None = None, now: datetime | None = None, get_text=None, github: bool = True
) -> tuple[list[dict], list[str]]:
    """Avis de tous les éditeurs suivis : dépôts GitHub du catalogue et Trust Center de TeamViewer.
    Renvoie (bulletins, sources en échec)."""
    bulletins: list[dict] = []
    failed: list[str] = []
    try:
        bulletins.extend(teamviewer(known or {}, now or datetime.now(), get_text))
    except HttpError:
        failed.append("TeamViewer Trust Center")
        bulletins.extend(item for reference, item in (known or {}).items() if reference.startswith("TV-"))
    for product in catalog.products:
        if not product.github or not github:
            continue
        try:
            bulletins.extend(advisories(product.github, product, get_json))
        except HttpError:
            failed.append(product.github)
    return bulletins, failed


# --- TeamViewer : bulletins du Trust Center ---------------------------------------------

TEAMVIEWER_SITE = "https://www.teamviewer.com"
# À augmenter quand la lecture des pages change : les bulletins déjà en base sont alors relus une fois.
TEAMVIEWER_READER = "3"
TEAMVIEWER_LIST = TEAMVIEWER_SITE + "/en/resources/trust-center/security-bulletins/"
_TV_REFERENCE = re.compile(r"\b(TV-(\d{4})-\d{3,5})\b", re.I)
_TV_ROW = re.compile(
    r"(TeamViewer(?:\s+(?!Windows|Linux|macOS|MacOS)[A-Z][\w-]*){1,4}(?:\s+v\d+(?:\.\d+)*)?)\s*(?:\(([^)]*)\))?\s*\|?\s*"
    r"((?:(?:Windows|Linux|macOS|MacOS|ARM|\d{1,2}(?=[\s,/|]))[\s,/]*(?:and\s+)?)*)\s*\|?\s*(<\s*)?(\d+\.\d+(?:\.\d+)*)\b"
)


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


def teamviewer(known: dict[str, dict], now: datetime, get_text=None, years: int = 2) -> list[dict]:
    """Bulletins TeamViewer récents ; seules les pages des bulletins pas encore connus sont lues."""
    get_text = get_text or (lambda url: http.request_text(url, timeout=60))
    listing = get_text(TEAMVIEWER_LIST)
    references = []
    for match in _TV_REFERENCE.finditer(listing):
        reference, year = match.group(1).upper(), int(match.group(2))
        if year >= now.year - years + 1 and reference not in references:
            references.append(reference)
    bulletins = []
    for reference in references:
        cached = known.get(reference)
        recent = cached and cached.get("published") and (now - cached["published"]).days <= 60
        # Un bulletin récent sans aucune ligne de version est relu (page peut-être complétée depuis).
        if cached and (cached.get("systems") or not recent):
            bulletins.append(cached)
            continue
        url = f"{TEAMVIEWER_LIST}{reference.lower()}/"
        try:
            page = get_text(url)
        except HttpError:
            continue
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
        bulletins.append(
            {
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
        )
    return bulletins
