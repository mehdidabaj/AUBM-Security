"""Centre canadien pour la cybersécurité (CCCS) : source complémentaire de bulletins, en français.

Le CCCS publie chaque jour des bulletins d'éditeurs (TeamViewer, Zoom, Veeam, Fortinet…) dont certains
ne font pas l'objet d'un avis CERT-FR. Seul le flux RSS public est lu, puis la page des bulletins pas
encore connus : quelques pages par jour au plus. Rien du parc n'est envoyé.

Ne sont gardées que les lignes avec une version précise (« versions antérieures à 15.83 ») : une ligne
« multiples versions et plateformes » ne permet pas de comparer et ajouterait du bruit. Les bulletins
Microsoft sont ignorés : CERT-FR et les correctifs Microsoft les couvrent déjà.
"""

from __future__ import annotations

import html
import re
from datetime import datetime
from email.utils import parsedate_to_datetime

from app import http
from app.http import HttpError

SITE = "https://www.cyber.gc.ca"
FEED_URL = SITE + "/api/cccs/rss/v1/get?feed=alerts_advisories&lang=fr"
SOURCE = "cccs"
_REFERENCE = re.compile(r"\b(A[VL]\d{2}-\d{1,4})\b")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
_BOUND = re.compile(r"ant[ée]rieures?\s+[àa]\b|inf[ée]rieures?\s+[àa]\b|jusqu'?\s*[àa]\b|\b\d+(?:\.\d+)+\b.*\bet\s+ant[ée]rieures", re.I)
_IGNORED_VENDORS = {"microsoft"}
MONTHS = {
    "janvier": 1, "février": 2, "fevrier": 2, "mars": 3, "avril": 4, "mai": 5, "juin": 6, "juillet": 7,
    "août": 8, "aout": 8, "septembre": 9, "octobre": 10, "novembre": 11, "décembre": 12, "decembre": 12,
}


class CccsError(Exception):
    pass


def _text(fragment: str) -> str:
    fragment = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", fragment)
    fragment = re.sub(r"<[^>]+>", " ", fragment)
    return " ".join(html.unescape(fragment).split())


def parse_feed(document: str) -> list[dict]:
    """Éléments du flux RSS (ou Atom) : titre, lien, date et référence AVxx-nnn / ALxx-nnn."""
    items = []
    for block in re.findall(r"(?is)<(?:item|entry)\b.*?</(?:item|entry)>", document or ""):
        title = _text((re.search(r"(?is)<title[^>]*>(.*?)</title>", block) or [None, ""])[1].replace("<![CDATA[", "").replace("]]>", ""))
        link_match = re.search(r"(?is)<link[^>]*>(.*?)</link>", block) or re.search(r'(?is)<link[^>]*href="([^"]+)"', block)
        link = html.unescape(link_match.group(1).strip()) if link_match else ""
        date_match = re.search(r"(?is)<(pubDate|published|updated|dc:date)[^>]*>(.*?)</\1>", block)
        published = _date(date_match.group(2)) if date_match else None
        reference = _REFERENCE.search(title) or _REFERENCE.search(link.upper())
        if not reference or not link.startswith("http"):
            continue
        items.append({"reference": reference.group(1), "title": title, "url": link, "published": published})
    return items


def _date(value: str) -> datetime | None:
    value = (value or "").strip()
    try:
        return parsedate_to_datetime(value).replace(tzinfo=None)
    except (TypeError, ValueError):
        pass
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def _vendor(title: str) -> str:
    found = re.search(r"(?i)bulletin de s[ée]curit[ée]\s+(?:d[e']\s*)?(.+?)\s*\(A[VL]\d", title)
    if found:
        return found.group(1).strip()
    found = re.search(r"(?i)touchant\s+(?:les?\s+|la\s+|l['’]\s*)?(?:produits?\s+|logiciels?\s+)?(.+?)(?:\s+[–-]\s+CVE|\s*$)", title)
    return found.group(1).strip() if found else ""


def _list_items(fragment: str) -> list[str]:
    """Lignes « produit + versions » d'une liste à puces, sous-listes comprises."""
    lines: list[str] = []
    for item in _top_level_items(fragment):
        nested = re.search(r"(?is)<ul\b.*</ul>", item)
        head = _text(item[: nested.start()] if nested else item).rstrip(" :;,")
        if nested:
            children = [_text(child) for child in _top_level_items(nested.group(0))]
            lines.extend(f"{head} {child}".strip() for child in children if child)
        elif head:
            lines.append(head)
    return lines


def _top_level_items(fragment: str) -> list[str]:
    """Contenu des <li> de premier niveau du premier <ul> du fragment."""
    start = re.search(r"(?i)<ul\b[^>]*>", fragment)
    if not start:
        return []
    items, depth, position, current = [], 0, start.end(), None
    for tag in re.finditer(r"(?i)<(/?)(ul|li)\b[^>]*>", fragment[start.end():]):
        closing, name = tag.group(1) == "/", tag.group(2).lower()
        where = start.end() + tag.start()
        if name == "ul":
            if closing and depth == 0:
                break
            depth += -1 if closing else 1
        elif depth == 0:
            if not closing:
                current = start.end() + tag.end()
            elif current is not None:
                items.append(fragment[current:where])
                current = None
        position = where
    return items


def parse_page(document: str, title: str) -> dict:
    """Lignes de produits avec versions, CVE et date d'un bulletin du CCCS."""
    main = re.search(r"(?is)<main\b.*?</main>", document or "")
    body = main.group(0) if main else (document or "")
    vendor = _vendor(title)
    systems = []
    for intro in re.finditer(r"(?is)(produits?\s+suivants?|versions?\s+suivantes?|following\s+products?)\s*:?\s*</p>\s*(?=<ul\b)", body):
        for line in _list_items(body[intro.end():]):
            line = re.sub(r"(?i)\b(ant[ée]rieures?|inf[ée]rieures?)\s+[àa]\s+la\s+version\b", r"\1 à", line)
            line = line.replace(" – ", " ").replace("•", " ").strip(" ;.")
            if not _BOUND.search(line):
                continue  # « Multiples versions et plateformes » : rien de comparable
            systems.append({"vendor": vendor, "product": "N/A", "description": line})
    date_match = re.search(r"(?i)Date\s*:\s*(\d{1,2})(?:er)?\s+([a-zéû]+)\s+(\d{4})", _text(body))
    published = None
    if date_match and date_match.group(2).lower() in MONTHS:
        published = datetime(int(date_match.group(3)), MONTHS[date_match.group(2).lower()], int(date_match.group(1)))
    return {"systems": systems, "cves": sorted(set(_CVE.findall(_text(body)))), "published": published, "vendor": vendor}


def refresh(known: dict[str, dict], *, months: int, now: datetime, get_text=None, on_progress=None, pause: float = 0.3) -> list[dict]:
    """Bulletins CCCS récents : les bulletins déjà connus sont repris sans relecture."""
    import time

    get_text = get_text or (lambda url: http.request_text(url, timeout=60))
    try:
        feed = parse_feed(get_text(FEED_URL))
    except HttpError as error:
        raise CccsError(f"flux du Centre canadien pour la cybersécurité indisponible ({error})") from error
    if not feed:
        raise CccsError("flux du Centre canadien pour la cybersécurité vide ou au format inattendu")
    oldest = now.replace(microsecond=0) - __import__("datetime").timedelta(days=31 * months)
    kept = {reference: item for reference, item in known.items() if (item.get("published") or now) >= oldest}
    todo = [item for item in feed if item["reference"] not in kept and (item["published"] or now) >= oldest]
    for position, item in enumerate(todo, start=1):
        if on_progress:
            on_progress(position - 1, len(todo))
        vendor = _vendor(item["title"])
        if vendor.lower().split(" ")[0] in _IGNORED_VENDORS:
            page = {"systems": [], "cves": [], "published": None}
        else:
            try:
                page = parse_page(get_text(item["url"]), item["title"])
            except HttpError:
                continue  # relu à la prochaine vérification
            if pause:
                time.sleep(pause)
        kept[item["reference"]] = {
            "reference": item["reference"],
            "kind": "alerte" if item["reference"].startswith("AL") else "avis",
            "title": item["title"],
            "summary": "",
            "url": item["url"],
            "published": page["published"] or item["published"],
            "revised": item["published"] or page["published"],
            "closed": None,
            "cves": page["cves"],
            "systems": page["systems"],
            "detail_ok": True,
            "source": SOURCE,
        }
    if on_progress:
        on_progress(len(todo), len(todo))
    return list(kept.values())
