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


def refresh(catalog, get_json=None) -> tuple[list[dict], list[str]]:
    """Avis de tous les dépôts du catalogue. Renvoie (bulletins, dépôts en échec)."""
    bulletins: list[dict] = []
    failed: list[str] = []
    for product in catalog.products:
        if not product.github:
            continue
        try:
            bulletins.extend(advisories(product.github, product, get_json))
        except HttpError:
            failed.append(product.github)
    return bulletins, failed
