"""Bulletins CERT-FR : index des avis et alertes, puis détail de chaque bulletin de la période suivie."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

from app.http import HttpError, request_json
from app.versions import clean

SITE = "https://www.cert.cyber.gouv.fr"
INDEX_URLS = {"avis": f"{SITE}/avis/json/", "alerte": f"{SITE}/alerte/json/"}


class CertfrError(Exception):
    pass


def _http_get(url: str, timeout: float = 60.0):
    body, _ = request_json("GET", url, timeout=timeout, attempts=3, pause=1.0)
    return body


def parse_date(value: object) -> datetime | None:
    text = clean(value)
    for fmt, width in (("%Y-%m-%dT%H:%M:%S", 19), ("%Y-%m-%d %H:%M:%S", 19), ("%Y-%m-%d", 10)):
        try:
            return datetime.strptime(text[:width], fmt)
        except ValueError:
            continue
    return None


def kind_of(reference: str, default: str = "avis") -> str:
    upper = reference.upper()
    if "-ALE-" in upper:
        return "alerte"
    if "-AVI-" in upper:
        return "avis"
    return default


def detail_url(row: dict) -> str:
    path = clean(row.get("json_url"))
    if path.startswith(f"{SITE}/") and ".." not in path:
        return path
    if path.startswith(("/avis/", "/alerte/")) and ".." not in path:
        return SITE + path
    reference = clean(row.get("reference"))
    if not reference or "/" in reference or ".." in reference:
        raise CertfrError("Référence CERT-FR inattendue.")
    return f"{SITE}/{kind_of(reference, row.get('kind', 'avis'))}/{reference}/json/"


def page_url(reference: str) -> str:
    return f"{SITE}/{kind_of(reference)}/{reference}/"


def fetch_index(get=_http_get) -> list[dict]:
    """Avis et alertes, avec la date de dernière révision. Erreur si l'un des deux index est illisible."""
    rows: list[dict] = []
    for kind, url in INDEX_URLS.items():
        try:
            payload = get(url)
        except HttpError as error:
            raise CertfrError(f"Index CERT-FR des {kind} indisponible ({error}).") from error
        if not isinstance(payload, list):
            raise CertfrError(f"L'index CERT-FR des {kind} n'est pas au format attendu.")
        for item in payload:
            if not isinstance(item, dict):
                continue
            reference = clean(item.get("reference"))
            if not reference:
                continue
            rows.append(
                {
                    "reference": reference,
                    "kind": kind_of(reference, kind),
                    "title": clean(item.get("title")),
                    "revised": parse_date(item.get("last_revision_date")),
                    "json_url": clean(item.get("json_url")),
                }
            )
    if not rows:
        raise CertfrError("Les index CERT-FR sont vides.")
    return rows


def in_window(row: dict, now: datetime, months: int) -> bool:
    revised = row.get("revised")
    if revised is None:
        return False
    return revised >= now - timedelta(days=31 * months)


def parse_detail(payload: object, row: dict) -> dict:
    if not isinstance(payload, dict):
        raise CertfrError("Bulletin CERT-FR illisible.")
    reference = clean(payload.get("reference")) or row["reference"]
    cves: list[str] = []
    for item in payload.get("cves") or []:
        name = item if isinstance(item, str) else (item.get("name") if isinstance(item, dict) else "")
        name = clean(name).upper()
        if name.startswith("CVE-") and name not in cves:
            cves.append(name)
    systems: list[dict] = []
    for system in payload.get("affected_systems") or []:
        if not isinstance(system, dict):
            continue
        product = system.get("product") if isinstance(system.get("product"), dict) else {}
        vendor = product.get("vendor") if isinstance(product.get("vendor"), dict) else {}
        systems.append(
            {
                "vendor": clean(vendor.get("name")),
                "product": clean(product.get("name")),
                "description": clean(system.get("description")),
            }
        )
    initial = parse_date(payload.get("initial_release_date")) or row.get("revised")
    revised = parse_date(payload.get("last_revision_date")) or row.get("revised")
    closed = parse_date(payload.get("closed_at")) if payload.get("closed_at") else None
    return {
        "reference": reference,
        "kind": kind_of(reference, row.get("kind", "avis")),
        "title": clean(payload.get("title")) or row.get("title", ""),
        "summary": clean(payload.get("summary")),
        "url": page_url(reference),
        "published": initial,
        "revised": revised,
        "closed": closed,
        "cves": cves,
        "systems": systems,
        "detail_ok": True,
    }


def refresh(
    known: dict[str, dict],
    *,
    months: int,
    now: datetime,
    get=_http_get,
    pause: float = 0.05,
    on_progress=None,
    should_stop=None,
    workers: int = 4,
) -> tuple[list[dict], dict]:
    """Construit le nouveau catalogue de la période suivie.

    known : bulletins déjà en base, par référence (pour ne relire que les nouveaux ou révisés).
    Renvoie (bulletins, statistiques). Lève CertfrError si l'index est indisponible ou si
    trop de détails échouent : l'appelant garde alors l'ancien catalogue.
    """
    index = [row for row in fetch_index(get) if in_window(row, now, months)]
    index.sort(key=lambda row: row["revised"] or datetime.min, reverse=True)
    result: list[dict] = []
    stats = {"index": len(index), "lus": 0, "repris": 0, "echecs": 0}
    total = len(index)
    pending: list[dict] = []
    for row in index:
        previous = known.get(row["reference"])
        if previous and previous.get("detail_ok") and previous.get("index_revised") == row["revised"]:
            result.append(previous)
            stats["repris"] += 1
        else:
            pending.append(row)
    cancel = threading.Event()

    def read(row: dict) -> tuple[dict, dict | None, Exception | None]:
        if cancel.is_set():
            return row, None, CertfrError("Vérification arrêtée.")
        try:
            parsed = parse_detail(get(detail_url(row)), row)
            parsed["index_revised"] = row["revised"]
            return row, parsed, None
        except (HttpError, CertfrError) as error:
            return row, None, error
        finally:
            if pause:
                time.sleep(pause)

    done = stats["repris"]
    if on_progress:
        on_progress(done, total)
    # Quelques lectures en parallèle : la première vérification est nettement plus rapide.
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for row, parsed, error in pool.map(read, pending):
            if should_stop and should_stop():
                cancel.set()
                raise CertfrError("Vérification arrêtée.")
            previous = known.get(row["reference"])
            if parsed is not None:
                result.append(parsed)
                stats["lus"] += 1
            else:
                stats["echecs"] += 1
                if previous:
                    result.append(previous)
                else:
                    result.append(
                        {
                            "reference": row["reference"],
                            "kind": row["kind"],
                            "title": row["title"],
                            "summary": "",
                            "url": page_url(row["reference"]),
                            "published": row["revised"],
                            "revised": row["revised"],
                            "closed": None,
                            "cves": [],
                            "systems": [],
                            "detail_ok": False,
                            "error": str(error),
                            "index_revised": row["revised"],
                        }
                    )
            done += 1
            if on_progress and (done == total or done % 10 == 0):
                on_progress(done, total)
    read_attempts = stats["lus"] + stats["echecs"]
    if read_attempts >= 10 and stats["echecs"] > read_attempts // 2:
        raise CertfrError(
            f"Trop de bulletins CERT-FR illisibles ({stats['echecs']} sur {read_attempts}). L'ancien catalogue est conservé."
        )
    return result, stats
