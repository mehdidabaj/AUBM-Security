from __future__ import annotations

import json
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from pathlib import Path

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.sources import SourceCache, SourceRun
from app.settings_store import get_setting, set_setting
from app.sources.cache import (
    get_cache,
    mark_checked,
    mark_error,
    payload_of,
    put_cache,
    record_forced_replacement,
    remember_msrc_build,
    remember_version,
)
from app.sources.catalog import (
    CERTFR_ALERTE_URL,
    CERTFR_AVIS_URL,
    CERTFR_SITE,
    CVE_RECORD_URL,
    ENDOLIFE_URL,
    FEEDS,
    GITHUB_RELEASE,
    GITHUB_RELEASES,
    KEV_URL,
    MSRC_UPDATES,
    NVD_URL,
    RETIRED_SOURCES,
    SOURCE_LABELS,
    USER_AGENT,
    Product,
    match_key,
    match_products,
)
from app.sources.http import get_with_retries, make_client
from app.sources.limiter import RateLimiter
from app.sources.parsers import (
    parse_certfr,
    parse_cve_score,
    parse_endoflife,
    parse_feed,
    parse_github_release,
    parse_github_releases,
    parse_kev,
    parse_msrc,
    parse_nvd,
    severity_name,
)
from app.sources.winget import update_winget
from app.timeutils import utcnow

logger = logging.getLogger(__name__)
FALLBACK_PATH = Path(__file__).resolve().parents[1] / "referentiel" / "secours.json"
NVD_RETRY = {403, 429, 503}
VULN_RECENT_DAYS = 120


class SourceWarning(Exception):
    """Une source a lu une partie des éléments. Le compte est conservé."""

    def __init__(self, count: int, detail: str) -> None:
        self.count = count
        super().__init__(detail)


def load_fallback_if_needed(db: Session, path: Path | None = None) -> int:
    raw = json.loads((path or FALLBACK_PATH).read_text(encoding="utf-8"))
    created = 0
    for item in raw["versions"]:
        if get_cache(db, "fallback", item["slug"]) is None:
            put_cache(
                db,
                "fallback",
                item["slug"],
                {"version": item["version"], "mode": item.get("mode", "ge")},
                origin="fallback",
                checked=False,
            )
            created += 1
    for slug in raw["eol"]:
        if get_cache(db, "fallback", slug) is None and get_cache(db, "endoflife", slug) is None:
            put_cache(db, "fallback", slug, {"eol": True}, origin="fallback", checked=False)
            created += 1
    return created


def enable_new_sources(db: Session) -> None:
    """Coche les sources ajoutées et retire celles qui ne sont plus proposées."""
    stored = get_setting(db, "sources_enabled", None)
    if not isinstance(stored, dict):
        return
    kept = {key: value for key, value in stored.items() if key not in RETIRED_SOURCES}
    missing = {key: True for key, _label in SOURCE_LABELS if key not in kept}
    if missing or kept != stored:
        set_setting(db, "sources_enabled", {**kept, **missing})


def enabled_sources(db: Session) -> set[str]:
    stored = get_setting(db, "sources_enabled", None)
    if not isinstance(stored, dict):
        return {key for key, _label in SOURCE_LABELS}
    return {key for key, value in stored.items() if value}


def names_from_inventory(db: Session) -> list[str]:
    from app.glpi.service import latest_successful

    run = latest_successful(db)
    if run is None:
        return []
    names: list[str] = []
    for computer in run.computers:
        names.append(f"{computer.os_name} {computer.os_version}".strip())
        names.extend(software.name for software in computer.software)
    return names


def update_sources(
    db: Session,
    settings: Settings,
    *,
    names: list[str] | None = None,
    http: httpx.Client | None = None,
    sleep=None,
    clock=None,
    limiter: RateLimiter | None = None,
    git_runner=None,
    now: datetime | None = None,
) -> SourceRun:
    import time

    moment = now or utcnow()
    sleeper = sleep or time.sleep
    selected = match_products(names if names is not None else names_from_inventory(db))
    enabled = enabled_sources(db)
    steps = [key for key, _label in SOURCE_LABELS if key in enabled]
    parent = SourceRun(
        source="toutes",
        started_at=moment,
        status="running",
        progress_total=len(steps),
        message="Démarrage de la collecte",
    )
    db.add(parent)
    db.commit()
    interval = 0.6 if settings.nvd_api_key else 6.5
    limiter = limiter or RateLimiter(interval=interval, sleep=sleeper, clock=clock or time.monotonic)
    runner = git_runner or _subprocess_runner
    own_client = http is None
    client = http or make_client()
    failures = 0
    try:
        for index, key in enumerate(steps, start=1):
            parent.progress_current = index
            parent.message = f"Collecte de {key}"
            db.commit()
            ok = _execute(db, settings, client, key, selected, sleeper, limiter, runner, moment)
            if not ok:
                failures += 1
        if not steps:
            parent.status = "success"
        elif failures == 0:
            parent.status = "success"
        elif failures == len(steps):
            parent.status = "error"
        else:
            parent.status = "partial"
        parent.message = f"Collecte terminée ({parent.status})."
    finally:
        parent.finished_at = utcnow()
        db.commit()
        if own_client:
            client.close()
    return parent


def probe_source(settings: Settings, key: str, http: httpx.Client | None = None) -> dict:
    """Vérifie qu'une source répond, sans lancer une collecte complète."""
    from app.sources.catalog import CERTFR_AVIS_URL, MSRC_UPDATES

    targets = {
        "winget": "https://github.com/microsoft/winget-pkgs",
        "github": "https://api.github.com/rate_limit",
        "msrc": MSRC_UPDATES,
        "certfr": CERTFR_AVIS_URL,
    }
    url = targets.get(key)
    if not url:
        return {"ok": False, "message": "Source inconnue."}
    own = http is None
    client = http or make_client()
    try:
        headers = {"User-Agent": USER_AGENT}
        if key == "github" and settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token}"
        request = client.build_request("GET", url, headers=headers)
        response = client.send(request, stream=True, timeout=20)
        try:
            if response.status_code < 400:
                return {"ok": True, "message": f"{key} répond (HTTP {response.status_code})."}
            return {"ok": False, "message": f"{key} a répondu HTTP {response.status_code}."}
        finally:
            response.close()
    except Exception as exc:
        return {"ok": False, "message": f"{key} est injoignable : {exc}"}
    finally:
        if own:
            client.close()


def launch_source_update(app) -> None:
    """Collecte en arrière-plan, puis nouvelle vérification du parc."""

    def worker() -> None:
        db = app.state.SessionLocal()
        try:
            try:
                update_sources(db, app.state.settings)
            except Exception:
                logger.exception("La mise à jour des sources a échoué")
                return
            from app.glpi.service import run_verification

            try:
                run_verification(db, app.state.settings)
            except Exception:
                logger.exception("La vérification après les sources a échoué")
        finally:
            db.close()

    threading.Thread(target=worker, name="glpi-maj-sources", daemon=True).start()


def _execute(db, settings, client, key, products: list[Product], sleep, limiter, runner, now) -> bool:
    started = utcnow()
    run = SourceRun(source=key, started_at=started, status="running", message=f"Début {started:%Y-%m-%d %H:%M:%S}")
    db.add(run)
    db.commit()
    warning = ""
    try:
        count = _dispatch(db, settings, client, key, products, sleep, limiter, runner, now)
    except SourceWarning as exc:
        count = exc.count
        warning = str(exc)
        ok = count > 0
        run.status = "success" if ok else "error"
        run.items_count = count
        run.error = None if ok else warning
    except Exception as exc:
        message = str(exc)
        run.status = "error"
        run.error = message
        run.items_count = 0
        _mark_source_error(db, key, products, message)
        ok = False
    else:
        run.status = "success"
        run.items_count = count
        run.error = None
        ok = True
    run.finished_at = utcnow()
    run.message = (
        f"Début {run.started_at:%Y-%m-%d %H:%M:%S}, fin {run.finished_at:%Y-%m-%d %H:%M:%S}, "
        f"{run.items_count} élément(s)."
    )
    if warning and ok:
        run.message += f" Incomplet : {warning}"
    if run.error:
        run.message += f" Erreur : {run.error}"
    db.commit()
    return ok


def _dispatch(db, settings, client, key, products, sleep, limiter, runner, now) -> int:
    if key == "winget":
        return _collect_winget(db, settings, products, runner, now)
    if key == "github":
        return _collect_github(db, settings, client, products, sleep, now)
    if key == "endoflife":
        return _collect_endoflife(db, client, products, sleep, now)
    if key == "msrc":
        return _collect_msrc(db, client, products, sleep, now)
    if key == "nvd":
        return _collect_nvd(db, settings, client, products, sleep, limiter, now)
    if key == "kev":
        return _collect_kev(db, client, products, sleep, now)
    if key == "certfr":
        return _collect_certfr(db, client, products, sleep, now)
    if key == "feeds":
        return _collect_feeds(db, client, products, sleep, now)
    return 0


def _wanted(products: list[Product], predicate) -> list[Product]:
    return [product for product in products if predicate(product)]


def _fresh_within(db, source: str, cache_key: str, now: datetime, hours: int) -> bool:
    cached = get_cache(db, source, cache_key)
    if not cached or not cached.checked_at or cached.last_error:
        return False
    return now - cached.checked_at < timedelta(hours=hours)


def _fresh_today(db, source: str, cache_key: str, now: datetime) -> bool:
    cached = get_cache(db, source, cache_key)
    return bool(
        cached
        and cached.checked_at
        and cached.checked_at.date() == now.date()
        and not cached.last_error
        and payload_of(cached)
    )


def _collect_winget(db, settings, products, runner, now, force: bool = False) -> int:
    """Met à jour le clone par git pull, sans le refaire, tant que l'âge maximal n'est pas dépassé."""
    wanted = _wanted(products, lambda product: product.winget_id)
    if not wanted:
        return 0
    hours = max(1, int(getattr(settings, "winget_max_age_hours", 24) or 24))
    if not force and all(_fresh_within(db, "winget", product.slug, now, hours) for product in wanted):
        return len(wanted)
    dest = Path(settings.data_dir) / "sources" / "winget"
    versions = update_winget(dest, [product.winget_id for product in wanted if product.winget_id], runner)
    by_id = {product.winget_id: product for product in wanted}
    count = 0
    for package_id, version in versions.items():
        product = by_id.get(package_id)
        if product is None:
            continue
        remember_version(db, "winget", product.slug, version, url="https://github.com/microsoft/winget-pkgs", now=now)
        count += 1
    return count


def _collect_github(db, settings, client, products, sleep, now, force: bool = False) -> int:
    from app.sources.github_budget import noter_reponse, peut_appeler, planifier

    count = 0
    failures: list[str] = []
    for product in planifier(db, settings, products, now, force=force):
        cached = get_cache(db, "github", product.slug)
        if not force and cached and cached.checked_at and cached.checked_at.date() == now.date() and not cached.last_error:
            count += 1
            continue
        if not peut_appeler(db, settings, now):
            break
        headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
        if settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token}"
        if cached and cached.etag:
            headers["If-None-Match"] = cached.etag
        try:
            release_url = (
                GITHUB_RELEASES.format(repo=product.github)
                if product.slug == "powershell"
                else GITHUB_RELEASE.format(repo=product.github)
            )
            response = get_with_retries(
                client,
                release_url,
                headers=headers,
                sleep=sleep,
            )
            noter_reponse(db, response, now)
            if response.status_code == 429:
                response = _github_after_limit(client, release_url, headers, response, sleep)
            if response.status_code == 304 and cached is not None:
                mark_checked(db, cached, now)
                count += 1
                continue
            if response.status_code >= 400:
                raise RuntimeError(f"GitHub a répondu HTTP {response.status_code} pour {product.github}.")
            body = response.json()
            parsed = parse_github_releases(body) if product.slug == "powershell" else parse_github_release(body)
            if not parsed.get("version"):
                raise RuntimeError(f"GitHub n'a publié aucune version stable pour {product.github}.")
        except Exception as exc:
            mark_error(db, "github", product.slug, str(exc))
            failures.append(f"{product.label} : {exc}")
            continue
        put_cache(
            db,
            "github",
            product.slug,
            parsed,
            etag=response.headers.get("etag"),
            origin="live",
            now=now,
        )
        count += 1
    if failures:
        raise SourceWarning(count, " ; ".join(failures))
    return count


def _github_after_limit(client, url: str, headers: dict, response, sleep) -> object:
    """Attend le délai annoncé, puis réessaie. Le cache déjà connu n'est pas remplacé si ça échoue encore."""
    wait = 1
    raw = response.headers.get("retry-after") or ""
    if str(raw).isdigit():
        wait = min(int(raw), 60)
    sleep(wait)
    return get_with_retries(client, url, headers=headers, sleep=sleep, attempts=1)


def _collect_endoflife(db, client, products, sleep, now) -> int:
    families = sorted({product.endoflife for product in products if product.endoflife})
    wanted = {product.slug for product in products}
    count = 0
    for family in families:
        response = get_with_retries(client, ENDOLIFE_URL.format(product=family), sleep=sleep)
        if response.status_code >= 400:
            raise RuntimeError(f"endoflife.date a répondu HTTP {response.status_code} pour {family}.")
        cycles = parse_endoflife(response.json(), now)
        for slug, summary in _assign_cycles(family, cycles, wanted).items():
            put_cache(db, "endoflife", slug, summary, origin="live", now=now)
            count += 1
    return count


def _assign_cycles(family: str, cycles: list[dict], wanted: set[str]) -> dict[str, dict]:
    groups: dict[str, list[dict]] = {}
    for cycle in cycles:
        slug = _slug_for_cycle(family, cycle["cycle"], wanted)
        if slug:
            groups.setdefault(slug, []).append(cycle)
    assigned = {}
    for slug, rows in groups.items():
        assigned[slug] = {
            "eol": all(row["eol"] for row in rows),
            "cycles": rows,
            "latest": next((row["latest"] for row in rows if row.get("latest")), ""),
        }
    return assigned


def _slug_for_cycle(family: str, cycle: str, wanted: set[str]) -> str | None:
    text = cycle.lower()
    if family == "windows":
        if text.startswith("10") and "windows-10" in wanted:
            return "windows-10"
        if text.startswith("11") and "windows-11" in wanted:
            return "windows-11"
    if family == "office":
        for year in ("2013", "2016", "2019", "2021"):
            slug = f"office-{year}"
            if year in text and slug in wanted:
                return slug
    if family == "java" and text.startswith("8") and "java8" in wanted:
        return "java8"
    if family == "powershell" and "powershell" in wanted and (text.startswith("7")):
        return "powershell"
    return None


def _security_release(updates: list) -> dict:
    """Le bulletin de sécurité du mois, pas l'aperçu facultatif ni une simple retouche d'un mois ancien."""

    def preview(item: dict) -> bool:
        blob = " ".join(str(item.get(key) or "") for key in ("ID", "Alias", "DocumentTitle", "Title")).lower()
        return "preview" in blob

    def stamp(item: dict) -> str:
        return str(item.get("InitialReleaseDate") or item.get("CurrentReleaseDate") or "")

    dated = [item for item in updates if isinstance(item, dict)]
    security = [item for item in dated if not preview(item)]
    pool = security or dated
    return max(pool, key=stamp)


_MSRC_MONTHS = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}


def fill_msrc_history(db, client, sleep, now, quick: bool = False, note=None) -> None:
    """Complète msrc_builds avec les cumuls des derniers mois. Un échec n'interrompt pas la vérification."""
    from app.sources.cache import msrc_history_by_branch

    months = _history_months()
    known = msrc_history_by_branch(db)
    if known and all(item["mois"] >= months for item in known):
        return
    try:
        stored = _download_msrc_months(client, sleep, now, months, quick)
        for feature, build, release_date in stored:
            remember_msrc_build(db, feature, build, release_date, now)
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("L'historique MSRC n'a pas pu être récupéré")
        message = "Historique MSRC non récupéré. Nouvel essai à la prochaine vérification."
        logger.warning(message)
        db.add(
            SourceRun(
                source="msrc",
                started_at=now,
                finished_at=now,
                status="error",
                error=message,
                message=message,
            )
        )
        db.commit()
        if note:
            note(message)


def _history_months() -> int:
    from app.config import load_settings

    return max(1, int(load_settings().msrc_history_months))


def _download_msrc_months(client, sleep, now, months: int, quick: bool) -> list[tuple[str, str, str]]:
    listing = get_with_retries(
        client,
        MSRC_UPDATES,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        timeout=20 if quick else 120,
        attempts=2 if quick else 3,
        sleep=sleep,
    )
    if listing.status_code >= 400:
        raise RuntimeError(f"MSRC a répondu HTTP {listing.status_code}.")
    body = listing.json()
    updates = body.get("value") if isinstance(body, dict) else body
    if not isinstance(updates, list):
        raise RuntimeError("MSRC n'a renvoyé aucune mise à jour.")
    releases = _monthly_releases(updates, now, months)
    stored: list[tuple[str, str, str]] = []
    for release in releases:
        identifier = str(release.get("ID") or release.get("Alias") or "")
        if not identifier:
            continue
        document = get_with_retries(
            client,
            f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{identifier}",
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            timeout=40 if quick else 120,
            attempts=2 if quick else 3,
            sleep=sleep,
        )
        if document.status_code >= 400:
            raise RuntimeError(f"MSRC a répondu HTTP {document.status_code} pour {identifier}.")
        parsed = parse_msrc(document.json())
        release_date = str(release.get("CurrentReleaseDate") or release.get("InitialReleaseDate") or "")
        for feature, build in (parsed.get("windows") or {}).items():
            if feature and build:
                stored.append((str(feature), str(build), release_date))
    return stored


def _monthly_releases(updates: list, now: datetime, months: int) -> list[dict]:
    """Un bulletin de sécurité par mois, sur la fenêtre demandée. Les aperçus sont écartés."""
    start = _month_shift(now, months - 1)
    end = f"{now.year:04d}-{now.month:02d}"
    chosen: dict[str, dict] = {}
    for item in updates:
        if not isinstance(item, dict) or _preview_release(item):
            continue
        month = _release_month(item)
        if not month or month < start or month > end:
            continue
        current = chosen.get(month)
        stamp = str(item.get("CurrentReleaseDate") or item.get("InitialReleaseDate") or "")
        if current is None or stamp > str(current.get("CurrentReleaseDate") or current.get("InitialReleaseDate") or ""):
            chosen[month] = item
    return [chosen[month] for month in sorted(chosen)]


def _preview_release(item: dict) -> bool:
    blob = " ".join(str(item.get(key) or "") for key in ("ID", "Alias", "DocumentTitle", "Title")).lower()
    return "preview" in blob


def _release_month(item: dict) -> str:
    stamp = str(item.get("CurrentReleaseDate") or item.get("InitialReleaseDate") or "")
    if len(stamp) >= 7 and stamp[4] == "-":
        return stamp[:7]
    identifier = str(item.get("ID") or item.get("Alias") or "")
    parts = identifier.split("-")
    if len(parts) >= 2 and parts[0].isdigit():
        number = _MSRC_MONTHS.get(parts[1][:3].lower())
        if number:
            return f"{int(parts[0]):04d}-{number:02d}"
    return ""


def _month_shift(moment: datetime, back: int) -> str:
    year = moment.year
    month = moment.month - back
    while month <= 0:
        month += 12
        year -= 1
    return f"{year:04d}-{month:02d}"


def _collect_msrc(db, client, products, sleep, now, force: bool = False, quick: bool = False) -> int:
    if not any(product.triggers_msrc for product in products):
        return 0
    if not force and _fresh_today(db, "msrc", "catalog", now):
        return 1
    listing = get_with_retries(
        client,
        MSRC_UPDATES,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        timeout=20 if quick else 120,
        attempts=2 if quick else 3,
        sleep=sleep,
    )
    if listing.status_code >= 400:
        raise RuntimeError(f"MSRC a répondu HTTP {listing.status_code}.")
    body = listing.json()
    updates = body.get("value") if isinstance(body, dict) else body
    if not updates:
        raise RuntimeError("MSRC n'a renvoyé aucune mise à jour.")
    latest = _security_release(updates)
    identifier = str(latest.get("ID") or latest.get("Alias") or "")
    cached = payload_of(get_cache(db, "msrc", "catalog"))
    cached_url = str(cached.get("url") or "").rstrip("/")
    if identifier and cached.get("windows") and cached_url.endswith("/" + identifier):
        return 1
    document = get_with_retries(
        client,
        f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{identifier}",
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        timeout=40 if quick else 120,
        attempts=2 if quick else 3,
        sleep=sleep,
    )
    if document.status_code >= 400:
        raise RuntimeError(f"MSRC a répondu HTTP {document.status_code} pour {identifier}.")
    parsed = parse_msrc(document.json())
    parsed["release_date"] = latest.get("CurrentReleaseDate") or ""
    parsed["url"] = f"https://msrc.microsoft.com/update-guide/releaseNote/{identifier}"
    put_cache(db, "msrc", "catalog", parsed, origin="live", now=now)
    count = 1
    for feature, build in (parsed.get("windows") or {}).items():
        key = f"windows-{feature.lower()}"
        previous = payload_of(get_cache(db, "msrc", key))
        builds = [item for item in previous.get("builds") or [] if isinstance(item, dict) and item.get("version")]
        if build and not any(item.get("version") == build for item in builds):
            builds.append({"version": build, "date": parsed.get("release_date") or ""})
        remember_msrc_build(db, feature, build, parsed.get("release_date") or "", now)
        remember_version(
            db,
            "msrc",
            key,
            build,
            url=parsed["url"],
            now=now,
            extra={
                "release_date": parsed.get("release_date") or "",
                "builds": builds,
                "fixed_cves": [item.get("id") for item in parsed.get("cves") or [] if item.get("id")],
            },
        )
        count += 1
    if parsed.get("m365"):
        remember_version(
            db,
            "msrc",
            "m365",
            parsed["m365"],
            url=parsed["url"],
            now=now,
            extra={"channels": parsed.get("m365_channels") or {}},
        )
        count += 1
    return count


def _collect_nvd(db, settings, client, products, sleep, limiter: RateLimiter, now) -> int:
    wanted = _wanted(products, lambda product: product.cpe)
    count = 0
    horizon = now - timedelta(days=VULN_RECENT_DAYS)
    for product in wanted:
        previous = payload_of(get_cache(db, "nvd", product.slug))
        start, end = _nvd_window(now, previous.get("last_mod_end"), horizon)
        params = {
            "cpeName": product.cpe,
            "resultsPerPage": 50,
            "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        }
        response = _nvd_get(client, params, settings.nvd_api_key, limiter, sleep)
        parsed = parse_nvd(response.json())
        merged = {
            item["id"]: item
            for item in previous.get("cves", [])
            if _recent_stamp(item.get("modified"), horizon)
        }
        for item in parsed:
            if not item.get("modified"):
                item["modified"] = now.strftime("%Y-%m-%dT%H:%M:%S")
            merged[item["id"]] = item
        put_cache(
            db,
            "nvd",
            product.slug,
            {"cves": list(merged.values()), "last_mod_end": now.strftime("%Y-%m-%dT%H:%M:%S")},
            origin="live",
            now=now,
        )
        count += len(merged)
    return count


def _nvd_window(now: datetime, previous_end: object, horizon: datetime) -> tuple[datetime, datetime]:
    """Fenêtre NVD d'au plus 120 jours, en reprenant après la dernière lecture."""
    end = now
    start = horizon + timedelta(seconds=1)
    if previous_end:
        try:
            parsed = datetime.fromisoformat(str(previous_end))
        except ValueError:
            parsed = None
        if parsed is not None and start < parsed < end:
            start = parsed
    return start, end


def _recent_stamp(value: object, horizon: datetime) -> bool:
    text = str(value or "")[:19]
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return False
    return moment >= horizon


def _nvd_get(client, params, api_key: str, limiter: RateLimiter, sleep) -> httpx.Response:
    headers = {"User-Agent": USER_AGENT}
    if api_key:
        headers["apiKey"] = api_key
    attempt = 0
    while True:
        limiter.wait()
        response = client.get(NVD_URL, params=params, headers=headers)
        if response.status_code in NVD_RETRY and attempt < 3:
            attempt += 1
            sleep(10 * (2 ** (attempt - 1)))
            continue
        if response.status_code >= 400:
            raise RuntimeError(f"NVD a répondu HTTP {response.status_code}.")
        return response


def _collect_kev(db, client, products, sleep, now) -> int:
    if not products:
        return 0
    cached = get_cache(db, "kev", "catalog")
    if cached and cached.checked_at and cached.checked_at.date() == now.date() and not cached.last_error:
        return len((payload_of(cached).get("cves") or {}))
    response = get_with_retries(client, KEV_URL, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}, sleep=sleep)
    if response.status_code >= 400:
        raise RuntimeError(f"CISA KEV a répondu HTTP {response.status_code}.")
    parsed = parse_kev(response.json())
    horizon = now - timedelta(days=VULN_RECENT_DAYS)
    recent = {
        cve_id: row
        for cve_id, row in (parsed.get("cves") or {}).items()
        if _recent_stamp(row.get("date_added"), horizon)
    }
    parsed["cves"] = recent
    put_cache(db, "kev", "catalog", parsed, origin="live", now=now)
    return len(recent)


def replace_security_bulletins(
    db: Session,
    settings: Settings,
    *,
    names: list[str] | None = None,
    http: httpx.Client | None = None,
    sleep=None,
    now: datetime | None = None,
    note=None,
    ignore_ratio: bool = False,
) -> None:
    """À chaque vérification, remplace les bulletins stockés par le plus récent de chaque sujet.

    Les fiches et les notes déjà connues ne sont pas redemandées. CERT-FR et Microsoft
    sont relus. Un échec conserve le cache précédent. Winget n'est pas recloné ici.
    """
    import time

    moment = now or utcnow()
    sleeper = sleep if sleep is not None else time.sleep
    products = match_products(names if names is not None else names_from_inventory(db))
    enabled = enabled_sources(db)
    own = http is None
    client = http or make_client()
    try:
        if "certfr" in enabled:
            try:
                _collect_certfr(
                    db,
                    client,
                    products,
                    sleeper,
                    moment,
                    force=True,
                    quick=True,
                    note=note,
                    ignore_ratio=ignore_ratio,
                )
                _enrich_exposure(db, client, sleeper, moment, note)
            except Exception:
                logger.exception("Le remplacement des bulletins CERT-FR a échoué")
                _signal_kept(db, "certfr", "CERT-FR", note)
        if "msrc" in enabled:
            fill_msrc_history(db, client, sleeper, moment, quick=True, note=note)
            if note:
                note("Lecture du bulletin Microsoft")
            try:
                _collect_msrc(db, client, products, sleeper, moment, force=True, quick=True)
            except Exception:
                logger.exception("Le remplacement du bulletin Microsoft a échoué")
                _signal_kept(db, "msrc", "Microsoft", note)
        if "debian" in enabled:
            from app.sources.debian import refresh_debian_tracker

            refresh_debian_tracker(db, settings, client, moment)
    finally:
        if own:
            client.close()


def force_bulletin_replacement(db: Session, settings: Settings, actor: str, **kwargs) -> tuple[int, int]:
    """Ignore le ratio une fois, puis journalise le compte, l'heure GMT et les effectifs."""
    before = _bulletin_count(db)
    replace_security_bulletins(db, settings, ignore_ratio=True, **kwargs)
    after = _bulletin_count(db)
    record_forced_replacement(
        db,
        source="certfr",
        account=actor,
        count_before=before,
        count_after=after,
    )
    from app.auditlog import record_audit

    record_audit(
        db,
        category="source",
        account=actor,
        summary=f"Remplacement forcé CERT-FR : {before} → {after}",
    )
    db.commit()
    return before, after


def launch_forced_replacement(app, actor: str) -> None:
    """Remplacement forcé en arrière-plan. Le ratio n'est ignoré que pour cet appel."""

    def worker() -> None:
        db = app.state.SessionLocal()
        try:
            force_bulletin_replacement(db, app.state.settings, actor)
        except Exception:
            logger.exception("Le remplacement forcé des bulletins a échoué")
        finally:
            db.close()

    threading.Thread(target=worker, name="glpi-maj-force", daemon=True).start()


def _bulletin_count(db: Session, source: str = "certfr") -> int:
    items = payload_of(get_cache(db, source, "bulletins")).get("items") or []
    return len(items) if isinstance(items, list) else 0


def _collect_certfr(
    db,
    client,
    products,
    sleep,
    now,
    force: bool = False,
    quick: bool = False,
    note=None,
    ignore_ratio: bool = False,
) -> int:
    listed = get_cache(db, "certfr", "bulletins")
    listed_items = payload_of(listed).get("items") or []
    catalog = get_cache(db, "certfr", "catalog")
    lists_ready = (
        listed is not None
        and listed.checked_at
        and listed.checked_at.date() == now.date()
        and not listed.last_error
        and listed_items
    )
    catalog_ready = (
        catalog is not None
        and catalog.checked_at
        and catalog.checked_at.date() == now.date()
        and not catalog.last_error
    )
    if not force and lists_ready and catalog_ready:
        _refresh_security_watches(db, client, sleep)
        return len(listed_items)

    def say(text: str) -> None:
        _dire(db, text)
        if note:
            note(text)

    say("Téléchargement des avis CERT-FR")
    avis = _certfr_index(client, CERTFR_AVIS_URL, sleep, timeout=25 if quick else 90, attempts=2 if quick else 3)
    say("Téléchargement des alertes CERT-FR")
    alertes = _certfr_index(client, CERTFR_ALERTE_URL, sleep, timeout=25 if quick else 90, attempts=2 if quick else 3)
    bulletins = _latest_bulletins(avis, alertes, products, now)
    _require_bulletins(db, bulletins, ignore_ratio=ignore_ratio)
    _refresh_security_watches(db, client, sleep, avis=avis, alertes=alertes, quick=quick)
    say(f"{len(bulletins)} bulletins retenus. Lecture des fiches nouvelles.")
    latest = _certfr_latest_rows(avis, alertes, products, now)
    chosen = {slug: str(row.get("reference") or "") for slug, row in latest.items()}
    previous = payload_of(catalog).get("cves") if catalog is not None else {}
    if not isinstance(previous, dict):
        previous = {}
    by_reference: dict[str, list[dict]] = {}
    for row in previous.values():
        if isinstance(row, dict) and row.get("reference") and row.get("id"):
            by_reference.setdefault(str(row["reference"]), []).append(row)
    cves: dict[str, dict] = {}
    seen_refs: set[str] = set()
    for item in latest.values():
        reference = str(item.get("reference") or "")
        if not reference or reference in seen_refs:
            continue
        seen_refs.add(reference)
        revised = _revision_key(item.get("last_revision_date"))
        cached_rows = by_reference.get(reference) or []
        if revised and cached_rows and all(_revision_key(row.get("revised")) == revised for row in cached_rows):
            for row in cached_rows:
                cves[str(row["id"])] = row
            continue
        try:
            response = get_with_retries(
                client,
                _certfr_detail_url(item),
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
                timeout=15 if quick else None,
                attempts=2 if quick else 3,
                sleep=sleep,
            )
            if response.status_code >= 400:
                continue
            parsed = parse_certfr(response.json(), kind=item["kind"])
        except Exception:
            continue
        parsed["revised"] = str(item.get("last_revision_date") or "")
        owned = [slug for slug in _certfr_slugs(parsed, products) if chosen.get(slug) == reference]
        listed = [entry for entry in parsed["cves"] if entry.get("id")]
        if not owned or not listed:
            continue
        known: dict[str, dict] = {}
        missing: list[str] = []
        for entry in listed:
            cve_id = str(entry["id"])
            stored = previous.get(cve_id)
            if isinstance(stored, dict) and isinstance(stored.get("cvss"), (int, float)):
                known[cve_id] = {
                    "cvss": stored["cvss"],
                    "cvss_label": stored.get("cvss_label") or "",
                    "cvss_origin": stored.get("cvss_origin") or "",
                }
            else:
                missing.append(cve_id)
        say(f"Notes de gravité pour {reference}" + (f" ({len(missing)} nouvelles)" if missing else ""))
        scores = _score_many(client, missing, sleep, quick=quick, note=note, label=reference)
        scores.update(known)
        for entry in listed:
            score = scores.get(str(entry["id"])) or {}
            noted = dict(parsed)
            noted["cvss"] = score.get("cvss")
            noted["cvss_origin"] = score.get("cvss_origin") or ""
            noted["severite"] = severity_name(
                noted["cvss"], alert=parsed["alert"], cvss_label=score.get("cvss_label") or ""
            )
            noted["ranges"] = _ranges_of(parsed)
            noted["fixed_version"] = _fixed_of(parsed)
            _remember_certfr(cves, noted, str(entry["id"]), owned)
    _store_certfr(db, bulletins, cves, now, ignore_ratio=ignore_ratio)
    return len(bulletins)


def _refresh_security_watches(db, client, sleep, avis: list | None = None, alertes: list | None = None, quick: bool = False) -> None:
    """Relit le dernier bulletin de chaque sujet suivi, et le remplace s'il est ancien ou clôturé."""
    from app.models.history import SecurityWatch
    from app.watches import apply_latest, choose_latest

    watches = list(db.scalars(select(SecurityWatch)))
    if not watches:
        return
    if avis is None or alertes is None:
        try:
            avis = _certfr_index(client, CERTFR_AVIS_URL, sleep)
            alertes = _certfr_index(client, CERTFR_ALERTE_URL, sleep)
        except Exception:
            logger.exception("La relecture des suivis CERT-FR a échoué")
            return
    rows = _index_bulletins(avis, alertes)
    chosen = choose_latest(rows, {watch.subject_key for watch in watches})
    known_closed = {watch.current_reference: bool(watch.current_closed) for watch in watches if watch.current_reference}
    for row in chosen.values():
        reference = str(row.get("reference") or "")
        if quick and reference in known_closed:
            row["closed"] = known_closed[reference]
            continue
        _mark_closed(client, row, sleep)
    apply_latest(db, rows)


def _index_bulletins(avis: list, alertes: list) -> list[dict]:
    rows: list[dict] = []
    seen: set[str] = set()
    for kind, items in (("alerte", alertes), ("avis", avis)):
        for row in items:
            if not isinstance(row, dict):
                continue
            revised = _certfr_date(row.get("last_revision_date"))
            reference = str(row.get("reference") or "").strip()
            if revised is None or not reference or reference in seen or "/" in reference or ".." in reference:
                continue
            seen.add(reference)
            rows.append(
                {
                    "reference": reference,
                    "title": str(row.get("title") or "").strip(),
                    "url": f"{CERTFR_SITE}/{kind}/{reference}/",
                    "revised": revised.date().isoformat(),
                    "alert": kind == "alerte",
                    "closed": False,
                    "json_url": str(row.get("json_url") or ""),
                    "kind": kind,
                }
            )
    return rows


def _mark_closed(client, row: dict, sleep) -> None:
    try:
        response = get_with_retries(
            client,
            _certfr_detail_url(row),
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            sleep=sleep,
        )
    except Exception:
        logger.warning("La fiche %s n'a pas pu être lue pour savoir si elle est clôturée.", row.get("reference"))
        return
    if response.status_code >= 400:
        return
    try:
        payload = response.json()
    except Exception:
        return
    if isinstance(payload, dict):
        row["closed"] = bool(payload.get("closed_at"))
        if payload.get("title"):
            row["title"] = str(payload["title"]).strip()


def _dire(db, texte: str) -> None:
    parent = db.scalar(
        select(SourceRun).where(SourceRun.source == "toutes", SourceRun.status == "running").order_by(SourceRun.id.desc())
    )
    if parent is None:
        return
    parent.message = texte
    db.commit()


def _latest_bulletins(avis: list, alertes: list, products: list[Product], now: datetime) -> list[dict]:
    """Un seul bulletin par sujet : le plus récent. Une alerte l'emporte à date égale."""
    from app.security_topics import watch_subjects

    matcher = _SlugMatcher(products)
    oldest = now.year - 1
    indexed: list[dict] = []
    for row in _index_bulletins(avis, alertes):
        year, _number = _reference_parts(row["reference"])
        if year and year < oldest:
            continue
        title = row["title"]
        indexed.append({**row, "products": sorted(matcher.slugs(title, families=False))})
    best: dict[str, dict] = {}
    for row in indexed:
        subjects = watch_subjects(row["title"])
        keys = [key for key, _label, _kind in subjects] or [f"ref:{row['reference']}"]
        for key in keys:
            current = best.get(key)
            if current is None or _bulletin_is_newer(row, current):
                best[key] = row
    unique = {row["reference"]: row for row in best.values()}
    rows = list(unique.values())
    rows.sort(key=lambda item: (item["revised"], item["alert"]), reverse=True)
    return rows


def _bulletin_is_newer(candidate: dict, current: dict) -> bool:
    if candidate["revised"] != current["revised"]:
        return candidate["revised"] > current["revised"]
    return bool(candidate["alert"]) and not current["alert"]


def _revision_key(value: object) -> str:
    return str(value or "")[:10]


def _cve_score(client, cve_id: str, sleep, *, timeout: float | None = None, attempts: int = 3) -> dict:
    """Lit la note CVSS. Une fiche inaccessible ne bloque pas le bulletin."""
    if not re.fullmatch(r"CVE-\d{4}-\d+", cve_id):
        return {}
    try:
        response = get_with_retries(
            client,
            CVE_RECORD_URL.format(cve=cve_id),
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            timeout=timeout,
            attempts=attempts,
            sleep=sleep,
        )
    except Exception:
        return {}
    if response.status_code >= 400:
        return {}
    try:
        return parse_cve_score(response.json())
    except Exception:
        return {}


def _score_many(client, cve_ids: list[str], sleep, *, quick: bool, note=None, label: str = "") -> dict[str, dict]:
    """Note les CVE encore inconnues. Deux séries muettes de suite arrêtent les suivantes."""
    unique: list[str] = []
    seen: set[str] = set()
    for cve_id in cve_ids:
        if cve_id in seen or not re.fullmatch(r"CVE-\d{4}-\d+", cve_id):
            continue
        seen.add(cve_id)
        unique.append(cve_id)
    if not unique:
        return {}
    mocked = isinstance(getattr(client, "_transport", None), httpx.MockTransport)
    if quick and not mocked and len(unique) > 1:
        return _score_parallel(unique, note=note, label=label)
    timeout = 8 if quick else None
    attempts = 1 if quick else 3
    found: dict[str, dict] = {}
    missed_batches = 0
    batch = 24
    for offset in range(0, len(unique), batch):
        part = unique[offset : offset + batch]
        empty = 0
        for cve_id in part:
            score = _cve_score(client, cve_id, sleep, timeout=timeout, attempts=attempts)
            found[cve_id] = score
            if not score:
                empty += 1
        if empty == len(part):
            missed_batches += 1
            if missed_batches >= 2:
                break
        else:
            missed_batches = 0
        if note and label:
            note(f"Notes de gravité {label} : {min(offset + batch, len(unique))}/{len(unique)}")
    return found


def _score_parallel(cve_ids: list[str], *, note=None, label: str = "") -> dict[str, dict]:
    def one(cve_id: str) -> tuple[str, dict]:
        try:
            with httpx.Client(timeout=httpx.Timeout(30.0, connect=5.0), follow_redirects=True, headers={"User-Agent": USER_AGENT}) as http:
                response = http.get(CVE_RECORD_URL.format(cve=cve_id), headers={"Accept": "application/json"})
            if response.status_code >= 400:
                return cve_id, {}
            return cve_id, parse_cve_score(response.json())
        except Exception:
            return cve_id, {}

    found: dict[str, dict] = {}
    missed_batches = 0
    batch = 24
    workers = min(4, len(cve_ids))
    for offset in range(0, len(cve_ids), batch):
        part = cve_ids[offset : offset + batch]
        empty = 0
        with ThreadPoolExecutor(max_workers=min(workers, len(part))) as pool:
            futures = [pool.submit(one, cve_id) for cve_id in part]
            for future in as_completed(futures):
                cve_id, score = future.result()
                found[cve_id] = score
                if not score:
                    empty += 1
        if empty == len(part):
            missed_batches += 1
            if missed_batches >= 2:
                break
        else:
            missed_batches = 0
        if note and label:
            note(f"Notes de gravité {label} : {len(found)}/{len(cve_ids)}")
    return found


def _certfr_index(client, url: str, sleep, *, timeout: float = 90, attempts: int = 3) -> list:
    response = get_with_retries(
        client,
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        timeout=timeout,
        attempts=attempts,
        sleep=sleep,
    )
    if response.status_code >= 400:
        raise RuntimeError(f"CERT-FR a répondu HTTP {response.status_code}.")
    payload = response.json()
    if not isinstance(payload, list):
        raise RuntimeError("L'index CERT-FR n'est pas une liste.")
    return payload


def _certfr_latest_rows(avis: list, alertes: list, products: list[Product], now: datetime | None = None) -> dict[str, dict]:
    """Le bulletin utile de chaque logiciel : récent, et qui parle de ce logiciel."""
    oldest_year = now.year - 1 if now is not None else 0
    newest: dict[str, dict] = {}
    matcher = _SlugMatcher(products)
    for kind, rows in (("avis", avis), ("alerte", alertes)):
        for row in rows:
            if not isinstance(row, dict):
                continue
            revised = _certfr_date(row.get("last_revision_date"))
            if revised is None:
                continue
            title = str(row.get("title") or "")
            year, number = _reference_parts(str(row.get("reference") or ""))
            if year and oldest_year and year < oldest_year:
                continue
            precise = matcher.slugs(title, families=False)
            slugs = precise or matcher.slugs(title)
            if not slugs:
                continue
            for slug in slugs:
                stamped = {
                    **row,
                    "kind": kind,
                    "revised": revised,
                    "year": year,
                    "number": number,
                    "specific": slug in precise,
                }
                current = newest.get(slug)
                if current is None or _certfr_is_newer(stamped, current):
                    newest[slug] = stamped
    return newest


def _reference_parts(reference: str) -> tuple[int, int]:
    match = re.search(r"CERTFR-(\d{4})-(?:AVI|ALE)-(\d+)", reference.upper())
    if not match:
        return (0, 0)
    return (int(match.group(1)), int(match.group(2)))


def _certfr_is_newer(candidate: dict, current: dict) -> bool:
    """L'année du bulletin prime sur une simple retouche d'un avis ancien."""
    candidate_rank = (
        candidate.get("year") or 0,
        candidate["revised"],
        1 if candidate.get("specific") else 0,
        candidate.get("number") or 0,
        1 if candidate["kind"] == "alerte" else 0,
    )
    current_rank = (
        current.get("year") or 0,
        current["revised"],
        1 if current.get("specific") else 0,
        current.get("number") or 0,
        1 if current["kind"] == "alerte" else 0,
    )
    return candidate_rank > current_rank


def _newest_cve(cves: list[dict]) -> dict | None:
    ranked = [item for item in cves if item.get("id")]
    if not ranked:
        return None
    return max(ranked, key=lambda item: _cve_rank(str(item["id"])))


def _cve_rank(cve_id: str) -> tuple[int, int, str]:
    match = re.search(r"CVE-(\d+)-(\d+)", cve_id.upper())
    if not match:
        return (0, 0, cve_id)
    return (int(match.group(1)), int(match.group(2)), cve_id)


def _certfr_date(value: object) -> datetime | None:
    text = str(value or "")[:10]
    try:
        return datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        return None


def _certfr_detail_url(row: dict) -> str:
    path = str(row.get("json_url") or "")
    if path.startswith(f"{CERTFR_SITE}/") and ".." not in path:
        return path
    if path.startswith(("/avis/", "/alerte/")) and ".." not in path:
        return CERTFR_SITE + path
    reference = str(row.get("reference") or "")
    kind = "alerte" if row.get("kind") == "alerte" or "-ALE-" in reference else "avis"
    if not reference or "/" in reference or ".." in reference:
        raise RuntimeError("Référence CERT-FR inattendue.")
    return f"{CERTFR_SITE}/{kind}/{reference}/json/"


def _certfr_slugs(parsed: dict, products: list[Product]) -> list[str]:
    texts = [parsed.get("title") or "", parsed.get("summary") or ""]
    for system in parsed.get("systems") or []:
        texts.append(f"{system.get('vendor', '')} {system.get('product', '')}")
        texts.append(system.get("description") or "")
    found: set[str] = set()
    for text in texts:
        found |= _slugs_in(text, products, families=False)
    blob = " ".join(texts)
    if not any(slug.startswith("windows") for slug in found):
        found |= _family_slugs(blob, products, "windows")
    if not any(slug.startswith("office") or slug == "m365" for slug in found):
        found |= _family_slugs(blob, products, "office")
    if "java8" not in found:
        found |= _family_slugs(blob, products, "java")
    return sorted(found)


class _SlugMatcher:
    """Expressions compilées une fois pour les 18 000 titres de l'index CERT-FR."""

    def __init__(self, products: list[Product]) -> None:
        self._compiled: list[tuple[str, list[re.Pattern[str]]]] = []
        for product in products:
            patterns = [re.compile(rf"(?<![\w+]){re.escape(alias)}(?![\w+])") for alias in product.aliases]
            self._compiled.append((product.slug, patterns))
        self._windows_slugs = {product.slug for product in products if product.slug.startswith("windows")}
        self._office_slugs = {product.slug for product in products if product.slug.startswith("office") or product.slug == "m365"}
        self._java_slugs = {product.slug for product in products if product.slug == "java8"}

    def slugs(self, text: str, *, families: bool = True) -> set[str]:
        key = match_key(text)
        if not key:
            return set()
        found: set[str] = set()
        for slug, patterns in self._compiled:
            for pattern in patterns:
                if pattern.search(key):
                    found.add(slug)
                    break
        if not families:
            return found
        if not any(slug.startswith("windows") for slug in found):
            found |= _windows_targets(key, self._windows_slugs)
        if not any(slug.startswith("office") or slug == "m365" for slug in found):
            found |= _office_targets(key, self._office_slugs)
        if "java8" not in found and _mentions_java8(key):
            found |= self._java_slugs
        return found


def _slugs_in(text: str, products: list[Product], *, families: bool = True) -> set[str]:
    key = match_key(text)
    if not key:
        return set()
    found: set[str] = set()
    for product in products:
        for alias in product.aliases:
            if re.search(rf"(?<![\w+]){re.escape(alias)}(?![\w+])", key):
                found.add(product.slug)
                break
    if not families:
        return found
    found |= _family_slugs(key, products, "windows", already=found)
    found |= _family_slugs(key, products, "office", already=found)
    found |= _family_slugs(key, products, "java", already=found)
    return found


def _family_slugs(text: str, products: list[Product], family: str, already: set[str] | None = None) -> set[str]:
    known = already or set()
    key = match_key(text)
    if family == "windows":
        if any(slug.startswith("windows") for slug in known):
            return set()
        return _windows_targets(key, {product.slug for product in products if product.slug.startswith("windows")})
    if family == "office":
        if any(slug.startswith("office") or slug == "m365" for slug in known):
            return set()
        return _office_targets(key, {product.slug for product in products if product.slug.startswith("office") or product.slug == "m365"})
    if any(slug == "java8" for slug in known) or not _mentions_java8(key):
        return set()
    return {product.slug for product in products if product.slug == "java8"}


def _windows_targets(key: str, slugs: set[str]) -> set[str]:
    """Windows 10 ou 11 seulement. Un vieux Windows ou un serveur ne compte pas."""
    named = set()
    if re.search(r"(?<![\w+])windows\s+10(?![\w+])", key):
        named.add("windows-10")
    if re.search(r"(?<![\w+])windows\s+11(?![\w+])", key):
        named.add("windows-11")
    named &= slugs
    if named:
        return named
    if re.search(r"(?<![\w+])windows\s+(?:server\s+)?(?:xp|vista|7|8|2003|2008|2012|2016|2019|2022)(?![\w+])", key):
        return set()
    if re.search(r"(?<![\w+])windows(?![\w+])", key):
        return {slug for slug in slugs if slug.startswith("windows")}
    return set()


def _office_targets(key: str, slugs: set[str]) -> set[str]:
    if re.search(r"(?<![\w+])office\s+(?:200\d|2010)(?![\w+])", key):
        return set()
    if re.search(r"(?<![\w+])(?:office|microsoft 365)(?![\w+])", key):
        return set(slugs)
    return set()


def _mentions_java8(key: str) -> bool:
    """Java 8, ou Java sans numéro. Java 11, 17 ou 21 ne concerne pas le parc."""
    if re.search(r"(?<![\w+])(?:java(?:\s*se)?\s*8|jre\s*8|java\s*1\.8|jre\s*1\.8)(?![\w+])", key):
        return True
    if re.search(r"(?<![\w+])java(?:\s*se)?\s*(?:[1-9]\d|1\.[0-7])(?![\w+])", key):
        return False
    return re.search(r"(?<![\w+])java(?![\w+])", key) is not None


def _remember_certfr(cves: dict, parsed: dict, cve_id: str, slugs: list[str]) -> None:
    previous = cves.get(cve_id)
    products = list(slugs)
    alert = bool(parsed["alert"])
    url = parsed["url"]
    title = parsed["title"]
    summary = parsed["summary"]
    reference = parsed["reference"]
    if previous:
        products = sorted(set(previous["products"]) | set(products))
        if previous["alert"] and not alert:
            url = previous["url"]
            title = previous["title"]
            summary = previous["summary"]
            reference = previous["reference"]
        alert = previous["alert"] or alert
    cves[cve_id] = {
        "id": cve_id,
        "url": url,
        "title": title,
        "summary": summary,
        "alert": alert,
        "cvss": parsed.get("cvss"),
        "cvss_origin": parsed.get("cvss_origin") or (previous or {}).get("cvss_origin") or "",
        "severite": parsed.get("severite") or "",
        "reference": reference,
        "revised": parsed.get("revised") or "",
        "products": products,
        "ranges": parsed.get("ranges") or (previous or {}).get("ranges") or [],
        "fixed_version": parsed.get("fixed_version") or (previous or {}).get("fixed_version") or "",
        "kev": bool((previous or {}).get("kev")),
        "epss": (previous or {}).get("epss"),
    }


def _collect_feeds(db, client, products, sleep, now) -> int:
    feed_ids = sorted({product.feed for product in products if product.feed})
    count = 0
    for feed_id in feed_ids:
        response = get_with_retries(client, FEEDS[feed_id], headers={"User-Agent": USER_AGENT}, sleep=sleep)
        if response.status_code >= 400:
            mark_error(db, "feeds", feed_id, f"Le flux {feed_id} a répondu HTTP {response.status_code}.")
            raise RuntimeError(f"Le flux {feed_id} a répondu HTTP {response.status_code}.")
        entries = parse_feed(response.text)
        put_cache(db, "feeds", feed_id, {"entries": entries}, origin="live", now=now)
        count += len(entries)
    return count


def _fixed_of(parsed: dict) -> str:
    from app.actions.ranges import parse_fixed_version

    found = ""
    for system in parsed.get("systems") or []:
        if not isinstance(system, dict):
            continue
        for text in (system.get("description"), f"{system.get('product') or ''} {system.get('description') or ''}"):
            version = parse_fixed_version(text)
            if not version:
                continue
            if not found:
                found = version
                continue
            from app.actions.versions import compare_versions

            compared = compare_versions(version, found)
            if compared is not None and compared > 0:
                found = version
    return found


def _ranges_of(parsed: dict) -> list[dict]:
    from app.actions.ranges import parse_ranges

    found: list[dict] = []
    for system in parsed.get("systems") or []:
        if not isinstance(system, dict):
            continue
        found.extend(parse_ranges(system.get("description") or ""))
        found.extend(parse_ranges(f"{system.get('product') or ''} {system.get('description') or ''}"))
    return found


def _require_bulletins(db, bulletins: list, *, source: str = "certfr", ignore_ratio: bool = False) -> None:
    """Refuse un index illisible, trop court, ou trop petit face au cache de la même source."""
    if not isinstance(bulletins, list) or any(not isinstance(item, dict) or not item.get("reference") for item in bulletins):
        raise RuntimeError("Le format des bulletins CERT-FR est inattendu.")
    previous = payload_of(get_cache(db, source, "bulletins")).get("items") or []
    if not previous:
        return
    minimum = _bulletin_minimum()
    if len(bulletins) < minimum:
        raise RuntimeError("Trop peu de bulletins CERT-FR pour remplacer les précédents.")
    ratio = _bulletin_ratio()
    if not ignore_ratio and len(bulletins) < ratio * len(previous):
        raise RuntimeError("Trop peu de bulletins CERT-FR par rapport au cache précédent.")


def _bulletin_minimum() -> int:
    from app.config import load_settings

    return max(1, int(load_settings().bulletin_min_count))


def _bulletin_ratio() -> float:
    from app.config import load_settings

    return float(load_settings().bulletin_min_ratio)


def _merge_cves(previous: dict, current: dict) -> dict:
    """Garde les CVE d'un bulletin antérieur que le plus récent ne couvre pas."""
    merged = dict(current)
    for cve_id, row in previous.items():
        if cve_id in merged or not isinstance(row, dict):
            continue
        kept = dict(row)
        kept["retenue"] = True
        merged[cve_id] = kept
    return merged


def _store_certfr(db, bulletins: list, cves: dict, now: datetime, ignore_ratio: bool = False) -> None:
    """Bascule la liste et le catalogue dans une seule transaction, après validation."""
    _require_bulletins(db, bulletins, ignore_ratio=ignore_ratio)
    previous = payload_of(get_cache(db, "certfr", "catalog")).get("cves") or {}
    if not isinstance(previous, dict):
        previous = {}
    merged = _merge_cves(previous, cves)
    if not merged and previous:
        merged = dict(previous)
    put_cache(db, "certfr", "bulletins", {"items": bulletins}, origin="live", now=now, commit=False)
    put_cache(db, "certfr", "catalog", {"cves": merged}, origin="live", now=now, commit=False)
    if any(isinstance(row, dict) and isinstance(row.get("cvss"), (int, float)) for row in merged.values()):
        put_cache(db, "mitre", "cvss", {"nombre": len(merged)}, origin="live", now=now, commit=False)
    db.commit()


def _signal_kept(db, source: str, label: str, note) -> None:
    """Journalise et affiche que la source n'a pas été remplacée."""
    from app.timeutils import format_gmt

    caches = list(db.scalars(select(SourceCache).where(SourceCache.source == source)))
    latest = max((item.checked_at for item in caches if item.checked_at), default=None)
    when = format_gmt(latest)
    message = f"{label} non actualisée, données du {when} GMT"
    mark_error(db, source, "catalog" if source != "winget" else "chrome", message)
    logger.warning(message)
    if note:
        note(message)


def _enrich_exposure(db, client, sleep, now, note) -> None:
    """Complète le catalogue avec KEV et EPSS, sans bloquer si ces services ne répondent pas."""
    catalog = get_cache(db, "certfr", "catalog")
    payload = payload_of(catalog)
    cves = payload.get("cves") if isinstance(payload.get("cves"), dict) else {}
    if not cves:
        return
    kev_ids = _kev_ids(db, client, sleep, now, note)
    epss = _epss_scores(db, client, list(cves), sleep, note)
    changed = False
    for cve_id, row in cves.items():
        if not isinstance(row, dict):
            continue
        if cve_id in kev_ids and not row.get("kev"):
            row["kev"] = True
            changed = True
        if cve_id in epss and row.get("epss") != epss[cve_id]:
            row["epss"] = epss[cve_id]
            changed = True
    if changed:
        put_cache(db, "certfr", "catalog", {"cves": cves}, origin="live", now=now)


def _kev_ids(db, client, sleep, now, note, force: bool = False) -> set[str]:
    cached = get_cache(db, "kev", "catalog")
    if (
        not force
        and cached
        and cached.checked_at
        and not cached.last_error
        and now - cached.checked_at < timedelta(hours=24)
    ):
        stored = payload_of(cached).get("ids") or []
        return {str(item) for item in stored}
    try:
        response = get_with_retries(
            client,
            KEV_URL,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            timeout=20,
            attempts=2,
            sleep=sleep,
        )
        if response.status_code >= 400:
            raise RuntimeError(f"CISA KEV a répondu HTTP {response.status_code}.")
        parsed = parse_kev(response.json())
        ids = sorted((parsed.get("cves") or {}).keys())
        put_cache(db, "kev", "catalog", {"ids": ids}, origin="live", now=now)
        return set(ids)
    except Exception:
        logger.exception("Le catalogue KEV n'a pas pu être lu")
        _signal_kept(db, "kev", "CISA KEV", note)
        stored = payload_of(cached).get("ids") or payload_of(cached).get("cves") or []
        if isinstance(stored, dict):
            return set(stored)
        return {str(item) for item in stored}


def _epss_scores(db, client, cve_ids: list[str], sleep, note) -> dict[str, float]:
    missing = [cve_id for cve_id in cve_ids if re.fullmatch(r"CVE-\d{4}-\d+", cve_id)]
    found: dict[str, float] = {}
    try:
        for offset in range(0, len(missing), 30):
            part = missing[offset : offset + 30]
            response = get_with_retries(
                client,
                "https://api.first.org/data/v1/epss",
                params={"cve": ",".join(part)},
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
                timeout=12,
                attempts=1,
                sleep=sleep,
            )
            if response.status_code >= 400:
                raise RuntimeError(f"EPSS a répondu HTTP {response.status_code}.")
            for row in (response.json().get("data") or []):
                if isinstance(row, dict) and row.get("cve") and row.get("epss") is not None:
                    found[str(row["cve"])] = float(row["epss"])
        if found:
            put_cache(db, "epss", "scores", {"scores": found}, origin="live", now=utcnow())
        return found
    except Exception:
        logger.exception("Les scores EPSS n'ont pas pu être lus")
        _signal_kept(db, "epss", "EPSS", note)
        previous = payload_of(get_cache(db, "epss", "scores")).get("scores") or {}
        return {str(key): float(value) for key, value in previous.items() if isinstance(value, (int, float))}


def _mark_source_error(db, key: str, products: list[Product], message: str) -> None:
    if key == "kev":
        mark_error(db, "kev", "catalog", message)
        return
    if key == "certfr":
        mark_error(db, "certfr", "catalog", message)
        return
    if key == "msrc":
        mark_error(db, "msrc", "catalog", message)
        return
    if key == "feeds":
        for feed_id in {product.feed for product in products if product.feed}:
            mark_error(db, "feeds", feed_id, message)
        return
    for product in products:
        relevant = (
            (key == "winget" and product.winget_id)
            or (key == "github" and product.github)
            or (key == "nvd" and product.cpe)
            or (key == "endoflife" and product.endoflife)
        )
        if relevant:
            mark_error(db, key, product.slug, message)


def _subprocess_runner(command: list[str]) -> int:
    import subprocess

    try:
        completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=300)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("git a dépassé 5 minutes : " + " ".join(command)) from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip().splitlines()
        tail = detail[-1][:240] if detail else f"code {completed.returncode}"
        raise RuntimeError(f"git a échoué ({tail})")
    return 0
