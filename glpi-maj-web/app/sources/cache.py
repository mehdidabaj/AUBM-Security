from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.actions.versions import compare_versions, powershell_channel_target
from app.models.sources import BulletinForce, MsrcBuild, SourceCache
from app.sources.catalog import PRODUCTS, SOURCE_LABELS
from app.timeutils import format_gmt, utcnow

STALE_DAYS = 3


def get_cache(db: Session, source: str, cache_key: str) -> SourceCache | None:
    return db.scalar(select(SourceCache).where(SourceCache.source == source, SourceCache.cache_key == cache_key))


def payload_of(row: SourceCache | None) -> dict:
    if row is None or not row.payload_json:
        return {}
    return json.loads(row.payload_json)


def put_cache(
    db: Session,
    source: str,
    cache_key: str,
    payload: dict,
    *,
    etag: str | None = None,
    origin: str = "live",
    now: datetime | None = None,
    checked: bool = True,
    commit: bool = True,
) -> SourceCache:
    moment = now or utcnow()
    row = get_cache(db, source, cache_key)
    if row is None:
        row = SourceCache(source=source, cache_key=cache_key, payload_json="{}")
        db.add(row)
    row.payload_json = json.dumps(payload, ensure_ascii=False)
    row.etag = etag if etag is not None else row.etag
    row.origin = origin
    row.last_error = None
    row.fetched_at = moment
    if checked:
        row.checked_at = moment
    db.info.pop("source_payloads", None)
    db.info.pop("certfr_cves", None)
    if commit:
        db.commit()
    return row


def mark_checked(db: Session, row: SourceCache, now: datetime | None = None) -> None:
    row.checked_at = now or utcnow()
    row.last_error = None
    db.commit()


def mark_error(db: Session, source: str, cache_key: str, message: str) -> None:
    row = get_cache(db, source, cache_key)
    if row is None:
        row = SourceCache(source=source, cache_key=cache_key, payload_json="{}", origin="live")
        db.add(row)
    row.last_error = message
    db.info.pop("source_payloads", None)
    db.info.pop("certfr_cves", None)
    db.commit()


def remember_version(
    db: Session,
    source: str,
    cache_key: str,
    version: str,
    *,
    url: str | None = None,
    mode: str = "ge",
    now: datetime | None = None,
    extra: dict | None = None,
) -> None:
    payload = {"version": version, "url": url, "mode": mode}
    if extra:
        payload.update(extra)
    put_cache(
        db,
        source,
        cache_key,
        payload,
        origin="live",
        now=now,
    )


def remember_msrc_build(db: Session, branch: str, version: str, release_date: str = "", now: datetime | None = None) -> None:
    """Ajoute un cumul s'il n'est pas déjà connu. Ne remplace pas les builds plus anciens."""
    if not branch or not version:
        return
    row = db.scalar(select(MsrcBuild).where(MsrcBuild.branch == branch, MsrcBuild.version == version))
    if row is None:
        db.add(
            MsrcBuild(
                branch=branch,
                version=version,
                release_date=release_date or "",
                recorded_at=now or utcnow(),
            )
        )
        return
    if release_date and not row.release_date:
        row.release_date = release_date


def msrc_build_history(db: Session, branch: str) -> list[dict]:
    rows = db.scalars(select(MsrcBuild).where(MsrcBuild.branch == branch).order_by(MsrcBuild.id))
    return [{"version": row.version, "date": row.release_date} for row in rows]


def msrc_history_by_branch(db: Session) -> list[dict]:
    """Nombre de mois distincts déjà enregistrés pour chaque branche Windows."""
    found: dict[str, set[str]] = {}
    for row in db.scalars(select(MsrcBuild).order_by(MsrcBuild.branch)):
        month = str(row.release_date or "")[:7]
        if len(month) == 7 and month[4] == "-":
            found.setdefault(row.branch, set()).add(month)
        else:
            found.setdefault(row.branch, set())
    return [{"branche": branch, "mois": len(months)} for branch, months in sorted(found.items())]


def record_forced_replacement(
    db: Session,
    *,
    source: str,
    account: str,
    count_before: int,
    count_after: int,
    now: datetime | None = None,
) -> BulletinForce:
    row = BulletinForce(
        source=source,
        account=account,
        forced_at=now or utcnow(),
        count_before=count_before,
        count_after=count_after,
    )
    db.add(row)
    db.commit()
    return row


def forced_replacements(db: Session, limit: int = 20) -> list[BulletinForce]:
    return list(db.scalars(select(BulletinForce).order_by(BulletinForce.id.desc()).limit(limit)))


def _source_payloads(db: Session) -> dict[tuple[str, str], dict]:
    """Charge une fois les versions mises en cache pour toute la requête."""
    cached = db.info.get("source_payloads")
    if cached is None:
        cached = {}
        rows = db.scalars(select(SourceCache).where(SourceCache.source.in_(("msrc", "github", "winget", "fallback"))))
        for row in rows:
            cached[(row.source, row.cache_key)] = payload_of(row)
        db.info["source_payloads"] = cached
    return cached


def version_target(db: Session, slug: str, installed: str | None = None) -> dict | None:
    """Version à atteindre : donnée vivante, sinon plancher du référentiel de secours."""
    product = PRODUCTS.get(slug)
    payloads = _source_payloads(db)
    live = None
    live_source = None
    for source in ("msrc", "github", "winget"):
        data = payloads.get((source, slug)) or {}
        if data.get("version"):
            live = data
            live_source = source
            break
    floor = payloads.get(("fallback", slug)) or {}
    if slug == "powershell" and installed:
        chosen = powershell_channel_target(
            (live or {}).get("lines") or {},
            installed,
            floor.get("version"),
            (live or {}).get("version") or floor.get("version"),
        )
        if chosen:
            base = live or floor
            return {**base, "version": chosen, "source": live_source or "fallback", "mode": "ge"}
    if live and floor.get("version") and product is not None and product.version_mode == "gt":
        compared = compare_versions(live["version"], floor["version"])
        if compared is None or compared <= 0:
            return {**floor, "source": "fallback", "mode": floor.get("mode", product.version_mode)}
    if live:
        return {**live, "source": live_source, "mode": "ge"}
    if floor.get("version"):
        return {**floor, "source": "fallback", "mode": floor.get("mode", "ge")}
    return None


def is_end_of_life(db: Session, slug: str) -> bool:
    return bool((_source_payloads(db).get(("fallback", slug)) or {}).get("eol"))


def source_overview(db: Session, now: datetime | None = None) -> list[dict[str, Any]]:
    from app.models.sources import SourceRun

    moment = now or utcnow()
    horizon = moment - timedelta(days=STALE_DAYS)
    rows = []
    for key, label in SOURCE_LABELS:
        run = db.scalar(select(SourceRun).where(SourceRun.source == key).order_by(SourceRun.id.desc()))
        caches = list(db.scalars(select(SourceCache).where(SourceCache.source == key)))
        live = [item for item in caches if item.origin == "live" and item.checked_at]
        latest = max((item.checked_at for item in live), default=None)
        error = run.error if run is not None and run.status == "error" else None
        if latest is None:
            state = "secours"
        elif latest < horizon:
            state = "alerte"
        elif error:
            state = "conserve"
        else:
            state = "ok"
        rows.append(
            {
                "source": key,
                "libelle": label,
                "etat": state,
                "derniere_donnee": format_gmt(latest) if latest else None,
                "fraicheur": latest,
                "erreur": error,
                "elements": run.items_count if run is not None else 0,
                "journal": run.message if run is not None else "",
            }
        )
    return rows


FRESHNESS = (
    ("certfr", "catalog", "CERT-FR"),
    ("msrc", "catalog", "Microsoft"),
    ("winget", "", "Winget"),
    ("mitre", "cvss", "MITRE"),
)


def source_freshness(db: Session) -> list[dict[str, str]]:
    """Date GMT de la dernière donnée utile, et le motif si elle a été conservée."""
    rows = []
    for source, cache_key, label in FRESHNESS:
        query = select(SourceCache).where(SourceCache.source == source)
        if cache_key:
            query = query.where(SourceCache.cache_key == cache_key)
        caches = list(db.scalars(query))
        latest = max((item.checked_at for item in caches if item.checked_at), default=None)
        error = next((item.last_error for item in caches if item.last_error), None)
        rows.append(
            {
                "source": source,
                "libelle": label,
                "fraicheur": format_gmt(latest),
                "erreur": error or "",
            }
        )
    return rows
