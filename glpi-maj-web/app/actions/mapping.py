"""Correspondance entre un nom GLPI et un produit du catalogue."""

from __future__ import annotations

import json
from dataclasses import dataclass
from difflib import SequenceMatcher, get_close_matches
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.actions.normalize import normalize_software_name, original_name
from app.models.actions import SoftwareMapping
from app.sources.catalog import PRODUCTS, PUBLISHERS, match_key, match_name

_ALIASES = Path(__file__).resolve().parents[1] / "data" / "aliases.json"
_FUZZY_FLOOR = 70


@dataclass(frozen=True)
class Match:
    slug: str | None
    method: str
    confidence: int
    status: str


def seed_mappings(db: Session) -> int:
    """Alias du catalogue et du fichier JSON, sans écraser une décision manuelle."""
    db.info.pop("slug_index", None)
    seen = set(db.scalars(select(SoftwareMapping.glpi_name)))
    created = 0
    pairs: list[tuple[str, str]] = []
    for product in PRODUCTS.values():
        for alias in (product.label, *product.aliases):
            pairs.append((alias, product.slug))
    pairs.extend(_file_aliases())
    for alias, slug in pairs:
        if slug not in PRODUCTS:
            continue
        key = match_key(alias)
        if not key or key in seen:
            continue
        seen.add(key)
        db.add(
            SoftwareMapping(
                glpi_name=key,
                product_slug=slug,
                manual=0,
                confidence=100,
                method="alias",
                review_status="valide",
                original_name=alias,
            )
        )
        created += 1
    if created:
        db.commit()
    return created


def resolve_slug(db: Session, name: str) -> str | None:
    match = resolve_match(db, name, "")
    if match.status == "rejete":
        return None
    return match.slug


def resolve_match(db: Session, name: str, publisher: str = "", *, persist: bool = False) -> Match:
    """Cascade : rejet manuel, alias, identifiant, nom exact, puis approximation."""
    key = match_key(name)
    normalized = normalize_software_name(name)
    if not key and not normalized:
        return Match(None, "aucun", 0, "aucun")
    index = _index(db)
    for candidate in (key, normalized):
        row = index.get(candidate or "")
        if row is None:
            continue
        if row.review_status == "rejete":
            return Match(None, "rejet", 0, "rejete")
        return Match(row.product_slug, row.method or "alias", int(row.confidence or 100), row.review_status or "valide")
    identified = _by_identifier(normalized or key)
    if identified is not None:
        return Match(identified, "identifiant", 100, "valide")
    product = match_name(name) or match_name(normalized)
    if product is not None:
        return Match(product.slug, "exact", 100, "valide")
    slug, score = _fuzzy(normalized or key, publisher)
    if slug is None:
        return Match(None, "aucun", 0, "aucun")
    threshold = _threshold()
    status = "valide" if score >= threshold else "a_verifier"
    if persist:
        _remember(db, normalized or key, original_name(name), slug, score, status)
    return Match(slug, "approximatif", score, status)


def suggest_slug(name: str) -> str | None:
    choices: dict[str, str] = {}
    for product in PRODUCTS.values():
        choices[match_key(product.label)] = product.slug
        for alias in product.aliases:
            choices[match_key(alias)] = product.slug
    found = get_close_matches(match_key(name), list(choices), n=1, cutoff=0.72)
    if not found:
        return None
    return choices[found[0]]


def set_mapping(db: Session, name: str, product_slug: str, account: str = "technicien") -> SoftwareMapping:
    if product_slug not in PRODUCTS:
        raise ValueError("Produit de référence inconnu.")
    return _save(db, name, product_slug, status="valide", confidence=100, method="validee", account=account)


def set_review(db: Session, name: str, decision: str, product_slug: str = "", account: str = "technicien") -> SoftwareMapping:
    """Valide ou rejette une correspondance douteuse. Une validation alimente les alias."""
    if decision not in {"valide", "rejete"}:
        raise ValueError("Décision inconnue.")
    key = match_key(name) or normalize_software_name(name)
    row = db.scalar(select(SoftwareMapping).where(SoftwareMapping.glpi_name == key))
    slug = product_slug or (row.product_slug if row is not None else "")
    if decision == "valide" and slug not in PRODUCTS:
        raise ValueError("Produit de référence inconnu.")
    if not slug:
        raise ValueError("Correspondance inconnue.")
    return _save(
        db,
        name,
        slug,
        status=decision,
        confidence=100 if decision == "valide" else 0,
        method="validee" if decision == "valide" else "rejet",
        account=account,
    )


def pending_reviews(db: Session) -> list[SoftwareMapping]:
    return list(
        db.scalars(
            select(SoftwareMapping)
            .where(SoftwareMapping.review_status == "a_verifier")
            .order_by(SoftwareMapping.original_name, SoftwareMapping.glpi_name)
        )
    )


def unmatched_names(db: Session, names: list[str]) -> list[dict[str, str | None]]:
    rows = []
    seen: set[str] = set()
    for name in names:
        key = match_key(name)
        if not key or key in seen or resolve_slug(db, name):
            continue
        seen.add(key)
        suggestion = suggest_slug(name)
        rows.append(
            {
                "nom": name.strip(),
                "suggestion": suggestion,
                "suggestion_libelle": PRODUCTS[suggestion].label if suggestion else None,
            }
        )
    return rows


def _file_aliases() -> list[tuple[str, str]]:
    if not _ALIASES.is_file():
        return []
    try:
        payload = json.loads(_ALIASES.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(payload, dict):
        return []
    return [(str(name), str(slug)) for name, slug in payload.items()]


def _index(db: Session) -> dict[str, SoftwareMapping]:
    index = db.info.get("slug_index")
    if index is None:
        index = {}
        for row in db.scalars(select(SoftwareMapping)):
            index[row.glpi_name] = row
            normalized = normalize_software_name(row.original_name or row.glpi_name)
            if normalized:
                index.setdefault(normalized, row)
        db.info["slug_index"] = index
    return index


def _by_identifier(normalized: str) -> str | None:
    if not normalized:
        return None
    compact = normalized.replace(" ", "")
    for product in PRODUCTS.values():
        if product.winget_id and product.winget_id.lower() == compact:
            return product.slug
        if product.cpe:
            token = product.cpe.split(":")[4] if product.cpe.count(":") >= 4 else ""
            if token and token not in {"*", ""} and token == compact:
                return product.slug
    return None


def _fuzzy(normalized: str, publisher: str) -> tuple[str | None, int]:
    if not normalized:
        return None, 0
    publisher_key = normalize_software_name(publisher)
    best_slug = None
    best_score = 0.0
    for product in PRODUCTS.values():
        candidates = [normalize_software_name(product.label)]
        candidates.extend(normalize_software_name(alias) for alias in product.aliases)
        ratio = 0.0
        for candidate in candidates:
            if not candidate:
                continue
            ratio = max(ratio, SequenceMatcher(None, normalized, candidate).ratio())
        expected = PUBLISHERS.get(product.slug, "")
        if expected and publisher_key:
            if expected in publisher_key or publisher_key in expected:
                ratio = min(1.0, ratio + 0.05)
            else:
                ratio -= 0.15
        if ratio > best_score:
            best_score = ratio
            best_slug = product.slug
    score = int(round(best_score * 100))
    if best_slug is None or score < _FUZZY_FLOOR:
        return None, 0
    return best_slug, score


def _threshold() -> int:
    from app.config import load_settings

    return int(load_settings().match_threshold)


def _remember(db: Session, key: str, original: str, slug: str, confidence: int, status: str) -> None:
    row = db.scalar(select(SoftwareMapping).where(SoftwareMapping.glpi_name == key))
    if row is not None and row.manual:
        return
    if row is None:
        row = SoftwareMapping(glpi_name=key, product_slug=slug, manual=0)
        db.add(row)
    row.product_slug = slug
    row.confidence = confidence
    row.method = "approximatif"
    row.review_status = status
    row.original_name = original or key
    db.info.pop("slug_index", None)


def _save(db: Session, name: str, product_slug: str, *, status: str, confidence: int, method: str, account: str = "") -> SoftwareMapping:
    key = match_key(name) or normalize_software_name(name)
    db.flush()
    row = db.scalar(select(SoftwareMapping).where(SoftwareMapping.glpi_name == key))
    if row is None:
        row = SoftwareMapping(glpi_name=key, product_slug=product_slug, manual=1)
        db.add(row)
    row.product_slug = product_slug
    row.manual = 1
    row.confidence = confidence
    row.method = method
    row.review_status = status
    row.original_name = original_name(name) or key
    db.info.pop("slug_index", None)
    if method in {"validee", "rejet"}:
        from app.auditlog import record_audit

        record_audit(
            db,
            category="alias",
            account=account or "technicien",
            summary=f"Correspondance {status} : {row.original_name} → {product_slug}",
        )
    db.commit()
    return row
