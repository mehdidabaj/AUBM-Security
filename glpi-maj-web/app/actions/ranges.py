"""Plages de versions citées par les bulletins."""

from __future__ import annotations

import re

from app.actions.versions import compare_versions

_TOKEN = r"([0-9]+(?:\.[0-9a-z]+)*)"


def parse_ranges(text: object) -> list[dict]:
    """Lit les formulations courantes : antérieures à X, jusqu'à X, de X à Y, toutes versions."""
    blob = str(text or "").lower().replace("’", "'")
    if not blob.strip():
        return []
    found: list[dict] = []
    if "toutes versions" in blob or "toutes les versions" in blob:
        found.append({"kind": "all"})
    for match in re.finditer(rf"(?:versions? )?(?:antérieures|anterieures|inférieures|inferieures) à {_TOKEN}", blob):
        found.append({"kind": "lt", "high": match.group(1)})
    for match in re.finditer(rf"jusqu'à {_TOKEN}(?: (incluse|inclus))?", blob):
        found.append({"kind": "le" if match.group(2) else "lt", "high": match.group(1)})
    for match in re.finditer(rf"de {_TOKEN} à {_TOKEN}", blob):
        found.append({"kind": "between", "low": match.group(1), "high": match.group(2)})
    return found


def version_in_ranges(installed: object, ranges: list[dict] | None) -> bool | None:
    """True si la version est dans au moins une plage. None si aucune plage n'est lisible."""
    if not ranges:
        return None
    seen = False
    for spec in ranges:
        verdict = _in_one(installed, spec)
        if verdict is None:
            continue
        seen = True
        if verdict:
            return True
    if not seen:
        return None
    return False


def _in_one(installed: object, spec: dict) -> bool | None:
    kind = spec.get("kind")
    if kind == "all":
        return True
    if kind in {"lt", "le"}:
        compared = compare_versions(installed, spec.get("high"))
        if compared is None:
            return None
        return compared < 0 if kind == "lt" else compared <= 0
    if kind == "between":
        low = compare_versions(installed, spec.get("low"))
        high = compare_versions(installed, spec.get("high"))
        if low is None or high is None:
            return None
        return low >= 0 and high <= 0
    return None
