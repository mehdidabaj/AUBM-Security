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


def parse_fixed_version(text: object) -> str | None:
    """Version corrigée citée par un bulletin, si la formulation est reconnaissable."""
    blob = str(text or "").lower().replace("’", "'")
    found: list[str] = []
    patterns = (
        rf"versions? corrigées?(?: dans| à partir de| en)?(?: la)? version {_TOKEN}",
        rf"corrigées? dans(?: la)? version {_TOKEN}",
        rf"à partir de(?: la)? version {_TOKEN}",
        rf"fixed in(?: version)? {_TOKEN}",
    )
    for pattern in patterns:
        found.extend(match.group(1) for match in re.finditer(pattern, blob))
    if not found:
        return None
    best = found[0]
    for candidate in found[1:]:
        compared = compare_versions(candidate, best)
        if compared is not None and compared > 0:
            best = candidate
    return best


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
