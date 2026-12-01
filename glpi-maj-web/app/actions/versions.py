from __future__ import annotations

import re

from app.glpi.normalize import normalize_name

_JAVA_UPDATE = re.compile(r"^8u(\d+)$", re.IGNORECASE)
_JAVA_LEGACY = re.compile(r"^1\.8\.0[._](\d+)$")
_CHANNEL = re.compile(
    r"^(?P<core>\d+(?:\.\d+)*)(?:[.\-_ ]?(?P<tag>alpha|beta|rc|pre|preview|dev|esr|lts)(?P<n>\d+)?)?$",
    re.IGNORECASE,
)
# Une version finale est au-dessus d'une préversion. ESR et LTS restent des versions finales.
_PRE_RANK = {"alpha": 1, "pre": 1, "preview": 1, "dev": 1, "beta": 2, "rc": 3}


def version_key(value: object) -> tuple[tuple[int, ...], int, int] | None:
    """Clé de tri : nombres, rang de maturité, numéro de préversion.

    Le rang 9 est une version finale. beta et rc sont en dessous.
    Un texte libre (« voir site ») ou une lettre inattendue donne None.
    """
    text = normalize_name(value)
    if not text:
        return None
    if text[0] in {"v", "V"} and len(text) > 1 and text[1].isdigit():
        text = text[1:]
    java_update = _JAVA_UPDATE.fullmatch(text)
    if java_update:
        return ((8, 0, int(java_update.group(1))), 9, 0)
    java_legacy = _JAVA_LEGACY.fullmatch(text)
    if java_legacy:
        return ((8, 0, int(java_legacy.group(1))), 9, 0)
    channel = _CHANNEL.fullmatch(text)
    if channel:
        parts = tuple(int(part) for part in channel.group("core").split("."))
        tag = (channel.group("tag") or "").lower()
        number = int(channel.group("n") or 0)
        if tag in {"", "esr", "lts"}:
            return (parts, 9, 0)
        return (parts, _PRE_RANK.get(tag, 0), number)
    if re.search(r"[A-Za-z]", text) or not re.search(r"\d", text):
        return None
    return (tuple(int(part) for part in re.findall(r"\d+", text)), 9, 0)


def parse_version(value: object) -> tuple[int, ...] | None:
    """Transforme une version en tuple numérique.

    Les formats inattendus (lettres, texte libre) donnent None.
    Java 8u511 et 1.8.0_511 deviennent (8, 0, 511).
    Un suffixe beta, rc ou esr reste comparable : la partie numérique est renvoyée.
    """
    key = version_key(value)
    if key is None:
        return None
    return key[0]


def compare_versions(left: object, right: object) -> int | None:
    parsed_left = version_key(left)
    parsed_right = version_key(right)
    if parsed_left is None or parsed_right is None:
        return None
    left_parts, left_rank, left_pre = parsed_left
    right_parts, right_rank, right_pre = parsed_right
    width = max(len(left_parts), len(right_parts))
    padded_left = left_parts + (0,) * (width - len(left_parts))
    padded_right = right_parts + (0,) * (width - len(right_parts))
    if padded_left != padded_right:
        return (padded_left > padded_right) - (padded_left < padded_right)
    if left_rank != right_rank:
        return (left_rank > right_rank) - (left_rank < right_rank)
    return (left_pre > right_pre) - (left_pre < right_pre)


def highest_version(values: list[str]) -> str | None:
    ranked = [value for value in values if version_key(value) is not None]
    if not ranked:
        return None
    best = ranked[0]
    for value in ranked[1:]:
        compared = compare_versions(value, best)
        if compared is not None and compared > 0:
            best = value
    return best


def is_outdated(installed: object, target: object, mode: str = "ge") -> bool | None:
    compared = compare_versions(installed, target)
    if compared is None:
        return None
    if mode == "gt":
        return compared <= 0
    return compared < 0


def windows_update_level(
    installed: object,
    target: dict,
    *,
    kev_ids: set[str] | None = None,
    now: datetime | None = None,
    grace_days: int = 14,
) -> str | None:
    """Gravité du retard de correctif.

    Pendant le délai de grâce, le dernier cumul publié n'est pas exigé : le build est
    comparé aux cumuls précédents seulement. Un seul cumul de retard est important.
    Deux ou plus, un build plus ancien que tout l'historique connu, ou un correctif
    hors délai qui ferme une CVE KEV, est critique.
    """
    from datetime import datetime as clock

    moment = now or clock.utcnow()
    ordered = _ordered_builds(target)
    if not ordered:
        return None
    in_grace = _in_grace(target, moment, grace_days)
    compared = ordered[:-1] if in_grace else ordered
    if compared and windows_patch_behind(installed, compared[0]):
        return "critique"
    lag = len({version for version in compared if windows_patch_behind(installed, version)})
    if lag <= 0:
        return None
    fixed = set()
    if not in_grace:
        fixed = {str(item) for item in (target.get("fixed_cves") or []) if item}
    if lag >= 2 or fixed.intersection(kev_ids or set()):
        return "critique"
    return "important"


def windows_beyond_history(
    installed: object,
    target: dict,
    *,
    now: datetime | None = None,
    grace_days: int = 14,
) -> bool:
    """Vrai si le build est plus ancien que le plus ancien cumul connu de la branche.

    Pendant le délai de grâce, le cumul qui vient d'être publié n'est pas encore exigé :
    le plancher est alors le plus ancien des cumuls précédents.
    """
    compared = _builds_in_force(target, now=now, grace_days=grace_days)
    if not compared:
        return False
    return windows_patch_behind(installed, compared[0])


def _builds_in_force(target: dict, *, now: datetime | None, grace_days: int) -> list[str]:
    """Cumuls exigés, du plus ancien au plus récent. Le dernier publié est omis pendant le délai."""
    from datetime import datetime as clock

    ordered = _ordered_builds(target)
    if not ordered:
        return []
    moment = now or clock.utcnow()
    return ordered[:-1] if _in_grace(target, moment, grace_days) else ordered


def _in_grace(target: dict, moment: datetime, grace_days: int) -> bool:
    from datetime import timedelta

    published = _calendar_date(target.get("release_date"))
    return published is not None and grace_days > 0 and moment < published + timedelta(days=grace_days)


def _ordered_builds(target: dict) -> list[str]:
    """Builds connus, du plus ancien au plus récent. Le dernier de la liste est le cumul courant."""
    found: list[str] = []
    for item in target.get("builds") or []:
        version = item.get("version") if isinstance(item, dict) else item
        if version and str(version) not in found:
            found.append(str(version))
    latest = str(target.get("version") or "")
    if latest and latest not in found:
        found.append(latest)
    found.sort(key=lambda version: parse_version(version) or ())
    return found


def _calendar_date(value: object):
    from datetime import datetime as clock

    text = str(value or "").strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return clock.strptime(text[:19], fmt)
        except ValueError:
            continue
    return None


def windows_patch_behind(installed: object, target: object) -> bool:
    """Vrai seulement si les deux builds ont une révision et que l'installée est plus basse.

    10.0.26300 et 0.26300 n'ont pas de révision : on ne peut pas exiger 26300.9974.
    """
    from app.glpi.normalize import canonical_windows_build

    inst = canonical_windows_build(installed)
    tgt = canonical_windows_build(target)
    if "." not in inst or "." not in tgt:
        return False
    compared = compare_versions(inst, tgt)
    return compared is not None and compared < 0


_ADOBE_FILE = re.compile(r"^\d+\.0\.0\.\d+$")
_ADOBE_TRACK = re.compile(r"^\d+\.\d{3}\.\d+$")


def adobe_file_version_hides_track(installed: object, target: object) -> bool:
    """26.0.0.1 est la version fichier Windows, pas la piste 26.003.22110.

    Même année seulement : une piste 25 reste à mettre à jour vers 26.
    """
    inst = normalize_name(installed)
    tgt = normalize_name(target)
    inst_parts = parse_version(inst)
    tgt_parts = parse_version(tgt)
    if not inst_parts or not tgt_parts or inst_parts[0] != tgt_parts[0]:
        return False
    return bool(_ADOBE_FILE.fullmatch(inst) and _ADOBE_TRACK.fullmatch(tgt))


def powershell_channel_target(
    lines: dict[str, str] | None,
    installed: str,
    floor: str | None,
    latest: str | None,
) -> str | None:
    """Dernier correctif de la ligne encore supportée.

    La dernière mineure paire est la LTS, la dernière impaire est la STS.
    7.6.10 reste à jour face à 7.7.0. Une ligne plus ancienne part vers la plus récente.
    """
    parsed = parse_version(installed)
    if not parsed or len(parsed) < 2:
        return None
    by_minor: dict[tuple[int, int], str] = {}

    def keep(version: object) -> None:
        parts = parse_version(version)
        if not parts or len(parts) < 2:
            return
        key = (parts[0], parts[1])
        current = by_minor.get(key)
        if current is None or (compare_versions(version, current) or 0) > 0:
            by_minor[key] = str(version)

    for version in (lines or {}).values():
        keep(version)
    keep(floor)
    keep(latest)
    same = {minor: version for (major, minor), version in by_minor.items() if major == parsed[0]}
    if not same:
        return str(latest) if latest else None
    supported: set[int] = set()
    evens = [minor for minor in same if minor % 2 == 0]
    odds = [minor for minor in same if minor % 2 == 1]
    if evens:
        supported.add(max(evens))
    if odds:
        supported.add(max(odds))
    if parsed[1] in supported:
        return same[parsed[1]]
    if latest and parse_version(latest):
        return str(latest)
    return same[max(same)]
