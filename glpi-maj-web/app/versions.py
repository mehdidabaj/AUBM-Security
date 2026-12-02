"""Comparaison numérique des numéros de version."""

from __future__ import annotations

import re

_SPACES = re.compile(r"\s+")
_JAVA_UPDATE = re.compile(r"^8u(\d+)$", re.IGNORECASE)
_JAVA_LEGACY = re.compile(r"^1\.8\.0[._](\d+)$")
_CHANNEL = re.compile(
    r"^(?P<core>\d+(?:\.\d+)*)(?:[.\-_ ]?(?P<tag>alpha|beta|rc|pre|preview|dev|esr|lts)(?P<n>\d+)?)?$",
    re.IGNORECASE,
)
# Une version finale passe au-dessus d'une préversion. ESR et LTS sont des versions finales.
_PRE_RANK = {"alpha": 1, "pre": 1, "preview": 1, "dev": 1, "beta": 2, "rc": 3}
_FINAL = 9


def clean(value: object) -> str:
    if value is None:
        return ""
    return _SPACES.sub(" ", str(value).replace(" ", " ")).strip()


def version_key(value: object) -> tuple[tuple[int, ...], int, int] | None:
    """Clé de comparaison : nombres, rang de maturité, numéro de préversion.

    Un texte qui n'est pas une version (« voir site », « inconnue ») donne None.
    """
    text = clean(value)
    if not text:
        return None
    if text[0] in "vV" and len(text) > 1 and text[1].isdigit():
        text = text[1:]
    java = _JAVA_UPDATE.fullmatch(text) or _JAVA_LEGACY.fullmatch(text)
    if java:
        return ((8, 0, int(java.group(1))), _FINAL, 0)
    channel = _CHANNEL.fullmatch(text)
    if channel:
        parts = tuple(int(part) for part in channel.group("core").split("."))
        tag = (channel.group("tag") or "").lower()
        if tag in {"", "esr", "lts"}:
            return (parts, _FINAL, 0)
        return (parts, _PRE_RANK.get(tag, 0), int(channel.group("n") or 0))
    # Versions avec un suffixe libre, par exemple « 23.01 (x64) » ou « 1.2.3 build 45 ».
    head = re.match(r"^(\d+(?:\.\d+)*)", text)
    if head and re.fullmatch(r"[\s()\-_.a-z0-9]*", text[head.end():].lower()):
        rest = text[head.end():].lower()
        if not re.search(r"alpha|beta|rc\d*\b|preview|dev", rest):
            return (tuple(int(part) for part in head.group(1).split(".")), _FINAL, 0)
    return None


def compare_versions(left: object, right: object) -> int | None:
    """-1, 0 ou 1. None si l'une des deux versions est illisible."""
    key_left = version_key(left)
    key_right = version_key(right)
    if key_left is None or key_right is None:
        return None
    parts_left, rank_left, pre_left = key_left
    parts_right, rank_right, pre_right = key_right
    width = max(len(parts_left), len(parts_right))
    padded_left = parts_left + (0,) * (width - len(parts_left))
    padded_right = parts_right + (0,) * (width - len(parts_right))
    if padded_left != padded_right:
        return 1 if padded_left > padded_right else -1
    if rank_left != rank_right:
        return 1 if rank_left > rank_right else -1
    if pre_left != pre_right:
        return 1 if pre_left > pre_right else -1
    return 0


def major(value: object) -> int | None:
    key = version_key(value)
    if key is None or not key[0]:
        return None
    return key[0][0]


def starts_with(value: object, prefix: object) -> bool:
    """True si la version commence par le préfixe : 128.13.0 commence par 128 et par 128.13."""
    key = version_key(value)
    head = version_key(prefix)
    if key is None or head is None:
        return False
    return key[0][: len(head[0])] == head[0]
