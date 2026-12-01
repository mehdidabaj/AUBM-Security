"""Fins de support lues dans le fichier local. Une date future ne déclenche rien."""

from __future__ import annotations

import json
import re
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from app.timeutils import utcnow

_FILE = Path(__file__).with_name("fins_de_support.json")
_SERVERS = {
    "server-2008": "windows-server-2008",
    "server-2012": "windows-server-2012",
    "server-2012r2": "windows-server-2012r2",
}


@lru_cache(maxsize=1)
def _entries() -> tuple[dict, ...]:
    payload = json.loads(_FILE.read_text(encoding="utf-8"))
    return tuple(payload.get("produits") or [])


def ended(entry: dict, now: datetime | None = None) -> bool:
    moment = now or utcnow()
    try:
        limit = datetime.strptime(str(entry.get("fin") or ""), "%Y-%m-%d")
    except ValueError:
        return False
    return moment.date() > limit.date()


def entry_for_key(key: str, now: datetime | None = None) -> dict | None:
    slug = _SERVERS.get(key, key)
    for entry in _entries():
        if entry.get("cle") == slug and ended(entry, now):
            return entry
    return None


def entry_for_name(name: str, now: datetime | None = None) -> dict | None:
    lowered = re.sub(r"\s+", " ", (name or "").lower())
    found = None
    length = -1
    for entry in _entries():
        if not ended(entry, now):
            continue
        for hint in entry.get("indices") or []:
            if _contains(lowered, hint) and len(hint) > length:
                found = entry
                length = len(hint)
    return found


def _contains(name: str, hint: str) -> bool:
    start = name.find(hint)
    if start < 0:
        return False
    after = start + len(hint)
    return after >= len(name) or not name[after].isdigit()
