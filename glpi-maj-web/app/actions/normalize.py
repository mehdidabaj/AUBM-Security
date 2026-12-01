"""Nom de logiciel comparé aux catalogues, sans perdre le nom d'origine."""

from __future__ import annotations

import re
import unicodedata

_PARENS = re.compile(r"\([^)]*\)")
_ARCH = re.compile(r"\b(?:x64|x86|64-bit|32-bit|64 bits|32 bits|amd64|win64|win32)\b", re.IGNORECASE)
_LANG = re.compile(r"\b[a-z]{2}-[a-z]{2}\b", re.IGNORECASE)
_VERSION = re.compile(r"\bv?\d+(?:\.\d+){1,4}[a-z]*\b", re.IGNORECASE)
_SPACE = re.compile(r"\s+")


def original_name(value: object) -> str:
    return "" if value is None else str(value).strip()


def normalize_software_name(value: object) -> str:
    """Minuscules, sans accent, architecture, langue ni numéro de version collé au nom."""
    text = original_name(value)
    if not text:
        return ""
    text = unicodedata.normalize("NFKD", text)
    text = "".join(char for char in text if not unicodedata.combining(char))
    text = text.lower().replace("®", "").replace("™", "")
    text = _PARENS.sub(" ", text)
    text = _ARCH.sub(" ", text)
    text = _LANG.sub(" ", text)
    text = _VERSION.sub(" ", text)
    text = re.sub(r"[^a-z0-9+.\- ]", " ", text)
    return _SPACE.sub(" ", text).strip()
