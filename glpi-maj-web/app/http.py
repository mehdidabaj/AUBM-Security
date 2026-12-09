"""Appels HTTP simples (bibliothèque standard). Le proxy HTTPS_PROXY de l'environnement est respecté."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "glpi-maj-web/simple"


class HttpError(Exception):
    def __init__(self, message: str, status: int | None = None, body: str = ""):
        super().__init__(message)
        self.status = status
        self.body = body


def request_json(
    method: str,
    url: str,
    *,
    params: dict | list | None = None,
    headers: dict | None = None,
    timeout: float = 30.0,
    attempts: int = 3,
    pause: float = 0.5,
) -> tuple[object, dict]:
    """Renvoie (corps JSON, en-têtes). Réessaie sur erreur réseau et sur 502/503/504."""
    if params:
        query = urllib.parse.urlencode(params, doseq=True)
        url = f"{url}{'&' if '?' in url else '?'}{query}"
    all_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    all_headers.update(headers or {})
    last_error: Exception | None = None
    for attempt in range(max(1, attempts)):
        data = b"" if method == "POST" else None
        request = urllib.request.Request(url, data=data, headers=all_headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read()
                response_headers = {key.lower(): value for key, value in response.headers.items()}
            return _decode(raw), response_headers
        except urllib.error.HTTPError as error:
            body = ""
            try:
                body = error.read().decode("utf-8", "replace")
            except Exception:
                body = ""
            if error.code in {429, 502, 503, 504} and attempt + 1 < attempts:
                last_error = error
                time.sleep(_retry_after(error, pause * (attempt + 1)))
                continue
            raise HttpError(f"HTTP {error.code}", status=error.code, body=body) from error
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            last_error = error
            if attempt + 1 < attempts:
                time.sleep(pause * (attempt + 1))
                continue
    reason = getattr(last_error, "reason", last_error)
    raise HttpError(f"Connexion impossible : {reason}")


def _retry_after(error: urllib.error.HTTPError, default: float) -> float:
    """Délai demandé par le serveur (en-tête Retry-After, en secondes), limité à 30 s."""
    try:
        return min(30.0, max(default, float(error.headers.get("Retry-After", ""))))
    except (TypeError, ValueError):
        return default if error.code != 429 else min(30.0, max(default, 10.0))


def _decode(raw: bytes) -> object:
    text = raw.decode("utf-8", "replace").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError as error:
        raise HttpError("Réponse JSON illisible.", body=text[:300]) from error


def request_text(url: str, *, timeout: float = 60.0, attempts: int = 2, pause: float = 1.0) -> str:
    """Page web publique en texte (HTML). Mêmes règles de proxy et de nouvel essai que request_json."""
    last_error: Exception | None = None
    for attempt in range(max(1, attempts)):
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html"}, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            if error.code in {502, 503, 504} and attempt + 1 < attempts:
                last_error = error
                time.sleep(pause * (attempt + 1))
                continue
            raise HttpError(f"HTTP {error.code}", status=error.code) from error
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            last_error = error
            if attempt + 1 < attempts:
                time.sleep(pause * (attempt + 1))
                continue
    reason = getattr(last_error, "reason", last_error)
    raise HttpError(f"Connexion impossible : {reason}")
