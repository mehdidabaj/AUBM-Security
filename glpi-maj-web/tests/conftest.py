from __future__ import annotations

import asyncio
import re
import sys
import time
import urllib.parse
from http.cookies import SimpleCookie
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import Settings  # noqa: E402
from app.db import upgrade  # noqa: E402


class Result:
    def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes):
        self.status = status
        self.headers = headers
        self.body = body

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str) -> str:
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return ""


class Client:
    """Client de test : appelle directement l'application ASGI, garde les cookies."""

    def __init__(self, app):
        self.app = app
        self.cookies: dict[str, str] = {}
        asyncio.run(self._lifespan())

    async def _lifespan(self) -> None:
        messages = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]
        sent = []

        async def receive():
            return messages.pop(0)

        async def send(message):
            sent.append(message)

        await self.app({"type": "lifespan"}, receive, send)

    def request(self, method: str, url: str, form: dict | None = None) -> Result:
        parsed = urllib.parse.urlsplit(url)
        body = urllib.parse.urlencode(form or {}).encode() if form is not None else b""
        headers = [(b"host", b"test")]
        if self.cookies:
            headers.append((b"cookie", "; ".join(f"{k}={v}" for k, v in self.cookies.items()).encode()))
        if form is not None:
            headers.append((b"content-type", b"application/x-www-form-urlencoded"))
        scope = {
            "type": "http",
            "method": method,
            "path": urllib.parse.unquote(parsed.path),
            "query_string": parsed.query.encode(),
            "headers": headers,
        }
        received = {"done": False}
        out: dict = {"status": 0, "headers": [], "body": b""}

        async def receive():
            if received["done"]:
                await asyncio.sleep(3600)
            received["done"] = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                out["status"] = message["status"]
                out["headers"] = [(k.decode(), v.decode()) for k, v in message["headers"]]
            else:
                out["body"] += message.get("body", b"")

        asyncio.run(self.app(scope, receive, send))
        for key, value in out["headers"]:
            if key.lower() == "set-cookie":
                jar = SimpleCookie()
                jar.load(value)
                for name, morsel in jar.items():
                    if morsel.value == "" or morsel.get("max-age") == "0":
                        self.cookies.pop(name, None)
                    else:
                        self.cookies[name] = morsel.value
        return Result(out["status"], out["headers"], out["body"])

    def get(self, url: str) -> Result:
        return self.request("GET", url)

    def post(self, url: str, form: dict) -> Result:
        return self.request("POST", url, form)

    def login(self, username: str, password: str) -> Result:
        page = self.get("/connexion")
        token = re.search(r'name="jeton" value="([^"]+)"', page.text).group(1)
        return self.post("/connexion", {"jeton": token, "identifiant": username, "mot_de_passe": password})

    def csrf(self, url: str = "/") -> str:
        page = self.get(url)
        return re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)


def make_settings(tmp_path: Path, **changes) -> Settings:
    values = dict(
        database_path=tmp_path / "glpi-maj.db",
        glpi_url="http://glpi.invalid/apirest.php",
        glpi_app_token="",
        glpi_user_token="",
        glpi_base_url="",
        demo_mode="auto",
        certfr_months=6,
        kev_enabled=True,
        msrc_enabled=True,
        cccs_enabled=True,
        editeurs_enabled=True,
        session_hours=8,
        cookie_secure=False,
        admin_user="admin",
        admin_password="",
    )
    values.update(changes)
    return Settings(**values)


@pytest.fixture
def settings(tmp_path):
    current = make_settings(tmp_path)
    upgrade(current.database_path)
    return current


@pytest.fixture
def client(settings):
    from app import auth
    from app.db import connect
    from app.main import create_app

    connection = connect(settings.database_path)
    auth.create_user(connection, "admin", "MotDePasseAdmin-2026", "admin")
    auth.create_user(connection, "lecteur", "MotDePasseLecteur-2026", "lecture")
    connection.close()
    return Client(create_app(settings))


def wait_for_verification(settings, timeout: float = 20.0) -> str:
    from app.db import connect

    deadline = time.time() + timeout
    while time.time() < deadline:
        connection = connect(settings.database_path)
        try:
            row = connection.execute("SELECT status FROM verifications ORDER BY id DESC LIMIT 1").fetchone()
        finally:
            connection.close()
        if row and row["status"] != "en_cours":
            return row["status"]
        time.sleep(0.05)
    raise AssertionError("La vérification ne se termine pas.")
