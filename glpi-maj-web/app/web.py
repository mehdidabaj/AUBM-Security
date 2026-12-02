"""Petit socle web ASGI : requêtes, réponses, routes, fichiers statiques. Servi par Uvicorn."""

from __future__ import annotations

import asyncio
import json
import mimetypes
import re
import urllib.parse
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from pathlib import Path

MAX_BODY = 1_000_000
SECURITY_HEADERS = [
    (b"x-frame-options", b"DENY"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"same-origin"),
    (
        b"content-security-policy",
        b"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        b"connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'",
    ),
]


@dataclass
class Request:
    method: str
    path: str
    query: dict[str, str]
    headers: dict[str, str]
    cookies: dict[str, str]
    form: dict[str, str] = field(default_factory=dict)
    params: dict[str, str] = field(default_factory=dict)
    state: dict = field(default_factory=dict)

    def arg(self, name: str, default: str = "") -> str:
        return self.query.get(name, default).strip()


@dataclass
class Response:
    body: bytes = b""
    status: int = 200
    content_type: str = "text/html; charset=utf-8"
    headers: list[tuple[str, str]] = field(default_factory=list)

    def set_cookie(self, name: str, value: str, *, max_age: int | None = None, secure: bool = False) -> None:
        parts = [f"{name}={value}", "Path=/", "HttpOnly", "SameSite=Strict"]
        if max_age is not None:
            parts.append(f"Max-Age={max_age}")
        if secure:
            parts.append("Secure")
        self.headers.append(("set-cookie", "; ".join(parts)))

    def delete_cookie(self, name: str) -> None:
        self.headers.append(("set-cookie", f"{name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"))


def html(text: str, status: int = 200) -> Response:
    return Response(text.encode("utf-8"), status)


def redirect(location: str, status: int = 303) -> Response:
    return Response(b"", status, headers=[("location", location)])


def json_response(value: object, status: int = 200) -> Response:
    return Response(json.dumps(value, ensure_ascii=False).encode("utf-8"), status, "application/json; charset=utf-8")


def text(message: str, status: int) -> Response:
    return Response(message.encode("utf-8"), status, "text/plain; charset=utf-8")


class App:
    def __init__(self, static_dir: Path):
        self.routes: list[tuple[str, re.Pattern, object]] = []
        self.static_dir = static_dir.resolve()
        self.startup: list = []
        self.error_page = None

    def route(self, method: str, pattern: str):
        compiled = re.compile("^" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", pattern) + "$")

        def register(handler):
            self.routes.append((method, compiled, handler))
            return handler

        return register

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "lifespan":
            await self._lifespan(receive, send)
            return
        if scope["type"] != "http":
            return
        try:
            response = await self._handle(scope, receive)
        except Exception:  # noqa: BLE001 - une erreur ne doit jamais couper le service
            import logging

            logging.getLogger(__name__).exception("Erreur pendant %s %s", scope.get("method"), scope.get("path"))
            response = self.error_page() if self.error_page else text("Erreur interne.", 500)
        headers = [(b"content-type", response.content_type.encode())]
        headers += [(name.encode("latin-1"), value.encode("latin-1")) for name, value in response.headers]
        headers += SECURITY_HEADERS
        if not any(name.lower() == "cache-control" for name, _ in response.headers):
            headers.append((b"cache-control", b"no-store"))
        await send({"type": "http.response.start", "status": response.status, "headers": headers})
        await send({"type": "http.response.body", "body": response.body})

    async def _lifespan(self, receive, send) -> None:
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                try:
                    for hook in self.startup:
                        hook()
                except Exception as error:  # noqa: BLE001
                    await send({"type": "lifespan.startup.failed", "message": str(error)})
                    return
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return

    async def _handle(self, scope, receive) -> Response:
        method = scope["method"].upper()
        path = scope["path"] or "/"
        if path.startswith("/static/") and method in {"GET", "HEAD"}:
            return self._static(path[len("/static/") :])
        headers = {key.decode("latin-1").lower(): value.decode("latin-1") for key, value in scope.get("headers", [])}
        query = {key: values[-1] for key, values in urllib.parse.parse_qs(scope.get("query_string", b"").decode("latin-1")).items()}
        cookies: dict[str, str] = {}
        if headers.get("cookie"):
            jar = SimpleCookie()
            try:
                jar.load(headers["cookie"])
            except Exception:  # noqa: BLE001 - cookie mal formé : ignoré
                jar = SimpleCookie()
            cookies = {key: morsel.value for key, morsel in jar.items()}
        request = Request(method, path, query, headers, cookies)
        if method == "POST":
            body = b""
            while True:
                message = await receive()
                body += message.get("body", b"")
                if len(body) > MAX_BODY:
                    return text("Requête trop volumineuse.", 413)
                if not message.get("more_body"):
                    break
            if headers.get("content-type", "").startswith("application/x-www-form-urlencoded"):
                parsed = urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
                request.form = {key: values[-1] for key, values in parsed.items()}
        allowed = False
        for route_method, pattern, handler in self.routes:
            match = pattern.match(path)
            if not match:
                continue
            allowed = True
            if route_method != method and not (route_method == "GET" and method == "HEAD"):
                continue
            request.params = {key: urllib.parse.unquote(value) for key, value in match.groupdict().items()}
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(None, handler, request)
        return text("Méthode non autorisée.", 405) if allowed else text("Page introuvable.", 404)

    def _static(self, name: str) -> Response:
        target = (self.static_dir / name).resolve()
        if self.static_dir not in target.parents or not target.is_file():
            return text("Fichier introuvable.", 404)
        kind = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if kind.startswith("text/") or kind in {"application/javascript"}:
            kind += "; charset=utf-8"
        return Response(target.read_bytes(), 200, kind, headers=[("cache-control", "public, max-age=3600")])
