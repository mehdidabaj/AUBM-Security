from __future__ import annotations

from datetime import datetime, timedelta

import httpx

from app.sources.cache import get_cache, put_cache, remember_version
from app.sources.catalog import Product
from app.sources.github_budget import planifier, restants
from app.sources.service import _collect_github
from app.timeutils import utcnow


def test_winget_frais_evite_github_et_le_budget_coupe(app, monkeypatch):
    moment = utcnow()
    beaucoup = Product("beaucoup", "Beaucoup", ("beaucoup",), github="exemple/beaucoup")
    peu = Product("peu", "Peu", ("peu",), github="exemple/peu")
    couvert = Product("notepadpp", "Notepad++", ("notepad++",), "Notepad++.Notepad++", "notepad-plus-plus/notepad-plus-plus")
    db = app.state.SessionLocal()
    appels: list[str] = []
    try:
        remember_version(db, "winget", "notepadpp", "8.9.5", now=moment)
        monkeypatch.setattr("app.sources.github_budget._postes", lambda _db: {"beaucoup": 12, "peu": 1})
        put_cache(db, "github", "beaucoup", {"version": "1"}, now=moment - timedelta(days=2))
        put_cache(db, "github", "peu", {"version": "1"}, now=moment - timedelta(days=3))
        ordre = [produit.slug for produit in planifier(db, app.state.settings, [peu, couvert, beaucoup], moment)]
        assert ordre == ["beaucoup", "peu"]
        assert restants(db, app.state.settings, moment) == 60

        def handler(request: httpx.Request) -> httpx.Response:
            appels.append(str(request.url))
            return httpx.Response(200, json={"tag_name": "2.0.0"}, headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "9999999999", "ETag": "e1"})

        _collect_github(
            db,
            app.state.settings,
            httpx.Client(transport=httpx.MockTransport(handler)),
            [beaucoup, peu],
            lambda _secondes: None,
            moment,
        )
        assert len(appels) == 1
        assert "beaucoup" in appels[0]
        assert restants(db, app.state.settings, moment) == 0
        assert get_cache(db, "github", "peu").checked_at == moment - timedelta(days=3)
    finally:
        db.close()


def test_etag_sur_un_second_passage(app):
    moment = datetime(2026, 12, 1, 12, 0, 0)
    produit = Product("outil", "Outil", ("outil",), github="exemple/outil")
    db = app.state.SessionLocal()
    vus: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        vus.append(request.headers.get("if-none-match"))
        if request.headers.get("if-none-match") == "abc":
            return httpx.Response(304, headers={"ETag": "abc", "X-RateLimit-Remaining": "59"})
        return httpx.Response(200, json={"tag_name": "1.2.3"}, headers={"ETag": "abc", "X-RateLimit-Remaining": "59"})

    try:
        client = httpx.Client(transport=httpx.MockTransport(handler))
        _collect_github(db, app.state.settings, client, [produit], lambda _s: None, moment)
        _collect_github(db, app.state.settings, client, [produit], lambda _s: None, moment + timedelta(days=1))
    finally:
        db.close()
    assert vus == [None, "abc"]
