"""Les objectifs de l'étape 6 échouent au-delà de 20 %."""

from __future__ import annotations

from pathlib import Path

from tests.conftest import login
from tests.perf.bench import mesurer

ROOT = Path(__file__).resolve().parents[1]


def test_delais_et_cache(client):
    from app.sources.http import make_client

    http = make_client()
    try:
        assert http.timeout.connect == 5.0
        assert http.timeout.read == 30.0
    finally:
        http.close()
    script = (ROOT / "app" / "web" / "static" / "shell.js").read_text(encoding="utf-8")
    assert "htmx.config.timeout = 10000" in script
    assert "Réessayer" in script
    service = (ROOT / "deploy" / "glpi-maj-web.service").read_text(encoding="utf-8")
    assert "--workers ${WEB_WORKERS}" in service
    assert "TACHES_EXTERNE=oui" in service
    vhost = (ROOT / "deploy" / "apache-glpi-maj.conf").read_text(encoding="utf-8")
    assert "DEFLATE" in vhost
    statique = client.get("/static/app.css?v=test")
    assert statique.status_code == 200
    assert "max-age=31536000" in statique.headers.get("cache-control", "")


def test_parc_2000_et_5000(client, app, admin):
    login(client, "admin", "motdepasse-admin")
    mesurer(app, client, 2000)
    mesurer(app, client, 5000)
