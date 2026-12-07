import sqlite3

import pytest

from app import auth
from app.config import load_settings, read_env_file
from app.db import connect, upgrade
from app.verification import start
from tests.conftest import make_settings


def make_old_database(path):
    """Base d'une ancienne version : Alembic, comptes bcrypt, tables qui n'existent plus."""
    connection = sqlite3.connect(str(path))
    connection.executescript(
        """
        CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL);
        INSERT INTO alembic_version VALUES ('020_totp');
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT, totp_secret TEXT);
        INSERT INTO users VALUES (1, 'admin', '$2b$12$abcdefghijklmnopqrstuuF1lWQfDv0yAvmc4fAFbmaVUr6kPq5V6', 'admin', 'x');
        INSERT INTO users VALUES (2, 'technicien1', '$2b$12$abcdefghijklmnopqrstuuF1lWQfDv0yAvmc4fAFbmaVUr6kPq5V6', 'technicien', '');
        CREATE TABLE taches (id INTEGER PRIMARY KEY, etat TEXT);
        INSERT INTO taches VALUES (1, 'en_cours');
        """
    )
    connection.execute("PRAGMA journal_mode=WAL")
    connection.commit()
    connection.close()


def test_old_database_is_set_aside_and_accounts_are_kept(tmp_path):
    path = tmp_path / "glpi-maj.db"
    make_old_database(path)
    messages = upgrade(path)
    assert any("Ancienne base mise de côté" in message for message in messages)
    kept = list(tmp_path.glob("glpi-maj-avant-version-simple-*.db"))
    assert len(kept) == 1
    old = sqlite3.connect(str(kept[0]))
    assert old.execute("SELECT COUNT(*) FROM taches").fetchone()[0] == 1
    old.close()
    connection = connect(path)
    users = {row["username"]: row["role"] for row in connection.execute("SELECT username, role FROM users")}
    assert users == {"admin": "admin", "technicien1": "lecture"}
    assert "alembic_version" not in {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
    connection.close()
    # Rejouer la mise à jour ne change plus rien.
    assert upgrade(path) == []
    assert len(list(tmp_path.glob("glpi-maj-avant-version-simple-*.db"))) == 1


def test_bcrypt_password_from_old_version_is_accepted_then_rehashed(tmp_path, monkeypatch):
    import sys
    import types

    fake = types.SimpleNamespace(checkpw=lambda password, hashed: password == b"AncienMotDePasse-1")
    monkeypatch.setitem(sys.modules, "bcrypt", fake)
    path = tmp_path / "glpi-maj.db"
    make_old_database(path)
    upgrade(path)
    connection = connect(path)
    with pytest.raises(auth.AuthError):
        auth.authenticate(connection, "admin", "faux")
    user = auth.authenticate(connection, "admin", "AncienMotDePasse-1")
    assert user["username"] == "admin"
    stored = connection.execute("SELECT password_hash FROM users WHERE username = 'admin'").fetchone()[0]
    assert stored.startswith("scrypt$")
    assert auth.authenticate(connection, "admin", "AncienMotDePasse-1")["role"] == "admin"
    connection.close()


def test_running_verification_is_closed_on_restart(tmp_path):
    path = tmp_path / "glpi-maj.db"
    upgrade(path)
    connection = connect(path)
    connection.execute("INSERT INTO verifications(started_at, status) VALUES ('2026-12-01 10:00:00', 'en_cours')")
    connection.commit()
    connection.close()
    upgrade(path)
    connection = connect(path)
    assert connection.execute("SELECT status FROM verifications").fetchone()[0] == "interrompue"
    connection.close()


def test_glpi_failure_keeps_previous_results(tmp_path):
    settings = make_settings(tmp_path)
    upgrade(settings.database_path)
    started, verification_id = start(settings, "test", background=False)
    assert started
    connection = connect(settings.database_path)
    before = connection.execute("SELECT COUNT(*) FROM results").fetchone()[0]
    connection.close()
    assert before > 0
    broken = make_settings(tmp_path, glpi_app_token="a", glpi_user_token="b", glpi_url="http://127.0.0.1:9/apirest.php")
    import app.certfr as certfr

    original = certfr.refresh
    certfr.refresh = lambda *args, **kwargs: (_ for _ in ()).throw(certfr.CertfrError("hors ligne"))
    try:
        start(broken, "test", background=False)
    finally:
        certfr.refresh = original
    connection = connect(settings.database_path)
    row = connection.execute("SELECT status, message FROM verifications ORDER BY id DESC LIMIT 1").fetchone()
    after = connection.execute("SELECT COUNT(*) FROM results").fetchone()[0]
    error = connection.execute("SELECT value FROM meta WHERE key = 'certfr_erreur'").fetchone()[0]
    connection.close()
    assert row["status"] == "echec" and "GLPI" in row["message"]
    assert after == before
    assert "hors ligne" in error


def test_settings_ignore_old_keys(tmp_path, monkeypatch):
    config = tmp_path / "config.env"
    config.write_text(
        "DATABASE_URL=sqlite:////var/lib/glpi-maj-web/glpi-maj.db\nGLPI_APP_TOKEN=a\nGLPI_USER_TOKEN='b'\n"
        "AUTO_CHECK_HOURS=1\nWINGET_MAX_AGE_HOURS=24\nCERTFR_MOIS=abc\n",
        encoding="utf-8",
    )
    for key in ("GLPI_APP_TOKEN", "GLPI_USER_TOKEN", "DATABASE_URL", "CERTFR_MOIS", "DEMO_MODE"):
        monkeypatch.delenv(key, raising=False)
    settings = load_settings(str(config))
    assert str(settings.database_path) == "/var/lib/glpi-maj-web/glpi-maj.db"
    assert settings.glpi_user_token == "b"
    assert settings.certfr_months == 6
    assert settings.demo is False
    assert read_env_file(tmp_path / "absent") == {}


def test_kev_failure_keeps_previous_catalogue(tmp_path, monkeypatch):
    import app.certfr as certfr
    import app.kev as kev
    from app.verification import _step_kev

    settings = make_settings(tmp_path)
    upgrade(settings.database_path)
    start(settings, "test", background=False)
    connection = connect(settings.database_path)
    before = connection.execute("SELECT COUNT(*) FROM kev").fetchone()[0]
    assert before == 2

    class Progress:
        def update(self, *args):
            pass

    real = make_settings(tmp_path, glpi_app_token="a", glpi_user_token="b")

    def offline(get=None):
        raise kev.KevError("hors ligne")

    monkeypatch.setattr(kev, "fetch", offline)
    note = _step_kev(real, connection, Progress())
    assert "hors ligne" in note
    assert connection.execute("SELECT COUNT(*) FROM kev").fetchone()[0] == before
    assert connection.execute("SELECT value FROM meta WHERE key = 'kev_erreur'").fetchone()[0] == "hors ligne"
    connection.close()


def test_results_table_from_first_simple_version_gets_target_column(tmp_path):
    path = tmp_path / "glpi-maj.db"
    upgrade(path)
    connection = sqlite3.connect(str(path))
    connection.executescript(
        "DROP TABLE results; CREATE TABLE results (reference TEXT NOT NULL, glpi_id INTEGER NOT NULL, status TEXT NOT NULL, "
        "software TEXT NOT NULL, version TEXT NOT NULL, product TEXT NOT NULL, ranges TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '');"
        "INSERT INTO results VALUES ('R', 1, 'touche', 'x', '1', 'x', 'r', '');"
    )
    connection.commit()
    connection.close()
    assert upgrade(path) == []
    connection = connect(path)
    assert connection.execute("SELECT target FROM results").fetchone()[0] == ""
    connection.close()


def test_parallel_certfr_reading_can_be_stopped(tmp_path):
    from datetime import datetime

    import app.certfr as certfr

    rows = [{"reference": f"CERTFR-2026-AVI-{n:04d}", "title": "t", "last_revision_date": "2026-11-01T00:00:00"} for n in range(40)]

    def get(url):
        if url == certfr.INDEX_URLS["avis"]:
            return rows
        if url == certfr.INDEX_URLS["alerte"]:
            return []
        return {"reference": url.rstrip("/").split("/")[-2], "affected_systems": []}

    bulletins, stats = certfr.refresh({}, months=6, now=datetime(2026, 12, 1), get=get, pause=0, workers=4)
    assert len(bulletins) == 40 and stats["lus"] == 40
    calls = {"n": 0}

    def stop():
        calls["n"] += 1
        return calls["n"] > 3

    with pytest.raises(certfr.CertfrError):
        certfr.refresh({}, months=6, now=datetime(2026, 12, 1), get=get, pause=0, workers=4, should_stop=stop)


def test_changes_between_two_verifications(tmp_path):
    import json

    from app.verification import CORRIGE, INSUFFISANT, NOUVEAU, _Progress, _step_compare

    settings = make_settings(tmp_path)
    upgrade(settings.database_path)
    start(settings, "test", background=False)
    connection = connect(settings.database_path)
    # Premier résultat : aucun changement enregistré (référence de départ).
    assert connection.execute("SELECT COUNT(*) FROM changes").fetchone()[0] == 0

    def set_version(poste, software, version):
        row = connection.execute("SELECT glpi_id, software_json FROM postes WHERE name = ?", (poste,)).fetchone()
        items = json.loads(row["software_json"])
        for item in items:
            if item["name"] == software:
                item["version"] = version
        connection.execute("UPDATE postes SET software_json = ? WHERE glpi_id = ?", (json.dumps(items), row["glpi_id"]))
        connection.commit()

    set_version("PC-COMPTA-01", "Google Chrome", "158.0.1")       # mise à jour automatique : corrigé
    set_version("PC-COMPTA-02", "Google Chrome", "157.0.8103.55")  # mise à jour insuffisante
    set_version("PC-ACCUEIL-01", "Mozilla Firefox", "149.0")       # retour à une version vulnérable : nouveau
    connection.execute("INSERT INTO verifications(started_at, status) VALUES ('2026-12-02 10:00:00', 'en_cours')")
    verification_id = connection.execute("SELECT MAX(id) FROM verifications").fetchone()[0]
    connection.commit()
    counts = _step_compare(connection, _Progress(connection, verification_id))
    rows = {(row["kind"], row["poste"], row["software"]): row for row in connection.execute("SELECT * FROM changes")}
    fixed = rows[(CORRIGE, "PC-COMPTA-01", "Google Chrome")]
    assert fixed["old_version"] == "157.0.8103.50" and fixed["new_version"] == "158.0.1"
    assert fixed["reference"] == "CERTFR-DEMO-AVI-0001" and fixed["exploitee"] == 1
    assert "Nouvelle version" in fixed["detail"]
    partial = rows[(INSUFFISANT, "PC-COMPTA-02", "Google Chrome")]
    assert partial["new_version"] == "157.0.8103.55" and "157.0.8103.60" in partial["detail"]
    assert (NOUVEAU, "PC-ACCUEIL-01", "Mozilla Firefox") in rows
    assert counts["corriges"] == 1 and counts["insuffisants"] == 1 and counts["nouveaux"] == 1
    connection.close()


def test_old_version_left_in_glpi_is_recorded_as_corrected(tmp_path):
    import json

    from app.verification import CORRIGE, _Progress, _step_compare

    settings = make_settings(tmp_path)
    upgrade(settings.database_path)
    start(settings, "test", background=False)
    connection = connect(settings.database_path)
    row = connection.execute("SELECT glpi_id, software_json FROM postes WHERE name = 'PC-COMPTA-01'").fetchone()
    items = json.loads(row["software_json"]) + [{"name": "Google Chrome", "version": "158.0.1", "publisher": "Google"}]
    connection.execute("UPDATE postes SET software_json = ? WHERE glpi_id = ?", (json.dumps(items), row["glpi_id"]))
    connection.execute("INSERT INTO verifications(started_at, status) VALUES ('2026-12-02 10:00:00', 'en_cours')")
    connection.commit()
    verification_id = connection.execute("SELECT MAX(id) FROM verifications").fetchone()[0]
    _step_compare(connection, _Progress(connection, verification_id))
    change = connection.execute("SELECT * FROM changes WHERE kind = ? AND poste = 'PC-COMPTA-01' AND software = 'Google Chrome'", (CORRIGE,)).fetchone()
    assert change["old_version"] == "157.0.8103.50" and change["new_version"] == "158.0.1"
    assert "Ancienne version restée" in change["detail"]
    connection.close()


def test_msrc_failure_keeps_previous_months(tmp_path, monkeypatch):
    import app.msrc as msrc_module
    from app.verification import _step_msrc

    settings = make_settings(tmp_path)
    upgrade(settings.database_path)
    start(settings, "test", background=False)
    connection = connect(settings.database_path)
    assert connection.execute("SELECT COUNT(*) FROM msrc_months").fetchone()[0] == 1

    class Progress:
        def update(self, *args):
            pass

        def check(self):
            pass

    def offline(get=None):
        raise msrc_module.MsrcError("hors ligne")

    monkeypatch.setattr(msrc_module, "months", offline)
    real = make_settings(tmp_path, glpi_app_token="a", glpi_user_token="b")
    note = _step_msrc(real, connection, Progress())
    assert "hors ligne" in note
    assert connection.execute("SELECT COUNT(*) FROM msrc_months").fetchone()[0] == 1
    connection.close()


def test_unreachable_optional_source_is_paused(tmp_path):
    from app import verification
    from app.db import connect, get_meta, upgrade

    path = tmp_path / "base.db"
    upgrade(path)
    connection = connect(path)
    failing = "CISA KEV non actualisé (connexion impossible)."
    assert verification._record_source(connection, "kev", failing) == failing
    assert verification._record_source(connection, "kev", failing) == failing
    third = verification._record_source(connection, "kev", failing)
    assert "mise en pause 7 jours" in third and verification.source_paused(connection, "kev")
    # En pause : la source n'est plus interrogée.
    calls = []

    class Settings:
        demo = False

    assert verification._optional(Settings, connection, "kev", lambda: calls.append(1) or "") == "" and calls == []
    # Une réussite remet tout à zéro.
    connection.execute("UPDATE meta SET value = '' WHERE key = 'pause_kev'")
    assert verification._optional(Settings, connection, "kev", lambda: "") == ""
    assert get_meta(connection, "echecs_kev") == "0" and not verification.source_paused(connection, "kev")
    # Un échec d'une autre source ne compte pas pour celle-ci.
    assert verification._record_source(connection, "cccs", failing) == failing
    assert get_meta(connection, "echecs_cccs") == "0"


def test_vendor_step_does_not_nest_transactions(tmp_path, monkeypatch):
    """Régression : « cannot start a transaction within a transaction » à la 1re vérification après mise à jour."""
    from app import editeurs, verification
    from app.db import connect, get_meta, set_meta, upgrade

    path = tmp_path / "base.db"
    upgrade(path)
    connection = connect(path)
    set_meta(connection, "teamviewer_lecture", "ancienne")
    connection.commit()
    bulletin = {
        "reference": "TV-2026-1017", "kind": "avis", "title": "TeamViewer", "url": "https://www.teamviewer.com",
        "published": None, "revised": None, "closed": None, "cves": [], "detail_ok": True,
        "systems": [{"vendor": "TeamViewer", "product": "N/A", "description": "TeamViewer Host versions antérieures à 15.84.7"}],
    }
    repos = [product.github for product in verification.load_catalog().products if product.github]
    monkeypatch.setattr(editeurs, "refresh", lambda *args, **kwargs: ([bulletin], list(repos)))

    class Settings:
        demo = False
        editeurs_enabled = True

    class Progress:
        def update(self, *args):
            pass

    for _ in range(3):
        assert verification._step_editeurs(Settings, connection, Progress()) == ""
    assert connection.execute("SELECT COUNT(*) FROM bulletins WHERE source = 'editeur'").fetchone()[0] == 1
    assert get_meta(connection, "teamviewer_lecture") == editeurs.TEAMVIEWER_READER
    # GitHub injoignable 3 fois de suite : mis en pause, TeamViewer continue.
    assert verification.source_paused(connection, "github")
    assert "GitHub" in get_meta(connection, "editeur_erreur")
