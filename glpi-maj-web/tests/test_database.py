import sqlite3

import pytest

from app import auth
from app.config import load_settings, read_env_file
from app.db import connect, get_meta, upgrade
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
    from app import verification
    from app.db import set_meta

    monkeypatch.setattr(verification, "_step_office", lambda *args: "")
    # Lu il y a peu : Microsoft n'est pas redemandé.
    assert _step_msrc(real, connection, Progress()) == ""
    set_meta(connection, "msrc_mis_a_jour", "2026-01-01 00:00:00")
    connection.commit()
    note = _step_msrc(real, connection, Progress())
    assert "hors ligne" in note
    assert connection.execute("SELECT COUNT(*) FROM msrc_months").fetchone()[0] == 1

    def too_many(get=None):
        raise msrc_module.MsrcError("Liste des correctifs Microsoft indisponible (HTTP 429).")

    monkeypatch.setattr(msrc_module, "months", too_many)
    note = _step_msrc(real, connection, Progress())
    assert "HTTP 429" in note and "non actualisés" not in note  # ne compte pas pour la mise en pause
    assert verification._record_source(connection, "msrc", note) == note
    assert get_meta(connection, "echecs_msrc") == "0"
    connection.close()


def test_unreachable_optional_source_is_paused(tmp_path):
    from app import verification
    from app.db import connect, get_meta, upgrade

    path = tmp_path / "base.db"
    upgrade(path)
    connection = connect(path)
    failing = "Correctifs Microsoft non actualisés (connexion impossible)."
    assert verification._record_source(connection, "msrc", failing) == failing
    assert verification._record_source(connection, "msrc", failing) == failing
    third = verification._record_source(connection, "msrc", failing)
    assert "mise en pause 7 jours" in third and verification.source_paused(connection, "msrc")
    # En pause : la source n'est plus interrogée.
    calls = []

    class Settings:
        demo = False

    assert verification._optional(Settings, connection, "msrc", lambda: calls.append(1) or "") == "" and calls == []
    # Une réussite remet tout à zéro.
    connection.execute("UPDATE meta SET value = '' WHERE key = 'pause_msrc'")
    assert verification._optional(Settings, connection, "msrc", lambda: "") == ""
    assert get_meta(connection, "echecs_msrc") == "0" and not verification.source_paused(connection, "msrc")
    # Un échec d'une autre source ne compte pas pour celle-ci.
    assert verification._record_source(connection, "editeur", failing) == failing
    assert get_meta(connection, "echecs_editeur") == "0"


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
    monkeypatch.setattr(editeurs, "refresh", lambda *args, **kwargs: ([bulletin], []))

    class Settings:
        demo = False
        editeurs_enabled = True

    class Progress:
        def update(self, *args):
            pass

    for _ in range(3):
        assert verification._step_editeurs(Settings, connection, Progress()) == ""
    assert connection.execute("SELECT COUNT(*) FROM bulletins WHERE source = 'editeur'").fetchone()[0] == 1
    assert get_meta(connection, "teamviewer_lecture") == ""
    assert get_meta(connection, "editeur_erreur") == ""


def test_only_latest_bulletin_is_kept_per_software(tmp_path):
    """Plusieurs bulletins pour le même logiciel : seul le plus récent compte, l'ancien n'est pas « corrigé »."""
    import json

    from app.verification import CORRIGE, NOUVEAU, TOUCHE, _Progress, _step_compare

    settings = make_settings(tmp_path)
    upgrade(settings.database_path)
    start(settings, "test", background=False)
    connection = connect(settings.database_path)
    chrome = lambda: {  # noqa: E731
        row["reference"] for row in connection.execute(
            "SELECT r.reference FROM results r JOIN postes p ON p.glpi_id = r.glpi_id WHERE p.name = 'PC-COMPTA-01' AND r.software = 'Google Chrome'"
        )
    }
    assert chrome() == {"CERTFR-DEMO-AVI-0001"}
    systems = [{"vendor": "Google", "product": "Chrome", "description": "Chrome versions antérieures à 157.0.8103.90 pour Windows et Mac"}]
    connection.execute(
        "INSERT INTO bulletins(reference, kind, title, url, published, revised, cves_json, systems_json) VALUES (?, 'avis', ?, 'https://x', ?, ?, ?, ?)",
        ("CERTFR-2026-AVI-9999", "Vulnérabilité dans Google Chrome", "2026-12-08 10:00:00", "2026-12-08 10:00:00", '["CVE-2026-9999"]', json.dumps(systems)),
    )
    connection.execute("INSERT INTO verifications(started_at, status) VALUES ('2026-12-08 10:00:00', 'en_cours')")
    connection.commit()
    verification_id = connection.execute("SELECT MAX(id) FROM verifications").fetchone()[0]
    _step_compare(connection, _Progress(connection, verification_id))
    assert chrome() == {"CERTFR-2026-AVI-9999"}
    target = connection.execute("SELECT target FROM results WHERE reference = 'CERTFR-2026-AVI-9999' AND status = ? LIMIT 1", (TOUCHE,)).fetchone()[0]
    assert target == "157.0.8103.90"
    assert int(get_meta(connection, "redondants")) > 0
    changes = connection.execute("SELECT kind, reference, detail FROM changes WHERE poste = 'PC-COMPTA-01' AND software = 'Google Chrome'").fetchall()
    assert [row["kind"] for row in changes] == [NOUVEAU] and CORRIGE not in {row["kind"] for row in changes}
    assert changes[0]["detail"].startswith("Bulletin plus récent : installer 157.0.8103.90")
    connection.close()


def test_complementary_bulletin_with_same_cves_is_marked_duplicate(tmp_path):
    from app.verification import _replace_bulletins

    upgrade(tmp_path / "base.db")
    connection = connect(tmp_path / "base.db")
    base = {"kind": "avis", "url": "https://x", "published": None, "revised": None, "closed": None, "systems": [], "detail_ok": True}
    _replace_bulletins(connection, [{**base, "reference": "CERTFR-2026-AVI-0001", "title": "Fortinet", "cves": ["CVE-2026-1", "CVE-2026-2"]}])
    _replace_bulletins(
        connection,
        [
            {**base, "reference": "TV-2026-0001", "title": "TeamViewer", "cves": ["CVE-2026-2"]},
            {**base, "reference": "TV-2026-0002", "title": "TeamViewer", "cves": ["CVE-2026-2", "CVE-2026-3"]},
        ],
        "editeur",
    )
    marks = dict(connection.execute("SELECT reference, doublon FROM bulletins WHERE source = 'editeur'").fetchall())
    assert marks == {"TV-2026-0001": "CERTFR-2026-AVI-0001", "TV-2026-0002": ""}
    from app.queries import bulletins

    shown = {item["reference"] for item in bulletins(connection, "tous")}
    assert "TV-2026-0001" not in shown and "TV-2026-0002" in shown
    from app.queries import bulletin

    assert bulletin(connection, "TV-2026-0001")["doublon"] == "CERTFR-2026-AVI-0001"  # page du bulletin toujours accessible
    connection.close()


def test_old_cccs_bulletins_are_removed(tmp_path):
    from app.db import set_meta
    from app.verification import _remove_cccs

    upgrade(tmp_path / "base.db")
    connection = connect(tmp_path / "base.db")
    connection.execute("INSERT INTO bulletins(reference, kind, title, url, source) VALUES ('AV26-1', 'avis', 'x', 'https://x', 'cccs')")
    set_meta(connection, "cccs_mis_a_jour", "2026-12-08 10:00:00")
    connection.commit()
    _remove_cccs(connection)
    assert connection.execute("SELECT COUNT(*) FROM bulletins").fetchone()[0] == 0 and get_meta(connection, "cccs_mis_a_jour") == ""
    connection.close()


def test_exploited_comes_from_certfr_text(tmp_path):
    from app.queries import exploited

    upgrade(tmp_path / "base.db")
    connection = connect(tmp_path / "base.db")
    rows = [
        ("CERTFR-2026-ALE-0001", "alerte", "Vulnérabilité dans Fortinet", "", '["CVE-2026-10001"]'),
        ("CERTFR-2026-AVI-0001", "avis", "Multiples vulnérabilités dans Microsoft Windows",
         "De multiples vulnérabilités ont été découvertes. Microsoft indique que la vulnérabilité CVE-2026-10003 est activement exploitée.",
         '["CVE-2026-10002", "CVE-2026-10003"]'),
        ("CERTFR-2026-AVI-0002", "avis", "Vulnérabilité dans VLC", "Elle permet à un attaquant de provoquer un déni de service.", '["CVE-2026-10004"]'),
    ]
    connection.executemany("INSERT INTO bulletins(reference, kind, title, summary, url, cves_json) VALUES (?, ?, ?, ?, 'https://x', ?)", rows)
    connection.commit()
    found = exploited(connection)
    assert found == {"CERTFR-2026-ALE-0001": {"cves": ["CVE-2026-10001"]}, "CERTFR-2026-AVI-0001": {"cves": ["CVE-2026-10003"]}}
    connection.close()


def test_old_kev_table_is_dropped(tmp_path):
    upgrade(tmp_path / "base.db")
    connection = connect(tmp_path / "base.db")
    connection.execute("CREATE TABLE kev (cve TEXT PRIMARY KEY)")
    connection.execute("INSERT INTO meta(key, value) VALUES ('kev_mis_a_jour', '2026-12-08')")
    connection.commit()
    connection.close()
    upgrade(tmp_path / "base.db")
    connection = connect(tmp_path / "base.db")
    assert not connection.execute("SELECT name FROM sqlite_master WHERE name = 'kev'").fetchone()
    assert get_meta(connection, "kev_mis_a_jour") == ""
    connection.close()


def test_older_branch_in_newer_bulletin_raises_the_target():
    """Edge 156 touché par un ancien bulletin (157.0.4341.42) ; le suivant ne cite que la branche 157 (157.0.4341.57)."""
    from app.matching import A_VERIFIER, TOUCHE, Finding
    from app.verification import latest_findings

    old = Finding(TOUCHE, "Microsoft Edge", "156.0.4314.50", "Edge", "Microsoft Edge versions antérieures à 157.0.4341.42", target="157.0.4341.42")
    newer = Finding(
        A_VERIFIER, "Microsoft Edge", "156.0.4314.50", "Edge", "Microsoft Edge versions 157.x antérieures à 157.0.4341.57",
        "Version plus ancienne que les branches citées par le bulletin",
    )
    kept, _ = latest_findings({"AVI-1510": [old], "AVI-1546": [newer]}, set(), {"AVI-1510": "2026-11-01", "AVI-1546": "2026-11-20"})
    assert len(kept) == 1
    reference, finding = kept[0]
    assert reference == "AVI-1546" and finding.status == TOUCHE and finding.target == "157.0.4341.57" and finding.reason == ""
    # Bulletin plus ancien que celui qui touche : rien ne change.
    kept, _ = latest_findings({"AVI-1510": [old], "AVI-1400": [newer]}, set(), {"AVI-1510": "2026-11-01", "AVI-1400": "2026-10-01"})
    assert kept[0][0] == "AVI-1510" and kept[0][1].target == "157.0.4341.42"


def test_recommended_version_is_not_vulnerable_under_a_newer_bulletin():
    """Edge 157.0.4341.46 : octobre demande 157.0.4341.57, novembre ne cite que 156 (étendue) et 158."""
    from app.matching import evaluate_poste, load_catalog
    from app.verification import latest_findings

    catalog = load_catalog()
    october = [{"vendor": "Microsoft", "product": "Edge", "description": "Microsoft Edge versions antérieures à 157.0.4341.57"}]
    november = [
        {"vendor": "Microsoft", "product": "Edge", "description": "Microsoft Edge versions 158.x antérieures à 158.0.4370.33"},
        {"vendor": "Microsoft", "product": "Edge", "description": "Microsoft Edge versions antérieures à 156.0.4314.98"},
    ]
    published = {"AVI-1546": "2026-11-05", "AVI-1650": "2026-11-23"}
    for version, target in (("157.0.4341.46", "158.0.4370.33"), ("151.0.4129.59", "158.0.4370.33"), ("156.0.4314.99", "158.0.4370.33")):
        poste = {"os_name": "Windows 11", "software": [{"name": "Microsoft Edge", "version": version}]}
        evaluated = {"AVI-1546": evaluate_poste(catalog, poste, october), "AVI-1650": evaluate_poste(catalog, poste, november)}
        kept, _ = latest_findings(evaluated, set(), published)
        assert [(item[1].status, item[1].target) for item in kept] == [("touche", target)], version
    # Version sur la branche étendue, sous sa borne : la borne de cette branche suffit.
    poste = {"os_name": "Windows 11", "software": [{"name": "Microsoft Edge", "version": "156.0.4314.50"}]}
    found = evaluate_poste(catalog, poste, november)
    assert found[0].target == "156.0.4314.98"


def test_teams_latest_version_alone_does_not_touch():
    """Teams : sans bulletin de sécurité sur la version installée, le poste n'est pas touché ; avec un
    bulletin, la version conseillée devient la dernière version publiée par Microsoft."""
    from app.matching import TOUCHE, Finding
    from app.verification import latest_findings

    latest = Finding(TOUCHE, "Microsoft Teams", "26304.1215.5447.8183", "Teams", "Microsoft Teams (Windows) versions antérieures à 26334.1708.5530.6563", target="26334.1708.5530.6563")
    kept, _ = latest_findings({"TEAMS-26334.1708.5530.6563": [latest]}, {"TEAMS-26334.1708.5530.6563"}, {})
    assert kept == []
    security = Finding(TOUCHE, "Microsoft Teams", "26304.1215.5447.8183", "Teams", "Microsoft Teams versions antérieures à 26320.100.1.1", target="26320.100.1.1")
    kept, _ = latest_findings(
        {"TEAMS-26334.1708.5530.6563": [latest], "CERTFR-2026-AVI-1700": [security]},
        {"TEAMS-26334.1708.5530.6563"},
        {"CERTFR-2026-AVI-1700": "2026-12-20"},
    )
    assert [(reference, finding.target) for reference, finding in kept] == [("CERTFR-2026-AVI-1700", "26334.1708.5530.6563")]
