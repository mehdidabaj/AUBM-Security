"""Mots de passe, double authentification, sessions, audit et sauvegarde."""

from __future__ import annotations

import os
import sqlite3
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest

from app.auth.service import AuthError, create_user
from app.timeutils import utcnow
from tests.conftest import SECRET_TEST, csrf_from, login


def test_code_totp_conforme_au_vecteur():
    from app.auth.totp import code_actuel

    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert code_actuel(secret, 59) == "287082"


def test_totp_accepte_sha1_reserve_aux_signatures(client, app, monkeypatch):
    import hashlib

    original = hashlib.sha1

    def sha1(data=b"", *, usedforsecurity=True):
        if usedforsecurity:
            raise ValueError("unsupported hash type sha1")
        return original(data, usedforsecurity=False)

    monkeypatch.setattr(hashlib, "sha1", sha1)
    db = app.state.SessionLocal()
    try:
        create_user(db, "admin", "motdepasse-admin", "admin")
    finally:
        db.close()
    assert login(client, "admin", "motdepasse-admin").status_code == 303


def test_chiffres_non_ascii_ou_secret_illisible_reste_sur_la_page(client, app):
    db = app.state.SessionLocal()
    try:
        create_user(db, "admin", "motdepasse-admin", "admin")
    finally:
        db.close()
    page = client.get("/connexion")
    token = csrf_from(page.text)
    attente = client.post(
        "/connexion",
        data={"username": "admin", "password": "motdepasse-admin", "csrf_token": token},
        follow_redirects=False,
    )
    refus = client.post(
        "/connexion/totp",
        data={"code": "١٢٣٤٥٦", "csrf_token": csrf_from(attente.text)},
        follow_redirects=False,
    )
    assert refus.status_code == 401
    assert "Code incorrect" in refus.text
    assert "data-secret=" in refus.text
    db = app.state.SessionLocal()
    try:
        from app.models import User

        user = db.query(User).filter(User.username == "admin").one()
        user.totp_secret = "11111111"
        db.commit()
    finally:
        db.close()
    encore = client.post(
        "/connexion/totp",
        data={"code": "000000", "csrf_token": csrf_from(refus.text)},
        follow_redirects=False,
    )
    assert encore.status_code == 401
    assert "Internal Server Error" not in encore.text


def test_echec_d_enregistrement_affiche_la_page(client, app, monkeypatch):
    from sqlalchemy.exc import OperationalError

    db = app.state.SessionLocal()
    try:
        create_user(db, "admin", "motdepasse-admin", "admin")
    finally:
        db.close()

    def bloque(db, user):
        raise OperationalError("INSERT", {}, Exception("database is locked"))

    monkeypatch.setattr("app.auth.totp.confirmer", bloque)
    response = login(client, "admin", "motdepasse-admin")
    assert response.status_code == 500
    assert "OperationalError" in response.text
    assert "Réessayez" in response.text
    assert "data-secret=" in response.text
    assert "Internal Server Error" not in response.text


def test_mot_de_passe_court_ou_courant_refuse_un_mot_long_reste(app):
    db = app.state.SessionLocal()
    try:
        with pytest.raises(AuthError) as court:
            create_user(db, "court", "court", "lecture")
        assert "12" in court.value.message
        with pytest.raises(AuthError) as courant:
            create_user(db, "banal", "123456789012", "lecture")
        assert "courant" in courant.value.message
        create_user(db, "nina", "motdepasse-nina", "technicien")
    finally:
        db.close()


def test_technicien_sans_totp_et_admin_avec_code(client, app):
    db = app.state.SessionLocal()
    try:
        create_user(db, "tech", "motdepasse-tech", "technicien")
        create_user(db, "admin", "motdepasse-admin", "admin")
    finally:
        db.close()
    assert login(client, "tech", "motdepasse-tech").status_code == 303
    client.post("/deconnexion", data={"csrf_token": csrf_from(client.get("/").text)}, follow_redirects=False)
    assert login(client, "admin", "motdepasse-admin").status_code == 303
    page = client.get("/compte/securite")
    assert page.status_code == 200
    assert "Codes de secours" in page.text


def test_code_incorrect_ne_connecte_pas(client, admin):
    page = client.get("/connexion")
    token = csrf_from(page.text)
    attente = client.post(
        "/connexion",
        data={"username": "admin", "password": "motdepasse-admin", "csrf_token": token},
        follow_redirects=False,
    )
    assert 'name="code"' in attente.text
    refus = client.post(
        "/connexion/totp",
        data={"code": "000000", "csrf_token": csrf_from(attente.text)},
        follow_redirects=False,
    )
    assert refus.status_code == 401
    assert client.get("/", follow_redirects=False).status_code == 303


def test_code_de_secours_puis_session_inactive(client, app):
    from app.auth.service import get_valid_session, open_session
    from app.auth.totp import code_actuel, consommer_code_secours
    from app.models import User

    db = app.state.SessionLocal()
    try:
        user = create_user(db, "admin", "motdepasse-admin", "admin")
        user.totp_secret = SECRET_TEST
        user.totp_confirmed = 1
        from app.auth.totp import regenerer_codes

        codes = regenerer_codes(db, user)
        db.commit()
        secours = codes[0]
    finally:
        db.close()
    page = client.get("/connexion")
    token = csrf_from(page.text)
    attente = client.post(
        "/connexion",
        data={"username": "admin", "password": "motdepasse-admin", "csrf_token": token},
        follow_redirects=False,
    )
    ok = client.post(
        "/connexion/totp",
        data={"code": secours, "csrf_token": csrf_from(attente.text)},
        follow_redirects=False,
    )
    assert ok.status_code == 303
    assert client.get("/").status_code == 200
    db = app.state.SessionLocal()
    try:
        user = db.query(User).filter(User.username == "admin").one()
        assert consommer_code_secours(db, user, secours) is False
        row = open_session(db, user, 8)
        row.last_seen = utcnow() - timedelta(minutes=31)
        db.commit()
        identifiant = row.id
        assert get_valid_session(db, identifiant) is None
        assert code_actuel(SECRET_TEST)
    finally:
        db.close()


def test_admin_ferme_toutes_les_sessions_et_exporte_le_journal(client, admin, app):
    login(client, "admin", "motdepasse-admin")
    page = client.get("/parametres")
    token = csrf_from(page.text)
    export = client.get("/audit.csv")
    assert export.status_code == 200
    assert "Compte créé" in export.text
    assert "text/csv" in export.headers["content-type"]
    assert client.post("/audit/supprimer", data={"csrf_token": token}, follow_redirects=False).status_code == 404
    coupe = client.post("/parametres/sessions", data={"csrf_token": token}, follow_redirects=False)
    assert coupe.status_code == 303
    assert coupe.headers["location"] == "/connexion"
    assert client.get("/", follow_redirects=False).status_code == 303


def test_sauvegarde_controle_son_integrite_et_oublie_les_vieilles(tmp_path):
    base = tmp_path / "glpi-maj.db"
    connexion = sqlite3.connect(base)
    connexion.execute("PRAGMA user_version = 1")
    connexion.commit()
    connexion.close()
    destination = tmp_path / "backups"
    destination.mkdir()
    copie = tmp_path / "copie"
    ancien = destination / "glpi-maj-ancien.db"
    ancien.write_bytes(b"ancienne")
    vieux = (utcnow() - timedelta(days=40)).timestamp()
    os.utime(ancien, (vieux, vieux))
    config = tmp_path / "config.env"
    config.write_text(
        f"DATABASE_URL=sqlite:///{base}\nBACKUP_COPY_DIR={copie}\n",
        encoding="utf-8",
    )
    script = Path(__file__).resolve().parents[1] / "deploy" / "backup.sh"
    resultat = subprocess.run(
        ["bash", str(script)],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "GLPI_MAJ_CONFIG": str(config), "BACKUP_DIR": str(destination)},
    )
    assert resultat.returncode == 0, resultat.stderr
    fichiers = list(destination.glob("glpi-maj-*.db"))
    assert len(fichiers) == 1
    assert sqlite3.connect(fichiers[0]).execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert list(copie.glob("glpi-maj-*.db"))
    assert not ancien.exists()
    faux = tmp_path / "pas-une-base.db"
    faux.write_text("ceci n'est pas une base", encoding="utf-8")
    manquant = tmp_path / "config-manquant.env"
    manquant.write_text(f"DATABASE_URL=sqlite:///{faux}\n", encoding="utf-8")
    rate = subprocess.run(
        ["bash", str(script)],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "GLPI_MAJ_CONFIG": str(manquant), "BACKUP_DIR": str(tmp_path / "vide")},
    )
    assert rate.returncode != 0
