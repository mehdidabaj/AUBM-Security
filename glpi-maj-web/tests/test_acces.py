from __future__ import annotations

import subprocess
from pathlib import Path

from app.config import DEFAULT_ALLOWED_NETWORKS, load_settings
from app.main import CONTENT_SECURITY_POLICY

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"


def _vhost(tmp_path: Path, contenu: str) -> tuple[str, str]:
    config = tmp_path / "config.env"
    config.write_text(contenu, encoding="utf-8")
    dest = tmp_path / "glpi-maj.conf"
    resultat = subprocess.run(
        ["bash", "-c", f"source '{DEPLOY / 'acces.sh'}'\necrire_vhost '{config}' '{dest}'"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert resultat.returncode == 0, resultat.stderr
    return dest.read_text(encoding="utf-8"), resultat.stderr


def test_docs_fermés_et_en_tetes(client):
    for chemin in ("/docs", "/redoc", "/openapi.json"):
        reponse = client.get(chemin)
        assert reponse.status_code == 404
    page = client.get("/connexion")
    assert page.status_code == 200
    assert page.headers["x-frame-options"] == "DENY"
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["referrer-policy"] == "same-origin"
    assert page.headers["content-security-policy"] == CONTENT_SECURITY_POLICY
    assert "strict-transport-security" not in page.headers


def test_bandeau_admin_sans_https(client, admin, app):
    from tests.conftest import login

    assert login(client, "admin", "motdepasse-admin").status_code == 303
    page = client.get("/")
    assert "Connexion non chiffrée" in page.text
    app.state.settings.https_enabled = True
    chiffre = client.get("/")
    assert "Connexion non chiffrée" not in chiffre.text
    assert chiffre.headers["strict-transport-security"] == "max-age=31536000"


def test_bandeau_reserve_a_l_admin(client, app):
    from app.auth.service import create_user
    from tests.conftest import login

    db = app.state.SessionLocal()
    try:
        create_user(db, "technicien", "motdepasse-tech", "technicien")
    finally:
        db.close()
    assert login(client, "technicien", "motdepasse-tech").status_code == 303
    assert "Connexion non chiffrée" not in client.get("/").text


def test_cookie_secure_quand_https(client, admin, app):
    from tests.conftest import login

    app.state.settings.https_enabled = True
    reponse = login(client, "admin", "motdepasse-admin")
    assert "secure" in reponse.headers.get("set-cookie", "").lower()


def test_reseaux_par_defaut_et_personnalises(tmp_path, monkeypatch):
    monkeypatch.delenv("ALLOWED_NETWORKS", raising=False)
    monkeypatch.setenv("GLPI_MAJ_CONFIG", str(tmp_path / "absent.env"))
    assert load_settings().allowed_networks == DEFAULT_ALLOWED_NETWORKS

    fichier = tmp_path / "config.env"
    fichier.write_text("ALLOWED_NETWORKS=195.200.200.0/24 127.0.0.1\n", encoding="utf-8")
    monkeypatch.setenv("GLPI_MAJ_CONFIG", str(fichier))
    assert load_settings().allowed_networks == "195.200.200.0/24 127.0.0.1"

    monkeypatch.setenv("ALLOWED_NETWORKS", "10.1.0.0/16;touch")
    assert load_settings().allowed_networks == DEFAULT_ALLOWED_NETWORKS


def test_vhost_defaut_avertit_et_limite(tmp_path):
    texte, erreur = _vhost(tmp_path, "APP_PORT=8001\n")
    assert "n'est pas renseigné" in erreur
    assert "Require ip 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.1" in texte
    assert "SSLEngine" not in texte
    assert 'X-Frame-Options "DENY"' in texte
    assert CONTENT_SECURITY_POLICY in texte


def test_vhost_reseau_du_parc(tmp_path):
    texte, erreur = _vhost(tmp_path, "ALLOWED_NETWORKS=195.200.200.0/24 127.0.0.1\n")
    assert "n'est pas renseigné" not in erreur
    assert "Require ip 195.200.200.0/24 127.0.0.1" in texte


def test_vhost_https_ou_repli_http(tmp_path):
    texte, erreur = _vhost(tmp_path, "HTTPS_ENABLED=oui\nHTTPS_CERT=/tmp/absent-cert.pem\nHTTPS_KEY=/tmp/absent-cle.pem\n")
    assert "reste en HTTP" in erreur
    assert "SSLEngine" not in texte

    cert = tmp_path / "certificat.pem"
    cle = tmp_path / "cle.pem"
    cert.write_text("certificat\n", encoding="utf-8")
    cle.write_text("cle\n", encoding="utf-8")
    texte, erreur = _vhost(
        tmp_path,
        f"HTTPS_ENABLED=oui\nHTTPS_CERT={cert}\nHTTPS_KEY={cle}\n",
    )
    assert "reste en HTTP" not in erreur
    assert "SSLEngine on" in texte
    assert f"SSLCertificateFile {cert}" in texte
    assert f"SSLCertificateKeyFile {cle}" in texte
    assert 'X-Forwarded-Proto "https"' in texte
    assert "Strict-Transport-Security" in texte


def test_https_sh_ne_modifie_pas_config_env():
    script = (DEPLOY / "https.sh").read_text(encoding="utf-8")
    assert "openssl req" in script
    assert ">>" not in script
    assert "tee " not in script
    assert "sed -i" not in script
