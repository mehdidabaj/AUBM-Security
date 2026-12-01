from __future__ import annotations

import subprocess
from pathlib import Path

from app.config import DEFAULT_ALLOWED_NETWORKS, load_settings
from app.main import CONTENT_SECURITY_POLICY

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"


def _vhost(tmp_path: Path, contenu: str, reseaux: str = "195.200.200.16/24") -> tuple[str, str]:
    import os

    config = tmp_path / "config.env"
    config.write_text(contenu, encoding="utf-8")
    dest = tmp_path / "glpi-maj.conf"
    env = os.environ.copy()
    env["RESEAUX_SERVEUR"] = reseaux
    resultat = subprocess.run(
        ["bash", "-c", f"source '{DEPLOY / 'acces.sh'}'\necrire_vhost '{config}' '{dest}'"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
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
    assert "unsafe-inline" not in CONTENT_SECURITY_POLICY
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
    assert f"Require ip {DEFAULT_ALLOWED_NETWORKS}" in texte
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
    assert "Protocols h2 http/1.1" in texte


def test_reseau_detecte_ajoute_sans_ecraser_la_ligne(tmp_path, monkeypatch):
    import os

    from app.acces_reseau import ReseauRefuse, adresse_autorisee, effectifs, lignes_acces

    monkeypatch.setenv("RESEAUX_SERVEUR", "203.0.113.5/24")
    vide = tmp_path / "absent.env"
    assert "203.0.113.0/24" in effectifs(vide)
    assert "195.200.200.0/24" in effectifs(vide)

    present = tmp_path / "config.env"
    present.write_text("ALLOWED_NETWORKS=10.0.0.0/8 127.0.0.1\nSECRET=laisse\n", encoding="utf-8")
    avant = present.read_text(encoding="utf-8")
    assert effectifs(present) == "10.0.0.0/8 127.0.0.1"
    assert present.read_text(encoding="utf-8") == avant

    refuse = tmp_path / "ouvert.env"
    refuse.write_text("ALLOWED_NETWORKS=0.0.0.0/0\n", encoding="utf-8")
    try:
        effectifs(refuse)
    except ReseauRefuse:
        pass
    else:
        raise AssertionError("0.0.0.0/0 aurait dû être refusé")
    assert refuse.read_text(encoding="utf-8") == "ALLOWED_NETWORKS=0.0.0.0/0\n"

    public = tmp_path / "public.env"
    public.write_text("ALLOWED_NETWORKS=8.8.8.0/24 127.0.0.1\n", encoding="utf-8")
    try:
        effectifs(public)
    except ReseauRefuse:
        pass
    else:
        raise AssertionError("une plage publique aurait dû être refusée")

    defaut = DEFAULT_ALLOWED_NETWORKS
    for adresse in ("195.200.200.10", "10.1.2.3", "172.16.5.5", "192.168.1.9", "127.0.0.1"):
        assert adresse_autorisee(adresse, defaut)
    assert not adresse_autorisee("8.8.8.8", defaut)
    assert not adresse_autorisee("1.1.1.1", defaut)

    etroit = tmp_path / "etroit.conf"
    etroit.write_text("Require ip 10.0.0.0/8\n", encoding="utf-8")
    monkeypatch.setenv("RESEAUX_SERVEUR", "195.200.200.16/24")
    niveaux = dict(lignes_acces(vhost=etroit))
    assert any(niveau == "ÉCHEC" for niveau, _message in lignes_acces(vhost=etroit))
    assert "10.0.0.0/8" in etroit.read_text(encoding="utf-8")
    assert niveaux


def test_parefeu_signale_sans_modifier():
    from app.acces_reseau import lignes_parefeu

    calme = dict(lignes_parefeu("10.0.0.0/8", sondes={"ufw": lambda: (0, "Status: inactive"), "nft": lambda: (1, ""), "iptables": lambda: (1, "")}))
    assert calme["OK"].startswith("Aucun pare-feu")
    actif = lignes_parefeu("10.0.0.0/8 127.0.0.1", sondes={"ufw": lambda: (0, "Status: active\n"), "nft": lambda: (1, ""), "iptables": lambda: (1, "")})
    assert actif[0][0] == "ATTENTION"
    assert "ufw allow from 10.0.0.0/8 to any port 8090" in actif[0][1]
    assert "ufw allow from 127.0.0.1 to any port 8090" in actif[0][1]


def test_https_sh_ne_modifie_pas_config_env():
    script = (DEPLOY / "https.sh").read_text(encoding="utf-8")
    assert "openssl req" in script
    assert ">>" not in script
    assert "tee " not in script
    assert "sed -i" not in script
