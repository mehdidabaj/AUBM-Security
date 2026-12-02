from __future__ import annotations

import os
import sqlite3
import stat
import subprocess
from pathlib import Path

from app.controle import lignes

ROOT = Path(__file__).resolve().parents[1]


def test_controle_interne_sans_echec_de_coherence(client, app):
    niveaux = dict(lignes(app.state.settings))
    assert not any(niveau == "ÉCHEC" for niveau, _message in lignes(app.state.settings))
    assert "parc d'exemple affiché" in " ".join(message for _niveau, message in lignes(app.state.settings))
    assert any(message.startswith("Vérification du ") and "six catégories" in message for _niveau, message in lignes(app.state.settings))
    assert niveaux


def test_check_sh_installation_saine(client, app, tmp_path, monkeypatch):
    binaire = tmp_path / "bin"
    binaire.mkdir()
    (binaire / "systemctl").write_text(
        "#!/bin/bash\n"
        "if [ \"$1\" = list-timers ]; then echo 'mar. 2026-12-02 10:00'; exit 0; fi\n"
        "echo active\nexit 0\n",
        encoding="utf-8",
    )
    (binaire / "curl").write_text(
        "#!/bin/bash\n"
        "url=\"${@: -1}\"\n"
        "case \"$url\" in\n"
        "  */docs|*/openapi.json) printf 404 ;;\n"
        "  *) printf 200 ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    for nom in ("systemctl", "curl"):
        mode = (binaire / nom).stat().st_mode
        (binaire / nom).chmod(mode | stat.S_IEXEC)

    vhost = tmp_path / "glpi-maj.conf"
    vhost.write_text(
        "Require ip 195.200.200.0/24 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.1\n",
        encoding="utf-8",
    )
    copies = tmp_path / "sauvegardes"
    copies.mkdir()
    base = sqlite3.connect(copies / "glpi-maj-20261201-120000.db")
    base.execute("PRAGMA user_version = 1")
    base.commit()
    base.close()
    config = tmp_path / "config.env"
    config.write_text(f"DATABASE_URL={app.state.settings.database_url}\nDEMO_MODE=on\n", encoding="utf-8")

    env = os.environ.copy()
    env["PATH"] = f"{binaire}:{env.get('PATH', '')}"
    env["GLPI_MAJ_CONFIG"] = str(config)
    env["CHECK_VHOST"] = str(vhost)
    env["CHECK_SAUVEGARDES"] = str(copies)
    env["DATABASE_URL"] = app.state.settings.database_url
    resultat = subprocess.run(
        ["bash", str(ROOT / "deploy" / "check.sh")],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        cwd=ROOT,
    )
    assert resultat.returncode == 0, resultat.stdout + resultat.stderr
    assert "Aucun ÉCHEC." in resultat.stdout
    assert "ÉCHEC —" not in resultat.stdout
    assert "Envoi d'e-mails désactivé." in resultat.stdout
    assert "pip-audit" in resultat.stdout


def test_connexion_glpi_et_pip_audit(app, monkeypatch):
    reglages = type(app.state.settings)(**{**app.state.settings.__dict__, "glpi_app_token": "jeton-app", "glpi_user_token": "jeton-user"})
    monkeypatch.setenv("GLPI_SONDE", "ok")
    monkeypatch.setenv("PIP_AUDIT_RESULT", "vuln")
    lignes_ok = lignes(reglages)
    assert any(niveau == "OK" and message == "Connexion GLPI établie." for niveau, message in lignes_ok)
    assert any(niveau == "ATTENTION" and "pip-audit" in message for niveau, message in lignes_ok)
    assert not any(niveau == "ÉCHEC" and "pip-audit" in message for niveau, message in lignes_ok)
    monkeypatch.setenv("GLPI_SONDE", "echec")
    refuse = lignes(reglages)
    assert any(niveau == "ÉCHEC" and message.startswith("Connexion GLPI refusée") for niveau, message in refuse)
