from __future__ import annotations

import json
import os
import sqlite3
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"


def _bash(corps: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    return subprocess.run(
        ["bash", "-c", f"source '{DEPLOY / 'retour.sh'}'\n{corps}\n"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def _base(chemin: Path, marque: str) -> None:
    with sqlite3.connect(chemin) as base:
        base.execute("CREATE TABLE marque (valeur TEXT)")
        base.execute("INSERT INTO marque VALUES (?)", (marque,))
        base.commit()


def test_sans_argument_reprend_le_journal(tmp_path):
    sauvegarde = tmp_path / "glpi-maj-20200101-000000.db"
    _base(sauvegarde, "ancienne")
    journal = tmp_path / "dernier-deploiement.json"
    journal.write_text(
        json.dumps({"commit": "abc123", "sauvegarde": str(sauvegarde)}),
        encoding="utf-8",
    )
    resultat = _bash(f"resoudre_cible '{tmp_path}' '{journal}' '' '{tmp_path}'")
    assert resultat.returncode == 0, resultat.stderr
    lignes = resultat.stdout.strip().splitlines()
    assert lignes == ["abc123", str(sauvegarde)]


def test_tag_choisit_la_sauvegarde_anterieure(tmp_path):
    depot = tmp_path / "depot"
    depot.mkdir()
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "GIT_AUTHOR_DATE": "2020-06-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2020-06-01T00:00:00Z",
        }
    )
    subprocess.run(["git", "init"], cwd=depot, check=True, capture_output=True)
    (depot / "README").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "add", "README"], cwd=depot, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "v1"], cwd=depot, check=True, capture_output=True, env=env)
    subprocess.run(["git", "tag", "sauvegarde-avant-phases"], cwd=depot, check=True, capture_output=True)
    avant = tmp_path / "glpi-maj-20200501-120000.db"
    apres = tmp_path / "glpi-maj-20201201-120000.db"
    _base(avant, "avant")
    _base(apres, "apres")
    resultat = _bash(f"resoudre_cible '{depot}' '{tmp_path / 'absent.json'}' sauvegarde-avant-phases '{tmp_path}'")
    assert resultat.returncode == 0, resultat.stderr
    assert resultat.stdout.strip().splitlines()[1] == str(avant)

    seule = tmp_path / "plus-tard"
    seule.mkdir()
    _base(seule / "glpi-maj-20201201-120000.db", "apres")
    refuse = _bash(f"resoudre_cible '{depot}' '{tmp_path / 'absent.json'}' sauvegarde-avant-phases '{seule}'")
    assert refuse.returncode != 0
    assert "antérieure" in refuse.stderr


def test_restauration_de_base_sans_toucher_config(tmp_path):
    source = tmp_path / "source.db"
    destination = tmp_path / "app.db"
    config = tmp_path / "config.env"
    _base(source, "retenue")
    _base(destination, "courante")
    config.write_text("SECRET_KEY=intact\n", encoding="utf-8")
    resultat = _bash(f"restaurer_base '{source}' '{destination}'")
    assert resultat.returncode == 0, resultat.stderr
    with sqlite3.connect(destination) as base:
        valeur = base.execute("SELECT valeur FROM marque").fetchone()[0]
    assert valeur == "retenue"
    assert config.read_text(encoding="utf-8") == "SECRET_KEY=intact\n"
    script = (DEPLOY / "rollback.sh").read_text(encoding="utf-8")
    assert "config.env" in script
    assert "sed -i" not in script
    assert "--exclude 'config.env'" in script
