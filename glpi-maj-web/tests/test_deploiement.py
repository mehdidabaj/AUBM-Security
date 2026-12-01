from __future__ import annotations

import json
import os
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"


def _bash(corps: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    return subprocess.run(
        ["bash", "-c", f"source '{DEPLOY / 'mise-a-jour.sh'}'\n{corps}\n"],
        capture_output=True,
        text=True,
        check=False,
        cwd=cwd,
        env=env,
    )


def _depot(tmp_path: Path) -> Path:
    depot = tmp_path / "depot"
    depot.mkdir()
    subprocess.run(["git", "init"], cwd=depot, check=True, capture_output=True)
    (depot / "README").write_text("origine\n", encoding="utf-8")
    subprocess.run(["git", "add", "README"], cwd=depot, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "origine"], cwd=depot, check=True, capture_output=True)
    return depot


def _base_saine(chemin: Path) -> None:
    with sqlite3.connect(chemin) as base:
        base.execute("CREATE TABLE check_runs (id INTEGER PRIMARY KEY, status TEXT)")
        base.commit()


def test_depot_modifie_arrete_puis_force_reset_copie(tmp_path):
    depot = _depot(tmp_path)
    (depot / "README").write_text("local\n", encoding="utf-8")
    (depot / "note.txt").write_text("brouillon\n", encoding="utf-8")
    arret = _bash(f"exiger_depot_propre '{depot}'")
    assert arret.returncode != 0
    assert "note.txt" in arret.stderr
    assert "README" in arret.stderr

    copies = tmp_path / "copies"
    fait = _bash(f"ecarter_modifications_locales '{depot}' '{copies}'")
    assert fait.returncode == 0, fait.stderr
    archives = list(copies.glob("code-local-*.tar.gz"))
    assert len(archives) == 1
    contenu = subprocess.run(["tar", "-tzf", str(archives[0])], capture_output=True, text=True, check=True)
    assert "note.txt" in contenu.stdout
    propre = _bash(f"exiger_depot_propre '{depot}'")
    assert propre.returncode == 0
    deuxieme = _bash(f"exiger_depot_propre '{depot}'")
    assert deuxieme.returncode == 0


def test_sauvegarde_absente_ou_corrompue_arrete(tmp_path):
    jour = datetime.now(timezone.utc).strftime("%Y%m%d")
    destination = tmp_path / "sauvegardes"
    destination.mkdir()
    absent = _bash(f"sauvegarde_du_jour '{destination}'")
    assert absent.returncode != 0
    assert "aucune sauvegarde" in absent.stderr

    vide = destination / f"glpi-maj-{jour}-010101.db"
    vide.write_bytes(b"")
    vide_resultat = _bash(f"sauvegarde_du_jour '{destination}'")
    assert vide_resultat.returncode != 0

    corrompue = destination / f"glpi-maj-{jour}-020202.db"
    corrompue.write_text("pas une base", encoding="utf-8")
    casse = _bash(f"sauvegarde_du_jour '{destination}'")
    assert casse.returncode != 0
    assert "illisible" in casse.stderr

    saine = destination / f"glpi-maj-{jour}-030303.db"
    _base_saine(saine)
    bon = _bash(f"sauvegarde_du_jour '{destination}'")
    assert bon.returncode == 0, bon.stderr
    assert bon.stdout.strip() == str(saine)


def test_verification_en_cours_attend_puis_arrete(tmp_path):
    base = tmp_path / "glpi-maj.db"
    _base_saine(base)
    with sqlite3.connect(base) as connexion:
        connexion.execute("INSERT INTO check_runs (status) VALUES ('running')")
        connexion.commit()
    arret = _bash(f"attendre_fin_verification '{base}' 0 0")
    assert arret.returncode != 0
    assert "encore en cours" in arret.stderr
    with sqlite3.connect(base) as connexion:
        connexion.execute("DELETE FROM check_runs")
        connexion.commit()
    libre = _bash(f"attendre_fin_verification '{base}' 0 0")
    assert libre.returncode == 0


def test_espace_insuffisant_arrete():
    arret = _bash("ESPACE_MIN_KO=999999999 espace_suffisant /tmp")
    assert arret.returncode != 0
    assert "Espace disque insuffisant" in arret.stderr


def test_migration_en_echec_revient_en_arriere(tmp_path):
    retour = tmp_path / "retour.sh"
    marque = tmp_path / "marque"
    retour.write_text(f"#!/bin/bash\nprintf 'fait\\n' > '{marque}'\n", encoding="utf-8")
    echec = _bash(f"migrer_ou_revenir 'false' '{retour}'")
    assert echec.returncode != 0
    assert "Migration en échec" in echec.stderr
    assert marque.read_text(encoding="utf-8").strip() == "fait"
    reussi = _bash(f"migrer_ou_revenir 'true' '{retour}'")
    assert reussi.returncode == 0, reussi.stderr


def test_memoire_du_deploiement_et_echec_de_sante(tmp_path):
    depot = _depot(tmp_path)
    journal = tmp_path / "etat" / "dernier-deploiement.json"
    sauvegarde = tmp_path / "copie.db"
    _base_saine(sauvegarde)
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=depot, capture_output=True, text=True, check=True).stdout.strip()
    memoire = _bash(f"memoriser_deploiement '{commit}' '{sauvegarde}' '{journal}'")
    assert memoire.returncode == 0, memoire.stderr
    assert json.loads(journal.read_text(encoding="utf-8")) == {"commit": commit, "sauvegarde": str(sauvegarde)}

    check = tmp_path / "check.sh"
    retour = tmp_path / "rollback.sh"
    marque = tmp_path / "revenu"
    check.write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")
    retour.write_text(f"#!/bin/bash\ntouch '{marque}'\n", encoding="utf-8")
    echec = _bash(f"controler_sante_ou_revenir '{check}' '{retour}'")
    assert echec.returncode != 0
    assert "Retour en arrière" in echec.stderr
    assert marque.is_file()

    annonce = _bash(f"annoncer_mise_a_jour '{depot}' '{tmp_path / 'absent.env'}'")
    assert annonce.returncode == 0, annonce.stderr
    assert "Mise à jour terminée." in annonce.stdout
    assert "Version :" in annonce.stdout
    assert "Parc : toutes les 1 h." in annonce.stdout
    assert "http://195.200.200.16:8090/" in annonce.stdout
