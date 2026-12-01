"""Contrôles lisibles par check.sh. Un ÉCHEC fait échouer le script appelant."""

from __future__ import annotations

import sqlite3
from collections import Counter
from pathlib import Path

from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import select

from app.actions.rules import PARTITION
from app.acces_reseau import lignes_acces
from app.config import Settings, load_settings
from app.database import make_engine, make_session_factory
from app.glpi.service import latest_successful
from app.models.actions import ComputedAction
from app.models.sources import MsrcBuild
from app.sources.schedule import PLAN, completer_apercu
from app.timeutils import format_gmt
from app.web.queries import _partition


def lignes(settings: Settings | None = None) -> list[tuple[str, str]]:
    reglages = settings or load_settings()
    resultat: list[tuple[str, str]] = []
    resultat.extend(_alembic(reglages))
    resultat.extend(_integrite(reglages))
    engine = make_engine(reglages.database_url)
    factory = make_session_factory(engine)
    db = factory()
    try:
        resultat.extend(_glpi(reglages))
        resultat.extend(_sources(db, reglages))
        resultat.extend(_msrc(db))
        resultat.extend(_verification(db))
        resultat.extend(_non_evalue(db))
        resultat.extend(lignes_acces(reglages))
        if reglages.https_enabled:
            resultat.append(("OK", "HTTPS actif."))
        else:
            resultat.append(("OK", "HTTPS inactif."))
    finally:
        db.close()
    return resultat


def afficher(settings: Settings | None = None) -> int:
    echecs = 0
    for niveau, message in lignes(settings):
        print(f"{niveau} — {message}")
        if niveau == "ÉCHEC":
            echecs += 1
    return echecs


def _alembic(settings: Settings) -> list[tuple[str, str]]:
    racine = Path(__file__).resolve().parents[1]
    config = Config(str(racine / "alembic.ini"))
    config.set_main_option("script_location", str(racine / "alembic"))
    config.set_main_option("sqlalchemy.url", settings.database_url.replace("%", "%%"))
    tete = ScriptDirectory.from_config(config).get_current_head()
    engine = make_engine(settings.database_url)
    with engine.connect() as connexion:
        courant = MigrationContext.configure(connexion).get_current_revision()
    if courant == tete:
        return [("OK", f"Base au niveau alembic {courant}.")]
    return [("ÉCHEC", f"alembic current {courant or 'vide'} différent de head {tete}.")]


def _integrite(settings: Settings) -> list[tuple[str, str]]:
    chemin = _chemin_sqlite(settings.database_url)
    if chemin is None or not Path(chemin).is_file():
        return [("ÉCHEC", "Base introuvable.")]
    try:
        with sqlite3.connect(chemin) as base:
            valeur = base.execute("PRAGMA integrity_check").fetchone()
    except sqlite3.DatabaseError as exc:
        return [("ÉCHEC", f"Base illisible : {exc}.")]
    if valeur and valeur[0] == "ok":
        return [("OK", "Intégrité de la base : ok.")]
    return [("ÉCHEC", f"Intégrité de la base : {valeur[0] if valeur else 'inconnue'}.")]


def _glpi(settings: Settings) -> list[tuple[str, str]]:
    if not (settings.glpi_app_token.strip() and settings.glpi_user_token.strip()):
        return [("ATTENTION", "parc d'exemple affiché")]
    return [("OK", "Jetons GLPI présents.")]


def _sources(db, settings: Settings) -> list[tuple[str, str]]:
    lignes_sources = completer_apercu(db, settings, [])
    resultat = []
    for ligne in lignes_sources:
        derniere = ligne.get("derniere_actualisation") or "jamais"
        prochaine = ligne.get("prochaine_actualisation") or "—"
        if derniere in {"", "—"}:
            resultat.append(("ATTENTION", f"{ligne['libelle']} : aucune actualisation, prochaine {prochaine} (heure GMT)."))
        else:
            resultat.append(("OK", f"{ligne['libelle']} : dernière {derniere}, prochaine {prochaine} (heure GMT)."))
    return resultat


def _msrc(db) -> list[tuple[str, str]]:
    mois: dict[str, set[str]] = {}
    for row in db.scalars(select(MsrcBuild)):
        mois.setdefault(row.branch, set()).add((row.release_date or "")[:7])
    if not mois:
        return [("ATTENTION", "Historique MSRC vide.")]
    detail = ", ".join(f"{branche} {len(valeurs)} mois" for branche, valeurs in sorted(mois.items()))
    return [("OK", f"Historique MSRC : {detail}.")]


def _verification(db) -> list[tuple[str, str]]:
    run = latest_successful(db)
    if run is None or run.finished_at is None:
        return [("ÉCHEC", "Aucune vérification réussie.")]
    partition = _partition(db, run)
    total = sum(partition[cle] for cle in PARTITION)
    duree = 0
    if run.started_at is not None:
        duree = max(0, int((run.finished_at - run.started_at).total_seconds()))
    moment = format_gmt(run.finished_at)
    if total != run.computer_count:
        return [("ÉCHEC", f"Vérification du {moment} (heure GMT), {duree} s : {total} catégories pour {run.computer_count} postes.")]
    return [("OK", f"Vérification du {moment} (heure GMT), durée {duree} s, {total} postes dans les six catégories.")]


def _non_evalue(db) -> list[tuple[str, str]]:
    run = latest_successful(db)
    if run is None:
        return []
    partition = _partition(db, run)
    nombre = partition.get("non_evalue", 0)
    if nombre == 0:
        return [("OK", "Aucun poste non évalué.")]
    titres = Counter()
    identifiants = {computer.glpi_id for computer in run.computers}
    actions = db.scalars(
        select(ComputedAction).where(
            ComputedAction.check_run_id == run.id,
            ComputedAction.severity == "non_evalue",
        )
    )
    for action in actions:
        if action.glpi_computer_id in identifiants:
            titres[action.title or "motif non précisé"] += 1
    motif = titres.most_common(1)[0][0] if titres else "motif non précisé"
    return [("ATTENTION", f"{nombre} poste(s) non évalué(s). Motif principal : {motif}.")]


def _chemin_sqlite(url: str) -> str | None:
    if url.startswith("sqlite:////"):
        return "/" + url[len("sqlite:////") :]
    if url.startswith("sqlite:///"):
        return url[len("sqlite:///") :]
    return None


if __name__ == "__main__":
    raise SystemExit(afficher())
