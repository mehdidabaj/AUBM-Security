"""Mesure le tableau de bord, la liste, une action htmx et la recherche.

Les chiffres sont des temps complets vus par le client de test : le premier
octet n'est pas séparé du reste de la page. Un dépassement de 20 % échoue.
"""

from __future__ import annotations

import math
import time

from app.models.actions import ComputedAction
from app.models.inventory import CheckRun, ComputerRecord
from app.timeutils import utcnow

OBJECTIFS = {
    "ttfb": 0.300,
    "page": 1.0,
    "htmx": 0.200,
    "recherche": 0.300,
    "octets": 500_000,
}
TOLERANCE = 1.2
ESSAIS = 7


def deposer_parc(app, nombre: int) -> CheckRun:
    """Ajoute une vérification réussie de `nombre` postes, par lots courts."""
    db = app.state.SessionLocal()
    try:
        moment = utcnow()
        run = CheckRun(
            started_at=moment,
            finished_at=moment,
            status="success",
            origin="demo",
            computer_count=nombre,
            summary_json="{}",
            progress_current=100,
            progress_total=100,
            message="Parc de mesure",
            heartbeat_at=moment,
        )
        db.add(run)
        db.commit()
        lot: list[ComputerRecord] = []
        for index in range(1, nombre + 1):
            lot.append(
                ComputerRecord(
                    check_run_id=run.id,
                    glpi_id=10_000 + index,
                    name=f"PC-{index:05d}",
                    group_name="Mesure",
                    os_name="Windows 11",
                    os_version="23H2",
                )
            )
            if len(lot) == 400:
                db.add_all(lot)
                db.commit()
                lot = []
        if lot:
            db.add_all(lot)
            db.commit()
        db.add(
            ComputedAction(
                check_run_id=run.id,
                glpi_computer_id=10_001,
                action_key=f"mesure-{run.id}",
                kind="version",
                severity="critique",
                title="Mesure",
                cves_json="[]",
            )
        )
        db.commit()
        return run
    finally:
        db.close()


def ouvrir_verification(app) -> None:
    """Une vérification en cours, sans lecture, pour mesurer pendant qu'elle existe."""
    db = app.state.SessionLocal()
    try:
        moment = utcnow()
        db.add(
            CheckRun(
                started_at=moment,
                finished_at=None,
                status="running",
                origin="demo",
                computer_count=0,
                summary_json="{}",
                progress_current=1,
                progress_total=100,
                message="Mesure en cours",
                heartbeat_at=moment,
            )
        )
        db.commit()
    finally:
        db.close()


def _p95(durees: list[float]) -> float:
    ordre = sorted(durees)
    indice = max(0, math.ceil(0.95 * len(ordre)) - 1)
    return ordre[indice]


def _temps(appel) -> tuple[float, int, int]:
    durees = []
    taille = 0
    code = 0
    for essai in range(ESSAIS + 1):
        debut = time.perf_counter()
        reponse = appel()
        duree = time.perf_counter() - debut
        code = reponse.status_code
        if essai:
            durees.append(duree)
            taille = max(taille, len(reponse.content))
    return _p95(durees), taille, code


def mesurer(app, client, nombre: int) -> dict[str, float]:
    """Remplit un parc puis relève le p95. Lève si un objectif + 20 % est dépassé."""
    deposer_parc(app, nombre)
    page, octets, code_page = _temps(lambda: client.get("/"))
    assert code_page == 200
    _liste, _octets_liste, code_liste = _temps(lambda: client.get("/postes"))
    assert code_liste == 200
    htmx, _octets_htmx, code_htmx = _temps(lambda: client.get("/postes", headers={"HX-Request": "true"}))
    assert code_htmx == 200
    recherche, _octets_recherche, code_recherche = _temps(lambda: client.get("/recherche?q=PC-00001"))
    assert code_recherche == 200
    ouvrir_verification(app)
    pendant, octets_pendant, code_pendant = _temps(lambda: client.get("/"))
    assert code_pendant == 200
    chiffres = {
        "ttfb": page,
        "page": max(page, pendant),
        "htmx": htmx,
        "recherche": recherche,
        "octets": max(octets, octets_pendant),
    }
    depassements = []
    for cle, objectif in OBJECTIFS.items():
        plafond = objectif * TOLERANCE
        if chiffres[cle] > plafond:
            depassements.append(f"{cle} {chiffres[cle]:.4f} > {plafond:.4f} (parc {nombre})")
    if depassements:
        raise AssertionError(" ; ".join(depassements) + f" — mesures {chiffres}")
    return chiffres
