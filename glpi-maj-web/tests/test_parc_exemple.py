from __future__ import annotations

from sqlalchemy import select

from app.actions.engine import priority_of
from app.actions.rules import PARTITION, inventory_is_old
from app.demo.loader import seed_demo_if_needed
from app.glpi.service import latest_successful
from app.models.actions import AlertDisposition, ComputedAction
from app.sources.service import load_fallback_if_needed
from app.web.queries import dashboard

# Priorité et action principale de chacun des 20 postes du parc d'exemple.
ATTENDU = {
    1: ("a_jour", ""),
    2: ("important", "Installer le dernier correctif Windows Update"),
    3: ("critique", "Retard supérieur à l'historique connu"),
    4: ("critique", "Migrer vers Windows 11 26H2"),
    5: ("critique", "Fin de support : Windows Server 2012"),
    6: ("important", "Installer le dernier correctif Windows Update"),
    7: ("critique", "Migrer vers Microsoft 365 Apps"),
    8: ("important", "Version inconnue du correctif Windows"),
    9: ("critique", "Mettre à jour Google Chrome"),
    10: ("critique", "Installer le dernier correctif Windows Update"),
    11: ("critique", "Fin de support : Java 8 public"),
    12: ("important", "Désinstaller ou réserver aux administrateurs"),
    13: ("a_verifier", "Mettre à jour TeamViewer"),
    14: ("critique", "Installer le dernier correctif Windows Update"),
    15: ("faible", "Mettre à jour VLC media player"),
    16: ("critique", "Mettre à jour le paquet openssl"),
    17: ("a_verifier", "Vérifier Mozilla Firefox"),
    18: ("a_jour", ""),
    19: ("non_evalue", "Non évalué : aucun logiciel remonté"),
    20: ("a_jour", ""),
}


def _principale(actions: list[ComputedAction]) -> str:
    if not actions:
        return ""
    rank = {"critique": 5, "important": 4, "faible": 3, "a_verifier": 2, "non_evalue": 1}
    return max(actions, key=lambda action: rank.get(action.severity, 0)).title


def test_chaque_poste_a_le_resultat_attendu_et_la_somme_vaut_vingt(app):
    db = app.state.SessionLocal()
    try:
        load_fallback_if_needed(db)
        seed_demo_if_needed(db)
        run = latest_successful(db)
        grouped: dict[int, list[ComputedAction]] = {}
        for row in db.scalars(select(ComputedAction).where(ComputedAction.check_run_id == run.id)):
            grouped.setdefault(row.glpi_computer_id, []).append(row)
        for glpi_id, (priorite, titre) in ATTENDU.items():
            actions = grouped.get(glpi_id, [])
            assert priority_of(actions) == priorite, glpi_id
            assert _principale(actions).startswith(titre), (glpi_id, _principale(actions))
        board = dashboard(db, app.state.settings)
        assert sum(board["repartition"][key] for key in PARTITION) == board["analyses"] == 20
        postes = {computer.glpi_id: computer for computer in run.computers}
        assert inventory_is_old(postes[1]) is True
        assert inventory_is_old(postes[17]) is True
        windows = {row.glpi_computer_id: row for row in grouped.get(2, []) + grouped.get(10, []) + grouped.get(14, []) + grouped.get(8, []) if row.kind == "windows_update"}
        assert windows[2].installed_version == "26300.3000"
        assert windows[2].severity == "important"
        assert windows[10].installed_version == "26300.2000"
        assert windows[14].installed_version == "26300.1000"
        assert windows[8].installed_version == "version inconnue"
        assert any(row.kind == "windows_server" and row.severity == "critique" for row in grouped[5])
        assert any(row.product_slug == "windows-server-2022" and row.severity == "important" for row in grouped[6])
        assert "CVE-2018-1001" in next(row.cves_json for row in grouped[9] if row.product_slug == "chrome")
        assert grouped[16][0].target_version == "3.0.14"
        decisions = {row.cve_id: row.status for row in db.scalars(select(AlertDisposition))}
        assert decisions["CVE-2016-1001"] == "faux_positif"
        assert decisions["CVE-2016-2001"] == "risque_accepte"
    finally:
        db.close()
