"""Qualité d'inventaire, politique logicielle et fil des changements."""

from __future__ import annotations

from types import SimpleNamespace

from sqlalchemy import select

from tests.conftest import csrf_from, login


def test_pages_qualite_et_changements(client, admin):
    login(client, "admin", "motdepasse-admin")
    qualite = client.get("/qualite")
    assert qualite.status_code == 200
    assert "Qualité de l'inventaire" in qualite.text
    assert "Contact agent ancien" in qualite.text
    assert "Doublons" in qualite.text
    changements = client.get("/changements")
    assert changements.status_code == 200
    assert "Nouveau poste" in changements.text
    assert "Poste disparu" in changements.text


def test_doublon_de_serie_et_politique_desactivee(app, client, admin):
    from app.glpi.service import latest_successful
    from app.hygiene import qualite
    from app.models.inventory import ComputerRecord
    from app.politique import actions_politique

    db = app.state.SessionLocal()
    try:
        run = latest_successful(db)
        postes = list(db.scalars(select(ComputerRecord).where(ComputerRecord.check_run_id == run.id).limit(2)))
        postes[0].serial = "SN-DOUBLON"
        postes[1].serial = "SN-DOUBLON"
        db.commit()
        vue = qualite(db, run)
        assert any(groupe["serie"] == "SN-DOUBLON" for groupe in vue["doublons"])
        ordinateur = SimpleNamespace(glpi_id=99, software=[SimpleNamespace(name="uTorrent", version="1.8")])
        assert actions_politique(db, run, ordinateur, []) == []
    finally:
        db.close()


def test_interdit_et_version_minimale(app, client, admin):
    from app.glpi.service import latest_successful
    from app.politique import actions_politique
    from app.settings_store import set_setting

    db = app.state.SessionLocal()
    try:
        set_setting(
            db,
            "politique_logiciels",
            {
                "interdits": [{"nom": "uTorrent", "actif": True}],
                "minimums": [{"nom": "VLC media player", "version": "9", "actif": True}],
                "autorises": [],
                "liste_autorisee": False,
            },
        )
        run = latest_successful(db)
        db.info.pop("politique_cache", None)
        ordinateur = SimpleNamespace(
            glpi_id=99,
            software=[
                SimpleNamespace(name="uTorrent", version="1.8"),
                SimpleNamespace(name="VLC media player", version="3.0"),
                SimpleNamespace(name="Outil interne", version="voir site"),
            ],
        )
        actions = actions_politique(db, run, ordinateur, [])
        titres = {action.title: action.severity for action in actions}
        assert titres["Désinstaller uTorrent"] == "important"
        assert titres["Version minimale : VLC media player"] == "important"
        assert all("Outil interne" not in titre for titre in titres)
    finally:
        db.close()

    login(client, "admin", "motdepasse-admin")
    page = client.get("/politique")
    assert "uTorrent" in page.text
    assert "BitTorrent" in page.text
    assert page.text.count('value="uTorrent"') >= 1
