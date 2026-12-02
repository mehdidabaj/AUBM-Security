"""Score, délais, responsable et campagnes."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.actions.risque import criticite_par_defaut, delai_jours, etat_delai, score_poste
from app.models.risque import Campagne
from app.timeutils import utcnow
from tests.conftest import csrf_from, login


class _Action:
    def __init__(self, severity, kind, title, key, cves):
        self.severity = severity
        self.kind = kind
        self.title = title
        self.action_key = key
        self.cves_json = cves


def test_score_delai_et_serveur():
    assert criticite_par_defaut("Serveur") == "haute"
    assert criticite_par_defaut("Portable") == "normale"
    action = _Action("critique", "version", "Chrome", "1:version:chrome", '[{"kev": true, "certfr_alert": true, "cvss": 9.8, "epss": 0.5}]')
    poids = {
        "faille": 25,
        "kev": 15,
        "certfr": 10,
        "cvss": 10,
        "epss": 5,
        "nombre": 5,
        "fin": 10,
        "criticite": 5,
        "exposition": 5,
        "anciennete": 5,
        "inventaire": 5,
    }
    note, texte = score_poste([action], "normale", "interne", poids, {}, utcnow(), False)
    assert note == 65
    assert "Total : 65 / 100" in texte
    assert delai_jours(action, "normale", "interne", {"kev": 3, "critique": 7, "important": 30, "faible": 90}) == 3
    assert delai_jours(action, "vitale", "interne", {"kev": 3, "critique": 7, "important": 30, "faible": 90}) == 1
    faible = _Action("faible", "version", "VLC", "1:version:vlc", "[]")
    assert delai_jours(faible, "normale", "exterieur", {"kev": 3, "critique": 7, "important": 30, "faible": 90}) == 45
    maintenant = utcnow()
    assert etat_delai(maintenant - timedelta(days=2), 7, maintenant)[0] == "dans_les_delais"
    assert etat_delai(maintenant - timedelta(days=6), 7, maintenant)[0] == "bientot"
    assert etat_delai(maintenant - timedelta(days=8), 7, maintenant)[0] == "en_retard"


def test_ecrans_organisation_campagne_et_assignation(client, app, admin):
    login(client, "admin", "motdepasse-admin")
    poste = client.get("/postes/9")
    assert "Score " in poste.text
    assert "/ 100" in poste.text
    assert "Date limite" in poste.text
    assert client.get("/retards").status_code == 200
    organisation = client.get("/organisation")
    jeton = csrf_from(organisation.text)
    saved = client.post(
        "/organisation",
        data={
            "csrf_token": jeton,
            "genre": "service",
            "cle": "Informatique",
            "criticite": "vitale",
            "exposition": "exterieur",
            "responsable": "admin",
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303
    fiche = client.get("/postes/9")
    assert "Vitale" in fiche.text
    assert "Accessible depuis l" in fiche.text
    assert "responsable admin" in fiche.text
    page = client.get("/mes-actions")
    assert "PC-INFO-01" in page.text or "admin" in page.text
    campagnes = client.get("/campagnes")
    assert "Correctif Windows" in campagnes.text or "CERT-FR" in campagnes.text
    created = client.post(
        "/campagnes",
        data={"csrf_token": jeton, "titre": "Vague labo", "responsable": "Nora", "date_cible": "2026-12-20", "service": "Informatique"},
        follow_redirects=False,
    )
    assert created.status_code == 303
    encore = client.get("/campagnes")
    assert "Vague labo" in encore.text
    assert "Restants" in encore.text or "restants" in encore.text.lower()
    db = app.state.SessionLocal()
    try:
        assert db.scalar(select(Campagne).where(Campagne.titre == "Vague labo")) is not None
    finally:
        db.close()
