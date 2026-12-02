from __future__ import annotations

from app.presentation import texte_badge
from tests.conftest import login


def test_identite_des_badges():
    assert texte_badge("critique") == "▲ Critique"
    assert texte_badge("a_jour") == "✓ À jour"


def test_chrome_recherche_et_fiche(client, admin):
    login(client, "admin", "motdepasse-admin")
    page = client.get("/")
    assert page.status_code == 200
    assert "Pilotage" in page.text
    assert "Sécurité" in page.text
    assert "Administration" in page.text
    assert "Lancer une vérification" in page.text
    assert "heure GMT" in page.text
    assert "Postes les plus à risque" in page.text
    assert "action(s) en retard" in page.text
    assert "Voir les délais" in page.text
    recherche = client.get("/recherche?q=chrome")
    assert recherche.status_code == 200
    assert "Chrome" in recherche.text or "chrome" in recherche.text.lower()
    fiche = client.get("/postes/1")
    assert "Plan d'action" in fiche.text
    assert "Résumé" in fiche.text
    assert "Failles" in fiche.text
    assert "Logiciels" in fiche.text
    assert "Historique" in fiche.text
    assert client.get("/notifications").status_code == 200
