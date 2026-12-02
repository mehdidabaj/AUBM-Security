"""Plans d'action, guides, script, fiches et confirmation après inventaire."""

from __future__ import annotations

from sqlalchemy import select

from app.actions.engine import confirmer_suivis, follow_up_for, set_follow_up
from app.models.actions import ActionFollowUp
from app.models.inventory import CheckRun
from tests.conftest import csrf_from, login


def test_plan_guides_script_et_csv(client, admin):
    login(client, "admin", "motdepasse-admin")
    chrome = client.get("/postes/9")
    assert chrome.status_code == 200
    assert "winget upgrade --id Google.Chrome -e" in chrome.text
    assert "Cette mise à jour corrige" in chrome.text or "Failles" in chrome.text
    assert "learn.microsoft.com" in chrome.text
    assert "Score " in chrome.text
    assert "/ 100" in chrome.text

    windows = client.get("/postes/4")
    assert "learn.microsoft.com/windows/release-health" in windows.text
    assert "à planifier" in windows.text
    assert "Un redémarrage est à prévoir." in windows.text

    debian = client.get("/postes/16")
    assert "apt install --only-upgrade openssl" in debian.text
    assert "needrestart" in debian.text

    script = client.get("/postes/9/script")
    assert script.status_code == 200
    assert "À relire par un technicien." in script.text
    assert "n'est pas exécuté par l'application" in script.text
    assert script.headers["content-type"].startswith("text/plain")

    fiche = client.get("/postes/9/fiche.pdf")
    assert fiche.status_code == 200
    assert fiche.content.startswith(b"%PDF")
    assert "Signature" in fiche.content.decode("latin-1")
    service = client.get("/fiches/service.pdf", params={"service": "Comptabilité"})
    assert service.status_code == 200
    assert service.content.startswith(b"%PDF")

    tableau = client.get("/mises-a-jour")
    assert "Exporter le CSV" in tableau.text
    assert "Déploiement" in tableau.text
    csv = client.get("/mises-a-jour.csv")
    assert csv.status_code == 200
    assert "Google Chrome" in csv.text
    assert "winget upgrade" in csv.text


def test_guide_admin_lien_officiel(client, admin):
    login(client, "admin", "motdepasse-admin")
    page = client.get("/guides")
    assert page.status_code == 200
    jeton = csrf_from(page.text)
    refuse = client.post(
        "/guides",
        data={
            "csrf_token": jeton,
            "methode": "winget",
            "logiciel": "chrome",
            "etapes": "1. Lire.",
            "commande": "winget upgrade --id {winget_id} -e",
            "redemarrage": "non",
            "duree": "10 min",
            "lien": "http://example.com/chrome",
            "verification": "Voir la version.",
        },
    )
    assert refuse.status_code == 400
    assert "officiel" in refuse.text
    ok = client.post(
        "/guides",
        data={
            "csrf_token": jeton,
            "methode": "winget",
            "logiciel": "chrome",
            "etapes": "1. Lancer la commande revue.",
            "commande": "winget upgrade --id {winget_id} -e",
            "redemarrage": "non",
            "duree": "10 min",
            "lien": "https://learn.microsoft.com/windows/package-manager/winget/",
            "verification": "Version revue.",
        },
        follow_redirects=False,
    )
    assert ok.status_code == 303
    fiche = client.get("/postes/9")
    assert "Lancer la commande revue." in fiche.text
    assert "10 min" in fiche.text


def test_confirmation_quand_la_faille_disparait(app):
    db = app.state.SessionLocal()
    try:
        set_follow_up(db, "9:version:chrome", status="fait", technician="Nora", comment="Installé")
        suivi = follow_up_for(db, "9:version:chrome")
        assert suivi.status == "attente"
        run = CheckRun(
            started_at=suivi.updated_at,
            status="success",
            origin="demo",
            computer_count=0,
            summary_json="{}",
            message="contrôle",
        )
        db.add(run)
        db.commit()
        suivi.marque_run_id = run.id - 1
        db.commit()
        confirmer_suivis(db, run, [])
        db.commit()
        assert follow_up_for(db, "9:version:chrome").status == "fait"
        assert db.scalar(select(ActionFollowUp).where(ActionFollowUp.action_key == "9:version:chrome")).status == "fait"
    finally:
        db.close()
