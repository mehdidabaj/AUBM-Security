import io
import re

from openpyxl import load_workbook

from app.db import connect
from tests.conftest import Client, wait_for_verification


def run_check(client, settings):
    token = client.csrf("/")
    response = client.post("/verification/lancer", {"csrf": token})
    assert response.status == 303
    assert wait_for_verification(settings) == "terminee"


def test_pages_require_login(client):
    assert client.get("/").status == 303
    assert client.get("/").header("location") == "/connexion"
    assert client.get("/verification/etat").status == 401
    assert client.get("/connexion").status == 200


def test_login_logout_and_security_headers(client):
    assert client.login("admin", "mauvais-mot-de-passe").status == 401
    response = client.login("admin", "MotDePasseAdmin-2026")
    assert response.status == 303
    page = client.get("/")
    assert page.status == 200
    assert "Tableau de bord" in page.text
    assert page.header("x-frame-options") == "DENY"
    assert "script-src 'self'" in page.header("content-security-policy")
    assert client.post("/deconnexion", {"csrf": client.csrf("/")}).status == 303
    assert client.get("/").status == 303


def test_login_requires_form_token(client):
    client.get("/connexion")
    response = client.post("/connexion", {"jeton": "faux", "identifiant": "admin", "mot_de_passe": "MotDePasseAdmin-2026"})
    assert response.status == 303 and "erreur" in response.header("location")


def test_account_locked_after_five_failures(client):
    for _ in range(5):
        client.login("lecteur", "mauvais-mot-de-passe")
    response = client.login("lecteur", "MotDePasseLecteur-2026")
    assert response.status == 401
    assert "verrouillé" in response.text


def test_post_without_csrf_is_refused(client):
    client.login("admin", "MotDePasseAdmin-2026")
    response = client.post("/verification/lancer", {"csrf": "faux"})
    assert response.status == 400


def test_demo_verification_and_all_screens(client, settings):
    client.login("admin", "MotDePasseAdmin-2026")
    run_check(client, settings)
    dashboard = client.get("/")
    assert "20</span><span class=\"libelle\">postes analysés" in dashboard.text
    assert "CERTFR-DEMO-AVI-0001" in dashboard.text
    bulletins = client.get("/bulletins")
    assert bulletins.status == 200
    assert "PC-COMPTA-01" in bulletins.text and "Postes touchés" in bulletins.text
    assert "Logiciel Absent" not in bulletins.text
    assert "Logiciel Absent" in client.get("/bulletins?filtre=tous").text
    alerts = client.get("/bulletins?filtre=alertes").text
    assert "CERTFR-DEMO-ALE-0001" in alerts and "CERTFR-DEMO-AVI-0001" not in alerts
    search = client.get("/bulletins?filtre=tous&q=openssl").text
    assert "CERTFR-DEMO-AVI-0007" in search and "CERTFR-DEMO-AVI-0001" not in search
    detail = client.get("/bulletins/CERTFR-DEMO-AVI-0003")
    assert detail.status == 200 and "PC-LAB-01" in detail.text and "illisible" in detail.text
    assert client.get("/bulletins/INCONNU").status == 404
    postes = client.get("/postes?etat=touche")
    assert postes.status == 200 and "PC-COMPTA-01" in postes.text and "PC-ACCUEIL-01" not in postes.text
    assert "PC-COMPTA-01" in client.get("/postes?service=Comptabilit%C3%A9").text
    poste_id = re.search(r'href="/postes/(\d+)">PC-COMPTA-01', postes.text).group(1)
    poste = client.get(f"/postes/{poste_id}")
    assert poste.status == 200 and "CERTFR-DEMO-AVI-0001" in poste.text and "Google Chrome" in poste.text
    assert client.get("/postes/999999").status == 404
    assert client.get("/postes/abc").status == 404
    assert client.get("/static/app.css").status == 200
    assert client.get("/static/../main.py").status == 404


def test_excel_export(client, settings):
    client.login("admin", "MotDePasseAdmin-2026")
    run_check(client, settings)
    response = client.get("/bulletins/export.xlsx?filtre=parc")
    assert response.status == 200
    assert "attachment" in response.header("content-disposition")
    sheet = load_workbook(io.BytesIO(response.body)).active
    rows = list(sheet.iter_rows(values_only=True))
    assert rows[0][0] == "Référence"
    assert any(row[6] == "PC-COMPTA-01" and row[5] == "Touché" for row in rows[1:])


def test_reader_cannot_launch_or_open_settings(client, settings):
    client.login("lecteur", "MotDePasseLecteur-2026")
    assert client.get("/").status == 200
    assert client.get("/parametres").status == 403
    response = client.post("/verification/lancer", {"csrf": client.csrf("/")})
    assert response.status == 403


def test_second_launch_while_running_is_refused(client, settings):
    client.login("admin", "MotDePasseAdmin-2026")
    connection = connect(settings.database_path)
    connection.execute("INSERT INTO verifications(started_at, status, step) VALUES ('2026-12-01 10:00:00', 'en_cours', 'x')")
    connection.commit()
    connection.close()
    response = client.post("/verification/lancer", {"csrf": client.csrf("/")})
    assert "erreur" in response.header("location")
    state = client.get("/verification/etat")
    assert state.status == 200 and '"en_cours"' in state.text
    stop = client.post("/verification/arreter", {"csrf": client.csrf("/")})
    assert "ok=" in stop.header("location")


def test_settings_accounts(client, settings):
    client.login("admin", "MotDePasseAdmin-2026")
    token = client.csrf("/parametres")
    assert client.post("/parametres/comptes", {"csrf": token, "identifiant": "tech", "mot_de_passe": "court", "role": "lecture"}).header("location").count("erreur") == 1
    assert "ok=" in client.post("/parametres/comptes", {"csrf": token, "identifiant": "tech", "mot_de_passe": "UnMotDePasseLong-2026", "role": "lecture"}).header("location")
    page = client.get("/parametres")
    assert "tech" in page.text
    connection = connect(settings.database_path)
    admin_id = connection.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()[0]
    tech_id = connection.execute("SELECT id FROM users WHERE username = 'tech'").fetchone()[0]
    connection.close()
    # Le dernier administrateur ne peut pas être rétrogradé ni se désactiver.
    assert "erreur" in client.post(f"/parametres/comptes/{admin_id}", {"csrf": token, "action": "lecture"}).header("location")
    assert "erreur" in client.post(f"/parametres/comptes/{admin_id}", {"csrf": token, "action": "desactiver"}).header("location")
    assert "ok=" in client.post(f"/parametres/comptes/{tech_id}", {"csrf": token, "action": "desactiver"}).header("location")
    other = Client(client.app)
    assert other.login("tech", "UnMotDePasseLong-2026").status == 401
    assert "ok=" in client.post(f"/parametres/comptes/{tech_id}", {"csrf": token, "action": "activer"}).header("location")
    assert "ok=" in client.post(f"/parametres/comptes/{tech_id}", {"csrf": token, "action": "mot_de_passe", "mot_de_passe": "NouveauMotDePasse-2026"}).header("location")
    assert other.login("tech", "NouveauMotDePasse-2026").status == 303


def test_change_own_password(client):
    client.login("lecteur", "MotDePasseLecteur-2026")
    token = client.csrf("/mon-compte")
    bad = client.post("/mon-compte", {"csrf": token, "actuel": "faux", "nouveau": "UnAutreMotDePasse-1", "confirmation": "UnAutreMotDePasse-1"})
    assert "erreur" in bad.header("location")
    good = client.post("/mon-compte", {"csrf": token, "actuel": "MotDePasseLecteur-2026", "nouveau": "UnAutreMotDePasse-1", "confirmation": "UnAutreMotDePasse-1"})
    assert good.header("location").startswith("/connexion")
    assert client.login("lecteur", "UnAutreMotDePasse-1").status == 303


def test_connection_test_in_demo_mode(client, monkeypatch):
    from app import http

    def offline(*args, **kwargs):
        raise http.HttpError("Connexion impossible : test")

    monkeypatch.setattr(http, "request_json", offline)
    client.login("admin", "MotDePasseAdmin-2026")
    response = client.post("/parametres/test", {"csrf": client.csrf("/parametres")})
    assert "erreur=" in response.header("location")
    assert "d%C3%A9monstration" in response.header("location")


def test_unexpected_error_shows_error_page(client, monkeypatch):
    from app import queries

    def broken(*args, **kwargs):
        raise RuntimeError("boum")

    monkeypatch.setattr(queries, "dashboard", broken)
    client.login("admin", "MotDePasseAdmin-2026")
    response = client.get("/")
    assert response.status == 500 and "Impossible d'afficher la page" in response.text
