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
    # PC-LAB-01 : GLPI remonte Notepad++ 8.6.4, « voir site » et 8.7.1. Seule 8.7.1 compte : non touché.
    detail = client.get("/bulletins/CERTFR-DEMO-AVI-0003")
    assert detail.status == 200 and "PC-LAB-01" not in detail.text
    lab = re.search(r'href="/postes/(\d+)">PC-LAB-01', client.get("/postes").text).group(1)
    assert "Ancienne version ignorée" in client.get(f"/postes/{lab}").text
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
    assert any(row[7] == "PC-COMPTA-01" and row[6] == "Touché" for row in rows[1:])
    assert rows[0][4] == "Exploitée (KEV)"
    assert any(row[0] == "CERTFR-DEMO-ALE-0001" and row[4] == "Oui" for row in rows[1:])
    assert all(not row[4] for row in rows[1:] if row[0] == "CERTFR-DEMO-AVI-0005")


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


def test_exploited_bulletins_are_flagged(client, settings):
    client.login("admin", "MotDePasseAdmin-2026")
    run_check(client, settings)
    dashboard = client.get("/").text
    assert "postes touchés par une faille exploitée" in dashboard
    assert "Exploitée" in dashboard
    exploited = client.get("/bulletins?filtre=exploitees").text
    assert "CERTFR-DEMO-ALE-0001" in exploited and "CERTFR-DEMO-AVI-0001" in exploited
    assert "CERTFR-DEMO-AVI-0005" not in exploited
    assert "rançongiciel" in exploited
    detail = client.get("/bulletins/CERTFR-DEMO-ALE-0001").text
    assert "activement exploitée" in detail and "CVE-2026-0001" in detail
    # Les bulletins exploités qui touchent le parc passent en tête de liste.
    parc = client.get("/bulletins").text
    assert parc.index("CERTFR-DEMO-ALE-0001") < parc.index("CERTFR-DEMO-AVI-0005")


def test_kev_can_be_disabled(tmp_path):
    from app.db import upgrade
    from app.main import create_app
    from app import auth
    from tests.conftest import make_settings

    settings = make_settings(tmp_path, kev_enabled=False)
    upgrade(settings.database_path)
    connection = connect(settings.database_path)
    auth.create_user(connection, "admin", "MotDePasseAdmin-2026", "admin")
    connection.close()
    client = Client(create_app(settings))
    client.login("admin", "MotDePasseAdmin-2026")
    run_check(client, settings)
    connection = connect(settings.database_path)
    assert connection.execute("SELECT COUNT(*) FROM kev").fetchone()[0] == 0
    connection.close()
    assert "Exploitée ·" not in client.get("/bulletins").text


def test_service_reports(client, settings):
    from pypdf import PdfReader

    client.login("lecteur", "MotDePasseLecteur-2026")
    run_check_as_admin(client, settings)
    pdf = client.get("/export/services.pdf")
    assert pdf.status == 200 and pdf.body.startswith(b"%PDF")
    assert "rapport-par-service" in pdf.header("content-disposition")
    text = "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf.body)).pages).replace("-\n", "-")
    assert "Résumé par service" in text and "Comptabilité" in text and "PC-COMPTA-01" in text
    assert "EXPLOITÉ" in text and "CERTFR-DEMO-ALE-0001" in text
    # Une ligne par poste et par logiciel : Edge n'apparaît qu'une fois pour PC-COMPTA-01.
    assert "À installer" in text
    one = client.get("/export/services.pdf?service=Comptabilit%C3%A9")
    one_text = "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(one.body)).pages)
    assert "PC-COMPTA-01" in one_text and "PC-LAB-01" not in one_text
    xlsx = client.get("/export/services.xlsx")
    book = load_workbook(io.BytesIO(xlsx.body))
    assert book.sheetnames == ["Résumé par service", "Synthèse par poste", "Détail par service"]
    synthesis = list(book["Synthèse par poste"].iter_rows(values_only=True))
    assert any(row[1] == "PC-COMPTA-01" and row[3] == "Microsoft Edge" and row[5] == "156.0.4314.60" for row in synthesis[1:])
    summary = list(book["Résumé par service"].iter_rows(values_only=True))
    assert summary[-1][0] == "Total" and summary[-1][1] == 20
    detail = list(book["Détail par service"].iter_rows(values_only=True))
    services = [row[0] for row in detail[1:]]
    assert services == sorted(services, key=lambda name: [s[0] for s in summary[1:-1]].index(name))
    assert any(row[1] == "PC-COMPTA-01" and row[3] == "Oui" for row in detail[1:])
    assert client.get("/postes?service=Comptabilit%C3%A9").text.count("/export/services.pdf?service=Comptabilit%C3%A9") == 1


def run_check_as_admin(client, settings):
    admin = Client(client.app)
    admin.login("admin", "MotDePasseAdmin-2026")
    run_check(admin, settings)


def test_history_screens(client, settings):
    import json

    client.login("admin", "MotDePasseAdmin-2026")
    run_check(client, settings)
    assert "à partir de la deuxième vérification" in client.get("/").text
    connection = connect(settings.database_path)
    connection.execute("INSERT INTO changes(verification_id, at, kind, glpi_id, poste, grp, reference, title, software, old_version, new_version, detail, exploitee) "
                       "SELECT MAX(id), datetime('now'), 'corrige', 1, 'PC-COMPTA-01', 'Comptabilité', 'CERTFR-DEMO-AVI-0001', 't', 'Google Chrome', '157.0.8103.50', '158.0.1', 'Nouvelle version remontée par GLPI', 1 FROM verifications")
    last = connection.execute("SELECT MAX(id) FROM verifications").fetchone()[0]
    connection.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('derniere_comparaison', ?)", (str(last),))
    connection.commit()
    connection.close()
    page = client.get("/")
    assert "1</strong> corrigé" in page.text and "158.0.1" in page.text
    history = client.get("/historique?type=corrige&jours=7")
    assert history.status == 200 and "PC-COMPTA-01" in history.text and "157.0.8103.50 → <strong>158.0.1</strong>" in history.text
    assert "PC-COMPTA-01" not in client.get("/historique?type=nouveau").text
    assert "Nouvelle version remontée" in client.get("/postes/1").text
    book = load_workbook(io.BytesIO(client.get("/historique/export.xlsx").body))
    assert book.sheetnames == ["Résumé par service", "Changements par service", "Détail (filtrable)"]
    rows = list(book["Détail (filtrable)"].iter_rows(values_only=True))
    assert rows[0][1] == "Changement" and rows[1][1] == "Corrigé" and rows[1][6] == "158.0.1"
    grouped = list(book["Changements par service"].iter_rows(values_only=True))
    assert grouped[1][0].startswith("Comptabilité") and grouped[2][0] == "PC-COMPTA-01" and grouped[2][2] == "Corrigé"
    pdf = client.get("/historique/export.pdf?jours=30")
    assert pdf.status == 200 and pdf.body.startswith(b"%PDF") and "historique-par-service" in pdf.header("content-disposition")
    from pypdf import PdfReader

    text = "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf.body)).pages)
    assert "Résumé par service" in text and "Comptabilité" in text and "PC-COMPTA-01" in text and "158.0.1" in text


def test_windows_and_reasons_on_dashboard(client, settings):
    client.login("admin", "MotDePasseAdmin-2026")
    run_check(client, settings)
    dashboard = client.get("/").text
    assert "Pourquoi des postes sont « à vérifier »" in dashboard
    assert "Build Windows incomplet dans GLPI" in dashboard
    assert "<dt>Correctifs Windows</dt><dd>1 mois" in dashboard
    filtered = client.get("/postes?etat=a_verifier&raison=windows-build").text
    assert "PC-JUR-02" in filtered and "PC-ACCUEIL-01" not in filtered
    windows = client.get("/bulletins/CERTFR-DEMO-AVI-0004").text
    assert "26300.9974 (KB5099001) ou plus" in windows and "PC-COMPTA-02" in windows


def test_actions_page(client, settings):
    from app import queries

    client.login("lecteur", "MotDePasseLecteur-2026")
    run_check_as_admin(client, settings)
    page = client.get("/actions")
    assert page.status == 200 and "Actions prioritaires" in page.text and "Fin de support" in page.text
    with connect(settings.database_path) as connection:
        items = queries.actions(connection)
        ends = queries.end_of_support(connection)
    assert items and all(item["count"] >= 1 for item in items)
    # Les failles exploitées d'abord, puis le plus de postes.
    keys = [(-item["exploites"], -item["count"]) for item in items]
    assert keys == sorted(keys)
    # Une seule ligne par logiciel et version à installer.
    assert len({(item["software"], item["target"]) for item in items}) == len(items)
    assert all("(migration)" not in item["target"] for item in items)
    assert isinstance(ends, list)


def test_end_of_support_from_inventory(tmp_path):
    from app import queries
    from app.db import connect as open_db, upgrade

    path = tmp_path / "base.db"
    upgrade(path)
    connection = open_db(path)
    rows = [
        (1, "PC-A", "Compta", "Microsoft Windows 10 Professionnel", "22H2", '[{"name": "Microsoft Office Professionnel Plus 2016", "version": "16.0.4266.1001"}]'),
        (2, "PC-B", "RH", "Microsoft Windows 11 Professionnel", "24H2", '[{"name": "Microsoft 365 Apps for enterprise - fr-fr", "version": "16.0.20527.20196"}]'),
        (3, "SRV", "", "Microsoft Windows Server 2016", "", "[]"),
    ]
    connection.executemany(
        "INSERT INTO postes(glpi_id, name, grp, os_name, os_version, software_json, updated_at) VALUES (?, ?, ?, ?, ?, ?, '2026-12-03')", rows
    )
    found = {group["label"]: [poste["name"] for poste in group["postes"]] for group in queries.end_of_support(connection)}
    assert found == {"Windows 10": ["PC-A"], "Office 2016": ["PC-A"]}


def test_vendor_bulletin_complements_certfr(client, settings):
    import json as _json

    from app import verification

    client.login("lecteur", "MotDePasseLecteur-2026")
    run_check_as_admin(client, settings)
    with connect(settings.database_path) as connection:
        rows = connection.execute(
            "SELECT p.name, r.software, r.target FROM results r JOIN postes p USING(glpi_id) WHERE r.reference = 'TV-DEMO'"
        ).fetchall()
        # TeamViewer n'est cité par aucun bulletin CERT-FR : le site de l'éditeur le signale.
        assert [tuple(row) for row in rows] == [("PC-MAINT-02", "TeamViewer Client", "15.83")]
        chrome_certfr = {
            row[0] for row in connection.execute("SELECT glpi_id FROM results WHERE software = 'Google Chrome' AND reference LIKE 'CERTFR%'")
        }
        assert chrome_certfr
        # Un bulletin complémentaire qui demande la même version que CERT-FR n'ajoute rien ;
        # un bulletin qui demande une version plus récente est gardé.
        for reference, fixed in (("ED-CHROME", "157.0.8103.60"), ("ED-CHROME2", "157.0.8200.10")):
            connection.execute(
                "INSERT INTO bulletins(reference, kind, title, url, published, revised, systems_json, source) "
                "VALUES (?, 'avis', 'Bulletin de sécurité Google', 'https://chromereleases.googleblog.com', "
                "'2026-12-01 00:00:00', '2026-12-01 00:00:00', ?, 'editeur')",
                (reference, _json.dumps([{"vendor": "Google", "product": "N/A", "description": f"Google Chrome versions antérieures à {fixed}"}])),
            )
        connection.commit()
        verification._step_compare(connection, verification._Progress(connection, 0))
        same = {row[0] for row in connection.execute("SELECT glpi_id FROM results WHERE reference = 'ED-CHROME'")}
        newer = {row[0] for row in connection.execute("SELECT glpi_id FROM results WHERE reference = 'ED-CHROME2' AND status = 'touche'")}
        assert not (same & chrome_certfr)
        assert newer and newer <= {row[0] for row in connection.execute("SELECT glpi_id FROM postes")}
    page = client.get("/bulletins?filtre=tous").text
    assert "TV-DEMO" in page and "Éditeur" in page


def test_coverage_page(client, settings):
    from openpyxl import load_workbook

    from app import queries

    client.login("lecteur", "MotDePasseLecteur-2026")
    assert "Lancez une vérification" in client.get("/couverture").text
    run_check_as_admin(client, settings)
    with connect(settings.database_path) as connection:
        data = queries.uncovered(connection)
    names = {item["software"] for item in data["items"]}
    # Chrome et Edge sont cités par des bulletins : ils ne sont pas « non couverts ».
    assert "Google Chrome" not in names and "Microsoft Edge" not in names
    assert all(item["postes"] >= 1 for item in data["items"])
    page = client.get("/couverture")
    assert page.status == 200 and "Logiciels non couverts" in page.text
    book = load_workbook(io.BytesIO(client.get("/couverture/export.xlsx").body))
    assert book.active.title == "Logiciels non couverts"
