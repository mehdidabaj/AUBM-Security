"""Application web : connexion, tableau de bord, bulletins, postes, paramètres."""

from __future__ import annotations

import io
import logging
import secrets
import sqlite3
import urllib.parse
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app import VERSION, auth, queries, verification
from app.config import Settings, load_settings
from app.db import connect, upgrade
from app.matching import A_VERIFIER, NON_TOUCHE, TOUCHE
from app.web import App, Request, Response, html, json_response, redirect, text

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
PACKAGE = Path(__file__).resolve().parent
SESSION_COOKIE = "glpimaj_simple"
LOGIN_COOKIE = "glpimaj_connexion"
PAGE_SIZE = 200


def format_gmt(value: object, with_time: bool = True) -> str:
    raw = str(value or "")
    for fmt, width in (("%Y-%m-%d %H:%M:%S", 19), ("%Y-%m-%dT%H:%M:%S", 19), ("%Y-%m-%d", 10)):
        try:
            moment = datetime.strptime(raw[:width], fmt)
        except ValueError:
            continue
        return moment.strftime("%d/%m/%Y %H:%M GMT") if with_time and width == 19 else moment.strftime("%d/%m/%Y")
    return raw


def age_in_days(value: object) -> str:
    """« aujourd'hui », « il y a 1 jour », « il y a 12 jours »."""
    try:
        moment = datetime.strptime(str(value or "")[:10], "%Y-%m-%d").date()
    except ValueError:
        return ""
    days = (datetime.now(timezone.utc).date() - moment).days
    if days <= 0:
        return "aujourd'hui"
    return "il y a 1 jour" if days == 1 else f"il y a {days} jours"


def create_app(settings: Settings | None = None) -> App:
    settings = settings or load_settings()
    app = App(PACKAGE / "static")
    templates = Environment(
        loader=FileSystemLoader(str(PACKAGE / "templates")),
        autoescape=select_autoescape(["html"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    templates.filters["gmt"] = format_gmt
    templates.filters["jour"] = lambda value: format_gmt(value, with_time=False)
    templates.filters["anciennete"] = age_in_days
    templates.globals.update(
        VERSION=VERSION,
        STATUS_LABELS=queries.STATUS_LABELS,
        TOUCHE=TOUCHE,
        A_VERIFIER=A_VERIFIER,
        NON_TOUCHE=NON_TOUCHE,
    )
    app.state = {"settings": settings}

    @contextmanager
    def database():
        connection = connect(settings.database_path)
        try:
            yield connection
        finally:
            connection.close()

    def render(name: str, request: Request, status: int = 200, **context) -> Response:
        context.setdefault("user", request.state.get("user"))
        context.setdefault("demo", settings.demo)
        context.setdefault("ok", request.arg("ok"))
        context.setdefault("erreur", request.arg("erreur"))
        context.setdefault("page", "")
        return html(templates.get_template(name).render(request=request, **context), status)

    def error_page() -> Response:
        return html(templates.get_template("erreur.html").render(user=None, demo=False, page="", ok="", erreur=""), 500)

    app.error_page = error_page

    def back(location: str, *, ok: str = "", erreur: str = "") -> Response:
        params = {key: value for key, value in (("ok", ok), ("erreur", erreur)) if value}
        separator = "&" if "?" in location else "?"
        return redirect(location + (separator + urllib.parse.urlencode(params) if params else ""))

    def startup() -> None:
        for message in upgrade(settings.database_path):
            logging.getLogger(__name__).info(message)

    app.startup.append(startup)

    # --- garde-fous ---

    def with_user(handler, *, admin: bool = False):
        def wrapped(request: Request) -> Response:
            with database() as connection:
                user = auth.session_user(connection, request.cookies.get(SESSION_COOKIE))
            if user is None:
                if request.method == "GET" and not request.path.startswith("/verification/"):
                    return redirect("/connexion")
                return text("Session expirée. Reconnectez-vous.", 401)
            request.state["user"] = user
            if admin and user["role"] != "admin":
                return render("erreur.html", request, 403, message="Cette page est réservée aux administrateurs.")
            if request.method == "POST" and not auth.tokens_equal(request.form.get("csrf"), user["csrf"]):
                return render("erreur.html", request, 400, message="Formulaire expiré. Rechargez la page et recommencez.")
            return handler(request)

        return wrapped

    # --- connexion ---

    @app.route("GET", "/connexion")
    def login_form(request: Request) -> Response:
        token = secrets.token_urlsafe(24)
        response = render("connexion.html", request, user=None, jeton=token, identifiant="")
        response.set_cookie(LOGIN_COOKIE, token, max_age=1800, secure=settings.cookie_secure)
        return response

    @app.route("POST", "/connexion")
    def login(request: Request) -> Response:
        token = request.cookies.get(LOGIN_COOKIE)
        if not auth.tokens_equal(request.form.get("jeton"), token):
            return back("/connexion", erreur="Formulaire expiré. Recommencez.")
        username = request.form.get("identifiant", "")
        with database() as connection:
            try:
                user = auth.authenticate(connection, username, request.form.get("mot_de_passe", ""))
            except auth.AuthError as error:
                fresh = secrets.token_urlsafe(24)
                response = render("connexion.html", request, 401, user=None, jeton=fresh, identifiant=username, erreur=str(error))
                response.set_cookie(LOGIN_COOKIE, fresh, max_age=1800, secure=settings.cookie_secure)
                return response
            session = auth.open_session(connection, user["id"], settings.session_hours)
        response = redirect("/")
        response.set_cookie(SESSION_COOKIE, session, max_age=settings.session_hours * 3600, secure=settings.cookie_secure)
        response.delete_cookie(LOGIN_COOKIE)
        return response

    @app.route("POST", "/deconnexion")
    def logout(request: Request) -> Response:
        def handler(request: Request) -> Response:
            with database() as connection:
                auth.close_session(connection, request.cookies.get(SESSION_COOKIE))
            response = redirect("/connexion")
            response.delete_cookie(SESSION_COOKIE)
            return response

        return with_user(handler)(request)

    # --- tableau de bord et vérification ---

    @app.route("GET", "/")
    def dashboard(request: Request) -> Response:
        def handler(request: Request) -> Response:
            with database() as connection:
                data = queries.dashboard(connection)
                current = verification.current(connection)
                changes = queries.last_changes(connection)
            return render("tableau.html", request, page="tableau", data=data, verif=current, changes=changes, labels=queries.CHANGE_LABELS)

        return with_user(handler)(request)

    @app.route("GET", "/verification/etat")
    def verification_state(request: Request) -> Response:
        def handler(request: Request) -> Response:
            with database() as connection:
                current = verification.current(connection)
            if current is None:
                return json_response({"status": "aucune"})
            return json_response(
                {
                    "status": current["status"],
                    "step": current["step"],
                    "percent": current["percent"],
                    "done": current["done"],
                    "total": current["total"],
                    "message": current["message"],
                }
            )

        return with_user(handler)(request)

    @app.route("POST", "/verification/lancer")
    def launch(request: Request) -> Response:
        def handler(request: Request) -> Response:
            started, _ = verification.start(settings, request.state["user"]["username"])
            if not started:
                return back("/", erreur="Une vérification est déjà en cours.")
            return back("/", ok="Vérification lancée. Vous pouvez continuer à utiliser l'application.")

        return with_user(handler, admin=True)(request)

    @app.route("POST", "/verification/arreter")
    def stop(request: Request) -> Response:
        def handler(request: Request) -> Response:
            with database() as connection:
                stopped = verification.request_stop(connection)
            if not stopped:
                return back("/", erreur="Aucune vérification en cours.")
            return back("/", ok="Arrêt demandé. La vérification s'arrête dans quelques secondes.")

        return with_user(handler, admin=True)(request)

    # --- bulletins ---

    def _filters(request: Request) -> tuple[str, str]:
        filtre = request.arg("filtre", "parc")
        if filtre not in {"parc", "exploitees", "tous", "avis", "alertes"}:
            filtre = "parc"
        return filtre, request.arg("q")

    @app.route("GET", "/actions")
    def action_list(request: Request) -> Response:
        def handler(request: Request) -> Response:
            with database() as connection:
                items = queries.actions(connection)
                ends = queries.end_of_support(connection)
            return render("actions.html", request, page="actions", items=items, ends=ends)

        return with_user(handler)(request)

    @app.route("GET", "/couverture")
    def coverage(request: Request) -> Response:
        def handler(request: Request) -> Response:
            with database() as connection:
                data = queries.uncovered(connection)
            return render("couverture.html", request, page="bulletins", data_couverture=data)

        return with_user(handler)(request)

    @app.route("GET", "/couverture/export.xlsx")
    def coverage_export(request: Request) -> Response:
        def handler(request: Request) -> Response:
            from app.export import workbook_coverage

            with database() as connection:
                data = queries.uncovered(connection)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
            return Response(
                workbook_coverage(data["items"]),
                200,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                headers=[("content-disposition", f'attachment; filename="logiciels-non-couverts-{stamp}-GMT.xlsx"')],
            )

        return with_user(handler)(request)

    @app.route("GET", "/bulletins")
    def bulletin_list(request: Request) -> Response:
        def handler(request: Request) -> Response:
            filtre, query = _filters(request)
            with database() as connection:
                items = queries.bulletins(connection, filtre, query)
                with_postes = [item["reference"] for item in items if item["touches"] or item["a_verifier"]]
                grouped = queries.affected_by_reference(connection, with_postes)
                updated = queries.dashboard(connection)
            return render(
                "bulletins.html",
                request,
                page="bulletins",
                items=items,
                grouped=grouped,
                filtre=filtre,
                q=query,
                data=updated,
                export=urllib.parse.urlencode({"filtre": filtre, "q": query}),
            )

        return with_user(handler)(request)

    @app.route("GET", "/bulletins/export.xlsx")
    def bulletin_export(request: Request) -> Response:
        def handler(request: Request) -> Response:
            filtre, query = _filters(request)
            with database() as connection:
                rows = queries.export_rows(connection, filtre, query)
            from app.export import workbook

            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
            return Response(
                workbook(rows),
                200,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                headers=[("content-disposition", f'attachment; filename="bulletins-postes-{stamp}-GMT.xlsx"')],
            )

        return with_user(handler)(request)

    def _service_export(request: Request, kind: str) -> Response:
        service = request.arg("service")
        with database() as connection:
            report = queries.service_report(connection, service)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
        from app.matching import strip_accents

        ascii_name = strip_accents(service).encode("ascii", "ignore").decode()
        suffix = "-" + "".join(char if char.isalnum() else "-" for char in ascii_name)[:40] if service else ""
        if kind == "pdf":
            from app.rapport_pdf import build

            return Response(
                build(report),
                200,
                "application/pdf",
                headers=[("content-disposition", f'attachment; filename="rapport-par-service{suffix}-{stamp}-GMT.pdf"')],
            )
        from app.export import workbook_by_service

        return Response(
            workbook_by_service(report),
            200,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers=[("content-disposition", f'attachment; filename="rapport-par-service{suffix}-{stamp}-GMT.xlsx"')],
        )

    @app.route("GET", "/export/services.pdf")
    def export_services_pdf(request: Request) -> Response:
        return with_user(lambda request: _service_export(request, "pdf"))(request)

    @app.route("GET", "/export/services.xlsx")
    def export_services_xlsx(request: Request) -> Response:
        return with_user(lambda request: _service_export(request, "xlsx"))(request)

    def _history_filters(request: Request) -> tuple[str, str, str, int]:
        kind = request.arg("type")
        if kind not in queries.CHANGE_LABELS:
            kind = ""
        try:
            days = int(request.arg("jours", "30"))
        except ValueError:
            days = 30
        if days not in {7, 30, 90, 365}:
            days = 30
        return kind, request.arg("service"), request.arg("q"), days

    @app.route("GET", "/historique")
    def history_page(request: Request) -> Response:
        def handler(request: Request) -> Response:
            kind, service, query, days = _history_filters(request)
            with database() as connection:
                rows = queries.history(connection, kind, service, query, days)
                groups = queries.services(connection)
            return render(
                "historique.html",
                request,
                page="historique",
                rows=rows,
                kind=kind,
                service=service,
                q=query,
                jours=days,
                groups=groups,
                labels=queries.CHANGE_LABELS,
                export=urllib.parse.urlencode({"type": kind, "service": service, "q": query, "jours": days}),
            )

        return with_user(handler)(request)

    def _history_export(request: Request, kind_of_file: str) -> Response:
        kind, service, query, days = _history_filters(request)
        with database() as connection:
            rows = queries.history(connection, kind, service, query, days)
        report = queries.history_report(rows)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
        if kind_of_file == "pdf":
            from app.historique_pdf import build

            filters = {"type": queries.CHANGE_LABELS.get(kind, ""), "service": service, "q": query, "jours": days}
            return Response(
                build(report, filters),
                200,
                "application/pdf",
                headers=[("content-disposition", f'attachment; filename="historique-par-service-{stamp}-GMT.pdf"')],
            )
        from app.export import workbook_history

        return Response(
            workbook_history(rows, queries.CHANGE_LABELS, report),
            200,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers=[("content-disposition", f'attachment; filename="historique-par-service-{stamp}-GMT.xlsx"')],
        )

    @app.route("GET", "/historique/export.xlsx")
    def history_export(request: Request) -> Response:
        return with_user(lambda request: _history_export(request, "xlsx"))(request)

    @app.route("GET", "/historique/export.pdf")
    def history_export_pdf(request: Request) -> Response:
        return with_user(lambda request: _history_export(request, "pdf"))(request)

    @app.route("GET", "/bulletins/{reference}")
    def bulletin_detail(request: Request) -> Response:
        def handler(request: Request) -> Response:
            with database() as connection:
                item = queries.bulletin(connection, request.params["reference"])
            if item is None:
                return render("erreur.html", request, 404, message="Bulletin introuvable.")
            return render("bulletin.html", request, page="bulletins", item=item)

        return with_user(handler)(request)

    # --- postes ---

    @app.route("GET", "/postes")
    def poste_list(request: Request) -> Response:
        def handler(request: Request) -> Response:
            service = request.arg("service")
            etat = request.arg("etat")
            if etat not in {"", TOUCHE, A_VERIFIER, NON_TOUCHE}:
                etat = ""
            query = request.arg("q")
            raison = request.arg("raison")
            labels = {key: label for key, _, label, _ in queries.REASONS}
            if raison not in labels and raison != "autre":
                raison = ""
            try:
                page_number = max(1, int(request.arg("p", "1")))
            except ValueError:
                page_number = 1
            with database() as connection:
                items = queries.postes(connection, service, etat, query, raison)
                groups = queries.services(connection)
            pages = max(1, (len(items) + PAGE_SIZE - 1) // PAGE_SIZE)
            page_number = min(page_number, pages)
            shown = items[(page_number - 1) * PAGE_SIZE : page_number * PAGE_SIZE]
            base = urllib.parse.urlencode({"service": service, "etat": etat, "q": query, "raison": raison})
            return render(
                "postes.html",
                request,
                page="postes",
                items=shown,
                total=len(items),
                groups=groups,
                service=service,
                etat=etat,
                q=query,
                numero=page_number,
                pages=pages,
                base=base,
                raison=raison,
                raison_label=labels.get(raison, "Autre raison" if raison == "autre" else ""),
            )

        return with_user(handler)(request)

    @app.route("GET", "/postes/{glpi_id}")
    def poste_detail(request: Request) -> Response:
        def handler(request: Request) -> Response:
            try:
                glpi_id = int(request.params["glpi_id"])
            except ValueError:
                return render("erreur.html", request, 404, message="Poste introuvable.")
            with database() as connection:
                item = queries.poste(connection, glpi_id)
                changes = queries.poste_history(connection, glpi_id) if item else []
            if item is None:
                return render("erreur.html", request, 404, message="Poste introuvable.")
            glpi_link = f"{settings.glpi_base_url}/front/computer.form.php?id={glpi_id}" if settings.glpi_base_url and not settings.demo else ""
            return render("poste.html", request, page="postes", item=item, glpi_link=glpi_link, changes=changes, labels=queries.CHANGE_LABELS)

        return with_user(handler)(request)

    # --- comptes ---

    @app.route("GET", "/mon-compte")
    def account_form(request: Request) -> Response:
        return with_user(lambda request: render("compte.html", request, page="compte"))(request)

    @app.route("POST", "/mon-compte")
    def account_save(request: Request) -> Response:
        def handler(request: Request) -> Response:
            user = request.state["user"]
            new = request.form.get("nouveau", "")
            if new != request.form.get("confirmation", ""):
                return back("/mon-compte", erreur="Les deux nouveaux mots de passe sont différents.")
            with database() as connection:
                stored = connection.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()
                if stored is None or not auth.verify_password(request.form.get("actuel", ""), stored["password_hash"]):
                    return back("/mon-compte", erreur="Mot de passe actuel incorrect.")
                try:
                    auth.set_password(connection, user["id"], new)
                except auth.AuthError as error:
                    return back("/mon-compte", erreur=str(error))
            response = back("/connexion", ok="Mot de passe changé. Reconnectez-vous.")
            response.delete_cookie(SESSION_COOKIE)
            return response

        return with_user(handler)(request)

    @app.route("GET", "/parametres")
    def settings_page(request: Request) -> Response:
        def handler(request: Request) -> Response:
            with database() as connection:
                users = connection.execute("SELECT id, username, role, active, locked_until FROM users ORDER BY username").fetchall()
            return render("parametres.html", request, page="parametres", users=users, settings=settings)

        return with_user(handler, admin=True)(request)

    def _active_admins(connection: sqlite3.Connection, excluding: int | None = None) -> int:
        rows = connection.execute("SELECT id FROM users WHERE role = 'admin' AND active = 1").fetchall()
        return len([row for row in rows if row["id"] != excluding])

    @app.route("POST", "/parametres/comptes")
    def user_create(request: Request) -> Response:
        def handler(request: Request) -> Response:
            with database() as connection:
                try:
                    auth.create_user(
                        connection,
                        request.form.get("identifiant", ""),
                        request.form.get("mot_de_passe", ""),
                        request.form.get("role", "lecture"),
                    )
                except auth.AuthError as error:
                    return back("/parametres", erreur=str(error))
            return back("/parametres", ok="Compte créé.")

        return with_user(handler, admin=True)(request)

    @app.route("POST", "/parametres/comptes/{user_id}")
    def user_update(request: Request) -> Response:
        def handler(request: Request) -> Response:
            try:
                user_id = int(request.params["user_id"])
            except ValueError:
                return back("/parametres", erreur="Compte introuvable.")
            action = request.form.get("action", "")
            me = request.state["user"]
            with database() as connection:
                target = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                if target is None:
                    return back("/parametres", erreur="Compte introuvable.")
                if action == "mot_de_passe":
                    try:
                        auth.set_password(connection, user_id, request.form.get("mot_de_passe", ""))
                    except auth.AuthError as error:
                        return back("/parametres", erreur=str(error))
                    return back("/parametres", ok=f"Mot de passe de {target['username']} changé.")
                if action in {"desactiver", "lecture"} and target["role"] == "admin" and _active_admins(connection, user_id) == 0:
                    return back("/parametres", erreur="Il doit rester au moins un administrateur actif.")
                if action == "desactiver":
                    if user_id == me["id"]:
                        return back("/parametres", erreur="Vous ne pouvez pas désactiver votre propre compte.")
                    connection.execute("UPDATE users SET active = 0 WHERE id = ?", (user_id,))
                    connection.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
                elif action == "activer":
                    connection.execute("UPDATE users SET active = 1, failed_attempts = 0, locked_until = NULL WHERE id = ?", (user_id,))
                elif action in {"admin", "lecture"}:
                    connection.execute("UPDATE users SET role = ? WHERE id = ?", (action, user_id))
                else:
                    return back("/parametres", erreur="Action inconnue.")
                connection.commit()
            return back("/parametres", ok=f"Compte {target['username']} mis à jour.")

        return with_user(handler, admin=True)(request)

    @app.route("POST", "/parametres/test")
    def connection_test(request: Request) -> Response:
        def handler(request: Request) -> Response:
            from app import certfr
            from app.glpi import GlpiClient, GlpiError
            from app.http import HttpError, request_json

            results = []
            if settings.demo:
                results.append("GLPI : mode démonstration (jetons GLPI vides dans config.env).")
            else:
                try:
                    client = GlpiClient(settings.glpi_url, settings.glpi_app_token, settings.glpi_user_token, timeout=15)
                    client.init_session()
                    client.kill_session()
                    results.append("GLPI : connexion réussie.")
                except GlpiError as error:
                    results.append(f"GLPI : échec. {error}")
            try:
                body, _ = request_json("GET", certfr.INDEX_URLS["alerte"], timeout=20, attempts=1)
                count = len(body) if isinstance(body, list) else 0
                results.append(f"CERT-FR : joignable ({count} alertes dans l'index).")
            except HttpError as error:
                results.append(f"CERT-FR : injoignable. {error}")
            if settings.kev_enabled:
                from app import kev

                try:
                    count = len(kev.fetch())
                    results.append(f"CISA KEV : joignable ({count} failles exploitées).")
                except kev.KevError as error:
                    results.append(f"CISA KEV : injoignable. {error}")
            if settings.cccs_enabled:
                from app import cccs, http as http_client

                try:
                    items = cccs.parse_feed(http_client.request_text(cccs.FEED_URL, timeout=30))
                    results.append(f"Centre canadien pour la cybersécurité (CCCS) : joignable ({len(items)} bulletins dans le flux).")
                except Exception as error:  # noqa: BLE001 - test de connexion : on affiche l'erreur telle quelle
                    results.append(f"Centre canadien pour la cybersécurité (CCCS) : injoignable. {error}")
            if settings.editeurs_enabled:
                from app import editeurs
                from app.matching import load_catalog

                repos = [product for product in load_catalog().products if product.github]
                try:
                    editeurs.advisories(repos[0].github, repos[0]) if repos else None
                    results.append(f"Avis des éditeurs (GitHub) : joignable ({len(repos)} logiciels suivis).")
                except Exception as error:  # noqa: BLE001 - test de connexion : erreur affichée telle quelle
                    results.append(f"Avis des éditeurs (GitHub) : injoignable. {error}")
                try:
                    from app import http as http_client

                    listing = http_client.request_text(editeurs.TEAMVIEWER_LIST, timeout=30)
                    count = len(set(editeurs._TV_REFERENCE.findall(listing)))
                    results.append(f"TeamViewer (site officiel, Trust Center) : joignable ({count} bulletins listés).")
                except Exception as error:  # noqa: BLE001
                    results.append(f"TeamViewer (site officiel, Trust Center) : injoignable. {error}")
            if settings.msrc_enabled:
                from app import msrc

                try:
                    available = msrc.months()
                    results.append(f"Microsoft (MSRC) : joignable (dernier bulletin {available[0]['month'] if available else 'inconnu'}).")
                except msrc.MsrcError as error:
                    results.append(f"Microsoft (MSRC) : injoignable. {error}")
                from app import office

                try:
                    releases = office.fetch()
                    results.append(f"Correctifs Office (Microsoft) : joignable (dernier Patch Tuesday {releases[0]['date']:%d/%m/%Y}).")
                except office.OfficeError as error:
                    results.append(f"Correctifs Office (Microsoft) : injoignable. {error}")
            failed = any("échec" in line or "injoignable" in line for line in results)
            return back("/parametres", **({"erreur": " ".join(results)} if failed else {"ok": " ".join(results)}))

        return with_user(handler, admin=True)(request)

    return app


app = create_app()
