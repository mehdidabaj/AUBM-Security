from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.settings_store import get_setting, set_setting
from app.sources.catalog import SOURCE_LABELS
from app.web.deps import enforce_csrf, get_db, require_user
from app.web.queries import (
    STATUS_LABELS,
    bulletin_title,
    computer_detail,
    computer_views,
    concerned_alerts,
    dashboard,
    journal,
    security_bulletins,
)
from app.timeutils import utcnow
from app.web.routes import render

router = APIRouter()


def _github_restant(db: Session, request: Request) -> int:
    from app.sources.github_budget import restants

    return restants(db, request.app.state.settings)


def _nom_export() -> str:
    """Nom de fichier daté en heure GMT, sans conversion locale."""
    return utcnow().strftime("%Y%m%d-%H%M") + "-GMT"


def _jours(valeur) -> int | None:
    texte = str(valeur or "").strip()
    if not texte.isdigit():
        return None
    return int(texte)


def _params(request: Request) -> dict[str, str]:
    return {key: request.query_params.get(key, "") for key in ("service", "priorite", "a_jour", "logiciel", "q", "tri", "sens", "page")}


def _live_inchange(request: Request, db: Session) -> bool:
    """Le sondage live n'a rien de nouveau à afficher."""
    if request.query_params.get("live") != "1":
        return False
    lus = request.query_params.get("lus")
    soft = request.query_params.get("soft")
    etat = request.query_params.get("etat")
    if lus is None or soft is None or etat is None:
        return False
    from app.glpi.service import inventory_counts, visible_run

    run = visible_run(db)
    courant = "cours" if run is not None and run.status == "running" else "fini"
    comptes = inventory_counts(db, run)
    return lus == str(comptes[0]) and soft == str(comptes[1]) and etat == courant


def _chart(data: dict) -> dict:
    labels = [name for name, _count in data.get("par_logiciel") or []]
    values = [count for _name, count in data.get("par_logiciel") or []]
    evolution = data.get("evolution") or []
    return {
        "logiciels": {"labels": labels, "values": values},
        "evolution": {
            "labels": [point["label"] for point in evolution],
            "actions": [point["actions"] for point in evolution],
        },
        "repartition": [
            data.get("repartition", {}).get(cle, 0)
            for cle in ("critique", "important", "faible", "a_verifier", "non_evalue", "a_jour")
        ],
    }


@router.get("/", response_class=HTMLResponse)
def board(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.glpi.service import verification_view

    data = dashboard(db, request.app.state.settings)
    return render(
        request,
        "dashboard.html",
        data=data,
        chart=_chart(data),
        progression=verification_view(db, settings=request.app.state.settings),
    )


@router.get("/recherche", response_class=HTMLResponse)
def recherche(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.web.queries import rechercher

    return render(request, "recherche.html", resultat=rechercher(db, request.query_params.get("q", "")))


@router.get("/notifications", response_class=HTMLResponse)
def notifications(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    user = require_user(request, db)
    from app.notifications import lister, preference_de

    return render(
        request,
        "notifications.html",
        lignes=lister(db, user),
        preference=preference_de(db, user.username),
    )


@router.get("/notifications/compteur", response_class=HTMLResponse)
def compteur_notifications(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    return render(request, "cloche.html")


@router.post("/notifications/{notification_id}/lu", response_class=HTMLResponse)
async def lire_notification(notification_id: int, request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db)
    from app.notifications import marquer_lu

    marquer_lu(db, user, notification_id)
    return HTMLResponse(f'<article id="notif-{notification_id}"><p>Lu.</p></article>')


@router.post("/notifications/lu", response_class=HTMLResponse)
async def lire_toutes(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db)
    from app.notifications import lister, tout_lu

    tout_lu(db, user)
    if request.headers.get("hx-request"):
        return render(request, "notifications_liste.html", lignes=lister(db, user))
    return RedirectResponse("/notifications", status_code=303)


@router.post("/notifications/preferences")
async def sauver_preferences(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db)
    form = await request.form()
    from app.notifications import sauver_preference

    sauver_preference(
        db,
        user.username,
        str(form.get("email") or ""),
        "immediat" in form,
        "synthese" in form,
        "rapport" in form,
    )
    return RedirectResponse("/notifications", status_code=303)


@router.get("/crise", response_class=HTMLResponse)
def crise(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.notifications import etat_crises

    return render(request, "crise.html", crises=etat_crises(db), message=request.query_params.get("message", ""))


@router.get("/crise/suivi", response_class=HTMLResponse)
def crise_suivi(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.notifications import etat_crises

    return render(request, "crise_corps.html", crises=etat_crises(db))


@router.post("/crise")
async def ouvrir_crise(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    form = await request.form()
    from app.notifications import ouvrir_crise_manuelle

    ouvrir_crise_manuelle(db, str(form.get("titre") or ""), str(form.get("cve") or ""), user.username)
    return RedirectResponse("/crise", status_code=303)


@router.post("/crise/{crise_id}/cloture")
async def fermer_crise(crise_id: int, request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    from app.notifications import cloturer_crise

    cloturer_crise(db, crise_id, user.username)
    db.commit()
    return RedirectResponse("/crise", status_code=303)


@router.get("/qualite", response_class=HTMLResponse)
def qualite_inventaire(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.glpi.service import visible_run
    from app.hygiene import qualite

    return render(request, "qualite.html", vue=qualite(db, visible_run(db)))


@router.get("/changements", response_class=HTMLResponse)
def fil_changements(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.hygiene import changements

    return render(request, "changements.html", fil=changements(db))


@router.get("/politique", response_class=HTMLResponse)
def politique(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db, "admin")
    from app.glpi.service import visible_run
    from app.models.inventory import ComputerRecord
    from app.politique import hors_liste, pour_formulaire
    from sqlalchemy.orm import selectinload

    run = visible_run(db)
    postes = []
    if run is not None:
        postes = list(
            db.scalars(
                select(ComputerRecord)
                .where(ComputerRecord.check_run_id == run.id)
                .options(selectinload(ComputerRecord.software))
            )
        )
    return render(
        request,
        "politique.html",
        regle=pour_formulaire(db),
        hors=hors_liste(db, postes),
        message=request.query_params.get("message", ""),
    )


@router.post("/politique")
async def sauver_politique(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    form = await request.form()
    from app.auditlog import record_audit
    from app.politique import enregistrer

    enregistrer(db, form)
    record_audit(db, category="parametre", account=user.username, summary="Politique logicielle enregistrée")
    db.commit()
    from urllib.parse import quote

    return RedirectResponse(f"/politique?message={quote('Politique enregistrée.')}", status_code=303)


@router.get("/postes", response_class=HTMLResponse)
def postes(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    if _live_inchange(request, db):
        return Response(status_code=204)
    params = _params(request)
    view = computer_views(db, request.app.state.settings, params)
    if request.headers.get("hx-request") and request.query_params.get("live") != "1":
        return render(request, "postes_table.html", view=view, params=params)
    return render(request, "postes.html", view=view, params=params)


@router.get("/postes/{glpi_id}", response_class=HTMLResponse)
def poste(glpi_id: int, request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    detail = computer_detail(db, request.app.state.settings, glpi_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Poste introuvable dans la dernière vérification.")
    return render(request, "poste.html", detail=detail, statuts=STATUS_LABELS)


@router.post("/postes/{glpi_id}/suivi")
async def suivi(glpi_id: int, request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    require_user(request, db, "technicien")
    form = await request.form()
    from app.actions.engine import set_follow_up

    raw_date = str(form.get("followed_on") or "")
    followed = datetime.strptime(raw_date, "%Y-%m-%d") if raw_date else None
    try:
        set_follow_up(
            db,
            str(form.get("action_key") or ""),
            status=str(form.get("status") or "a_faire"),
            technician=str(form.get("technician") or ""),
            comment=str(form.get("comment") or ""),
            followed_on=followed,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return RedirectResponse(f"/postes/{glpi_id}", status_code=303)


_SECURITY_LIENS = {"", "parc", "logiciel", "materiel", "ransomware", "suivis"}


@router.get("/securite", response_class=HTMLResponse)
def securite(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    lien = request.query_params.get("lien") or ""
    if lien not in _SECURITY_LIENS:
        lien = ""
    vue = security_bulletins(db, mode=lien)
    if request.query_params.get("live") == "1":
        etat = "cours" if vue["en_cours"] else "pret"
        identique = (
            request.query_params.get("n") == str(len(vue["alertes"]) + len(vue["avis"]))
            and request.query_params.get("etat") == etat
            and request.query_params.get("err") == ("1" if vue["erreur"] else "0")
        )
        if identique:
            return Response(status_code=204)
    return render(request, "securite.html", vue=vue)


@router.get("/suivis", response_class=HTMLResponse)
def suivis(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    vue = concerned_alerts(db)
    if request.query_params.get("live") == "1":
        etat = "cours" if vue["en_cours"] else "pret"
        if request.query_params.get("n") == str(len(vue["lignes"])) and request.query_params.get("etat") == etat:
            return Response(status_code=204)
    return render(request, "suivis.html", vue=vue)


@router.post("/securite/suivi")
async def suivi_securite(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "technicien")
    form = await request.form()
    reference = str(form.get("reference") or "").strip()
    subject = str(form.get("subject") or "").strip()
    retour = str(form.get("retour") or "")
    if retour not in _SECURITY_LIENS:
        retour = ""
    from app.watches import remove_subject, toggle_watch

    if subject:
        remove_subject(db, subject)
    else:
        title = bulletin_title(db, reference)
        if not title:
            raise HTTPException(status_code=404, detail="Bulletin introuvable.")
        toggle_watch(db, title, user.username)
    if retour == "suivis":
        target = "/suivis"
    elif retour:
        target = f"/securite?lien={retour}"
    else:
        target = "/securite"
    return RedirectResponse(target, status_code=303)


@router.get("/sources", response_class=HTMLResponse)
def sources_page(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.sources.cache import forced_replacements, msrc_history_by_branch, source_overview

    from app.sources.schedule import completer_apercu

    return render(
        request,
        "sources.html",
        apercu=completer_apercu(db, request.app.state.settings, source_overview(db)),
        journal=journal(db),
        forcages=forced_replacements(db),
        historique_msrc=msrc_history_by_branch(db),
        github_restant=_github_restant(db, request),
        progression=_progress(db),
    )


@router.post("/sources/maj", response_class=HTMLResponse)
async def sources_maj(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "technicien")
    if request.app.state.settings.taches_externe:
        from app.taches import poser

        poser(db, "source", {"puis_verification": True}, acteur=user.username)
    else:
        from app.sources.service import launch_source_update

        launch_source_update(request.app)
    return render(request, "sources_progress.html", progression={"texte": "Collecte lancée.", "en_cours": True})


@router.post("/sources/forcer", response_class=HTMLResponse)
async def sources_forcer(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    if request.app.state.settings.taches_externe:
        from app.taches import poser

        poser(db, "forcage", {}, acteur=user.username)
    else:
        from app.sources.service import launch_forced_replacement

        launch_forced_replacement(request.app, user.username)
    return render(request, "sources_progress.html", progression={"texte": "Remplacement forcé lancé.", "en_cours": True})


@router.get("/sources/progression", response_class=HTMLResponse)
def sources_progression(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    return render(request, "sources_progress.html", progression=_progress(db))


@router.post("/sources/{key}/actualiser")
async def actualiser_une_source(key: str, request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "technicien")
    from app.auditlog import record_audit
    from app.sources.schedule import actualiser_sources_dues, sources_planifiees

    if key not in sources_planifiees():
        raise HTTPException(status_code=404, detail="Source inconnue.")
    if request.app.state.settings.taches_externe:
        from app.taches import poser

        poser(db, "source", {"source": key}, acteur=user.username)
    else:
        actualiser_sources_dues(db, request.app.state.settings, force_source=key)
    record_audit(
        db,
        category="source",
        account=user.username,
        summary=f"Actualisation manuelle de {key}.",
    )
    db.commit()
    return RedirectResponse("/sources", status_code=303)


@router.post("/sources/{key}/tester", response_class=HTMLResponse)
async def tester_source(key: str, request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    await enforce_csrf(request, db)
    require_user(request, db, "technicien")
    from app.sources.service import probe_source

    result = probe_source(request.app.state.settings, key)
    css = "ok" if result["ok"] else "alert"
    return HTMLResponse(f'<p class="{css}">{result["message"]}</p>')


@router.get("/parametres", response_class=HTMLResponse)
def parametres(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db, "admin")
    from app.sources.service import enabled_sources

    enabled = enabled_sources(db)
    from app.actions.risque import POIDS, _LIBELLES_POINTS, delais_de, poids_de

    return render(
        request,
        "parametres.html",
        historique=int(get_setting(db, "history_limit", 10) or 10),
        sources=[{"cle": key, "libelle": label, "actif": key in enabled} for key, label in SOURCE_LABELS],
        message=request.query_params.get("message", ""),
        web_workers=request.app.state.settings.web_workers,
        poids=poids_de(db),
        delais=delais_de(db),
        poids_libelles=[(cle, _LIBELLES_POINTS[cle]) for cle in POIDS],
        notifications_actives=_notifications_actives(db),
        smtp=_smtp_affiche(request),
        risque_max_jours=request.app.state.settings.risque_max_jours,
        faux_positif_revue_jours=request.app.state.settings.faux_positif_revue_jours,
        session_idle_minutes=request.app.state.settings.session_idle_minutes,
    )


@router.post("/parametres/sources")
async def sauver_sources(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    form = await request.form()
    set_setting(db, "sources_enabled", {key: key in form for key, _label in SOURCE_LABELS})
    from app.auditlog import record_audit

    record_audit(db, category="parametre", account=user.username, summary="Sources activées enregistrées")
    db.commit()
    return _retour("Sources enregistrées.")


@router.post("/parametres/historique")
async def sauver_historique(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    form = await request.form()
    history = min(100, max(1, int(form.get("history_limit") or 10)))
    set_setting(db, "history_limit", history)
    from app.auditlog import record_audit

    record_audit(db, category="parametre", account=user.username, summary=f"Historique des vérifications : {history}")
    db.commit()
    return _retour("Nombre de vérifications enregistré.")


@router.post("/parametres/glpi-test", response_class=HTMLResponse)
async def tester_glpi(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    await enforce_csrf(request, db)
    require_user(request, db, "admin")
    from app.glpi.errors import GlpiError
    from app.glpi.service import connection_report

    try:
        report = connection_report(request.app.state.settings)
    except GlpiError as exc:
        return HTMLResponse(f'<p class="alert">{exc.message}</p>')
    mode = "démo" if report["mode"] == "demo" else "GLPI"
    return HTMLResponse(
        f'<p class="ok">Connexion {mode} : {report["ordinateurs"]} ordinateurs.</p>'
    )


def _progress(db: Session) -> dict:
    from app.models.sources import SourceRun

    run = db.scalar(select(SourceRun).where(SourceRun.source == "toutes").order_by(SourceRun.id.desc()))
    if run is None:
        return {"texte": "Aucune collecte de sources pour le moment.", "en_cours": False}
    running = run.status == "running" and run.finished_at is None
    return {
        "texte": f"{run.message} ({run.progress_current}/{run.progress_total})",
        "en_cours": running,
    }


@router.get("/mises-a-jour", response_class=HTMLResponse)
def logiciels(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.web.queries import software_rollout

    return render(request, "logiciels.html", lignes=software_rollout(db))


@router.get("/mises-a-jour.csv")
def logiciels_csv(request: Request, db: Session = Depends(get_db)) -> Response:
    import csv
    import io

    require_user(request, db)
    from app.web.queries import software_rollout

    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow(["Logiciel", "Action", "Version cible", "Postes", "Services", "Commande", "Déploiement"])
    for ligne in software_rollout(db):
        writer.writerow(
            [
                ligne["nom"],
                ligne["titre"],
                ligne["cible"],
                ligne["postes"],
                ", ".join(ligne["services"]),
                ligne["commande"],
                ligne["conseil"],
            ]
        )
    return Response(
        content=buffer.getvalue().encode("utf-8-sig"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="logiciels-{_nom_export()}.csv"'},
    )


@router.get("/postes/{glpi_id}/script")
def script_poste(glpi_id: int, request: Request, db: Session = Depends(get_db)) -> Response:
    require_user(request, db, "technicien")
    detail = computer_detail(db, request.app.state.settings, glpi_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Poste introuvable dans la dernière vérification.")
    from app.actions.guides import script_pour
    from app.timeutils import format_gmt

    texte, extension = script_pour(
        detail["computer"].name,
        detail["computer"].os_name or "",
        [item["guide"] for item in detail["actions"]],
        format_gmt(utcnow()),
    )
    from app.history import memoriser_document

    memoriser_document(db, f"poste:{glpi_id}", "script", detail["run_id"], detail["empreinte"])
    return Response(
        content=texte.encode("utf-8"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="poste-{glpi_id}.{extension}"'},
    )


@router.get("/postes/{glpi_id}/fiche.pdf")
def fiche_poste(glpi_id: int, request: Request, db: Session = Depends(get_db)) -> Response:
    require_user(request, db)
    detail = computer_detail(db, request.app.state.settings, glpi_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Poste introuvable dans la dernière vérification.")
    from app.exports.fiche import build_fiche
    from app.timeutils import format_gmt

    payload = build_fiche(
        f"Fiche d'intervention — {detail['computer'].name}",
        f"Service {detail['computer'].group_name or '—'}",
        [
            {"titre": item["action"].title, "duree": item["guide"]["duree"], "redemarrage": item["guide"]["redemarrage"]}
            for item in detail["actions"]
        ],
        format_gmt(utcnow()),
    )
    from app.history import memoriser_document

    memoriser_document(db, f"poste:{glpi_id}", "fiche", detail["run_id"], detail["empreinte"])
    return Response(
        content=payload,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="fiche-poste-{glpi_id}.pdf"'},
    )


@router.get("/fiches/service.pdf")
def fiche_service(request: Request, db: Session = Depends(get_db)) -> Response:
    require_user(request, db)
    service = (request.query_params.get("service") or "").strip()
    if not service:
        raise HTTPException(status_code=404, detail="Service inconnu.")
    from app.actions.guides import decrire, index_guides
    from app.exports.fiche import build_fiche
    from app.glpi.service import visible_run
    from app.models.inventory import ComputerRecord
    from app.timeutils import format_gmt
    from app.web.queries import actions_by_computer

    run = visible_run(db)
    if run is None:
        raise HTTPException(status_code=404, detail="Aucune vérification.")
    grouped = actions_by_computer(db, run)
    guides = index_guides(db)
    lignes = []
    cles = []
    postes = db.scalars(
        select(ComputerRecord).where(ComputerRecord.check_run_id == run.id, ComputerRecord.group_name == service)
    )
    for poste in postes:
        for action in grouped.get(poste.glpi_id, []):
            guide = decrire(db, action, index=guides)
            lignes.append(
                {"titre": f"{poste.name} — {action.title}", "duree": guide["duree"], "redemarrage": guide["redemarrage"]}
            )
            cles.append(action.action_key)
    if not lignes and not db.scalar(
        select(ComputerRecord.id).where(ComputerRecord.check_run_id == run.id, ComputerRecord.group_name == service)
    ):
        raise HTTPException(status_code=404, detail="Service inconnu.")
    from app.history import memoriser_document

    memoriser_document(db, f"service:{service}", "fiche", run.id, "|".join(sorted(cles)))
    payload = build_fiche(f"Fiche d'intervention — {service}", "Service", lignes, format_gmt(utcnow()))
    return Response(
        content=payload,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="fiche-service.pdf"'},
    )


@router.get("/guides", response_class=HTMLResponse)
def guides(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db, "admin")
    from app.actions.guides import LIBELLES
    from app.models.actions import Guide

    return render(
        request,
        "guides.html",
        guides=list(db.scalars(select(Guide).order_by(Guide.methode, Guide.logiciel))),
        methodes=list(LIBELLES.items()),
        message=request.query_params.get("message", ""),
        erreur=request.query_params.get("erreur", ""),
    )


@router.post("/guides")
async def sauver_guide(request: Request, db: Session = Depends(get_db)) -> Response:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    form = await request.form()
    from app.actions.guides import LIBELLES, enregistrer
    from app.models.actions import Guide

    try:
        enregistrer(
            db,
            methode=str(form.get("methode") or ""),
            logiciel=str(form.get("logiciel") or ""),
            etapes=str(form.get("etapes") or ""),
            commande=str(form.get("commande") or ""),
            redemarrage=str(form.get("redemarrage") or "non"),
            duree=str(form.get("duree") or ""),
            lien=str(form.get("lien") or ""),
            verification=str(form.get("verification") or ""),
            acteur=user.username,
        )
    except ValueError as exc:
        return render(
            request,
            "guides.html",
            guides=list(db.scalars(select(Guide).order_by(Guide.methode, Guide.logiciel))),
            methodes=list(LIBELLES.items()),
            message="",
            erreur=str(exc),
            status_code=400,
        )
    return RedirectResponse("/guides?message=Guide enregistré.", status_code=303)


@router.get("/correspondances", response_class=HTMLResponse)
def correspondances(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.actions.mapping import pending_reviews
    from app.sources.catalog import PRODUCTS

    return render(
        request,
        "correspondances.html",
        lignes=pending_reviews(db),
        produits=PRODUCTS,
        message=request.query_params.get("message", ""),
    )


@router.post("/correspondances")
async def decider_correspondance(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "technicien")
    form = await request.form()
    from app.actions.mapping import set_review

    decision = str(form.get("decision") or "")
    try:
        set_review(db, str(form.get("nom") or ""), decision, str(form.get("produit") or ""), account=user.username)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return RedirectResponse("/correspondances?message=Correspondance enregistrée.", status_code=303)


@router.post("/postes/{glpi_id}/alerte")
async def decider_alerte(glpi_id: int, request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "technicien")
    form = await request.form()
    from app.actions.engine import set_alert_disposition

    try:
        set_alert_disposition(
            db,
            product_slug=str(form.get("product_slug") or ""),
            installed_version=str(form.get("installed_version") or ""),
            cve_id=str(form.get("cve_id") or ""),
            status=str(form.get("status") or "nouveau"),
            comment=str(form.get("comment") or ""),
            technician=user.username,
            responsable=str(form.get("responsable") or ""),
            jours=_jours(form.get("jours")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return RedirectResponse(f"/postes/{glpi_id}", status_code=303)


@router.get("/exceptions", response_class=HTMLResponse)
def exceptions(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.exceptions import lister_exceptions

    return render(request, "exceptions.html", exceptions=lister_exceptions(db))


@router.get("/indicateurs", response_class=HTMLResponse)
def indicateurs(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.glpi.service import latest_successful
    from app.indicateurs import vue

    return render(request, "indicateurs.html", vue=vue(db, latest_successful(db)))


@router.get("/exports/direction.pdf")
def export_direction(request: Request, db: Session = Depends(get_db)) -> Response:
    require_user(request, db)
    from app.exports.direction import build_direction
    from app.notifications import signaler_rapport

    payload = build_direction(db, request.app.state.settings)
    signaler_rapport(db, "direction")
    return Response(
        content=payload,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="rapport-direction-{_nom_export()}.pdf"'},
    )


@router.get("/exports/excel")
def export_excel(request: Request, db: Session = Depends(get_db)) -> Response:
    require_user(request, db)
    from app.exports.excel import build_workbook

    payload = build_workbook(db, request.app.state.settings)
    from app.notifications import signaler_rapport

    signaler_rapport(db, "excel")
    return Response(
        content=payload,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="plan-maj-{_nom_export()}.xlsx"'},
    )


@router.get("/exports/pdf")
def export_pdf(request: Request, db: Session = Depends(get_db)) -> Response:
    require_user(request, db)
    from app.exports.pdf import build_pdf

    payload = build_pdf(db, request.app.state.settings)
    from app.notifications import signaler_rapport

    signaler_rapport(db, "pdf")
    return Response(
        content=payload,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="plan-maj-{_nom_export()}.pdf"'},
    )


@router.get("/audit", response_class=HTMLResponse)
def audit(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db, "admin")
    from app.models.audit import AuditEvent

    events = list(db.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(200)))
    return render(request, "audit.html", events=events)


@router.get("/audit.csv")
def audit_csv(request: Request, db: Session = Depends(get_db)) -> Response:
    require_user(request, db, "admin")
    import csv
    import io

    from app.models.audit import AuditEvent
    from app.timeutils import format_gmt

    events = list(db.scalars(select(AuditEvent).order_by(AuditEvent.id)))
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow(["Date GMT", "Compte", "Catégorie", "Résumé", "Détail"])
    for event in events:
        writer.writerow([format_gmt(event.happened_at), event.account, event.category, event.summary, event.detail])
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="audit-{_nom_export()}.csv"'},
    )


@router.get("/compte/securite", response_class=HTMLResponse)
def compte_securite(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    user = require_user(request, db)
    codes = [ligne for ligne in (user.totp_codes_vue or "").splitlines() if ligne.strip()]
    if codes:
        user.totp_codes_vue = ""
        db.commit()
    return render(
        request,
        "compte.html",
        confirme=bool(user.totp_confirmed),
        secret="" if user.totp_confirmed else (user.totp_secret or ""),
        codes=codes,
        obligatoire=user.role == "admin",
    )


@router.post("/compte/totp")
async def activer_totp(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db)
    if not user.totp_confirmed:
        from app.auth.totp import preparer_secret

        preparer_secret(db, user)
    return RedirectResponse("/compte/securite", status_code=303)


@router.post("/compte/totp/confirmer")
async def confirmer_compte_totp(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db)
    form = await request.form()
    from app.auth.totp import confirmer, verifier_totp
    from app.auditlog import record_audit

    if not user.totp_secret or not verifier_totp(user.totp_secret, str(form.get("code") or "")):
        raise HTTPException(status_code=400, detail="Code incorrect.")
    confirmer(db, user)
    record_audit(db, category="compte", account=user.username, summary="Double authentification activée")
    db.commit()
    return RedirectResponse("/compte/securite", status_code=303)


@router.post("/parametres/sessions")
async def couper_sessions(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    from app.auditlog import record_audit
    from app.auth.security import ATTENTE_COOKIE, CSRF_COOKIE, SESSION_COOKIE
    from app.auth.service import destroy_all_sessions
    from app.web.routes import _cookie_kwargs

    record_audit(db, category="compte", account=user.username, summary="Toutes les sessions ont été fermées")
    db.commit()
    destroy_all_sessions(db)
    response = RedirectResponse("/connexion", status_code=303)
    flags = _cookie_kwargs(request, 0)
    for nom in (SESSION_COOKIE, CSRF_COOKIE, ATTENTE_COOKIE):
        response.delete_cookie(nom, path="/", secure=flags["secure"], httponly=True, samesite="strict")
    return response


@router.post("/parametres/risque")
async def sauver_risque(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    form = await request.form()
    from app.actions.risque import DELAIS, POIDS, delais_de_dict, enregistrer_reglages, poids_de_dict
    from app.auditlog import record_audit
    from app.glpi.service import latest_successful
    from app.actions.risque import assurer_risque

    try:
        poids = poids_de_dict({cle: form.get(f"poids_{cle}") for cle in POIDS})
        delais = delais_de_dict({cle: form.get(f"delai_{cle}") for cle in DELAIS})
    except (TypeError, ValueError):
        return _retour("Les poids et les délais doivent être des nombres.")
    enregistrer_reglages(db, poids, delais)
    record_audit(db, category="parametre", account=user.username, summary="Score et délais enregistrés")
    db.commit()
    run = latest_successful(db)
    if run is not None:
        from app.models.risque import ScorePoste

        db.execute(delete(ScorePoste))
        db.commit()
        assurer_risque(db, run)
    return _retour("Score et délais enregistrés.")


@router.get("/retards", response_class=HTMLResponse)
def retards(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    from app.actions.risque import assurer_risque, lister_echeances
    from app.glpi.service import visible_run

    run = visible_run(db)
    if run is None:
        return render(request, "retards.html", lignes=[])
    assurer_risque(db, run)
    return render(request, "retards.html", lignes=lister_echeances(db, run.id))


@router.get("/mes-actions", response_class=HTMLResponse)
def mes_actions(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    user = require_user(request, db)
    from app.actions.risque import assurer_risque
    from app.glpi.service import visible_run
    from app.models.inventory import ComputerRecord
    from app.models.risque import Assignation, Portee
    from app.web.queries import actions_by_computer

    run = visible_run(db)
    if run is None:
        return render(request, "mes_actions.html", lignes=[])
    assurer_risque(db, run)
    grouped = actions_by_computer(db, run)
    postes = list(db.scalars(select(ComputerRecord).where(ComputerRecord.check_run_id == run.id)))
    services = {
        ligne.cle
        for ligne in db.scalars(select(Portee).where(Portee.genre == "service", Portee.responsable == user.username))
    }
    postes_responsable = {
        int(ligne.cle)
        for ligne in db.scalars(select(Portee).where(Portee.genre == "poste", Portee.responsable == user.username))
        if ligne.cle.isdigit()
    }
    postes_assignes = {
        int(ligne.cle)
        for ligne in db.scalars(select(Assignation).where(Assignation.genre == "poste", Assignation.assignee == user.username))
        if ligne.cle.isdigit()
    }
    actions_assignees = {
        ligne.cle
        for ligne in db.scalars(select(Assignation).where(Assignation.genre == "action", Assignation.assignee == user.username))
    }
    lignes = []
    for poste in postes:
        for action in grouped.get(poste.glpi_id, []):
            raisons = []
            if poste.group_name in services or poste.glpi_id in postes_responsable:
                raisons.append("responsable")
            if poste.glpi_id in postes_assignes:
                raisons.append("poste assigné")
            if action.action_key in actions_assignees:
                raisons.append("action assignée")
            if raisons:
                lignes.append(
                    {"glpi_id": poste.glpi_id, "nom": poste.name, "titre": action.title, "raison": ", ".join(raisons)}
                )
    lignes.sort(key=lambda ligne: (ligne["nom"].lower(), ligne["titre"].lower()))
    return render(request, "mes_actions.html", lignes=lignes)


@router.get("/campagnes", response_class=HTMLResponse)
def campagnes(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db)
    return render(request, "campagnes.html", **_contexte_campagnes(request, db))


@router.post("/campagnes")
async def creer_une_campagne(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "technicien")
    form = await request.form()
    from datetime import datetime

    from app.actions.risque import creer_campagne
    from app.glpi.service import visible_run
    from app.models.inventory import ComputerRecord
    from app.web.queries import actions_by_computer

    run = visible_run(db)
    if run is None:
        return RedirectResponse("/campagnes", status_code=303)
    service = str(form.get("service") or "").strip()
    grouped = actions_by_computer(db, run)
    cles = []
    for poste in db.scalars(select(ComputerRecord).where(ComputerRecord.check_run_id == run.id)):
        if service and poste.group_name != service:
            continue
        cles.extend(action.action_key for action in grouped.get(poste.glpi_id, []))
    texte = str(form.get("date_cible") or "").strip()
    date_cible = None
    if texte:
        try:
            date_cible = datetime.strptime(texte, "%Y-%m-%d")
        except ValueError:
            date_cible = None
    creer_campagne(db, str(form.get("titre") or ""), str(form.get("responsable") or ""), date_cible, cles, user.username)
    db.commit()
    return RedirectResponse("/campagnes?message=Campagne créée.", status_code=303)


@router.post("/campagnes/{campagne_id}/cloture")
async def cloturer_campagne(campagne_id: int, request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "technicien")
    from app.auditlog import record_audit
    from app.models.risque import Campagne

    ligne = db.get(Campagne, campagne_id)
    if ligne is None:
        raise HTTPException(status_code=404, detail="Campagne introuvable.")
    ligne.cloturee = 1
    record_audit(db, category="campagne", account=user.username, summary=f"Campagne clôturée : {ligne.titre}")
    db.commit()
    return RedirectResponse("/campagnes?message=Campagne clôturée.", status_code=303)


@router.get("/organisation", response_class=HTMLResponse)
def organisation(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    require_user(request, db, "admin")
    return render(request, "organisation.html", **_contexte_organisation(db, request.query_params.get("message", "")))


@router.post("/organisation")
async def sauver_organisation(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    form = await request.form()
    from app.actions.risque import sauver_portee
    from app.auditlog import record_audit
    from app.glpi.service import latest_successful
    from app.models.risque import ScorePoste

    try:
        sauver_portee(
            db,
            str(form.get("genre") or ""),
            str(form.get("cle") or ""),
            str(form.get("criticite") or ""),
            str(form.get("exposition") or ""),
            str(form.get("responsable") or ""),
        )
    except ValueError as exc:
        return RedirectResponse(f"/organisation?message={exc}", status_code=303)
    record_audit(db, category="organisation", account=user.username, summary=f"Portée {form.get('genre')} {form.get('cle')}")
    db.execute(delete(ScorePoste))
    db.commit()
    run = latest_successful(db)
    if run is not None:
        from app.actions.risque import assurer_risque

        assurer_risque(db, run)
    return RedirectResponse("/organisation?message=Portée enregistrée.", status_code=303)


@router.post("/postes/{glpi_id}/portee")
async def sauver_portee_poste(glpi_id: int, request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    form = await request.form()
    from app.actions.risque import sauver_portee
    from app.auditlog import record_audit
    from app.models.risque import ScorePoste

    sauver_portee(db, "poste", str(glpi_id), str(form.get("criticite") or ""), str(form.get("exposition") or ""), "")
    record_audit(db, category="organisation", account=user.username, summary=f"Portée du poste {glpi_id}")
    db.execute(delete(ScorePoste))
    db.commit()
    return RedirectResponse(f"/postes/{glpi_id}", status_code=303)


@router.post("/postes/{glpi_id}/assignation")
async def assigner(glpi_id: int, request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "technicien")
    form = await request.form()
    from app.actions.risque import sauver_assignation
    from app.auditlog import record_audit

    genre = str(form.get("genre") or "action")
    cle = str(form.get("cle") or glpi_id)
    assignee = str(form.get("assignee") or "")
    sauver_assignation(db, genre, cle, assignee)
    record_audit(db, category="assignation", account=user.username, summary=f"Assignation {genre} {cle}")
    from app.notifications import signaler_assignation

    signaler_assignation(db, glpi_id, genre, cle, assignee)
    db.commit()
    return RedirectResponse(f"/postes/{glpi_id}", status_code=303)


def _contexte_campagnes(request: Request, db: Session) -> dict:
    from app.actions.risque import assurer_risque, progression
    from app.glpi.service import visible_run
    from app.models.inventory import ComputerRecord
    from app.models.risque import Campagne
    from app.web.queries import actions_by_computer

    run = visible_run(db)
    services = []
    ouvertes: set[str] = set()
    if run is not None:
        assurer_risque(db, run)
        services = list(
            db.scalars(
                select(ComputerRecord.group_name)
                .where(ComputerRecord.check_run_id == run.id, ComputerRecord.group_name != "")
                .distinct()
                .order_by(ComputerRecord.group_name)
            )
        )
        for actions in actions_by_computer(db, run).values():
            ouvertes.update(action.action_key for action in actions)
    lignes = []
    for campagne in db.scalars(select(Campagne).order_by(Campagne.id.desc())):
        etat = progression(campagne, ouvertes)
        lignes.append(
            {
                "id": campagne.id,
                "titre": campagne.titre,
                "origine": campagne.origine,
                "responsable": campagne.responsable,
                "date_cible": campagne.date_cible,
                "cloturee": bool(campagne.cloturee),
                **etat,
            }
        )
    return {"campagnes": lignes, "services": services, "message": request.query_params.get("message", "")}


def _contexte_organisation(db: Session, message: str) -> dict:
    from app.actions.risque import CRITICITES, EXPOSITIONS, LIBELLES_CRITICITE, LIBELLES_EXPOSITION
    from app.glpi.service import visible_run
    from app.models.inventory import ComputerRecord
    from app.models.risque import Portee

    run = visible_run(db)
    noms = []
    if run is not None:
        noms = list(
            db.scalars(
                select(ComputerRecord.group_name)
                .where(ComputerRecord.check_run_id == run.id, ComputerRecord.group_name != "")
                .distinct()
                .order_by(ComputerRecord.group_name)
            )
        )
    portees = {(ligne.genre, ligne.cle): ligne for ligne in db.scalars(select(Portee))}
    services = []
    for nom in noms:
        ligne = portees.get(("service", nom))
        services.append(
            {
                "nom": nom,
                "criticite": ligne.criticite if ligne else "",
                "exposition": ligne.exposition if ligne else "",
                "responsable": ligne.responsable if ligne else "",
            }
        )
    return {
        "services": services,
        "message": message,
        "criticites": [(cle, LIBELLES_CRITICITE[cle]) for cle in CRITICITES],
        "expositions": [(cle, LIBELLES_EXPOSITION[cle]) for cle in EXPOSITIONS],
    }


def _notifications_actives(db: Session) -> bool:
    from app.notifications import centre_actif

    return centre_actif(db)


def _smtp_affiche(request: Request) -> dict:
    settings = request.app.state.settings
    return {
        "actif": settings.smtp_enabled,
        "hote": settings.smtp_host or "—",
        "port": settings.smtp_port,
        "expediteur": settings.smtp_from or "—",
        "destinataire": settings.smtp_to or "—",
        "heure": settings.smtp_digest_hour,
        "mot_de_passe": "renseigné" if settings.smtp_password else "non renseigné",
        "tls": settings.smtp_tls,
    }


@router.post("/parametres/notifications")
async def sauver_notifications(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    form = await request.form()
    set_setting(db, "notifications_actives", "notifications" in form)
    from app.auditlog import record_audit

    record_audit(db, category="parametre", account=user.username, summary="Centre de notifications enregistré")
    db.commit()
    return _retour("Centre de notifications enregistré.")


@router.post("/parametres/courriel-test")
async def tester_courriel(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    from app.notifications import file_test

    return _retour(file_test(db, request.app.state.settings, user.username))


def _retour(message: str) -> RedirectResponse:
    from urllib.parse import quote

    return RedirectResponse(f"/parametres?message={quote(message)}", status_code=303)
