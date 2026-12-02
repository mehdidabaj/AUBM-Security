from __future__ import annotations

import json
import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.auth.security import ATTENTE_COOKIE, CSRF_COOKIE, ROLE_RANK, SESSION_COOKIE, new_token
from app.auth.service import AuthError, authenticate, create_user, destroy_session, open_session
from app.web.deps import current_user, enforce_csrf, get_db, require_user

router = APIRouter()
logger = logging.getLogger(__name__)


def _templates(request: Request):
    return request.app.state.templates


def _cookie_kwargs(request: Request, max_age: int) -> dict:
    settings = request.app.state.settings
    return {
        "max_age": max_age,
        "httponly": True,
        "samesite": "strict",
        "secure": bool(settings.https_enabled or settings.session_cookie_secure),
        "path": "/",
    }


def _no_store(response: HTMLResponse) -> HTMLResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


def render(request: Request, name: str, status_code: int = 200, **context) -> HTMLResponse:
    db = request.app.state.SessionLocal()
    verif_en_cours = False
    verif_origine = ""
    non_lues = 0
    crise = None
    try:
        user = current_user(request, db)
        from app.settings_store import get_setting

        verification_automatique = get_setting(db, "verification_automatique", "") if user is not None else ""
        csrf = request.cookies.get(CSRF_COOKIE, "")
        if user is not None:
            from app.auth.service import get_valid_session

            row = get_valid_session(db, request.cookies.get(SESSION_COOKIE))
            if row is not None:
                csrf = row.csrf_token
        if user is not None:
            from app.glpi.service import visible_run

            courant = visible_run(db)
            verif_en_cours = courant is not None and courant.status == "running"
            if verif_en_cours:
                verif_origine = courant.origin
            try:
                from app.notifications import compteur, crise_bandeau

                non_lues = compteur(db, user)
                crise = crise_bandeau(db)
            except Exception:
                non_lues = 0
                crise = None
    finally:
        db.close()
    from app.presentation import ICONES
    from app.timeutils import format_gmt, utcnow
    from app.version import VERSION
    from app.web.queries import SEVERITY_LABELS

    payload = {
        "request": request,
        "user": user,
        "csrf_token": csrf,
        "role_rank": ROLE_RANK,
        "gravites": SEVERITY_LABELS,
        "icones": ICONES,
        "version": VERSION,
        "heure_gmt": format_gmt(utcnow()),
        "verif_en_cours": verif_en_cours,
        "verif_origine": verif_origine,
        "donnees_exemple": _donnees_exemple(request),
        "verification_automatique": verification_automatique,
        "https_actif": bool(request.app.state.settings.https_enabled),
        "non_lues": non_lues,
        "crise": crise,
        "risque_max_jours": request.app.state.settings.risque_max_jours,
    }
    payload.update(context)
    response = _templates(request).TemplateResponse(request, name, payload, status_code=status_code)
    if csrf:
        response.set_cookie(CSRF_COOKIE, csrf, **_cookie_kwargs(request, 3600))
    return _no_store(response)


def _donnees_exemple(request: Request) -> bool:
    settings = request.app.state.settings
    return not (settings.glpi_app_token.strip() and settings.glpi_user_token.strip())


def login_page(request: Request, error: str | None = None, status_code: int = 200) -> HTMLResponse:
    from app.version import VERSION

    token = new_token()
    response = _templates(request).TemplateResponse(
        request,
        "login.html",
        {
            "request": request,
            "user": None,
            "csrf_token": token,
            "error": error,
            "donnees_exemple": _donnees_exemple(request),
            "version": VERSION,
        },
        status_code=status_code,
    )
    response.set_cookie(CSRF_COOKIE, token, **_cookie_kwargs(request, 3600))
    return _no_store(response)


@router.get("/sante")
def sante() -> dict[str, str]:
    return {"statut": "ok"}


@router.get("/connexion", response_class=HTMLResponse)
def login_form(request: Request) -> HTMLResponse:
    db = request.app.state.SessionLocal()
    try:
        if current_user(request, db) is not None:
            return RedirectResponse("/", status_code=303)
    finally:
        db.close()
    return login_page(request)


@router.post("/connexion")
async def login_submit(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    await enforce_csrf(request, db)
    form = await request.form()
    username = str(form.get("username") or "")
    password = str(form.get("password") or "")
    try:
        user = authenticate(db, username, password)
    except AuthError as exc:
        return login_page(request, exc.message, status_code=401)
    from app.auth.totp import preparer_secret, totp_requis

    if totp_requis(user):
        secret = preparer_secret(db, user) if not user.totp_confirmed else ""
        row = open_session(db, user, request.app.state.settings.session_hours, pending=True)
        response = _page_totp(request, secret=secret)
        response.set_cookie(ATTENTE_COOKIE, row.id, **_cookie_kwargs(request, 300))
        return response
    return _ouvrir(request, db, user)


def _ouvrir(request: Request, db: Session, user) -> RedirectResponse:
    hours = request.app.state.settings.session_hours
    row = open_session(db, user, hours)
    response = RedirectResponse("/", status_code=303)
    lifetime = hours * 3600
    response.set_cookie(SESSION_COOKIE, row.id, **_cookie_kwargs(request, lifetime))
    response.set_cookie(CSRF_COOKIE, row.csrf_token, **_cookie_kwargs(request, lifetime))
    return response


def _page_totp(request: Request, *, secret: str = "", error: str = "", status_code: int = 200) -> HTMLResponse:
    from app.version import VERSION

    token = request.cookies.get(CSRF_COOKIE) or new_token()
    response = _templates(request).TemplateResponse(
        request,
        "totp.html",
        {
            "request": request,
            "csrf_token": token,
            "error": error,
            "secret": secret,
            "version": VERSION,
            "donnees_exemple": _donnees_exemple(request),
        },
        status_code=status_code,
    )
    response.set_cookie(CSRF_COOKIE, token, **_cookie_kwargs(request, 3600))
    return _no_store(response)


@router.post("/connexion/totp")
async def confirmer_totp(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    from datetime import timedelta

    from app.auth.service import get_pending_session
    from app.auth.totp import confirmer, consommer_code_secours, verifier_totp
    from app.models import User
    from app.timeutils import utcnow

    await enforce_csrf(request, db)
    row = get_pending_session(db, request.cookies.get(ATTENTE_COOKIE))
    if row is None:
        return _page_totp(request, error="La vérification a expiré. Reconnectez-vous.", status_code=401)
    user = db.get(User, row.user_id)
    form = await request.form()
    code = str(form.get("code") or "")
    if user is None or not (verifier_totp(user.totp_secret, code) or consommer_code_secours(db, user, code)):
        secret = "" if user is None or user.totp_confirmed else user.totp_secret
        return _page_totp(request, secret=secret, error="Code incorrect.", status_code=401)
    try:
        premiere = not user.totp_confirmed
        if premiere:
            confirmer(db, user)
        row.pending = 0
        hours = request.app.state.settings.session_hours
        row.expires_at = utcnow() + timedelta(hours=hours)
        row.last_seen = utcnow()
        db.commit()
    except HTTPException:
        raise
    except Exception as exc:
        return _echec_totp(request, db, user, exc)
    codes_en_attente = bool((user.totp_codes_vue or "").strip())
    cible = "/compte/securite" if premiere or codes_en_attente else "/"
    response = RedirectResponse(cible, status_code=303)
    lifetime = hours * 3600
    response.set_cookie(SESSION_COOKIE, row.id, **_cookie_kwargs(request, lifetime))
    response.set_cookie(CSRF_COOKIE, row.csrf_token, **_cookie_kwargs(request, lifetime))
    response.delete_cookie(ATTENTE_COOKIE, path="/", secure=_cookie_kwargs(request, 0)["secure"], httponly=True, samesite="strict")
    return response


def _echec_totp(request: Request, db: Session, user, exc: Exception) -> HTMLResponse:
    logger.exception("Confirmation du code TOTP impossible")
    try:
        db.rollback()
    except Exception:
        logger.exception("Annulation de la confirmation TOTP impossible")
    secret = ""
    try:
        if user is not None and not user.totp_confirmed:
            secret = user.totp_secret or ""
    except Exception:
        secret = ""
    return _page_totp(
        request,
        secret=secret,
        error=f"La vérification n'a pas abouti ({type(exc).__name__}). Réessayez.",
        status_code=500,
    )


@router.post("/deconnexion")
async def logout(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    await enforce_csrf(request, db)
    destroy_session(db, request.cookies.get(SESSION_COOKIE))
    response = RedirectResponse("/connexion", status_code=303)
    cookie_flags = _cookie_kwargs(request, 0)
    response.delete_cookie(
        SESSION_COOKIE,
        path="/",
        secure=cookie_flags["secure"],
        httponly=True,
        samesite="strict",
    )
    response.delete_cookie(
        CSRF_COOKIE,
        path="/",
        secure=cookie_flags["secure"],
        httponly=True,
        samesite="strict",
    )
    return response


@router.post("/comptes", response_class=HTMLResponse)
async def create_account(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    await enforce_csrf(request, db)
    user = require_user(request, db, "admin")
    form = await request.form()
    try:
        create_user(
            db,
            str(form.get("username") or ""),
            str(form.get("password") or ""),
            str(form.get("role") or "lecture"),
            actor=user.username,
        )
    except AuthError as exc:
        raise HTTPException(status_code=400, detail=exc.message) from exc
    return HTMLResponse("Compte créé.", status_code=201)


@router.post("/verification")
async def launch_verification(request: Request, db: Session = Depends(get_db)):
    await enforce_csrf(request, db)
    require_user(request, db, "technicien")
    if request.headers.get("hx-request"):
        from app.glpi.service import start_verification, verification_view

        start_verification(request.app, db)
        return render(
            request,
            "verification_fragment.html",
            progression=verification_view(db, suivre=True, settings=request.app.state.settings),
        )
    from app.glpi.errors import GlpiError
    from app.glpi.service import run_verification

    try:
        run = run_verification(db, request.app.state.settings)
    except GlpiError as exc:
        raise HTTPException(status_code=502, detail=exc.message) from exc
    return JSONResponse(
        {
            "id": run.id,
            "ordinateurs": run.computer_count,
            "resume": json.loads(run.summary_json or "{}"),
        }
    )


@router.post("/verification/annuler")
async def annuler_verification(request: Request, db: Session = Depends(get_db)):
    await enforce_csrf(request, db)
    require_user(request, db, "technicien")
    from app.glpi.service import cancel_verification, verification_view

    cancel_verification(db)
    if request.headers.get("hx-request"):
        return render(
            request,
            "verification_fragment.html",
            progression=verification_view(db, suivre=True, settings=request.app.state.settings),
        )
    return RedirectResponse("/", status_code=303)


@router.get("/verification/progression", response_class=HTMLResponse)
def verification_progression(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    user = require_user(request, db)
    from app.glpi.service import verification_view

    settings = request.app.state.settings
    leger = verification_view(db, suivre=True, settings=settings, avec_postes=False)
    demande_lus = request.query_params.get("lus")
    demande_logiciels = request.query_params.get("logiciels")
    demande_etat = request.query_params.get("etat")
    change = (
        demande_lus is None
        or demande_logiciels is None
        or demande_etat is None
        or demande_lus != str(leger["lus"])
        or demande_logiciels != str(leger["logiciels"])
        or demande_etat != leger["etat"]
    )
    progression = verification_view(db, suivre=True, settings=settings) if change else leger
    # Fragment seul : le rendu complet relit les notifications et double la file d'attente SQLite.
    if not progression["en_cours"]:
        # Remplacer tout le bloc (bouton Arrêter inclus) et l'état du bandeau, sinon l'écran reste figé.
        from app.auth.security import CSRF_COOKIE
        from app.auth.service import get_valid_session

        csrf = request.cookies.get(CSRF_COOKIE, "")
        row = get_valid_session(db, request.cookies.get(SESSION_COOKIE))
        if row is not None:
            csrf = row.csrf_token
        response = _templates(request).TemplateResponse(
            request,
            "verification_fragment.html",
            {
                "request": request,
                "progression": progression,
                "user": user,
                "role_rank": ROLE_RANK,
                "csrf_token": csrf,
                "verif_en_cours": False,
                "verif_origine": "",
            },
        )
        response.headers["HX-Retarget"] = "#verif-lancement"
        response.headers["HX-Reswap"] = "outerHTML"
        return _no_store(response)
    response = _templates(request).TemplateResponse(
        request,
        "verification_poll.html",
        {"request": request, "progression": progression, "rafraichir": change},
    )
    return _no_store(response)
