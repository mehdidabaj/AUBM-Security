from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.security import (
    COMMUNS,
    LOCK_MINUTES,
    LOCK_THRESHOLD,
    MIN_PASSWORD_LENGTH,
    ROLES,
    hash_password,
    new_token,
    verify_password,
    verify_password_dummy,
)
from app.models import SessionToken, User
from app.timeutils import utcnow


def verifier_mot_de_passe(password: str, username: str = "") -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AuthError(f"Le mot de passe doit contenir au moins {MIN_PASSWORD_LENGTH} caractères.")
    if password.casefold() in COMMUNS or (username and password.casefold() == username.casefold()):
        raise AuthError("Ce mot de passe est trop courant.")


class AuthError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def create_user(db: Session, username: str, password: str, role: str, actor: str = "système") -> User:
    username = username.strip()
    if not username:
        raise AuthError("L'identifiant est obligatoire.")
    if role not in ROLES:
        raise AuthError("Rôle inconnu.")
    verifier_mot_de_passe(password, username)
    existing = db.scalar(select(User).where(User.username == username))
    if existing is not None:
        raise AuthError("Cet identifiant existe déjà.")
    user = User(
        username=username,
        password_hash=hash_password(password),
        role=role,
        failed_attempts=0,
        created_at=utcnow(),
    )
    db.add(user)
    from app.auditlog import record_audit

    record_audit(db, category="compte", account=actor or "système", summary=f"Compte créé : {username} ({role})")
    db.commit()
    db.refresh(user)
    return user


def authenticate(db: Session, username: str, password: str) -> User:
    user = db.scalar(select(User).where(User.username == username.strip()))
    now = utcnow()
    if user is not None and user.locked_until is not None:
        if user.locked_until > now:
            raise AuthError("Compte verrouillé. Réessayez plus tard.")
        user.failed_attempts = 0
        user.locked_until = None
    if user is None:
        verify_password_dummy(password)
        raise AuthError("Identifiant ou mot de passe incorrect.")
    if not verify_password(password, user.password_hash):
        user.failed_attempts += 1
        if user.failed_attempts >= LOCK_THRESHOLD:
            user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
        db.commit()
        raise AuthError("Identifiant ou mot de passe incorrect.")
    user.failed_attempts = 0
    user.locked_until = None
    db.commit()
    return user


def open_session(db: Session, user: User, hours: int, *, pending: bool = False) -> SessionToken:
    now = utcnow()
    db.query(SessionToken).filter(SessionToken.user_id == user.id, SessionToken.expires_at < now).delete()
    duree = timedelta(minutes=5) if pending else timedelta(hours=hours)
    row = SessionToken(
        id=new_token(),
        user_id=user.id,
        csrf_token=new_token(),
        created_at=now,
        expires_at=now + duree,
        pending=1 if pending else 0,
        last_seen=None if pending else now,
    )
    db.add(row)
    db.commit()
    return row


def get_valid_session(db: Session, session_id: str | None) -> SessionToken | None:
    if not session_id:
        return None
    row = db.get(SessionToken, session_id)
    if row is None or row.pending:
        return None
    now = utcnow()
    if row.expires_at <= now:
        db.delete(row)
        db.commit()
        return None
    if row.last_seen is None:
        row.last_seen = now
        db.commit()
        return row
    if now - row.last_seen > timedelta(minutes=_inactivite_minutes()):
        db.delete(row)
        db.commit()
        return None
    if (now - row.last_seen).total_seconds() >= 60:
        row.last_seen = now
        db.commit()
    return row


def get_pending_session(db: Session, session_id: str | None) -> SessionToken | None:
    if not session_id:
        return None
    row = db.get(SessionToken, session_id)
    if row is None or not row.pending or row.expires_at <= utcnow():
        return None
    return row


def destroy_all_sessions(db: Session) -> int:
    nombre = db.query(SessionToken).delete()
    db.commit()
    return int(nombre or 0)


def _inactivite_minutes() -> int:
    from app.config import load_settings

    return max(1, int(load_settings().session_idle_minutes))


def destroy_session(db: Session, session_id: str | None) -> None:
    if not session_id:
        return
    row = db.get(SessionToken, session_id)
    if row is not None:
        db.delete(row)
        db.commit()
