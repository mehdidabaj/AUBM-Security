"""Comptes, mots de passe et sessions."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

from app.db import now_text

ROLES = ("admin", "lecture")
LOCK_THRESHOLD = 5
LOCK_MINUTES = 15
MIN_PASSWORD_LENGTH = 12
COMMON = frozenset(
    {"password", "motdepasse", "azertyazerty", "123456789012", "administrateur", "changeme1234", "glpi-maj-web"}
)
_SCRYPT = {"n": 2**14, "r": 8, "p": 1}


class AuthError(Exception):
    pass


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, dklen=32, **_SCRYPT)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str) -> bool:
    if stored.startswith("scrypt$"):
        try:
            _, salt_text, digest_text = stored.split("$", 2)
            salt = base64.b64decode(salt_text)
            expected = base64.b64decode(digest_text)
        except ValueError:
            return False
        digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, dklen=len(expected), **_SCRYPT)
        return hmac.compare_digest(digest, expected)
    if stored.startswith(("$2a$", "$2b$", "$2y$")):
        # Mots de passe des anciennes versions (bcrypt).
        try:
            import bcrypt
        except ImportError:
            return False
        try:
            return bcrypt.checkpw(password.encode("utf-8"), stored.encode("utf-8"))
        except ValueError:
            return False
    return False


def check_new_password(password: str, username: str = "") -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AuthError(f"Le mot de passe doit contenir au moins {MIN_PASSWORD_LENGTH} caractères.")
    if password.casefold() in COMMON or (username and password.casefold() == username.casefold()):
        raise AuthError("Ce mot de passe est trop courant.")


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _text(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def create_user(connection: sqlite3.Connection, username: str, password: str, role: str) -> None:
    username = username.strip()
    if not username:
        raise AuthError("L'identifiant est obligatoire.")
    if role not in ROLES:
        raise AuthError("Rôle inconnu.")
    check_new_password(password, username)
    exists = connection.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
    if exists:
        raise AuthError("Cet identifiant existe déjà.")
    connection.execute(
        "INSERT INTO users(username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
        (username, hash_password(password), role, now_text()),
    )
    connection.commit()


def set_password(connection: sqlite3.Connection, user_id: int, password: str) -> None:
    row = connection.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise AuthError("Compte introuvable.")
    check_new_password(password, row["username"])
    connection.execute(
        "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?",
        (hash_password(password), user_id),
    )
    connection.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    connection.commit()


def authenticate(connection: sqlite3.Connection, username: str, password: str) -> sqlite3.Row:
    row = connection.execute("SELECT * FROM users WHERE username = ?", (username.strip(),)).fetchone()
    now = datetime.now(timezone.utc)
    if row is None:
        verify_password(password, hash_password("leurre-pour-le-temps-de-reponse"))
        raise AuthError("Identifiant ou mot de passe incorrect.")
    if not row["active"]:
        raise AuthError("Ce compte est désactivé.")
    locked = _parse(row["locked_until"])
    if locked and locked > now:
        raise AuthError("Compte verrouillé après 5 essais. Réessayez dans 15 minutes.")
    if not verify_password(password, row["password_hash"]):
        attempts = (0 if locked else row["failed_attempts"]) + 1
        lock = _text(now + timedelta(minutes=LOCK_MINUTES)) if attempts >= LOCK_THRESHOLD else None
        connection.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
            (0 if lock else attempts, lock, row["id"]),
        )
        connection.commit()
        raise AuthError("Identifiant ou mot de passe incorrect.")
    new_hash = row["password_hash"]
    if not new_hash.startswith("scrypt$"):
        new_hash = hash_password(password)
    connection.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL, password_hash = ? WHERE id = ?",
        (new_hash, row["id"]),
    )
    connection.commit()
    return row


def open_session(connection: sqlite3.Connection, user_id: int, hours: int) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    connection.execute("DELETE FROM sessions WHERE expires_at < ?", (_text(now),))
    connection.execute(
        "INSERT INTO sessions(token, user_id, csrf, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
        (token, user_id, secrets.token_urlsafe(24), _text(now), _text(now + timedelta(hours=hours))),
    )
    connection.commit()
    return token


def session_user(connection: sqlite3.Connection, token: str | None) -> sqlite3.Row | None:
    if not token:
        return None
    row = connection.execute(
        "SELECT users.id, users.username, users.role, users.active, sessions.csrf, sessions.expires_at, sessions.token "
        "FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.token = ?",
        (token,),
    ).fetchone()
    if row is None or not row["active"]:
        return None
    expires = _parse(row["expires_at"])
    if expires is None or expires < datetime.now(timezone.utc):
        connection.execute("DELETE FROM sessions WHERE token = ?", (token,))
        connection.commit()
        return None
    return row


def close_session(connection: sqlite3.Connection, token: str | None) -> None:
    if token:
        connection.execute("DELETE FROM sessions WHERE token = ?", (token,))
        connection.commit()


def tokens_equal(left: str | None, right: str | None) -> bool:
    if not left or not right:
        return False
    return hmac.compare_digest(left.encode(), right.encode())
