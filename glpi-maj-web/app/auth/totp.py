"""Double authentification TOTP (RFC 6238) et codes de secours."""

from __future__ import annotations

import binascii
import hashlib
import hmac
import secrets
import struct
import time
from base64 import b32decode, b32encode

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.auth import BackupCode, User
from app.timeutils import utcnow

_STEP = 30
_DIGITS = 6
_CODES = 8


def nouveau_secret() -> str:
    return b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def code_actuel(secret: str, moment: float | None = None) -> str:
    return _code(secret, int(moment if moment is not None else time.time()))


def verifier_totp(secret: str, saisi: str, moment: float | None = None) -> bool:
    # isdigit() accepte des chiffres non ASCII. compare_digest lève alors TypeError
    # et la page devenait une erreur interne.
    propre = "".join(ch for ch in (saisi or "") if "0" <= ch <= "9")
    if len(propre) != _DIGITS or not secret:
        return False
    maintenant = int(moment if moment is not None else time.time())
    try:
        attendus = [_code(secret, maintenant + decalage) for decalage in (-_STEP, 0, _STEP)]
    except binascii.Error:
        return False
    for attendu in attendus:
        try:
            if hmac.compare_digest(attendu, propre):
                return True
        except TypeError:
            return False
    return False


def preparer_secret(db: Session, user: User) -> str:
    if not user.totp_secret:
        user.totp_secret = nouveau_secret()
        user.totp_confirmed = 0
        db.commit()
    return user.totp_secret


def confirmer(db: Session, user: User) -> list[str]:
    """Prépare la confirmation. L'appelant valide la transaction."""
    user.totp_confirmed = 1
    codes = regenerer_codes(db, user)
    user.totp_codes_vue = "\n".join(codes)
    return codes


def regenerer_codes(db: Session, user: User) -> list[str]:
    db.query(BackupCode).filter(BackupCode.user_id == user.id).delete()
    clairs = []
    for _ in range(_CODES):
        clair = secrets.token_hex(4)
        clairs.append(clair)
        db.add(BackupCode(user_id=user.id, code_hash=_empreinte(clair), created_at=utcnow()))
    db.flush()
    return clairs


def consommer_code_secours(db: Session, user: User, saisi: str) -> bool:
    propre = "".join(ch for ch in (saisi or "").lower() if ch in "0123456789abcdef")
    if len(propre) < 8:
        return False
    empreinte = _empreinte(propre)
    ligne = db.scalar(
        select(BackupCode).where(
            BackupCode.user_id == user.id,
            BackupCode.code_hash == empreinte,
            BackupCode.used_at.is_(None),
        )
    )
    if ligne is None:
        return False
    ligne.used_at = utcnow()
    db.commit()
    return True


def totp_requis(user: User) -> bool:
    return user.role == "admin" or bool(user.totp_confirmed)


def _sha1():
    # TOTP est défini avec HMAC-SHA1. usedforsecurity=False le laisse calculable
    # quand OpenSSL réserve SHA-1 aux emplois non sécurisés : sinon la confirmation
    # lève ValueError et le navigateur n'affiche qu'une erreur interne.
    return hashlib.sha1(usedforsecurity=False)


def _code(secret: str, moment: int) -> str:
    compteur = int(moment // _STEP)
    digest = hmac.new(_secret_bytes(secret), struct.pack(">Q", compteur), _sha1).digest()
    offset = digest[-1] & 0x0F
    morceau = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(morceau % (10**_DIGITS)).zfill(_DIGITS)


def _secret_bytes(secret: str) -> bytes:
    texte = "".join(ch for ch in secret.upper() if ch.isalnum())
    texte += "=" * ((8 - len(texte) % 8) % 8)
    return b32decode(texte, casefold=True)


def _empreinte(clair: str) -> str:
    return hashlib.sha256(clair.encode("utf-8")).hexdigest()
