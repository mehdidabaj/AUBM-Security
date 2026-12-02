"""Commandes d'administration : python -m app.cli <commande>."""

from __future__ import annotations

import argparse
import secrets
import sys

from app import auth, verification
from app.config import load_settings
from app.db import connect, upgrade


def _generated_password() -> str:
    return secrets.token_urlsafe(12)


def cmd_upgrade() -> int:
    settings = load_settings()
    messages = upgrade(settings.database_path)
    for message in messages:
        print(message)
    print(f"Base prête : {settings.database_path}")
    return 0


def cmd_create_admin() -> int:
    settings = load_settings()
    upgrade(settings.database_path)
    connection = connect(settings.database_path)
    try:
        exists = connection.execute("SELECT username FROM users WHERE role = 'admin' AND active = 1 LIMIT 1").fetchone()
        if exists:
            print(f"Un administrateur existe déjà ({exists['username']}). Rien à faire.")
            return 0
        password = settings.admin_password or _generated_password()
        try:
            auth.create_user(connection, settings.admin_user, password, "admin")
        except auth.AuthError as error:
            if settings.admin_password:
                print(f"ADMIN_PASSWORD refusé ({error}). Un mot de passe est généré à la place.")
                password = _generated_password()
                auth.create_user(connection, settings.admin_user, password, "admin")
            else:
                raise
        print(f"Administrateur créé : {settings.admin_user}")
        if not settings.admin_password or password != settings.admin_password:
            print(f"Mot de passe provisoire (à changer après la connexion) : {password}")
        return 0
    finally:
        connection.close()


def cmd_reset_password(username: str) -> int:
    settings = load_settings()
    upgrade(settings.database_path)
    connection = connect(settings.database_path)
    try:
        row = connection.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            print(f"Compte introuvable : {username}", file=sys.stderr)
            return 1
        password = _generated_password()
        auth.set_password(connection, row["id"], password)
        connection.execute("UPDATE users SET active = 1 WHERE id = ?", (row["id"],))
        connection.commit()
        print(f"Nouveau mot de passe de {username} (à changer après la connexion) : {password}")
        return 0
    finally:
        connection.close()


def cmd_verifier() -> int:
    settings = load_settings()
    upgrade(settings.database_path)
    started, verification_id = verification.start(settings, "ligne de commande", background=False)
    if not started:
        print("Une vérification est déjà en cours.")
        return 1
    connection = connect(settings.database_path)
    try:
        row = connection.execute("SELECT status, message FROM verifications WHERE id = ?", (verification_id,)).fetchone()
    finally:
        connection.close()
    print(f"{row['status']} : {row['message']}")
    return 0 if row["status"] == "terminee" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("upgrade", help="Crée ou met à jour la base (reprend les comptes d'une ancienne base)")
    sub.add_parser("create-admin", help="Crée l'administrateur s'il n'en existe aucun")
    reset = sub.add_parser("reset-password", help="Donne un nouveau mot de passe à un compte")
    reset.add_argument("username")
    sub.add_parser("verifier", help="Lance une vérification et attend la fin")
    args = parser.parse_args(argv)
    if args.command == "upgrade":
        return cmd_upgrade()
    if args.command == "create-admin":
        return cmd_create_admin()
    if args.command == "reset-password":
        return cmd_reset_password(args.username)
    return cmd_verifier()


if __name__ == "__main__":
    raise SystemExit(main())
