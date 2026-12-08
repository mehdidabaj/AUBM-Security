"""Base SQLite (bibliothèque standard), schéma et conversion d'une base des anciennes versions."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "1"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'lecture')),
    active INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS postes (
    glpi_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    grp TEXT NOT NULL DEFAULT '',
    os_name TEXT NOT NULL DEFAULT '',
    os_version TEXT NOT NULL DEFAULT '',
    os_build TEXT NOT NULL DEFAULT '',
    date_mod TEXT NOT NULL DEFAULT '',
    software_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bulletins (
    reference TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL,
    published TEXT,
    revised TEXT,
    index_revised TEXT,
    closed TEXT,
    cves_json TEXT NOT NULL DEFAULT '[]',
    systems_json TEXT NOT NULL DEFAULT '[]',
    detail_ok INTEGER NOT NULL DEFAULT 1,
    error TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'certfr',
    doublon TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    step TEXT NOT NULL DEFAULT '',
    done INTEGER NOT NULL DEFAULT 0,
    total INTEGER NOT NULL DEFAULT 0,
    percent INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    stop_requested INTEGER NOT NULL DEFAULT 0,
    started_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS results (
    reference TEXT NOT NULL,
    glpi_id INTEGER NOT NULL,
    status TEXT NOT NULL,
    software TEXT NOT NULL,
    version TEXT NOT NULL,
    product TEXT NOT NULL,
    ranges TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    verification_id INTEGER NOT NULL,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    glpi_id INTEGER NOT NULL,
    poste TEXT NOT NULL,
    grp TEXT NOT NULL DEFAULT '',
    reference TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    software TEXT NOT NULL,
    old_version TEXT NOT NULL DEFAULT '',
    new_version TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    exploitee INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS changes_at ON changes(at);
CREATE INDEX IF NOT EXISTS changes_poste ON changes(glpi_id);
CREATE TABLE IF NOT EXISTS msrc_months (
    month TEXT PRIMARY KEY,
    released TEXT NOT NULL,
    revised TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS msrc (
    month TEXT NOT NULL,
    build INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    kb TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (month, build)
);
CREATE TABLE IF NOT EXISTS office_builds (
    released TEXT NOT NULL,
    channel TEXT NOT NULL,
    version TEXT NOT NULL,
    major INTEGER NOT NULL,
    minor INTEGER NOT NULL,
    PRIMARY KEY (released, channel, major)
);
CREATE INDEX IF NOT EXISTS results_reference ON results(reference);
CREATE INDEX IF NOT EXISTS results_poste ON results(glpi_id);
CREATE INDEX IF NOT EXISTS results_status ON results(status);
"""


def now_text() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(str(path), timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=30000")
    connection.execute("PRAGMA journal_mode=WAL")
    return connection


def get_meta(connection: sqlite3.Connection, key: str, default: str = "") -> str:
    row = connection.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_meta(connection: sqlite3.Connection, key: str, value: str) -> None:
    connection.execute(
        "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


def _tables(connection: sqlite3.Connection) -> set[str]:
    return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def _is_current(path: Path) -> bool:
    connection = sqlite3.connect(str(path), timeout=30)
    try:
        tables = _tables(connection)
        if not tables:
            return True
        if "meta" not in tables:
            return False
        row = connection.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        return bool(row) and row[0] == SCHEMA_VERSION
    finally:
        connection.close()


def _old_users(path: Path) -> list[tuple[str, str, str]]:
    connection = sqlite3.connect(str(path), timeout=30)
    try:
        if "users" not in _tables(connection):
            return []
        columns = {row[1] for row in connection.execute("PRAGMA table_info(users)")}
        if not {"username", "password_hash"} <= columns:
            return []
        role_column = "role" if "role" in columns else "'lecture'"
        rows = connection.execute(f"SELECT username, password_hash, {role_column} FROM users").fetchall()
        try:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.DatabaseError:
            pass
        return [(str(name), str(hashed), "admin" if str(role) == "admin" else "lecture") for name, hashed, role in rows]
    finally:
        connection.close()


def upgrade(path: Path) -> list[str]:
    """Crée ou met à jour le schéma. Une base d'une ancienne version est mise de côté (jamais supprimée)
    et seuls les comptes sont repris. Renvoie des messages à afficher."""
    messages: list[str] = []
    path.parent.mkdir(parents=True, exist_ok=True)
    users: list[tuple[str, str, str]] = []
    if path.exists() and path.stat().st_size > 0 and not _is_current(path):
        users = _old_users(path)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        kept = path.with_name(f"{path.stem}-avant-version-simple-{stamp}{path.suffix}")
        path.rename(kept)
        for suffix in ("-wal", "-shm"):
            extra = Path(str(path) + suffix)
            if extra.exists():
                extra.rename(Path(str(kept) + suffix))
        messages.append(f"Ancienne base mise de côté : {kept}")
        messages.append(f"Comptes repris : {len(users)}")
    connection = connect(path)
    try:
        connection.executescript(SCHEMA)
        # Colonnes ajoutées après la première version simple.
        columns = {row[1] for row in connection.execute("PRAGMA table_info(results)")}
        if "target" not in columns:
            connection.execute("ALTER TABLE results ADD COLUMN target TEXT NOT NULL DEFAULT ''")
        columns = {row[1] for row in connection.execute("PRAGMA table_info(bulletins)")}
        if "source" not in columns:
            connection.execute("ALTER TABLE bulletins ADD COLUMN source TEXT NOT NULL DEFAULT 'certfr'")
        if "doublon" not in columns:
            connection.execute("ALTER TABLE bulletins ADD COLUMN doublon TEXT NOT NULL DEFAULT ''")
        # CISA KEV n'est plus une source : table et réglages retirés.
        connection.execute("DROP TABLE IF EXISTS kev")
        connection.execute("DELETE FROM meta WHERE key IN ('kev_mis_a_jour', 'kev_erreur', 'echecs_kev', 'pause_kev')")
        set_meta(connection, "schema_version", SCHEMA_VERSION)
        for username, password_hash, role in users:
            connection.execute(
                "INSERT OR IGNORE INTO users(username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (username, password_hash, role, now_text()),
            )
        # Une vérification « en cours » au démarrage ne peut plus avancer : elle est close.
        connection.execute(
            "UPDATE verifications SET status = 'interrompue', finished_at = ?, "
            "message = 'Interrompue par un redémarrage du service.' WHERE status = 'en_cours'",
            (now_text(),),
        )
        connection.commit()
    finally:
        connection.close()
    return messages


def loads(text: str | None, default):
    if not text:
        return default
    try:
        return json.loads(text)
    except ValueError:
        return default


def dumps(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)
