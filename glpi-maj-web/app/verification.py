"""Vérification lancée à la main : CERT-FR, puis GLPI, puis comparaison des versions.

Elle tourne dans un fil d'exécution du service web : l'interface reste utilisable pendant ce temps.
Une seule vérification à la fois. Chaque étape écrit en une transaction : une erreur ne laisse
jamais la base à moitié écrite.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app import cccs, certfr, editeurs, kev, msrc, office
from app.config import Settings
from app.versions import compare_versions
from app.db import connect, dumps, get_meta, loads, now_text, set_meta
from app.glpi import GlpiClient, GlpiError
from app.matching import normalize_name, A_VERIFIER, TOUCHE, Matcher, load_catalog, select_versions
from app.versions import version_key

logger = logging.getLogger(__name__)
DATA_DIR = Path(__file__).resolve().parent / "data"
_lock = threading.Lock()
# À augmenter quand la lecture de GLPI change : la vérification suivante relit alors tout le parc.
COLLECT_VERSION = "2"


class Stopped(Exception):
    pass


def current(connection: sqlite3.Connection) -> sqlite3.Row | None:
    return connection.execute("SELECT * FROM verifications ORDER BY id DESC LIMIT 1").fetchone()


def running(connection: sqlite3.Connection) -> sqlite3.Row | None:
    return connection.execute("SELECT * FROM verifications WHERE status = 'en_cours' ORDER BY id DESC LIMIT 1").fetchone()


def start(settings: Settings, username: str, *, background: bool = True) -> tuple[bool, int]:
    """Lance une vérification. Renvoie (lancée, identifiant). Si une vérification tourne déjà, (False, son id)."""
    with _lock:
        connection = connect(settings.database_path)
        try:
            if connection.in_transaction:
                connection.commit()  # réglage écrit juste avant : on le valide d'abord
            connection.execute("BEGIN IMMEDIATE")
            active = running(connection)
            if active is not None:
                connection.rollback()
                return False, active["id"]
            cursor = connection.execute(
                "INSERT INTO verifications(started_at, status, step, started_by) VALUES (?, 'en_cours', ?, ?)",
                (now_text(), "Démarrage", username),
            )
            verification_id = int(cursor.lastrowid)
            connection.commit()
        finally:
            connection.close()
    if background:
        thread = threading.Thread(target=run, args=(settings, verification_id), name="verification", daemon=True)
        thread.start()
    else:
        run(settings, verification_id)
    return True, verification_id


def request_stop(connection: sqlite3.Connection) -> bool:
    active = running(connection)
    if active is None:
        return False
    connection.execute("UPDATE verifications SET stop_requested = 1 WHERE id = ?", (active["id"],))
    connection.commit()
    return True


class _Progress:
    def __init__(self, connection: sqlite3.Connection, verification_id: int):
        self.connection = connection
        self.id = verification_id

    def update(self, step: str, done: int, total: int, low: int, high: int) -> None:
        share = (done / total) if total else 1.0
        percent = int(low + (high - low) * min(1.0, max(0.0, share)))
        self.connection.execute(
            "UPDATE verifications SET step = ?, done = ?, total = ?, percent = ? WHERE id = ?",
            (step, done, total, percent, self.id),
        )
        self.connection.commit()

    def stop_requested(self) -> bool:
        row = self.connection.execute("SELECT stop_requested FROM verifications WHERE id = ?", (self.id,)).fetchone()
        return bool(row and row["stop_requested"])

    def check(self) -> None:
        if self.stop_requested():
            raise Stopped()


# --- Sources facultatives : mise en pause automatique quand elles sont injoignables -------
#
# CERT-FR et GLPI sont indispensables. Les autres sources (CISA KEV, CCCS, éditeurs, Microsoft,
# Office) complètent : si l'une échoue 3 vérifications de suite, elle est mise en pause 7 jours
# (plus d'attente réseau ni de message d'erreur à chaque vérification), puis réessayée seule.

OPTIONAL_SOURCES = {
    "kev": ("CISA KEV", "CISA KEV non actualisé"),
    "cccs": ("Centre canadien (CCCS)", "Bulletins CCCS non actualisés"),
    "editeur": ("Sites des éditeurs", "Avis des éditeurs non actualisés"),
    "msrc": ("Correctifs Windows (Microsoft)", "Correctifs Microsoft non actualisés"),
    "office": ("Correctifs Office (Microsoft)", "Correctifs Office non actualisés"),
}
FAILURES_BEFORE_PAUSE = 3
PAUSE_DAYS = 7


def source_paused(connection: sqlite3.Connection, key: str) -> bool:
    until = get_meta(connection, f"pause_{key}")
    return bool(until) and until > now_text()


def _record_source(connection: sqlite3.Connection, key: str, note: str) -> str:
    """Compte les échecs consécutifs d'une source facultative ; la met en pause au 3e."""
    label, marker = OPTIONAL_SOURCES[key]
    if marker not in (note or ""):
        set_meta(connection, f"echecs_{key}", "0")
        set_meta(connection, f"pause_{key}", "")
        connection.commit()
        return note
    count = int(get_meta(connection, f"echecs_{key}") or 0) + 1
    set_meta(connection, f"echecs_{key}", str(count))
    if count >= FAILURES_BEFORE_PAUSE:
        until = (datetime.now(timezone.utc) + timedelta(days=PAUSE_DAYS)).strftime("%Y-%m-%d %H:%M:%S")
        set_meta(connection, f"pause_{key}", until)
        set_meta(connection, f"echecs_{key}", "0")
        note = f"{note} {label} : injoignable {count} fois de suite, mise en pause {PAUSE_DAYS} jours."
    connection.commit()
    return note


def _optional(settings: Settings, connection: sqlite3.Connection, key: str, step) -> str:
    if not settings.demo and source_paused(connection, key):
        return ""
    note = step()
    return note if settings.demo else _record_source(connection, key, note)


def run(settings: Settings, verification_id: int) -> None:
    connection = connect(settings.database_path)
    progress = _Progress(connection, verification_id)
    status, message = "terminee", ""
    try:
        notes = []
        notes.append(_step_certfr(settings, connection, progress))
        progress.check()
        notes.append(_optional(settings, connection, "kev", lambda: _step_kev(settings, connection, progress)))
        progress.check()
        notes.append(_optional(settings, connection, "cccs", lambda: _step_cccs(settings, connection, progress)))
        progress.check()
        notes.append(_optional(settings, connection, "editeur", lambda: _step_editeurs(settings, connection, progress)))
        progress.check()
        notes.append(_optional(settings, connection, "msrc", lambda: _step_msrc(settings, connection, progress)))
        progress.check()
        _step_glpi(settings, connection, progress)
        progress.check()
        counts = _step_compare(connection, progress)
        message = (
            f"{counts['postes']} postes analysés, {counts['touches']} touchés, {counts['a_verifier']} à vérifier, "
            f"{counts['bulletins']} bulletins avec des postes touchés. "
            f"Changements : {counts['corriges']} corrigé(s), {counts['nouveaux']} nouveau(x), "
            f"{counts['insuffisants']} mise(s) à jour insuffisante(s)."
        )
        extra = " ".join(note for note in notes if note)
        if extra:
            message = f"{message} {extra}"
    except Stopped:
        status, message = "arretee", "Vérification arrêtée à la demande. Les résultats précédents sont conservés."
    except GlpiError as error:
        if progress.stop_requested():
            status, message = "arretee", "Vérification arrêtée à la demande. Les résultats précédents sont conservés."
        else:
            status, message = "echec", f"GLPI : {error} Les résultats précédents sont conservés."
    except Exception as error:  # noqa: BLE001 - toute erreur doit être affichée, jamais bloquer le service
        logger.exception("Vérification en échec")
        status, message = "echec", f"Erreur inattendue : {error}. Les résultats précédents sont conservés."
    finally:
        try:
            connection.rollback()
            connection.execute(
                "UPDATE verifications SET status = ?, finished_at = ?, message = ?, percent = CASE WHEN ? = 'terminee' THEN 100 ELSE percent END WHERE id = ?",
                (status, now_text(), message, status, verification_id),
            )
            connection.execute(
                "DELETE FROM verifications WHERE id NOT IN (SELECT id FROM verifications ORDER BY id DESC LIMIT 30)"
            )
            connection.commit()
        finally:
            connection.close()


# --- Étape 1 : CERT-FR -------------------------------------------------------------------


def _bulletin_from_row(row: sqlite3.Row) -> dict:
    def date(value: str | None) -> datetime | None:
        return certfr.parse_date(value) if value else None

    return {
        "reference": row["reference"],
        "kind": row["kind"],
        "title": row["title"],
        "summary": row["summary"],
        "url": row["url"],
        "published": date(row["published"]),
        "revised": date(row["revised"]),
        "index_revised": date(row["index_revised"]),
        "closed": date(row["closed"]),
        "cves": loads(row["cves_json"], []),
        "systems": loads(row["systems_json"], []),
        "detail_ok": bool(row["detail_ok"]),
        "error": row["error"],
    }


def _date_text(value: datetime | None) -> str | None:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else None


def _mark_duplicates(connection: sqlite3.Connection) -> None:
    """Marque les bulletins CCCS / éditeur dont toutes les CVE figurent déjà dans un bulletin CERT-FR.

    Ils restent en base (pas relus à chaque vérification) mais ne sont plus affichés dans la liste ;
    la comparaison ne les retient que s'ils demandent une version plus récente que CERT-FR."""
    owner: dict[str, str] = {}
    for row in connection.execute("SELECT reference, cves_json FROM bulletins WHERE source = 'certfr' ORDER BY published"):
        for cve in loads(row["cves_json"], []):
            owner[cve] = row["reference"]  # le plus récent l'emporte
    updates = []
    for row in connection.execute("SELECT reference, cves_json FROM bulletins WHERE source != 'certfr'"):
        cves = loads(row["cves_json"], [])
        covered = [owner[cve] for cve in cves if cve in owner]
        same = max(set(covered), key=covered.count) if cves and len(covered) == len(cves) else ""
        updates.append((same, row["reference"]))
    connection.executemany("UPDATE bulletins SET doublon = ? WHERE reference = ?", updates)


def _replace_bulletins(connection: sqlite3.Connection, bulletins: list[dict], source: str = "certfr") -> None:
    """Remplace les bulletins d'une source (CERT-FR ou CCCS) sans toucher à ceux de l'autre."""
    if connection.in_transaction:
        connection.commit()  # réglage écrit juste avant : on le valide d'abord
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute("DELETE FROM bulletins WHERE source = ?", (source,))
        connection.executemany(
            "INSERT OR REPLACE INTO bulletins(reference, kind, title, summary, url, published, revised, index_revised, closed, "
            "cves_json, systems_json, detail_ok, error, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    item["reference"],
                    item["kind"],
                    item["title"],
                    item.get("summary", ""),
                    item["url"],
                    _date_text(item.get("published")),
                    _date_text(item.get("revised")),
                    _date_text(item.get("index_revised")),
                    _date_text(item.get("closed")),
                    dumps(item.get("cves") or []),
                    dumps(item.get("systems") or []),
                    1 if item.get("detail_ok", True) else 0,
                    item.get("error", ""),
                    source,
                )
                for item in bulletins
            ],
        )
        _mark_duplicates(connection)
        set_meta(connection, f"{source}_mis_a_jour", now_text())
        set_meta(connection, f"{source}_erreur", "")
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def demo_bulletins(now: datetime) -> list[dict]:
    raw = json.loads((DATA_DIR / "demo_bulletins.json").read_text(encoding="utf-8"))
    bulletins = []
    for item in raw:
        moment = (now - timedelta(days=int(item.get("jours", 1)))).replace(microsecond=0)
        bulletins.append(
            {
                "reference": item["reference"],
                "kind": certfr.kind_of(item["reference"]),
                "title": item["title"],
                "summary": item.get("summary", ""),
                "url": certfr.SITE + "/",
                "published": moment,
                "revised": moment,
                "closed": None,
                "cves": item.get("cves", []),
                "systems": item.get("systems", []),
                "detail_ok": True,
            }
        )
    return bulletins


def _step_certfr(settings: Settings, connection: sqlite3.Connection, progress: _Progress) -> str:
    progress.update("Actualisation des bulletins CERT-FR", 0, 0, 0, 2)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    if settings.demo:
        _replace_bulletins(connection, demo_bulletins(now))
        progress.update("Bulletins CERT-FR (démonstration)", 1, 1, 0, 40)
        return ""
    known = {row["reference"]: _bulletin_from_row(row) for row in connection.execute("SELECT * FROM bulletins WHERE source = 'certfr'")}
    try:
        bulletins, stats = certfr.refresh(
            known,
            months=settings.certfr_months,
            now=now,
            on_progress=lambda done, total: progress.update("Lecture des bulletins CERT-FR", done, total, 2, 40),
            should_stop=progress.stop_requested,
        )
    except certfr.CertfrError as error:
        progress.check()
        set_meta(connection, "certfr_erreur", str(error))
        connection.commit()
        return f"CERT-FR non actualisé ({error}) : les bulletins précédents sont utilisés."
    _replace_bulletins(connection, bulletins)
    if stats["echecs"]:
        return f"{stats['echecs']} bulletins CERT-FR n'ont pas pu être lus et seront relus à la prochaine vérification."
    return ""


# --- Étape 1 ter : bulletins du Centre canadien pour la cybersécurité (CCCS) -------------

def demo_cccs(now: datetime) -> list[dict]:
    moment = (now - timedelta(days=4)).replace(microsecond=0)
    return [
        {
            "reference": "AV26-DEMO",
            "kind": "avis",
            "title": "[Démonstration] Bulletin de sécurité TeamViewer (AV26-DEMO)",
            "summary": "",
            "url": cccs.SITE + "/fr/alertes-avis",
            "published": moment,
            "revised": moment,
            "closed": None,
            "cves": [],
            "systems": [
                {"vendor": "TeamViewer", "product": "N/A", "description": "TeamViewer Full Client & Host (Windows) versions antérieures à 15.83"}
            ],
            "detail_ok": True,
        }
    ]


def _step_cccs(settings: Settings, connection: sqlite3.Connection, progress: _Progress) -> str:
    """Source complémentaire : bulletins d'éditeurs publiés par le CCCS (flux RSS, quelques pages par jour)."""
    if not settings.cccs_enabled:
        connection.execute("DELETE FROM bulletins WHERE source = 'cccs'")
        connection.commit()
        return ""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    progress.update("Lecture des bulletins du Centre canadien pour la cybersécurité", 0, 0, 44, 45)
    if settings.demo:
        _replace_bulletins(connection, demo_cccs(now), "cccs")
        return ""
    known = {row["reference"]: _bulletin_from_row(row) for row in connection.execute("SELECT * FROM bulletins WHERE source = 'cccs'")}
    try:
        bulletins = cccs.refresh(
            known,
            months=settings.certfr_months,
            now=now,
            on_progress=lambda done, total: progress.update("Lecture des bulletins du Centre canadien pour la cybersécurité", done, total, 44, 45),
        )
    except cccs.CccsError as error:
        set_meta(connection, "cccs_erreur", str(error))
        connection.commit()
        return f"Bulletins CCCS non actualisés ({error})."
    # Bulletins Microsoft : déjà couverts par les correctifs Windows et Office lus directement.
    bulletins = [item for item in bulletins if cccs._vendor(item["title"]).lower().split(" ")[0] not in cccs._IGNORED_VENDORS]
    _replace_bulletins(connection, bulletins, "cccs")
    return ""


def _step_editeurs(settings: Settings, connection: sqlite3.Connection, progress: _Progress) -> str:
    """Dernier bulletin publié par TeamViewer sur son site officiel."""
    if not settings.editeurs_enabled:
        connection.execute("DELETE FROM bulletins WHERE source = 'editeur'")
        connection.commit()
        return ""
    progress.update("Lecture des avis de sécurité des éditeurs", 0, 0, 44, 45)
    if settings.demo:
        _replace_bulletins(connection, [], "editeur")
        return ""
    previous = [_bulletin_from_row(row) for row in connection.execute("SELECT * FROM bulletins WHERE source = 'editeur'")]
    bulletins, failed = editeurs.refresh(previous, now=datetime.now(timezone.utc).replace(tzinfo=None))
    if failed and not bulletins:
        set_meta(connection, "editeur_erreur", "site TeamViewer injoignable")
        connection.commit()
        return "Avis des éditeurs non actualisés (site TeamViewer injoignable)."
    _replace_bulletins(connection, bulletins, "editeur")  # seul le dernier bulletin est gardé
    connection.execute("DELETE FROM meta WHERE key = 'teamviewer_lecture'")
    set_meta(connection, "editeur_erreur", "site TeamViewer injoignable, dernier bulletin connu gardé" if failed else "")
    connection.commit()
    return ""


# --- Étape 1 bis : failles exploitées (CISA KEV) ----------------------------------------

DEMO_KEV = {
    "CVE-2026-0001": {"date_added": "2026-11-30", "ransomware": False, "name": "Démonstration : faille Edge exploitée"},
    "CVE-2026-0002": {"date_added": "2026-11-29", "ransomware": True, "name": "Démonstration : faille Chrome exploitée"},
}


def _replace_kev(connection: sqlite3.Connection, entries: dict[str, dict]) -> None:
    if connection.in_transaction:
        connection.commit()  # réglage écrit juste avant : on le valide d'abord
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute("DELETE FROM kev")
        connection.executemany(
            "INSERT INTO kev(cve, date_added, ransomware, name) VALUES (?, ?, ?, ?)",
            [(cve, item["date_added"], 1 if item["ransomware"] else 0, item["name"]) for cve, item in entries.items()],
        )
        set_meta(connection, "kev_mis_a_jour", now_text())
        set_meta(connection, "kev_erreur", "")
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def _step_kev(settings: Settings, connection: sqlite3.Connection, progress: _Progress) -> str:
    if not settings.kev_enabled:
        return ""
    progress.update("Lecture du catalogue des failles exploitées (CISA KEV)", 0, 0, 40, 45)
    if settings.demo:
        _replace_kev(connection, DEMO_KEV)
        return ""
    try:
        entries = kev.fetch()
    except kev.KevError as error:
        set_meta(connection, "kev_erreur", str(error))
        connection.commit()
        return f"CISA KEV non actualisé ({error})."
    _replace_kev(connection, entries)
    progress.update("Catalogue des failles exploitées lu", 1, 1, 40, 45)
    return ""


# --- Étape 1 ter : correctifs Windows (Microsoft MSRC) ------------------------------------


def _store_month(connection: sqlite3.Connection, item: dict, fixes: dict[int, tuple[int, str]]) -> None:
    if connection.in_transaction:
        connection.commit()  # réglage écrit juste avant : on le valide d'abord
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute("DELETE FROM msrc WHERE month = ?", (item["month"],))
        connection.executemany(
            "INSERT INTO msrc(month, build, revision, kb) VALUES (?, ?, ?, ?)",
            [(item["month"], build, revision, kb) for build, (revision, kb) in fixes.items()],
        )
        connection.execute(
            "INSERT INTO msrc_months(month, released, revised) VALUES (?, ?, ?) "
            "ON CONFLICT(month) DO UPDATE SET released = excluded.released, revised = excluded.revised",
            (item["month"], item["released"].strftime("%Y-%m-%d %H:%M:%S"), item.get("revised", "")),
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def demo_msrc(now: datetime) -> list[tuple[dict, dict[int, tuple[int, str]]]]:
    released = (now - timedelta(days=11)).replace(microsecond=0)
    return [
        (
            {"month": "DEMO-Mois", "released": released, "revised": "démonstration"},
            {26300: (9974, "KB5099001"), 26200: (7840, "KB5099002"), 22631: (4602, "KB5099003"), 20348: (2700, "KB5099004")},
        )
    ]


def _step_msrc(settings: Settings, connection: sqlite3.Connection, progress: _Progress) -> str:
    if not settings.msrc_enabled:
        connection.execute("DELETE FROM msrc")
        connection.execute("DELETE FROM msrc_months")
        connection.execute("DELETE FROM office_builds")
        connection.commit()
        return ""
    progress.update("Lecture des correctifs Windows et Office (Microsoft)", 0, 0, 45, 46)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    office_note = _optional(settings, connection, "office", lambda: _step_office(settings, connection, now))
    if settings.demo:
        for item, fixes in demo_msrc(now):
            _store_month(connection, item, fixes)
        set_meta(connection, "msrc_mis_a_jour", now_text())
        set_meta(connection, "msrc_erreur", "")
        connection.commit()
        return ""
    try:
        available = msrc.months()
    except msrc.MsrcError as error:
        set_meta(connection, "msrc_erreur", str(error))
        connection.commit()
        return " ".join(note for note in (f"Correctifs Microsoft non actualisés ({error}).", office_note) if note)
    oldest = now - timedelta(days=31 * settings.certfr_months + 31)
    wanted = [item for item in available if item["released"] >= oldest]
    known = {row["month"]: row["revised"] for row in connection.execute("SELECT month, revised FROM msrc_months")}
    todo = [item for item in wanted if known.get(item["month"]) != item["revised"]]
    errors = []
    for position, item in enumerate(todo, start=1):
        progress.check()
        progress.update(f"Lecture du bulletin Microsoft {item['month']}", position - 1, len(todo), 46, 50)
        try:
            _store_month(connection, item, msrc.document(item["month"]))
        except msrc.MsrcError as error:
            errors.append(str(error))
    keep = {item["month"] for item in wanted}
    if keep:
        connection.execute(
            f"DELETE FROM msrc WHERE month NOT IN ({','.join('?' * len(keep))})", tuple(keep)
        )
        connection.execute(
            f"DELETE FROM msrc_months WHERE month NOT IN ({','.join('?' * len(keep))})", tuple(keep)
        )
    set_meta(connection, "msrc_mis_a_jour", now_text())
    set_meta(connection, "msrc_erreur", " ".join(errors))
    connection.commit()
    if errors:
        return " ".join(
            note for note in (f"Correctifs Microsoft partiellement lus ({len(errors)} mois en échec, relus à la prochaine vérification).", office_note) if note
        )
    return office_note


def demo_office(now: datetime) -> list[dict]:
    released = (now - timedelta(days=11)).date()
    return [
        {
            "date": released,
            "builds": [
                ("Current Channel", "2610", 20527, 20196),
                ("Monthly Enterprise Channel", "2609", 20430, 20264),
                ("Office LTSC 2024 Volume Licensed", "2408", 17932, 21140),
            ],
        }
    ]


def _store_office(connection: sqlite3.Connection, releases: list[dict]) -> None:
    if connection.in_transaction:
        connection.commit()  # réglage écrit juste avant : on le valide d'abord
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute("DELETE FROM office_builds")
        connection.executemany(
            "INSERT OR REPLACE INTO office_builds(released, channel, version, major, minor) VALUES (?, ?, ?, ?, ?)",
            [
                (release["date"].isoformat(), channel, version, major, minor)
                for release in releases
                for channel, version, major, minor in release["builds"]
            ],
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def _step_office(settings: Settings, connection: sqlite3.Connection, now: datetime) -> str:
    """Builds Office corrigés (page publique Microsoft), lus avec les correctifs Windows."""
    if settings.demo:
        _store_office(connection, demo_office(now))
        set_meta(connection, "office_mis_a_jour", now_text())
        set_meta(connection, "office_erreur", "")
        connection.commit()
        return ""
    try:
        releases = office.fetch()
    except office.OfficeError as error:
        set_meta(connection, "office_erreur", str(error))
        connection.commit()
        return f"Correctifs Office non actualisés ({error})."
    oldest = (now - timedelta(days=31 * settings.certfr_months + 62)).date()
    _store_office(connection, [release for release in releases if release["date"] >= oldest])
    set_meta(connection, "office_mis_a_jour", now_text())
    set_meta(connection, "office_erreur", "")
    connection.commit()
    return ""


def office_releases(connection: sqlite3.Connection) -> list[dict]:
    releases: dict[str, dict] = {}
    for row in connection.execute("SELECT released, channel, version, major, minor FROM office_builds"):
        release = releases.setdefault(row["released"], {"date": office.as_date(row["released"]), "builds": []})
        release["builds"].append((row["channel"], row["version"], row["major"], row["minor"]))
    return sorted((release for release in releases.values() if release["date"]), key=lambda release: release["date"], reverse=True)


def windows_fixes(connection: sqlite3.Connection) -> dict[str, dict] | None:
    """Correctif Microsoft du mois de chaque bulletin CERT-FR qui cite Windows. None : aucune donnée Microsoft."""
    from app.matching import _WINDOWS, normalize_name

    available = [
        {"month": row["month"], "released": certfr.parse_date(row["released"])}
        for row in connection.execute("SELECT month, released FROM msrc_months ORDER BY released DESC")
    ]
    if not available:
        return None
    fixes_by_month: dict[str, dict[int, tuple[int, str]]] = defaultdict(dict)
    for row in connection.execute("SELECT month, build, revision, kb FROM msrc"):
        fixes_by_month[row["month"]][row["build"]] = (row["revision"], row["kb"])
    found: dict[str, dict] = {}
    for row in connection.execute("SELECT reference, published, systems_json FROM bulletins WHERE detail_ok = 1"):
        systems = loads(row["systems_json"], [])
        text = normalize_name(" ".join(f"{s.get('vendor', '')} {s.get('product', '')} {s.get('description', '')}" for s in systems))
        if not _WINDOWS.search(text):
            continue
        month = msrc.month_for(certfr.parse_date(row["published"]), available)
        if month is not None:
            # Correctifs cumulatifs : pour un build absent du mois du bulletin, le premier correctif
            # publié ensuite pour ce build corrige aussi les failles de ce mois.
            later: dict[int, tuple[int, str, str]] = {}
            for item in sorted(available, key=lambda entry: entry["released"]):
                if item["released"] < month["released"]:
                    continue
                for build, (revision, kb) in fixes_by_month.get(item["month"], {}).items():
                    later.setdefault(build, (revision, kb, item["month"]))
            found[row["reference"]] = {"month": month["month"], "fixes": fixes_by_month.get(month["month"], {}), "later": later}
    return found


# --- Étape 2 : GLPI ----------------------------------------------------------------------


def demo_postes() -> list[dict]:
    raw = json.loads((DATA_DIR / "demo_parc.json").read_text(encoding="utf-8"))
    postes = []
    for item in raw.get("computers", []):
        postes.append(
            {
                "glpi_id": int(item["glpi_id"]),
                "name": " ".join(str(item.get("name", "")).split()),
                "group": " ".join(str(item.get("group", "")).split()),
                "os_name": item.get("os_name", ""),
                "os_version": item.get("os_version", ""),
                "os_build": item.get("os_build", ""),
                "date_mod": "démonstration",
                "software": [
                    {"name": " ".join(str(soft.get("name", "")).split()), "version": soft.get("version", ""), "publisher": soft.get("publisher", "")}
                    for soft in item.get("software", [])
                ],
            }
        )
    return postes


def _save_postes(connection: sqlite3.Connection, all_ids: list[int], changed: list[dict]) -> None:
    if connection.in_transaction:
        connection.commit()  # réglage écrit juste avant : on le valide d'abord
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.executemany(
            "INSERT INTO postes(glpi_id, name, grp, os_name, os_version, os_build, date_mod, software_json, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(glpi_id) DO UPDATE SET name = excluded.name, grp = excluded.grp, "
            "os_name = excluded.os_name, os_version = excluded.os_version, os_build = excluded.os_build, "
            "date_mod = excluded.date_mod, software_json = excluded.software_json, updated_at = excluded.updated_at",
            [
                (
                    poste["glpi_id"],
                    poste["name"],
                    poste.get("group", ""),
                    poste.get("os_name", ""),
                    poste.get("os_version", ""),
                    poste.get("os_build", ""),
                    poste.get("date_mod", ""),
                    dumps(poste.get("software") or []),
                    now_text(),
                )
                for poste in changed
            ],
        )
        connection.execute("CREATE TEMP TABLE IF NOT EXISTS garder(glpi_id INTEGER PRIMARY KEY)")
        connection.execute("DELETE FROM garder")
        connection.executemany("INSERT OR IGNORE INTO garder(glpi_id) VALUES (?)", [(number,) for number in all_ids])
        connection.execute("DELETE FROM postes WHERE glpi_id NOT IN (SELECT glpi_id FROM garder)")
        set_meta(connection, "glpi_mis_a_jour", now_text())
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def _step_glpi(settings: Settings, connection: sqlite3.Connection, progress: _Progress) -> None:
    progress.update("Lecture du parc GLPI", 0, 0, 50, 51)
    if settings.demo:
        postes = demo_postes()
        _save_postes(connection, [poste["glpi_id"] for poste in postes], postes)
        set_meta(connection, "mode", "demonstration")
        connection.commit()
        progress.update("Parc de démonstration chargé", 1, 1, 50, 90)
        return
    known = {row["glpi_id"]: row["date_mod"] for row in connection.execute("SELECT glpi_id, date_mod FROM postes")}
    if get_meta(connection, "mode") == "demonstration" or get_meta(connection, "collecte_version") != COLLECT_VERSION:
        # Nouvelle façon de lire GLPI (ex. révision du build Windows) : tout le parc est relu une fois.
        known = {}
    with GlpiClient(settings.glpi_url, settings.glpi_app_token, settings.glpi_user_token) as client:
        all_ids, changed = client.collect(
            known,
            on_progress=lambda step, done, total: progress.update(step, done, total, 51, 90),
            should_stop=progress.stop_requested,
        )
    if get_meta(connection, "mode") == "demonstration":
        connection.execute("DELETE FROM postes")
    _save_postes(connection, all_ids, changed)
    set_meta(connection, "mode", "glpi")
    set_meta(connection, "collecte_version", COLLECT_VERSION)
    connection.commit()


# --- Étape 3 : comparaison ---------------------------------------------------------------


CORRIGE = "corrige"
NOUVEAU = "nouveau"
INSUFFISANT = "insuffisant"
HISTORY_DAYS = 365


# Version de la règle de sélection des résultats : quand elle change, la comparaison suivante
# n'écrit pas d'historique (sinon les anciens bulletins écartés apparaîtraient « corrigés »).
RESULTS_RULE = "dernier-bulletin-1"


def latest_findings(evaluated: dict, complementary: set[str], published: dict[str, str]) -> tuple[list[tuple[str, object]], int]:
    """Un seul résultat par logiciel installé : celui du bulletin le plus récent.

    Plusieurs bulletins citent souvent le même logiciel (Chrome, Firefox, Windows… chaque mois) :
    la version demandée par le plus récent couvre les précédents, qui sont redondants. Ordre de choix :
    « touché » avant « à vérifier », puis la version demandée la plus haute, puis CERT-FR avant les
    sources complémentaires, puis le bulletin publié le plus récemment. Une source complémentaire
    (CCCS, éditeur) n'est retenue que si elle montre le poste touché. Renvoie (gardés, écartés)."""
    best: dict[tuple[str, str], tuple[str, object]] = {}
    candidates = 0

    def better(new: tuple[str, object], old: tuple[str, object]) -> bool:
        (new_ref, new), (old_ref, old) = new, old
        if new.status != old.status:
            return new.status == TOUCHE
        if new.target and old.target:
            order = compare_versions(new.target, old.target)
            if order:
                return order > 0
        elif new.target or old.target:
            return bool(new.target)
        if (new_ref in complementary) != (old_ref in complementary):
            return old_ref in complementary
        return (published.get(new_ref, ""), new_ref) > (published.get(old_ref, ""), old_ref)

    for reference, findings in evaluated.items():
        for finding in findings:
            if finding.status not in (TOUCHE, A_VERIFIER):
                continue
            if reference in complementary and finding.status != TOUCHE:
                continue
            candidates += 1
            key = (finding.software.lower(), finding.version)
            if key not in best or better((reference, finding), best[key]):
                best[key] = (reference, finding)
    return list(best.values()), candidates - len(best)


def _changes(connection: sqlite3.Connection, rows: list[tuple], verification_id: int) -> list[tuple] | None:
    """Différences de postes touchés entre le résultat précédent et le nouveau.

    Rien n'est enregistré à la première vérification, ni quand on passe du mode démonstration
    au vrai parc. Un bulletin sorti de la période suivie ou illisible ne compte pas comme corrigé.
    """
    from app.queries import exploited

    if (
        not get_meta(connection, "resultats_du")
        or get_meta(connection, "resultats_mode") != get_meta(connection, "mode")
        or get_meta(connection, "resultats_regle") != RESULTS_RULE
    ):
        return None
    previous: dict[tuple, str] = {}
    for row in connection.execute("SELECT reference, glpi_id, software, version FROM results WHERE status = ?", (TOUCHE,)):
        previous[(row["reference"], row["glpi_id"], row["software"])] = row["version"]
    current: dict[tuple, tuple[str, str]] = {}
    for row in rows:
        if row[2] == TOUCHE:
            current[(row[0], row[1], row[3])] = (row[4], row[8])
    readable = {row["reference"]: row["title"] for row in connection.execute("SELECT reference, title FROM bulletins WHERE detail_ok = 1")}
    known_before = {key[0] for key in previous}
    postes = {
        row["glpi_id"]: (row["name"], row["grp"], loads(row["software_json"], []))
        for row in connection.execute("SELECT glpi_id, name, grp, software_json FROM postes")
    }
    kev = exploited(connection)
    catalog = load_catalog()
    moment = now_text()
    found: list[tuple] = []

    def add(kind: str, key: tuple, old: str, new: str, detail: str) -> None:
        reference, glpi_id, software = key
        name, group, _ = postes[glpi_id]
        found.append(
            (verification_id, moment, kind, glpi_id, name, group, reference, readable.get(reference, ""), software, old, new, detail, 1 if reference in kev else 0)
        )

    still = {(glpi_id, software): version for (_, glpi_id, software), (version, _) in current.items()}
    for key, old in previous.items():
        reference, glpi_id, software = key
        if key in current or reference not in readable or glpi_id not in postes:
            continue
        if still.get((glpi_id, software)) == old:
            continue  # remplacé par un bulletin plus récent pour le même logiciel : pas corrigé
        installed = [item for item in postes[glpi_id][2] if str(item.get("name", "")).strip() == software]
        if not installed:
            add(CORRIGE, key, old, "", "Logiciel désinstallé")
            continue
        versions = [str(item.get("version", "")).strip() for item in installed]
        if old in versions:
            choice = select_versions(catalog, postes[glpi_id][2])
            note = choice.ignored.get((software, old)) or choice.doubtful.get((software, old))
            if note:
                newest = max(versions, key=lambda value: version_key(value) or ((), 0, 0))
                add(CORRIGE, key, old, newest, "Ancienne version restée dans l'inventaire GLPI : une version plus récente est installée")
            else:
                add(CORRIGE, key, old, old, "Ne correspond plus au bulletin")
        else:
            newest = max(versions, key=lambda value: version_key(value) or ((), 0, 0))
            add(CORRIGE, key, old, newest, "Nouvelle version remontée par GLPI")
    for key, (version, target) in current.items():
        if key not in previous:
            replaced = any(item[1:] == key[1:] for item in previous)
            if replaced and version in {old for item, old in previous.items() if item[1:] == key[1:]}:
                detail = f"Bulletin plus récent{f' : installer {target} ou plus' if target else ''}"
            else:
                detail = "Nouveau bulletin" if key[0] not in known_before else "Version vulnérable installée"
            add(NOUVEAU, key, "", version, detail)
        elif previous[key] != version:
            detail = f"Mise à jour faite mais encore vulnérable{f' : installer {target} ou plus' if target else ''}"
            add(INSUFFISANT, key, previous[key], version, detail)
    return found


def _step_compare(connection: sqlite3.Connection, progress: _Progress) -> dict:
    progress.update("Comparaison des versions", 0, 0, 90, 91)
    bulletins = [
        {"reference": row["reference"], "systems": loads(row["systems_json"], []), "published": row["published"]}
        for row in connection.execute("SELECT reference, systems_json, published FROM bulletins WHERE detail_ok = 1")
    ]
    complementary = {row[0] for row in connection.execute("SELECT reference FROM bulletins WHERE source != 'certfr'")}
    published = {item["reference"]: str(item["published"] or "") for item in bulletins}
    superseded = 0
    matcher = Matcher(load_catalog(), bulletins, windows_fixes(connection), office_releases(connection))
    postes = connection.execute("SELECT glpi_id, os_name, os_version, os_build, software_json FROM postes").fetchall()
    rows: list[tuple] = []
    covered: set[str] = set()
    total = len(postes)
    for position, poste in enumerate(postes, start=1):
        data = {
            "os_name": poste["os_name"],
            "os_version": poste["os_version"],
            "os_build": poste["os_build"],
            "software": loads(poste["software_json"], []),
        }
        evaluated = matcher.evaluate(data)
        # Logiciels cités par au moins une source, même non touchés : le reste forme les « non couverts ».
        covered.update(normalize_name(finding.software) for findings in evaluated.values() for finding in findings)
        kept, dropped = latest_findings(evaluated, complementary, published)
        superseded += dropped
        rows.extend(
            (reference, poste["glpi_id"], finding.status, finding.software, finding.version, finding.product, finding.ranges, finding.reason, finding.target)
            for reference, finding in kept
        )
        if position % 50 == 0 or position == total:
            progress.update("Comparaison des versions", position, total, 90, 99)
    compared = _changes(connection, rows, progress.id)
    changes = compared or []
    if connection.in_transaction:
        connection.commit()  # réglage écrit juste avant : on le valide d'abord
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.executemany(
            "INSERT INTO changes(verification_id, at, kind, glpi_id, poste, grp, reference, title, software, old_version, "
            "new_version, detail, exploitee) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            changes,
        )
        connection.execute("DELETE FROM changes WHERE at < datetime('now', ?)", (f"-{HISTORY_DAYS} days",))
        connection.execute("DELETE FROM results")
        connection.executemany(
            "INSERT INTO results(reference, glpi_id, status, software, version, product, ranges, reason, target) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        set_meta(connection, "resultats_du", now_text())
        set_meta(connection, "logiciels_couverts", dumps(sorted(covered)))
        set_meta(connection, "resultats_mode", get_meta(connection, "mode"))
        set_meta(connection, "resultats_regle", RESULTS_RULE)
        set_meta(connection, "redondants", str(superseded))
        set_meta(connection, "derniere_comparaison", str(progress.id) if compared is not None else "")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    touches = {row[1] for row in rows if row[2] == TOUCHE}
    verifier = {row[1] for row in rows if row[2] == A_VERIFIER} - touches
    return {
        "postes": total,
        "touches": len(touches),
        "a_verifier": len(verifier),
        "bulletins": len({row[0] for row in rows if row[2] == TOUCHE}),
        "corriges": sum(1 for change in changes if change[2] == CORRIGE),
        "nouveaux": sum(1 for change in changes if change[2] == NOUVEAU),
        "insuffisants": sum(1 for change in changes if change[2] == INSUFFISANT),
    }
