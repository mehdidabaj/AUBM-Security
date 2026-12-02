"""Lectures pour les écrans : tableau de bord, bulletins, postes."""

from __future__ import annotations

import sqlite3

from app.db import get_meta, loads
from app.matching import A_VERIFIER, NON_TOUCHE, TOUCHE, strip_accents

STATUS_LABELS = {TOUCHE: "Touché", A_VERIFIER: "À vérifier", NON_TOUCHE: "Non touché"}




def _search_key(text: str) -> str:
    return strip_accents(text or "").lower().strip()


def poste_statuses(connection: sqlite3.Connection) -> dict[int, str]:
    statuses: dict[int, str] = {}
    for row in connection.execute("SELECT glpi_id, status FROM results GROUP BY glpi_id, status"):
        current = statuses.get(row["glpi_id"])
        if row["status"] == TOUCHE or current is None:
            statuses[row["glpi_id"]] = row["status"]
    return statuses


def dashboard(connection: sqlite3.Connection) -> dict:
    total = connection.execute("SELECT COUNT(*) FROM postes").fetchone()[0]
    statuses = poste_statuses(connection)
    touched = sum(1 for status in statuses.values() if status == TOUCHE)
    to_check = sum(1 for status in statuses.values() if status == A_VERIFIER)
    bulletin_rows = connection.execute(
        "SELECT bulletins.reference, bulletins.kind, bulletins.title, bulletins.url, bulletins.revised, "
        "COUNT(DISTINCT results.glpi_id) AS postes FROM results JOIN bulletins ON bulletins.reference = results.reference "
        "WHERE results.status = ? GROUP BY bulletins.reference ORDER BY postes DESC, bulletins.revised DESC",
        (TOUCHE,),
    ).fetchall()
    return {
        "postes": total,
        "touches": touched,
        "a_verifier": to_check,
        "non_touches": max(0, total - touched - to_check),
        "bulletins_parc": len(bulletin_rows),
        "avis_parc": sum(1 for row in bulletin_rows if row["kind"] == "avis"),
        "alertes_parc": sum(1 for row in bulletin_rows if row["kind"] == "alerte"),
        "top": bulletin_rows[:10],
        "bulletins_total": connection.execute("SELECT COUNT(*) FROM bulletins").fetchone()[0],
        "certfr_mis_a_jour": get_meta(connection, "certfr_mis_a_jour"),
        "certfr_erreur": get_meta(connection, "certfr_erreur"),
        "resultats_du": get_meta(connection, "resultats_du"),
        "mode": get_meta(connection, "mode"),
    }


def bulletins(connection: sqlite3.Connection, filtre: str = "parc", query: str = "") -> list[dict]:
    counts: dict[str, dict[str, int]] = {}
    for row in connection.execute(
        "SELECT reference, status, COUNT(DISTINCT glpi_id) AS n FROM results GROUP BY reference, status"
    ):
        counts.setdefault(row["reference"], {})[row["status"]] = row["n"]
    rows = connection.execute("SELECT * FROM bulletins ORDER BY revised DESC, reference DESC").fetchall()
    needle = _search_key(query)
    found = []
    for row in rows:
        count = counts.get(row["reference"], {})
        touched = count.get(TOUCHE, 0)
        to_check = count.get(A_VERIFIER, 0)
        if filtre == "parc" and not (touched or to_check):
            continue
        if filtre == "avis" and row["kind"] != "avis":
            continue
        if filtre == "alertes" and row["kind"] != "alerte":
            continue
        systems = loads(row["systems_json"], [])
        cves = loads(row["cves_json"], [])
        if needle:
            blob = _search_key(
                " ".join(
                    [row["reference"], row["title"], " ".join(cves)]
                    + [f"{item.get('vendor', '')} {item.get('product', '')} {item.get('description', '')}" for item in systems]
                )
            )
            if needle not in blob:
                continue
        found.append(
            {
                "reference": row["reference"],
                "kind": row["kind"],
                "title": row["title"],
                "summary": row["summary"],
                "url": row["url"],
                "revised": row["revised"],
                "published": row["published"],
                "closed": row["closed"],
                "cves": cves,
                "systems": systems,
                "detail_ok": bool(row["detail_ok"]),
                "touches": touched,
                "a_verifier": to_check,
            }
        )
    return found


def bulletin(connection: sqlite3.Connection, reference: str) -> dict | None:
    rows = [item for item in bulletins(connection, "tous") if item["reference"] == reference]
    if not rows:
        return None
    item = rows[0]
    item["postes"] = affected(connection, reference)
    return item


def affected(connection: sqlite3.Connection, reference: str) -> list[sqlite3.Row]:
    return connection.execute(
        "SELECT results.*, postes.name, postes.grp FROM results JOIN postes ON postes.glpi_id = results.glpi_id "
        "WHERE results.reference = ? ORDER BY CASE results.status WHEN ? THEN 0 ELSE 1 END, postes.name",
        (reference, TOUCHE),
    ).fetchall()


def affected_by_reference(connection: sqlite3.Connection, references: list[str]) -> dict[str, list[sqlite3.Row]]:
    grouped: dict[str, list[sqlite3.Row]] = {reference: [] for reference in references}
    if not references:
        return grouped
    wanted = set(references)
    for row in connection.execute(
        "SELECT results.*, postes.name, postes.grp FROM results JOIN postes ON postes.glpi_id = results.glpi_id "
        "ORDER BY CASE results.status WHEN ? THEN 0 ELSE 1 END, postes.name",
        (TOUCHE,),
    ):
        if row["reference"] in wanted:
            grouped[row["reference"]].append(row)
    return grouped


def services(connection: sqlite3.Connection) -> list[str]:
    return [row[0] for row in connection.execute("SELECT DISTINCT grp FROM postes WHERE grp != '' ORDER BY grp")]


def postes(connection: sqlite3.Connection, service: str = "", etat: str = "", query: str = "") -> list[dict]:
    statuses = poste_statuses(connection)
    counts: dict[int, int] = {}
    for row in connection.execute(
        "SELECT glpi_id, COUNT(DISTINCT reference) AS n FROM results WHERE status = ? GROUP BY glpi_id", (TOUCHE,)
    ):
        counts[row["glpi_id"]] = row["n"]
    needle = _search_key(query)
    found = []
    for row in connection.execute("SELECT glpi_id, name, grp, os_name, os_version, date_mod FROM postes ORDER BY name"):
        status = statuses.get(row["glpi_id"], NON_TOUCHE)
        if service and row["grp"] != service:
            continue
        if etat and status != etat:
            continue
        if needle and needle not in _search_key(row["name"]):
            continue
        found.append(
            {
                "glpi_id": row["glpi_id"],
                "name": row["name"],
                "grp": row["grp"],
                "os": " ".join(part for part in (row["os_name"], row["os_version"]) if part),
                "date_mod": row["date_mod"],
                "status": status,
                "bulletins": counts.get(row["glpi_id"], 0),
            }
        )
    return found


def poste(connection: sqlite3.Connection, glpi_id: int) -> dict | None:
    row = connection.execute("SELECT * FROM postes WHERE glpi_id = ?", (glpi_id,)).fetchone()
    if row is None:
        return None
    findings = connection.execute(
        "SELECT results.*, bulletins.title, bulletins.url, bulletins.kind, bulletins.revised FROM results "
        "JOIN bulletins ON bulletins.reference = results.reference WHERE results.glpi_id = ? "
        "ORDER BY CASE results.status WHEN ? THEN 0 ELSE 1 END, bulletins.revised DESC",
        (glpi_id, TOUCHE),
    ).fetchall()
    software = sorted(loads(row["software_json"], []), key=lambda item: str(item.get("name", "")).lower())
    statuses = {finding["status"] for finding in findings}
    status = TOUCHE if TOUCHE in statuses else (A_VERIFIER if A_VERIFIER in statuses else NON_TOUCHE)
    return {
        "glpi_id": row["glpi_id"],
        "name": row["name"],
        "grp": row["grp"],
        "os_name": row["os_name"],
        "os_version": row["os_version"],
        "os_build": row["os_build"],
        "date_mod": row["date_mod"],
        "software": software,
        "findings": findings,
        "status": status,
    }


def export_rows(connection: sqlite3.Connection, filtre: str = "parc", query: str = "") -> list[list[str]]:
    """Une ligne par couple bulletin / poste touché ou à vérifier."""
    items = bulletins(connection, filtre, query)
    grouped = affected_by_reference(connection, [item["reference"] for item in items])
    lines: list[list[str]] = []
    for item in items:
        for row in grouped.get(item["reference"], []):
            lines.append(
                [
                    item["reference"],
                    item["title"],
                    (item["revised"] or "")[:10],
                    "Alerte" if item["kind"] == "alerte" else "Avis",
                    ", ".join(item["cves"]),
                    STATUS_LABELS.get(row["status"], row["status"]),
                    row["name"],
                    row["grp"],
                    row["software"],
                    row["version"],
                    row["ranges"],
                    row["reason"],
                    item["url"],
                ]
            )
    return lines
