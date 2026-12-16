"""Lectures pour les écrans : tableau de bord, bulletins, postes."""

from __future__ import annotations

import re
import sqlite3

from app.db import get_meta, loads
from app.matching import A_VERIFIER, NON_TOUCHE, TOUCHE, strip_accents

STATUS_LABELS = {TOUCHE: "Touché", A_VERIFIER: "À vérifier", NON_TOUCHE: "Non touché"}




def _search_key(text: str) -> str:
    return strip_accents(text or "").lower().strip()


# Raisons des « à vérifier », regroupées, avec ce qu'il faut faire.
REASONS = [
    ("windows-build", "Numéro de build Windows incomplet", "Build Windows incomplet dans GLPI",
     "L'agent GLPI ne remonte pas la révision du build (ex. 26100 au lieu de 26100.4061). Mettez à jour l'agent GLPI du poste puis forcez l'inventaire."),
    ("windows-attente", "Correctif Microsoft", "Correctif Windows du mois pas encore publié",
     "Microsoft publie les correctifs le 2e mardi du mois (Patch Tuesday, vers 18 h GMT) : relancez une vérification après cette heure. Rien à faire sur les postes en attendant."),
    ("windows-ancien", "Aucun correctif Microsoft", "Windows sans correctif Microsoft ce mois-ci",
     "Version de Windows probablement plus maintenue : à migrer vers une version supportée."),
    ("windows", "Système cité par le bulletin", "Windows cité, correctif non comparé",
     "Les correctifs Microsoft n'ont pas pu être lus (MSRC désactivé ou injoignable) : vérifiez Windows Update sur le poste."),
    ("office-msi", "Office installé en MSI", "Office installé en MSI",
     "Office 2016 et plus anciens (MSI) se corrigent par Windows Update sans changer de numéro de version : vérifiez Windows Update, ou migrez vers Microsoft 365 Apps."),
    ("office", "Correctifs Office publiés par Microsoft", "Correctifs Office non lus",
     "La page Microsoft des correctifs Office n'a pas pu être lue : relancez une vérification (menu Paramètres pour tester l'accès)."),
    ("paquet", "Paquet Linux", "Paquet Linux d'une distribution",
     "Debian et les autres distributions corrigent souvent sans changer de version : sur le serveur, vérifiez avec « apt list --upgradable » et appliquez les mises à jour."),
    ("autre-produit", "Numéros de version très éloignés", "Bulletin d'un produit au nom proche ?",
     "Le bulletin parle peut-être d'un autre produit au nom proche (ex. Visual Studio et Visual Studio Code) : vérifiez sur le site du CERT-FR."),
    ("illisible", "Version installée illisible", "Version illisible dans GLPI",
     "GLPI remonte un texte au lieu d'un numéro de version : vérifiez la version sur le poste."),
    ("plage", "Plage de versions non lue", "Bulletin sans plage de versions lisible",
     "Lisez le bulletin CERT-FR et comparez à la version installée."),
    ("branche", "Version plus ancienne que les branches", "Version plus ancienne que celles du bulletin",
     "Branche probablement plus maintenue par l'éditeur : mettez à jour vers une version récente."),
    ("inventaire", "GLPI remonte aussi la version", "Ancienne version restée dans GLPI",
     "Une version plus récente est installée : l'ancienne est sans doute un reste d'inventaire. Vérifiez sur le poste, ou indiquez le produit dans produits.json."),
]


def reason_key(reason: str) -> str:
    for key, prefix, _, _ in REASONS:
        if reason.startswith(prefix):
            return key
    return "autre"


def reasons_summary(connection: sqlite3.Connection) -> list[dict]:
    """Nombre de postes « à vérifier » par raison (un poste touché n'est pas compté)."""
    statuses = poste_statuses(connection)
    postes: dict[str, set[int]] = {}
    for row in connection.execute("SELECT DISTINCT glpi_id, reason FROM results WHERE status = ?", (A_VERIFIER,)):
        if statuses.get(row["glpi_id"]) == A_VERIFIER:
            postes.setdefault(reason_key(row["reason"]), set()).add(row["glpi_id"])
    found = [
        {"key": key, "label": label, "advice": advice, "postes": len(postes[key])}
        for key, _, label, advice in REASONS
        if key in postes
    ]
    if "autre" in postes:
        found.append({"key": "autre", "label": "Autre raison", "advice": "Voir le détail sur la fiche du poste.", "postes": len(postes["autre"])})
    return sorted(found, key=lambda item: -item["postes"])


def poste_statuses(connection: sqlite3.Connection) -> dict[int, str]:
    statuses: dict[int, str] = {}
    for row in connection.execute("SELECT glpi_id, status FROM results GROUP BY glpi_id, status"):
        current = statuses.get(row["glpi_id"])
        if row["status"] == TOUCHE or current is None:
            statuses[row["glpi_id"]] = row["status"]
    return statuses


_EXPLOITED = re.compile(
    r"activement exploit|(?:est|sont|a été|ont été|serait|seraient)\s+(?:déjà\s+)?exploitée?s?\b"
    r"|exploitation active|exploitée?s? dans (?:le cadre d'attaques|la nature)|(?:code d'exploitation|preuve de concept|exploit) (?:existe|est disponible|public)",
    re.I,
)
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


def exploited(connection: sqlite3.Connection) -> dict[str, dict]:
    """Bulletins CERT-FR signalant une faille exploitée : les alertes, et les avis dont le titre ou le
    résumé l'indique (« … indique que la vulnérabilité CVE-… est activement exploitée »).

    Renvoie {référence: {"cves": CVE citées comme exploitées, ou toutes celles du bulletin}}."""
    found: dict[str, dict] = {}
    for row in connection.execute("SELECT reference, kind, title, summary, cves_json FROM bulletins WHERE source = 'certfr'"):
        text = f"{row['title']} {row['summary']}"
        if row["kind"] != "alerte" and not _EXPLOITED.search(text):
            continue
        sentences = [part for part in re.split(r"(?<=[.;])\s+", row["summary"] or "") if _EXPLOITED.search(part)]
        named = sorted(set(_CVE.findall(" ".join(sentences))))
        found[row["reference"]] = {"cves": named or loads(row["cves_json"], [])}
    return found


def dashboard(connection: sqlite3.Connection) -> dict:
    total = connection.execute("SELECT COUNT(*) FROM postes").fetchone()[0]
    statuses = poste_statuses(connection)
    touched = sum(1 for status in statuses.values() if status == TOUCHE)
    to_check = sum(1 for status in statuses.values() if status == A_VERIFIER)
    rows = connection.execute(
        "SELECT bulletins.reference, bulletins.kind, bulletins.title, bulletins.url, bulletins.revised, "
        "COUNT(DISTINCT results.glpi_id) AS postes FROM results JOIN bulletins ON bulletins.reference = results.reference "
        "WHERE results.status = ? GROUP BY bulletins.reference ORDER BY postes DESC, bulletins.revised DESC",
        (TOUCHE,),
    ).fetchall()
    exploits = exploited(connection)
    bulletin_rows = [dict(row, exploitee=row["reference"] in exploits) for row in rows]
    bulletin_rows.sort(key=lambda row: (not row["exploitee"], -row["postes"]))
    exploited_postes = {
        row["glpi_id"]
        for row in connection.execute("SELECT DISTINCT reference, glpi_id FROM results WHERE status = ?", (TOUCHE,))
        if row["reference"] in exploits
    }
    return {
        "postes": total,
        "touches": touched,
        "a_verifier": to_check,
        "non_touches": max(0, total - touched - to_check),
        "bulletins_parc": len(bulletin_rows),
        "avis_parc": sum(1 for row in bulletin_rows if row["kind"] == "avis"),
        "alertes_parc": sum(1 for row in bulletin_rows if row["kind"] == "alerte"),
        "top": bulletin_rows[:10],
        "exploitees_parc": sum(1 for row in bulletin_rows if row["exploitee"]),
        "postes_exploites": len(exploited_postes),
        "msrc_mis_a_jour": get_meta(connection, "msrc_mis_a_jour"),
        "msrc_erreur": get_meta(connection, "msrc_erreur"),
        "msrc_mois": [row[0] for row in connection.execute("SELECT month FROM msrc_months ORDER BY released DESC")],
        "office_mis_a_jour": get_meta(connection, "office_mis_a_jour"),
        "office_erreur": get_meta(connection, "office_erreur"),
        "office_correctifs": connection.execute("SELECT MAX(released) FROM office_builds").fetchone()[0] or "",
        "raisons": reasons_summary(connection),
        "sources_en_pause": paused_sources(connection),
        "bulletins_total": connection.execute("SELECT COUNT(*) FROM bulletins WHERE source = 'certfr'").fetchone()[0],
        "redondants": int(get_meta(connection, "redondants") or 0),
        "editeur_total": connection.execute("SELECT COUNT(*) FROM bulletins WHERE source = 'editeur'").fetchone()[0],
        "teamviewer_dernier": (connection.execute("SELECT reference FROM bulletins WHERE source = 'editeur' AND reference LIKE 'TV-%' ORDER BY published DESC LIMIT 1").fetchone() or [""])[0],
        "teams_derniere": (connection.execute("SELECT reference FROM bulletins WHERE source = 'editeur' AND reference LIKE 'TEAMS-%' LIMIT 1").fetchone() or [""])[0].removeprefix("TEAMS-"),
        "editeur_mis_a_jour": get_meta(connection, "editeur_mis_a_jour"),
        "editeur_erreur": get_meta(connection, "editeur_erreur"),
        "certfr_mis_a_jour": get_meta(connection, "certfr_mis_a_jour"),
        "certfr_erreur": get_meta(connection, "certfr_erreur"),
        "resultats_du": get_meta(connection, "resultats_du"),
        "mode": get_meta(connection, "mode"),
    }


def bulletins(connection: sqlite3.Connection, filtre: str = "parc", query: str = "", doublons: bool = False) -> list[dict]:
    counts: dict[str, dict[str, int]] = {}
    for row in connection.execute(
        "SELECT reference, status, COUNT(DISTINCT glpi_id) AS n FROM results GROUP BY reference, status"
    ):
        counts.setdefault(row["reference"], {})[row["status"]] = row["n"]
    rows = connection.execute("SELECT * FROM bulletins ORDER BY revised DESC, reference DESC").fetchall()
    exploits = exploited(connection)
    needle = _search_key(query)
    found = []
    for row in rows:
        count = counts.get(row["reference"], {})
        touched = count.get(TOUCHE, 0)
        to_check = count.get(A_VERIFIER, 0)
        if filtre == "parc" and not (touched or to_check):
            continue
        duplicate = row["doublon"] if "doublon" in row.keys() else ""
        if duplicate and not (touched or to_check or needle or doublons):
            continue  # même faille déjà publiée par CERT-FR
        if filtre == "avis" and row["kind"] != "avis":
            continue
        if filtre == "alertes" and row["kind"] != "alerte":
            continue
        if filtre == "exploitees" and row["reference"] not in exploits:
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
                "source": row["source"] if "source" in row.keys() else "certfr",
                "doublon": duplicate,
                "revised": row["revised"],
                "published": row["published"],
                "closed": row["closed"],
                "cves": cves,
                "systems": systems,
                "detail_ok": bool(row["detail_ok"]),
                "touches": touched,
                "a_verifier": to_check,
                "exploitee": row["reference"] in exploits,
                "cves_exploitees": exploits.get(row["reference"], {}).get("cves", []),
            }
        )
    if filtre in {"parc", "exploitees"}:
        found.sort(key=lambda item: not (item["exploitee"] and item["touches"]))
    return found


def bulletin(connection: sqlite3.Connection, reference: str) -> dict | None:
    rows = [item for item in bulletins(connection, "tous", doublons=True) if item["reference"] == reference]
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


def postes(connection: sqlite3.Connection, service: str = "", etat: str = "", query: str = "", raison: str = "") -> list[dict]:
    statuses = poste_statuses(connection)
    with_reason: set[int] | None = None
    if raison:
        with_reason = {
            row["glpi_id"]
            for row in connection.execute("SELECT DISTINCT glpi_id, reason FROM results WHERE status = ?", (A_VERIFIER,))
            if reason_key(row["reason"]) == raison
        }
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
        if with_reason is not None and row["glpi_id"] not in with_reason:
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
    exploits = exploited(connection)
    findings = [dict(finding, exploitee=finding["reference"] in exploits) for finding in findings]
    findings.sort(key=lambda finding: (finding["status"] != TOUCHE, not finding["exploitee"]))
    software = sorted(loads(row["software_json"], []), key=lambda item: str(item.get("name", "")).lower())
    from app.matching import load_catalog, select_versions

    choice = select_versions(load_catalog(), software)
    for item in software:
        label = (str(item.get("name", "")).strip(), str(item.get("version", "")).strip())
        if label in choice.ignored:
            item["remarque"] = choice.ignored[label]
        elif label in choice.doubtful:
            item["remarque"] = f"Plusieurs versions remontées par GLPI (la plus récente : {choice.doubtful[label]})"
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
                    "Oui" if item["exploitee"] else "",
                    ", ".join(item["cves"]),
                    STATUS_LABELS.get(row["status"], row["status"]),
                    row["name"],
                    row["grp"],
                    row["software"],
                    row["version"],
                    row["target"],
                    row["ranges"],
                    row["reason"],
                    item["url"],
                ]
            )
    return lines


SANS_SERVICE = "Sans service"


def service_report(connection: sqlite3.Connection, service: str = "") -> dict:
    """Résultats regroupés par service : résumé de chaque service et lignes poste / bulletin."""
    exploits = exploited(connection)
    statuses = poste_statuses(connection)
    summary: dict[str, dict] = {}
    for row in connection.execute("SELECT glpi_id, grp FROM postes"):
        name = row["grp"] or SANS_SERVICE
        if service and name != service:
            continue
        entry = summary.setdefault(name, {"service": name, "postes": 0, "touches": 0, "a_verifier": 0, "exploites": 0})
        entry["postes"] += 1
        status = statuses.get(row["glpi_id"], NON_TOUCHE)
        if status == TOUCHE:
            entry["touches"] += 1
        elif status == A_VERIFIER:
            entry["a_verifier"] += 1
    exploited_postes: dict[str, set[int]] = {}
    groups: dict[str, list[dict]] = {}
    for row in connection.execute(
        "SELECT results.*, postes.name, postes.grp, postes.os_name, postes.os_version, postes.os_build, "
        "bulletins.title, bulletins.kind, bulletins.revised, bulletins.url "
        "FROM results JOIN postes ON postes.glpi_id = results.glpi_id "
        "JOIN bulletins ON bulletins.reference = results.reference"
    ):
        name = row["grp"] or SANS_SERVICE
        if service and name != service:
            continue
        is_exploited = row["reference"] in exploits
        if is_exploited and row["status"] == TOUCHE:
            exploited_postes.setdefault(name, set()).add(row["glpi_id"])
        groups.setdefault(name, []).append(
            {
                "poste": row["name"],
                "os": " ".join(part for part in (row["os_name"], row["os_version"]) if part),
                "glpi_id": row["glpi_id"],
                "status": row["status"],
                "etat": STATUS_LABELS.get(row["status"], row["status"]),
                "reference": row["reference"],
                "title": row["title"],
                "kind": "Alerte" if row["kind"] == "alerte" else "Avis",
                "date": (row["revised"] or "")[:10],
                "exploitee": is_exploited,
                "software": row["software"],
                "version": row["version"],
                "target": row["target"],
                "ranges": row["ranges"],
                "reason": row["reason"],
                "url": row["url"],
            }
        )
    for name, postes_set in exploited_postes.items():
        if name in summary:
            summary[name]["exploites"] = len(postes_set)
    for rows in groups.values():
        rows.sort(key=lambda item: (item["poste"].lower(), item["status"] != TOUCHE, not item["exploitee"], item["reference"]))
    ordered = sorted(summary.values(), key=lambda item: (-item["exploites"], -item["touches"], item["service"].lower()))
    totals = {
        key: sum(item[key] for item in ordered) for key in ("postes", "touches", "a_verifier", "exploites")
    }
    return {
        "services": ordered,
        "groups": {item["service"]: groups.get(item["service"], []) for item in ordered},
        "totals": totals,
        "certfr_mis_a_jour": get_meta(connection, "certfr_mis_a_jour"),
        "resultats_du": get_meta(connection, "resultats_du"),
        "filtre_service": service,
    }


CHANGE_LABELS = {"corrige": "Corrigé", "nouveau": "Nouveau", "insuffisant": "Mise à jour insuffisante"}


def consolidate(rows: list[dict]) -> list[dict]:
    """Une ligne par poste et par logiciel (au lieu d'une ligne par bulletin) : bulletins regroupés,
    version la plus haute à installer, failles exploitées signalées."""
    from app.versions import version_key

    grouped: dict[tuple, dict] = {}
    for row in rows:
        key = (row["glpi_id"], row["software"], row["version"], row["status"])
        item = grouped.get(key)
        if item is None:
            item = grouped[key] = {
                "poste": row["poste"],
                "glpi_id": row["glpi_id"],
                "status": row["status"],
                "etat": row["etat"],
                "os": row.get("os", ""),
                "software": row["software"],
                "version": row["version"],
                "target": "",
                "references": [],
                "exploitees": 0,
                "reasons": [],
                "latest": row["date"],
            }
        item["references"].append(row["reference"])
        item["exploitees"] += 1 if row["exploitee"] else 0
        if row["reason"] and row["reason"] not in item["reasons"]:
            item["reasons"].append(row["reason"])
        item["latest"] = max(item["latest"], row["date"])
        target = row.get("target") or ""
        if target:
            current = item["target"]
            def number(value: str):
                return version_key(value.split(" ")[0]) or ((), 0, 0)
            if not current or number(target) > number(current):
                item["target"] = target
    found = list(grouped.values())
    for item in found:
        item["references"] = sorted(set(item["references"]), reverse=True)
    found.sort(key=lambda item: (item["poste"].lower(), item["status"] != TOUCHE, -item["exploitees"], item["software"].lower()))
    return found


def by_poste(rows: list[dict]) -> list[dict]:
    """Lignes regroupées (consolidate) rangées par poste : un bloc par poste, le plus exposé d'abord."""
    blocks: dict[int, dict] = {}
    for row in consolidate(rows):
        block = blocks.setdefault(
            row["glpi_id"],
            {"poste": row["poste"], "glpi_id": row["glpi_id"], "os": row.get("os", ""), "lines": [], "touches": 0, "exploitees": 0, "a_verifier": 0},
        )
        block["lines"].append(row)
        if row["status"] == TOUCHE:
            block["touches"] += 1
            block["exploitees"] += 1 if row["exploitees"] else 0
        else:
            block["a_verifier"] += 1
    for block in blocks.values():
        block["status"] = TOUCHE if block["touches"] else A_VERIFIER
    return sorted(blocks.values(), key=lambda block: (-block["exploitees"], -block["touches"], block["poste"].lower()))


def last_changes(connection: sqlite3.Connection, limit: int = 8) -> dict:
    """Changements enregistrés par la dernière vérification terminée."""
    row = connection.execute(
        "SELECT id, finished_at FROM verifications WHERE status = 'terminee' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return {"verification": None, "counts": {}, "lignes": {}}
    counts = {key: 0 for key in CHANGE_LABELS}
    for item in connection.execute(
        "SELECT kind, COUNT(*) AS n FROM changes WHERE verification_id = ? GROUP BY kind", (row["id"],)
    ):
        counts[item["kind"]] = item["n"]
    lines = {
        kind: connection.execute(
            "SELECT * FROM changes WHERE verification_id = ? AND kind = ? ORDER BY exploitee DESC, poste LIMIT ?",
            (row["id"], kind, limit),
        ).fetchall()
        for kind in CHANGE_LABELS
    }
    compared = get_meta(connection, "derniere_comparaison") == str(row["id"])
    return {"verification": row if compared else None, "counts": counts, "lignes": lines}


def history(connection: sqlite3.Connection, kind: str = "", service: str = "", query: str = "", days: int = 30) -> list[sqlite3.Row]:
    sql = "SELECT * FROM changes WHERE at >= datetime('now', ?)"
    params: list = [f"-{days} days"]
    if kind in CHANGE_LABELS:
        sql += " AND kind = ?"
        params.append(kind)
    if service:
        sql += " AND grp = ?"
        params.append(service)
    rows = connection.execute(sql + " ORDER BY at DESC, exploitee DESC, poste", params).fetchall()
    needle = _search_key(query)
    if needle:
        rows = [row for row in rows if needle in _search_key(f"{row['poste']} {row['software']} {row['reference']}")]
    return rows


def poste_history(connection: sqlite3.Connection, glpi_id: int, limit: int = 30) -> list[sqlite3.Row]:
    return connection.execute(
        "SELECT * FROM changes WHERE glpi_id = ? ORDER BY at DESC, id DESC LIMIT ?", (glpi_id, limit)
    ).fetchall()


CHANGE_ORDER = {"nouveau": 0, "insuffisant": 1, "corrige": 2}


def history_report(rows) -> dict:
    """Historique regroupé par service puis par poste ; une ligne par logiciel et par changement
    (les bulletins d'un même changement sont regroupés)."""
    services: dict[str, dict] = {}
    for row in rows:
        service_name = row["grp"] or "Sans service"
        service = services.setdefault(
            service_name, {"service": service_name, "postes": {}, "corrige": 0, "nouveau": 0, "insuffisant": 0, "exploitees": 0}
        )
        block = service["postes"].setdefault(
            row["glpi_id"], {"poste": row["poste"], "glpi_id": row["glpi_id"], "lines": {}, "corrige": 0, "nouveau": 0, "insuffisant": 0}
        )
        key = (row["kind"], row["software"], row["old_version"], row["new_version"], row["at"][:10])
        line = block["lines"].get(key)
        if line is None:
            line = block["lines"][key] = {
                "at": row["at"],
                "kind": row["kind"],
                "label": CHANGE_LABELS.get(row["kind"], row["kind"]),
                "software": row["software"],
                "old_version": row["old_version"],
                "new_version": row["new_version"],
                "references": [],
                "exploitees": 0,
                "details": [],
            }
            block[row["kind"]] = block.get(row["kind"], 0) + 1
            service[row["kind"]] = service.get(row["kind"], 0) + 1
        line["at"] = max(line["at"], row["at"])
        if row["reference"] not in line["references"]:
            line["references"].append(row["reference"])
            if row["exploitee"]:
                line["exploitees"] += 1
        if row["detail"] and row["detail"] not in line["details"]:
            line["details"].append(row["detail"])
    result = []
    totals = {"services": 0, "postes": 0, "corrige": 0, "nouveau": 0, "insuffisant": 0}
    for service in sorted(services.values(), key=lambda item: item["service"].lower()):
        blocks = []
        for block in service["postes"].values():
            lines = sorted(block["lines"].values(), key=lambda line: (line["at"][:10], -CHANGE_ORDER.get(line["kind"], 9)), reverse=True)
            for line in lines:
                line["references"].sort(reverse=True)
            block["lines"] = lines
            block["exploitees"] = sum(1 for line in lines if line["exploitees"] and line["kind"] != "corrige")
            blocks.append(block)
        blocks.sort(key=lambda block: (-block["exploitees"], -(block["nouveau"] + block["insuffisant"]), block["poste"].lower()))
        service["postes"] = len(blocks)
        service["exploitees"] = sum(1 for block in blocks if block["exploitees"])
        service["blocks"] = blocks
        result.append(service)
        totals["services"] += 1
        totals["postes"] += len(blocks)
        for kind in CHANGE_LABELS:
            totals[kind] += service[kind]
    return {"services": result, "totals": totals}


MIGRATION_MARK = "(migration)"


def _action_label(catalog, name: str) -> str:
    """Nom du logiciel pour regrouper les postes : libellé du catalogue, sinon nom GLPI sans numéro de version."""
    from app import office

    edition = office.edition(name, "16.0.0.0")
    if edition:
        return office.LABELS.get(edition, "Microsoft Office")
    kind, value = catalog.installed_identity(name)
    if kind == "cle":
        product = catalog._by_key.get(value)
        if product is not None:
            return product.label
    label = re.sub(r"\s*[\(\[]?(?:x64|x86|64[- ]?bits?|32[- ]?bits?)[\)\]]?\s*$", "", name, flags=re.I)
    label = re.sub(r"[\s-]+v?\d+(?:\.\d+){1,}[\w.-]*$", "", label).strip(" -")
    return label or name


def actions(connection: sqlite3.Connection) -> list[dict]:
    """Une ligne par logiciel et version à installer : les postes qu'une même mise à jour corrige.
    Les migrations (fin de support) sont listées à part."""
    from app.matching import load_catalog

    catalog = load_catalog()
    report = service_report(connection)
    services = {row["glpi_id"]: row["grp"] or SANS_SERVICE for row in connection.execute("SELECT glpi_id, grp FROM postes")}
    found: dict[tuple, dict] = {}
    for rows in report["groups"].values():
        for line in consolidate(rows):
            if line["status"] != TOUCHE or MIGRATION_MARK in (line["target"] or ""):
                continue
            label = line["software"] if line["software"].startswith("Windows") else _action_label(catalog, line["software"])
            target = line["target"] or ""
            action = found.setdefault(
                (label.lower(), target),
                {"software": label, "target": target, "postes": {}, "exploites": set(), "references": set(), "services": set()},
            )
            action["postes"][line["glpi_id"]] = {"glpi_id": line["glpi_id"], "name": line["poste"], "version": line["version"], "exploitee": bool(line["exploitees"])}
            action["references"].update(line["references"])
            action["services"].add(services.get(line["glpi_id"], SANS_SERVICE))
            if line["exploitees"]:
                action["exploites"].add(line["glpi_id"])
    result = []
    for action in found.values():
        postes = sorted(action["postes"].values(), key=lambda item: (not item["exploitee"], item["name"].lower()))
        result.append(
            {
                "software": action["software"],
                "target": action["target"],
                "postes": postes,
                "count": len(postes),
                "exploites": len(action["exploites"]),
                "references": sorted(action["references"], reverse=True),
                "services": sorted(action["services"], key=str.lower),
            }
        )
    result.sort(key=lambda item: (-item["exploites"], -item["count"], item["software"].lower()))
    return result


def end_of_support(connection: sqlite3.Connection) -> list[dict]:
    """Postes sous un Windows ou un Office qui ne reçoit plus de correctifs : à remplacer, pas à mettre à jour.
    Calculé d'après l'inventaire GLPI, qu'un bulletin les cite ou non."""
    import re
    from datetime import date, datetime, timezone

    from app import office
    from app.matching import select_versions, load_catalog

    windows_end = {
        "Windows 10": date(2025, 10, 14),
        "Windows 8.1": date(2023, 1, 10),
        "Windows 8": date(2016, 1, 12),
        "Windows 7": date(2020, 1, 14),
    }
    today = datetime.now(timezone.utc).date()
    catalog = load_catalog()
    groups: dict[str, dict] = {}

    def add(label: str, end: date, replacement: str, row, detail: str) -> None:
        group = groups.setdefault(label, {"label": label, "end": end, "replacement": replacement, "postes": []})
        group["postes"].append({"glpi_id": row["glpi_id"], "name": row["name"], "grp": row["grp"] or SANS_SERVICE, "detail": detail})

    for row in connection.execute("SELECT glpi_id, name, grp, os_name, os_version, software_json FROM postes"):
        system = f"{row['os_name']} {row['os_version']}".strip()
        if "server" not in system.lower():
            for label, end in windows_end.items():
                if re.search(rf"\b{re.escape(label)}\b(?!\.)", system) and end < today:
                    add(label, end, "Windows 11", row, system)
                    break
        software = loads(row["software_json"], [])
        choice = select_versions(catalog, software)
        seen: set[str] = set()
        for item in software:
            name, version = str(item.get("name", "")).strip(), str(item.get("version", "")).strip()
            if (name, version) in choice.ignored:
                continue
            edition = office.edition(name, version)
            end = office.END_OF_SUPPORT.get(edition or "")
            if end and end < today and edition not in seen:
                seen.add(edition)
                add(office.LABELS[edition], end, "Microsoft 365 Apps ou Office LTSC 2024", row, f"{name} {version}".strip())
    found = sorted(groups.values(), key=lambda group: (not group["label"].startswith("Windows"), group["label"]))
    for group in found:
        group["postes"].sort(key=lambda poste: (poste["grp"].lower(), poste["name"].lower()))
        group["services"] = {}
        for poste in group["postes"]:
            group["services"][poste["grp"]] = group["services"].get(poste["grp"], 0) + 1
    return found


# Composants et éléments sans intérêt pour la couverture (pilotes, redistribuables, packs de langue…).
_NOISE = (
    r"redistributable|redistribuable|language pack|pack de langue|module linguistique|proofing|vérification linguistique|"
    r"\bupdate for\b|mise à jour pour|hotfix|\bkb\d{6,}|driver|pilote|\bsdk\b|runtime|bootstrapper|"
    r"\bmui\b|\bshared\b|components?|composants?|click-to-run|extensibility|licensing|"
    r"\b(intel|realtek|nvidia|amd|synaptics|conexant|dolby|hp|dell|lenovo)\b.*\b(audio|graphics|chipset|wireless|bluetooth|"
    r"management|software|support|utility|utilities|tools?|assistant|connection|firmware)\b|"
    r"\(remove only\)|\buninstall\b|maintenance service|update helper|update health tools|refresh manager|\bedge update\b|"
    r"package manager source|expérience locale|pack d.expérience|contrôle d.intégrité du pc|assistant d.installation de windows|"
    r"^internet explorer|^microsoft windows (7|8|10|11)\b|^cortana$|^game bar$|^xbox\b|"
    r"^microsoft (ui xaml|\.net native|windows (photos|devhome|augloop))|videoextension|imageextension|mediaextension|\bcbs\b|"
    r"^(paramètres|photos|print 3d|windows print|windows search|impression windows|file d.impression)$|experience pack|"
    r"officepushnotificationsutility|local ai manager|edge gameassist|onedrive photos|solitaire|mixedreality|ink handwriting|"
    r"defender on-device|^onenote for windows 10$"
)
# Applications intégrées à Windows et paquets du Microsoft Store (mis à jour par Windows lui-même).
_STORE_NAME = re.compile(
    r"^\{?[0-9a-f]{8}-[0-9a-f]{4}-|-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^[\w-]+(\.[\w-]+)+$|"
    r"^[A-Z]{3,5}(_\d+)+$|^Microsoft ?[A-Z][a-z]+[A-Z]\w*$|^Microsoft(Windows|Corporation)|^AppUp\.",
    re.I,
)
_WINDOWS_VERSION = re.compile(r"^(1000\.|10\.0\.(19|2\d)\d{3}\.)")


def uncovered(connection: sqlite3.Connection) -> dict:
    """Logiciels installés qu'aucune source n'a cités : ni touchés, ni à vérifier, ni comparés.
    Sert à choisir les sites d'éditeurs à ajouter comme source."""
    import re

    from app import office
    from app.matching import distribution_package, load_catalog, normalize_name

    catalog = load_catalog()
    covered = set(loads(get_meta(connection, "logiciels_couverts"), []))
    noise = re.compile(_NOISE, re.I)
    groups: dict[str, dict] = {}
    linux = 0
    for row in connection.execute("SELECT glpi_id, name, grp, os_name, software_json FROM postes"):
        if re.search(r"linux|debian|ubuntu|red ?hat|centos|rocky|alma|suse", row["os_name"] or "", re.I):
            linux += len(loads(row["software_json"], []))
            continue  # paquets de la distribution : suivis avec apt / debsecan
        for item in loads(row["software_json"], []):
            name = str(item.get("name", "")).strip()
            version = str(item.get("version", "")).strip()
            if not name or noise.search(name) or _STORE_NAME.search(name) or _WINDOWS_VERSION.match(version):
                continue
            if re.search(r"[^\x00-\u024f’'«»–—&#;()\[\]]", name):
                continue  # nom dans un autre alphabet : pack de langue Windows
            if distribution_package(version) is not None or re.search(r"-\d+(?:ubuntu\S*)?$", version):
                linux += 1
                continue
            if office.edition(name, version):
                continue  # Office : suivi par les correctifs Microsoft (et la liste « Fin de support »)
            label = _action_label(catalog, name)
            group = groups.setdefault(
                label.lower(),
                {"software": label, "publisher": "", "names": set(), "versions": set(), "postes": set(), "covered": False, "catalogue": False},
            )
            group["names"].add(name)
            if version:
                group["versions"].add(version)
            group["postes"].add(row["glpi_id"])
            group["publisher"] = group["publisher"] or str(item.get("publisher", "")).strip()
            if normalize_name(name) in covered:
                group["covered"] = True
            if catalog.installed_identity(name)[0] == "cle":
                group["catalogue"] = True
    from app.versions import version_key

    found = []
    for group in groups.values():
        if group["covered"]:
            continue
        versions = sorted(group["versions"], key=lambda value: version_key(value) or ((), 0, 0))
        found.append(
            {
                "software": group["software"],
                "publisher": group["publisher"],
                "postes": len(group["postes"]),
                "versions": versions,
                "names": sorted(group["names"]),
                "catalogue": group["catalogue"],
            }
        )
    found.sort(key=lambda item: (-item["postes"], item["software"].lower()))
    return {
        "items": found,
        "linux": linux,
        "compare_du": get_meta(connection, "resultats_du"),
        "known": bool(get_meta(connection, "logiciels_couverts")),
    }


def paused_sources(connection: sqlite3.Connection) -> list[dict]:
    """Sources facultatives mises en pause parce qu'injoignables (voir verification.OPTIONAL_SOURCES)."""
    from app.db import now_text
    from app.verification import OPTIONAL_SOURCES

    found = []
    for key, (label, _) in OPTIONAL_SOURCES.items():
        until = get_meta(connection, f"pause_{key}")
        if until and until > now_text():
            found.append({"key": key, "label": label, "until": until})
    return found
