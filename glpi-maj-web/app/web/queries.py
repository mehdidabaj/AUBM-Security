from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.actions.engine import done_action_keys, follow_up_for, is_up_to_date, priority_of
from app.actions.mapping import resolve_slug
from app.actions.ranges import version_in_ranges
from app.actions.rules import PARTITION, include_low, inventory_is_old, stale_days
from app.actions.versions import is_outdated, parse_version
from app.glpi.service import glpi_computer_url, latest_successful, visible_run
from app.models.actions import ActionFollowUp, AlertDisposition, ComputedAction
from app.models.history import SecurityWatch, SoftwareChange
from app.models.inventory import CheckRun, ComputerRecord, SoftwareInstall
from app.models.taches import Synthese
from app.models.sources import SourceRun
from app.security_topics import KIND_LABELS, bulletin_kind
from app.watches import follows, watched_keys
from app.sources.cache import get_cache, payload_of, source_freshness, source_overview, version_target
from app.sources.catalog import PRODUCTS, match_key
from app.sources.service import VULN_RECENT_DAYS
from app.config import Settings
from app.timeutils import utcnow

SEVERITY_LABELS = {
    "critique": "Critique",
    "important": "Important",
    "faible": "Faible",
    "moyenne": "Moyenne",
    "a_jour": "À jour",
    "autre": "Autre",
    "lecture": "Lecture",
    "a_verifier": "À vérifier",
    "non_evalue": "Non évalué",
    "inconnue": "Gravité inconnue",
}
STATUS_LABELS = {
    "a_faire": "À faire",
    "en_cours": "En cours",
    "attente": "En attente de confirmation",
    "ecart": "Marquée faite mais toujours vulnérable",
    "fait": "Fait",
}


def actions_by_computer(db: Session, run: CheckRun) -> dict[int, list[ComputedAction]]:
    """Actions encore à faire. Une action faite, ou devenue inutile après mise à jour, n'y figure pas."""
    done = done_action_keys(db)
    grouped: dict[int, list[ComputedAction]] = defaultdict(list)
    for action in db.scalars(select(ComputedAction).where(ComputedAction.check_run_id == run.id)):
        if action.action_key in done:
            continue
        grouped[action.glpi_computer_id].append(action)
    return grouped


def _computers(db: Session, run: CheckRun) -> list[ComputerRecord]:
    return list(
        db.scalars(
            select(ComputerRecord)
            .where(ComputerRecord.check_run_id == run.id)
            .options(selectinload(ComputerRecord.software), selectinload(ComputerRecord.agent))
            .order_by(ComputerRecord.glpi_id)
        )
    )


def _page_demandee(params: dict) -> int:
    try:
        return max(1, int(params.get("page") or "1"))
    except ValueError:
        return 1


def _motif(terme: str) -> str:
    propre = terme.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{propre}%"


def _notes_risque(db: Session, run: CheckRun) -> dict[int, int]:
    from app.actions.risque import assurer_risque, scores_du_run

    assurer_risque(db, run)
    return scores_du_run(db, run.id)


def _ligne_poste(settings: Settings, computer: ComputerRecord, actions: list[ComputedAction], count_low: bool, en_cours: bool) -> dict:
    if en_cours and not actions:
        priority = "lecture"
        up_to_date = False
    else:
        priority = priority_of(actions)
        up_to_date = is_up_to_date(actions, count_low)
    return {
        "glpi_id": computer.glpi_id,
        "nom": computer.name,
        "service": computer.group_name,
        "priorite": priority,
        "priorite_libelle": SEVERITY_LABELS.get(priority, priority),
        "a_jour": up_to_date,
        "actions": len([item for item in actions if item.severity != "autre"]),
        "logiciels": [],
        "lien": glpi_computer_url(settings, computer.glpi_id),
        "modification": computer.last_inventory_at,
        "inventaire": computer.inventory_updated_at,
        "agent": computer.agent.last_contact if computer.agent is not None else None,
        "inventaire_ancien": inventory_is_old(computer),
        "raison": " ".join(item.explanation for item in actions if item.explanation)[:500],
    }


def _actions_des(db: Session, run: CheckRun, glpi_ids: list[int]) -> dict[int, list[ComputedAction]]:
    if not glpi_ids:
        return {}
    grouped: dict[int, list[ComputedAction]] = defaultdict(list)
    rows = db.scalars(
        select(ComputedAction).where(
            ComputedAction.check_run_id == run.id,
            ComputedAction.glpi_computer_id.in_(glpi_ids),
        )
    )
    for action in rows:
        grouped[action.glpi_computer_id].append(action)
    return grouped


def computer_views(db: Session, settings: Settings, params: dict) -> dict:
    run = visible_run(db)
    if run is None:
        return {"run": None, "en_cours": False, "lus": 0, "installations": 0, "rows": [], "total": 0, "page": 1, "pages": 1, "services": [], "logiciels": []}
    en_cours = run.status == "running"
    lus = int(db.scalar(select(func.count()).select_from(ComputerRecord).where(ComputerRecord.check_run_id == run.id)) or 0)
    installations = int(
        db.scalar(
            select(func.count())
            .select_from(SoftwareInstall)
            .join(ComputerRecord, SoftwareInstall.computer_id == ComputerRecord.id)
            .where(ComputerRecord.check_run_id == run.id)
        )
        or 0
    )
    services = list(
        db.scalars(
            select(ComputerRecord.group_name)
            .where(ComputerRecord.check_run_id == run.id, ComputerRecord.group_name != "")
            .distinct()
            .order_by(ComputerRecord.group_name)
        )
    )
    logiciels = list(
        db.scalars(
            select(SoftwareInstall.name)
            .join(ComputerRecord, SoftwareInstall.computer_id == ComputerRecord.id)
            .where(ComputerRecord.check_run_id == run.id, SoftwareInstall.name != "")
            .distinct()
            .order_by(SoftwareInstall.name)
        )
    )
    count_low = include_low(db)
    page = _page_demandee(params)
    taille = 50
    filtre = any((params.get(cle) or "").strip() for cle in ("service", "priorite", "a_jour", "logiciel", "q"))
    tri = params.get("tri") or "nom"
    if not filtre and tri == "nom":
        pages = max(1, (lus + taille - 1) // taille)
        if page > pages:
            page = pages
        sens = ComputerRecord.name.desc() if params.get("sens") == "desc" else ComputerRecord.name.asc()
        computers = list(
            db.scalars(
                select(ComputerRecord)
                .where(ComputerRecord.check_run_id == run.id)
                .options(selectinload(ComputerRecord.agent))
                .order_by(sens, ComputerRecord.glpi_id)
                .offset((page - 1) * taille)
                .limit(taille)
            )
        )
        grouped = _actions_des(db, run, [item.glpi_id for item in computers])
        notes = _notes_risque(db, run)
        rows = []
        for computer in computers:
            ligne = _ligne_poste(settings, computer, grouped.get(computer.glpi_id, []), count_low, en_cours)
            ligne["score"] = notes.get(computer.glpi_id, 0)
            rows.append(ligne)
        return {
            "run": run,
            "en_cours": en_cours,
            "lus": lus,
            "installations": installations,
            "rows": rows,
            "total": lus,
            "page": page,
            "pages": pages,
            "services": services,
            "logiciels": logiciels,
        }
    ids_logiciel: set[int] | None = None
    if (params.get("logiciel") or "").strip():
        ids_logiciel = set(
            db.scalars(
                select(ComputerRecord.glpi_id)
                .join(SoftwareInstall, SoftwareInstall.computer_id == ComputerRecord.id)
                .where(ComputerRecord.check_run_id == run.id, SoftwareInstall.name == params["logiciel"])
            )
        )
    recherche = (params.get("q") or "").strip().lower()
    ids_recherche: set[int] | None = None
    if recherche:
        motif = _motif(recherche)
        par_nom = set(
            db.scalars(
                select(ComputerRecord.glpi_id).where(
                    ComputerRecord.check_run_id == run.id,
                    func.lower(ComputerRecord.name).like(motif, escape="\\"),
                )
            )
        )
        par_logiciel = set(
            db.scalars(
                select(ComputerRecord.glpi_id)
                .join(SoftwareInstall, SoftwareInstall.computer_id == ComputerRecord.id)
                .where(
                    ComputerRecord.check_run_id == run.id,
                    func.lower(SoftwareInstall.name).like(motif, escape="\\"),
                )
            )
        )
        ids_recherche = par_nom | par_logiciel
    computers = list(
        db.scalars(
            select(ComputerRecord)
            .where(ComputerRecord.check_run_id == run.id)
            .options(selectinload(ComputerRecord.agent))
            .order_by(ComputerRecord.glpi_id)
        )
    )
    grouped = actions_by_computer(db, run)
    notes = _notes_risque(db, run)
    rows = []
    for computer in computers:
        if params.get("service") and computer.group_name != params["service"]:
            continue
        if ids_logiciel is not None and computer.glpi_id not in ids_logiciel:
            continue
        if ids_recherche is not None and computer.glpi_id not in ids_recherche:
            continue
        ligne = _ligne_poste(settings, computer, grouped.get(computer.glpi_id, []), count_low, en_cours)
        ligne["score"] = notes.get(computer.glpi_id, 0)
        if params.get("priorite") and ligne["priorite"] != params["priorite"]:
            continue
        if params.get("a_jour") == "oui" and not ligne["a_jour"]:
            continue
        if params.get("a_jour") == "non" and ligne["a_jour"]:
            continue
        rows.append(ligne)
    sort = tri
    reverse = params.get("sens") == "desc"
    if (params.get("priorite") or "").strip() and sort == "nom" and params.get("sens") not in {"asc", "desc"}:
        sort = "score"
        reverse = True

    def key(row):
        if sort == "score":
            return row.get("score") or 0
        if sort == "priorite":
            order = {"critique": 0, "important": 1, "faible": 2, "a_verifier": 3, "non_evalue": 4, "lecture": 5, "a_jour": 6}
            return order.get(row["priorite"], 9)
        if sort in {"modification", "inventaire", "agent"}:
            return row.get(sort) or datetime.min
        value = row.get(sort, row["nom"])
        if isinstance(value, str):
            return value.lower()
        return value

    rows.sort(key=key, reverse=reverse)
    total = len(rows)
    pages = max(1, (total + taille - 1) // taille)
    if page > pages:
        page = pages
    debut = (page - 1) * taille
    return {
        "run": run,
        "en_cours": en_cours,
        "lus": lus,
        "installations": installations,
        "rows": rows[debut : debut + taille],
        "total": total,
        "page": page,
        "pages": pages,
        "services": services,
        "logiciels": logiciels,
    }


def _partition(db: Session, run: CheckRun, grouped: dict[int, list[ComputedAction]] | None = None) -> dict[str, int]:
    grouped = actions_by_computer(db, run) if grouped is None else grouped
    counts = {key: 0 for key in PARTITION}
    for computer in run.computers:
        label = priority_of(grouped.get(computer.glpi_id, []))
        counts[label if label in counts else "a_jour"] += 1
    return counts


def _empreinte(db: Session, run: CheckRun) -> str:
    actions = int(
        db.scalar(select(func.count()).select_from(ComputedAction).where(ComputedAction.check_run_id == run.id)) or 0
    )
    suivi = db.scalar(select(func.max(ActionFollowUp.updated_at)))
    decision = db.scalar(select(func.max(AlertDisposition.updated_at)))
    return f"{run.id}:{run.computer_count}:{actions}:{int(include_low(db))}:{suivi or ''}:{decision or ''}"


def _calculer_synthese(db: Session, run: CheckRun) -> dict:
    grouped = actions_by_computer(db, run)
    count_low = include_low(db)
    analysed = len(run.computers)
    partition = _partition(db, run, grouped)
    up = partition["a_jour"]
    action_count = 0
    silent = []
    per_product: Counter[str] = Counter()
    for computer in run.computers:
        actions = grouped.get(computer.glpi_id, [])
        for action in actions:
            if action.severity != "autre":
                action_count += 1
                label = PRODUCTS[action.product_slug].label if action.product_slug in PRODUCTS else action.title
                per_product[label] += 1
            if action.kind == "agent_silencieux":
                silent.append(computer.name)
    return {
        "analyses": analysed,
        "a_jour": up,
        "a_mettre_a_jour": analysed - up,
        "critiques": partition["critique"],
        "repartition": partition,
        "evolution_postes": _delta(db, run, partition),
        "actions": action_count,
        "silencieux": silent,
        "inventaires_anciens": sum(
            1
            for computer in run.computers
            if inventory_is_old(computer) and is_up_to_date(grouped.get(computer.glpi_id, []), count_low)
        ),
        "par_logiciel": per_product.most_common(10),
        "top_postes": _top_postes(run, grouped),
        "services_exposes": _services_exposes(run, grouped),
        "kev": _kev_presentes(grouped),
    }


def memoriser_synthese(db: Session, run: CheckRun) -> dict:
    """Calcule et range la synthèse. Le tableau de bord la relit tant que rien n'a changé."""
    empreinte = _empreinte(db, run)
    corps = _calculer_synthese(db, run)
    ligne = db.scalar(select(Synthese).where(Synthese.check_run_id == run.id))
    if ligne is None:
        ligne = Synthese(check_run_id=run.id, empreinte=empreinte, corps="{}", calcule_at=utcnow())
        db.add(ligne)
    ligne.empreinte = empreinte
    ligne.corps = json.dumps(corps, ensure_ascii=False)
    ligne.calcule_at = utcnow()
    db.commit()
    return corps


def _lire_synthese(db: Session, run: CheckRun) -> dict | None:
    empreinte = _empreinte(db, run)
    ligne = db.scalar(select(Synthese).where(Synthese.check_run_id == run.id))
    if ligne is None or ligne.empreinte != empreinte:
        return None
    try:
        corps = json.loads(ligne.corps or "{}")
    except json.JSONDecodeError:
        return None
    return corps if isinstance(corps, dict) else None


def _evolution(db: Session) -> list[dict]:
    runs = list(db.scalars(select(CheckRun).where(CheckRun.status == "success").order_by(CheckRun.id)))
    totals: dict[int, int] = {}
    run_ids = [item.id for item in runs]
    if run_ids:
        for run_id, total in db.execute(
            select(ComputedAction.check_run_id, func.count())
            .where(ComputedAction.check_run_id.in_(run_ids), ComputedAction.severity != "autre")
            .group_by(ComputedAction.check_run_id)
        ):
            totals[int(run_id)] = int(total)
    return [
        {
            "label": item.finished_at.strftime("%d/%m %H:%M") if item.finished_at else str(item.id),
            "actions": totals.get(item.id, 0),
        }
        for item in runs
    ]


def dashboard(db: Session, settings: Settings) -> dict:
    run = latest_successful(db)
    if run is None:
        return {
            "run": None,
            "sources": source_overview(db),
            "evolution": [],
            "par_logiciel": [],
            "corrections": {"dernieres": 0, "jours": 0, "seuls": []},
        }
    stockee = _lire_synthese(db, run)
    if stockee is None:
        stockee = memoriser_synthese(db, run)
    from app.actions.risque import assurer_risque, compter_retards, lister_echeances, top_par_score
    from app.history import corrections_recentes

    assurer_risque(db, run)
    precedent = db.scalar(
        select(CheckRun)
        .where(CheckRun.status == "success", CheckRun.id < run.id)
        .order_by(CheckRun.id.desc())
    )
    return {
        "run": run,
        "resume": json.loads(run.summary_json or "{}"),
        "sources": source_overview(db),
        "fraicheur": source_freshness(db),
        "evolution": _evolution(db),
        **stockee,
        "corrections": corrections_recentes(db, precedent),
        "top_postes": top_par_score(db, run.id),
        "retards": compter_retards(db, run.id),
        "echeances": [ligne for ligne in lister_echeances(db, run.id) if ligne["etat"] == "en_retard"][:5],
    }


def _top_postes(run: CheckRun, grouped: dict[int, list[ComputedAction]]) -> list[dict]:
    ordre = {"critique": 0, "important": 1, "faible": 2, "a_verifier": 3, "non_evalue": 4, "a_jour": 5}
    lignes = []
    for computer in run.computers:
        actions = grouped.get(computer.glpi_id, [])
        priorite = priority_of(actions)
        lignes.append(
            {
                "glpi_id": computer.glpi_id,
                "nom": computer.name,
                "service": computer.group_name or "Sans service",
                "priorite": priorite,
                "actions": len([item for item in actions if item.severity != "autre"]),
            }
        )
    lignes.sort(key=lambda row: (ordre.get(row["priorite"], 9), row["nom"].lower()))
    return [row for row in lignes if row["priorite"] != "a_jour"][:10]


def _services_exposes(run: CheckRun, grouped: dict[int, list[ComputedAction]]) -> list[dict]:
    comptes: dict[str, dict[str, int]] = {}
    for computer in run.computers:
        service = computer.group_name or "Sans service"
        priorite = priority_of(grouped.get(computer.glpi_id, []))
        ligne = comptes.setdefault(service, {"service": service, "critique": 0, "important": 0, "postes": 0})
        ligne["postes"] += 1
        if priorite in {"critique", "important"}:
            ligne[priorite] += 1
    lignes = [ligne for ligne in comptes.values() if ligne["critique"] or ligne["important"]]
    lignes.sort(key=lambda row: (-row["critique"], -row["important"], row["service"].lower()))
    return lignes[:8]


def _kev_presentes(grouped: dict[int, list[ComputedAction]]) -> list[dict]:
    vues: dict[str, dict] = {}
    for actions in grouped.values():
        for action in actions:
            for cve in json.loads(action.cves_json or "[]"):
                if not isinstance(cve, dict) or not cve.get("kev") or not cve.get("id"):
                    continue
                vues[str(cve["id"])] = {"id": cve["id"], "url": cve.get("url") or ""}
    return list(vues.values())[:10]


def rechercher(db: Session, q: str) -> dict:
    terme = (q or "").strip()
    vide = {"terme": terme, "postes": [], "logiciels": [], "cves": []}
    if len(terme) < 2:
        return vide
    run = latest_successful(db)
    if run is None:
        return vide
    motif = _motif(terme)
    postes = [
        {"glpi_id": glpi_id, "nom": nom, "service": service or "—"}
        for glpi_id, nom, service in db.execute(
            select(ComputerRecord.glpi_id, ComputerRecord.name, ComputerRecord.group_name)
            .where(ComputerRecord.check_run_id == run.id, func.lower(ComputerRecord.name).like(motif, escape="\\"))
            .order_by(ComputerRecord.name)
            .limit(20)
        )
    ]
    logiciels = []
    vus_logiciels: set[str] = set()
    for nom, poste, glpi_id in db.execute(
        select(SoftwareInstall.name, ComputerRecord.name, ComputerRecord.glpi_id)
        .join(ComputerRecord, SoftwareInstall.computer_id == ComputerRecord.id)
        .where(ComputerRecord.check_run_id == run.id, func.lower(SoftwareInstall.name).like(motif, escape="\\"))
        .order_by(SoftwareInstall.name)
        .limit(40)
    ):
        cle = (nom or "").lower()
        if not cle or cle in vus_logiciels or len(logiciels) >= 20:
            continue
        vus_logiciels.add(cle)
        logiciels.append({"nom": nom, "poste": poste, "glpi_id": glpi_id})
    cves = []
    vus_cves: set[str] = set()
    for action in db.scalars(
        select(ComputedAction)
        .where(ComputedAction.check_run_id == run.id, func.lower(ComputedAction.cves_json).like(motif, escape="\\"))
        .limit(40)
    ):
        for cve in json.loads(action.cves_json or "[]"):
            if not isinstance(cve, dict):
                continue
            identifiant = str(cve.get("id") or "")
            if terme.lower() in identifiant.lower() and identifiant not in vus_cves and len(cves) < 20:
                vus_cves.add(identifiant)
                cves.append({"id": identifiant, "poste": action.glpi_computer_id, "url": cve.get("url") or ""})
    return {"terme": terme, "postes": postes, "logiciels": logiciels, "cves": cves}


def _delta(db: Session, run: CheckRun, current: dict[str, int]) -> dict[str, int]:
    previous = db.scalar(
        select(CheckRun)
        .where(CheckRun.status == "success", CheckRun.id < run.id)
        .order_by(CheckRun.id.desc())
    )
    before = _partition(db, previous) if previous is not None else {key: 0 for key in PARTITION}
    return {key: current[key] - before[key] for key in PARTITION}


def _documents_perimes(db: Session, run: CheckRun, computer: ComputerRecord, grouped: dict, detailed: list) -> list[str]:
    from app.history import document_perime
    from app.models.history import DocumentGenere

    empreinte = "|".join(sorted(item["action"].action_key for item in detailed))
    perimes = []
    if document_perime(db, f"poste:{computer.glpi_id}", "script", run.id, empreinte):
        perimes.append("script")
    if document_perime(db, f"poste:{computer.glpi_id}", "fiche", run.id, empreinte):
        perimes.append("fiche")
    if not computer.group_name:
        return perimes
    service = db.scalar(
        select(DocumentGenere).where(
            DocumentGenere.cible == f"service:{computer.group_name}",
            DocumentGenere.genre == "fiche",
        )
    )
    if service is None:
        return perimes
    identifiants = {
        glpi_id
        for glpi_id, groupe in db.execute(
            select(ComputerRecord.glpi_id, ComputerRecord.group_name).where(ComputerRecord.check_run_id == run.id)
        )
        if groupe == computer.group_name
    }
    cles = [action.action_key for glpi_id in identifiants for action in grouped.get(glpi_id, [])]
    if service.run_id != run.id or service.empreinte != "|".join(sorted(cles)):
        perimes.append("service")
    return perimes


def computer_detail(db: Session, settings: Settings, glpi_id: int) -> dict | None:
    run = visible_run(db)
    if run is None:
        return None
    computer = db.scalar(
        select(ComputerRecord)
        .where(ComputerRecord.check_run_id == run.id, ComputerRecord.glpi_id == glpi_id)
        .options(selectinload(ComputerRecord.software), selectinload(ComputerRecord.agent))
    )
    if computer is None:
        return None
    from app.actions.guides import decrire, index_guides
    from app.actions.rules import SEVERITY_RANK

    grouped = actions_by_computer(db, run)
    actions = grouped.get(glpi_id, [])
    guides = index_guides(db)
    detailed = []
    for action in actions:
        follow = follow_up_for(db, action.action_key)
        cves = json.loads(action.cves_json or "[]")
        detailed.append(
            {
                "action": action,
                "cves": cves,
                "suivi": follow,
                "guide": decrire(db, action, index=guides),
                "kev": any(isinstance(cve, dict) and cve.get("kev") for cve in cves),
            }
        )
    from app.actions.risque import (
        LIBELLES_CRITICITE,
        LIBELLES_EXPOSITION,
        LIBELLES_ETAT,
        assurer_risque,
        etat_delai,
        poids_de,
        profil_de,
        score_poste,
    )
    from app.models.risque import Assignation, Echeance, Ouverture, Portee, ScorePoste

    assurer_risque(db, run)
    score_ligne = db.scalar(select(ScorePoste).where(ScorePoste.glpi_id == glpi_id))
    index_portee = {(ligne.genre, ligne.cle): ligne for ligne in db.scalars(select(Portee))}
    criticite, exposition, responsable = profil_de(computer, index_portee)
    cles = [item["action"].action_key for item in detailed]
    ouvertures = {}
    if cles:
        ouvertures = {
            cle: moment
            for cle, moment in db.execute(select(Ouverture.action_key, Ouverture.opened_at).where(Ouverture.action_key.in_(cles)))
        }
    echeances = {
        ligne.action_key: ligne
        for ligne in db.scalars(select(Echeance).where(Echeance.check_run_id == run.id, Echeance.glpi_id == glpi_id))
    }
    assignees = {
        (ligne.genre, ligne.cle): ligne.assignee
        for ligne in db.scalars(
            select(Assignation).where(
                ((Assignation.genre == "poste") & (Assignation.cle == str(glpi_id)))
                | ((Assignation.genre == "action") & (Assignation.cle.in_(cles or ["-"])))
            )
        )
    }
    poids = poids_de(db)
    moment = utcnow()
    ancien = inventory_is_old(computer, moment)
    for item in detailed:
        action = item["action"]
        item["score_action"] = score_poste([action], criticite, exposition, poids, ouvertures, moment, ancien)[0]
        item["assignee"] = assignees.get(("action", action.action_key), "")
        echeance = echeances.get(action.action_key)
        if echeance is None:
            item["echeance"] = None
            continue
        code, age = etat_delai(echeance.opened_at, echeance.delai_jours, moment)
        item["echeance"] = {
            "limite": echeance.opened_at + timedelta(days=echeance.delai_jours),
            "etat": code,
            "libelle": LIBELLES_ETAT[code],
            "age": age,
            "jours": echeance.delai_jours,
        }
    detailed.sort(
        key=lambda item: (
            0 if item["kev"] else 1,
            -SEVERITY_RANK.get(item["action"].severity, 0),
            -item["score_action"],
            item["action"].title.lower(),
        )
    )
    minutes = 0
    a_planifier = False
    for item in detailed:
        duree = item["guide"]["duree"]
        if duree.endswith(" min") and duree.split()[0].isdigit():
            minutes += int(duree.split()[0])
        elif duree == "à planifier":
            a_planifier = True
    en_cours = run.status == "running" and not actions
    limit = utcnow() - timedelta(days=stale_days(db))
    hors_ligne = computer.last_inventory_at is None or computer.last_inventory_at < limit
    return {
        "computer": computer,
        "actions": detailed,
        "hors_ligne": hors_ligne,
        "priorite": "lecture" if en_cours else priority_of(actions),
        "a_jour": False if en_cours else is_up_to_date(actions, include_low(db)),
        "inventaire_ancien": inventory_is_old(computer),
        "en_cours": run.status == "running",
        "lien": glpi_computer_url(settings, glpi_id),
        "score": score_ligne.score if score_ligne is not None else 0,
        "explication_score": score_ligne.explication if score_ligne is not None else "",
        "profil": {
            "criticite": criticite,
            "criticite_libelle": LIBELLES_CRITICITE.get(criticite, criticite),
            "exposition": exposition,
            "exposition_libelle": LIBELLES_EXPOSITION.get(exposition, exposition),
            "responsable": responsable,
        },
        "assignee_poste": assignees.get(("poste", str(glpi_id)), ""),
        "resume_plan": {
            "nombre": len(detailed),
            "kev": sum(1 for item in detailed if item["kev"]),
            "redemarrage": any(item["guide"]["redemarrage"] == "oui" for item in detailed),
            "minutes": minutes,
            "a_planifier": a_planifier,
        },
        "run_id": run.id,
        "empreinte": "|".join(sorted(item["action"].action_key for item in detailed)),
        "documents_perimes": _documents_perimes(db, run, computer, grouped, detailed),
        "decisions": _decisions_du_poste(db, computer),
        "historique": list(
            db.scalars(
                select(SoftwareChange)
                .where(SoftwareChange.glpi_computer_id == glpi_id)
                .order_by(SoftwareChange.detected_at.desc(), SoftwareChange.id.desc())
                .limit(30)
            )
        ),
    }


def _decisions_du_poste(db: Session, computer: ComputerRecord) -> list:
    from app.models.audit import AlertDecision

    slugs = set()
    for software in computer.software:
        slug = resolve_slug(db, software.name)
        if slug:
            slugs.add(slug)
    if not slugs:
        return []
    return list(
        db.scalars(
            select(AlertDecision)
            .where(AlertDecision.product_slug.in_(slugs))
            .order_by(AlertDecision.id.desc())
            .limit(40)
        )
    )


def software_rows(db: Session) -> list[dict]:
    run = visible_run(db)
    if run is None:
        return []
    presence: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for computer in _computers(db, run):
        by_slug: dict[str, list[str]] = defaultdict(list)
        for software in computer.software:
            from app.actions.mapping import resolve_slug

            slug = resolve_slug(db, software.name)
            if slug and parse_version(software.version):
                by_slug[slug].append(software.version)
        for slug, versions in by_slug.items():
            from app.actions.versions import highest_version

            best = highest_version(versions)
            if best:
                presence[slug].append((computer.glpi_id, best))
    rows = []
    for slug, installs in sorted(presence.items(), key=lambda item: PRODUCTS[item[0]].label if item[0] in PRODUCTS else item[0]):
        counter = Counter(version for _computer, version in installs)
        common = counter.most_common(1)[0][0]
        target = version_target(db, slug)
        behind = 0
        up = 0
        for _computer, version in installs:
            if target and is_outdated(version, target["version"], target.get("mode") or "ge"):
                behind += 1
            else:
                up += 1
        from app.actions.engine import _cves_for

        cves = _cves_for(db, slug)
        faille = cves[0] if cves else {}
        rows.append(
            {
                "slug": slug,
                "nom": PRODUCTS[slug].label if slug in PRODUCTS else slug,
                "courante": common,
                "publiee": (target or {}).get("version") or "—",
                "a_jour": up,
                "en_retard": behind,
                "cves": cves,
                "severite": faille.get("severite") or "",
                "cvss": faille.get("cvss"),
            }
        )
    return rows


def journal(db: Session, limit: int = 30) -> list[SourceRun]:
    return list(db.scalars(select(SourceRun).order_by(SourceRun.id.desc()).limit(limit)))


_SECURITY_MODES = {"", "parc", "logiciel", "materiel", "ransomware", "suivis"}
_KIND_RANK = {"ransomware": 0, "materiel": 1, "logiciel": 2}


def security_bulletins(db: Session, *, mode: str = "") -> dict:
    """Avis et alertes CERT-FR récents, filtrés par parc, type ou suivi."""
    if mode not in _SECURITY_MODES:
        mode = ""
    if mode == "suivis":
        return _followed_bulletins(db)
    payload = payload_of(get_cache(db, "certfr", "bulletins"))
    raw = payload.get("items")
    if not raw:
        raw = payload_of(get_cache(db, "certfr", "catalog")).get("bulletins") or []
    installed = _installed_slugs(db)
    followed = watched_keys(db)
    flaws_by_ref = _flaws_by_reference(db)
    installs = _parc_installs(db)
    cves_by_ref = _cve_rows_by_reference(db)
    alertes: list[dict] = []
    avis: list[dict] = []
    lus = 0
    for row in raw:
        if not isinstance(row, dict):
            continue
        lus += 1
        title = str(row.get("title") or "")
        kind = bulletin_kind(title)
        logiciels = [PRODUCTS[slug].label for slug in _cited_on_park(title, installed)]
        item = {
            "reference": str(row.get("reference") or ""),
            "title": title,
            "url": str(row.get("url") or ""),
            "revised": str(row.get("revised") or ""),
            "lie": bool(logiciels),
            "logiciels": logiciels,
            "type": kind,
            "type_label": KIND_LABELS.get(kind, "Logiciel"),
            "suivi": follows(title, followed),
            "closed": False,
            "alert": bool(row.get("alert")),
            "sujet": "",
            "failles": flaws_by_ref.get(str(row.get("reference") or ""), []),
            "postes": _postes_du_bulletin(title, str(row.get("reference") or ""), installs, cves_by_ref),
        }
        if mode == "parc" and not item["lie"]:
            continue
        if mode in {"logiciel", "materiel", "ransomware"} and item["type"] != mode:
            continue
        if row.get("alert"):
            alertes.append(item)
        else:
            avis.append(item)
    for bucket in (alertes, avis):
        bucket.sort(key=lambda item: item["revised"], reverse=True)
        if mode == "":
            bucket.sort(key=lambda item: _KIND_RANK.get(item["type"], 9))
    run = db.scalar(select(SourceRun).where(SourceRun.source == "toutes").order_by(SourceRun.id.desc()))
    en_cours = run is not None and run.status == "running" and run.finished_at is None
    certfr = db.scalar(select(SourceRun).where(SourceRun.source == "certfr").order_by(SourceRun.id.desc()))
    erreur = ""
    if not alertes and not avis and certfr is not None and certfr.status == "error" and mode == "":
        erreur = certfr.error or certfr.message
    return {
        "alertes": alertes,
        "avis": avis,
        "jours": VULN_RECENT_DAYS,
        "lien": mode,
        "lies_seulement": mode == "parc",
        "en_cours": en_cours,
        "erreur": erreur,
        "lus": lus,
    }


def concerned_alerts(db: Session) -> dict:
    """Dernier bulletin de chaque sujet suivi, installé ou non."""
    from app.watches import sync_from_cache

    watches = list(db.scalars(select(SecurityWatch).order_by(SecurityWatch.label)))
    if any(not watch.current_reference for watch in watches):
        sync_from_cache(db)
        watches = list(db.scalars(select(SecurityWatch).order_by(SecurityWatch.label)))
    installed = _installed_slugs(db)
    installs = _parc_installs(db)
    cves_by_ref = _cve_rows_by_reference(db)
    lignes = [_watch_row(watch, installed, installs, cves_by_ref) for watch in watches]
    lignes.sort(key=lambda item: item["revised"], reverse=True)
    lignes.sort(key=lambda item: not item["alert"])
    run = db.scalar(select(SourceRun).where(SourceRun.source == "toutes").order_by(SourceRun.id.desc()))
    en_cours = run is not None and run.status == "running" and run.finished_at is None
    return {"lignes": lignes, "en_cours": en_cours, "lien": "suivis"}


def _followed_bulletins(db: Session) -> dict:
    vue = concerned_alerts(db)
    return {
        "alertes": [row for row in vue["lignes"] if row["alert"] and row["reference"]],
        "avis": [row for row in vue["lignes"] if not row["alert"] and row["reference"]],
        "jours": VULN_RECENT_DAYS,
        "lien": "suivis",
        "lies_seulement": False,
        "en_cours": vue["en_cours"],
        "erreur": "",
        "lus": len(vue["lignes"]),
    }


def _watch_row(watch: SecurityWatch, installed: set[str], installs: dict[str, list[dict]], cves_by_ref: dict[str, list[dict]]) -> dict:
    title = watch.current_title or watch.label
    logiciels = [PRODUCTS[slug].label for slug in _cited_on_park(title, installed)]
    return {
        "reference": watch.current_reference,
        "title": title,
        "url": watch.current_url,
        "revised": watch.current_revised,
        "alert": watch.current_alert,
        "closed": watch.current_closed,
        "type": watch.kind,
        "type_label": KIND_LABELS.get(watch.kind, "Logiciel"),
        "sujet": watch.label,
        "subject": watch.subject_key,
        "lie": bool(logiciels),
        "logiciels": logiciels,
        "suivi": True,
        "postes": _postes_du_bulletin(title, watch.current_reference or "", installs, cves_by_ref),
    }


def _flaws_by_reference(db: Session) -> dict[str, list[dict]]:
    """Toutes les failles CVE rattachées à chaque bulletin du dernier avis utile."""
    catalog = payload_of(get_cache(db, "certfr", "catalog")).get("cves") or {}
    if not isinstance(catalog, dict):
        return {}
    grouped: dict[str, list[dict]] = defaultdict(list)
    for cve_id, row in catalog.items():
        if not isinstance(row, dict):
            continue
        reference = str(row.get("reference") or "")
        if not reference:
            continue
        cvss = row.get("cvss")
        grouped[reference].append(
            {
                "id": str(cve_id),
                "cvss": cvss if isinstance(cvss, (int, float)) else None,
                "severite": row.get("severite") or "",
                "url": row.get("url") or "",
            }
        )
    rank = {"critique": 0, "important": 1, "moyenne": 2, "faible": 3}
    for items in grouped.values():
        items.sort(key=lambda item: (rank.get(item["severite"], 9), -(item["cvss"] or 0), item["id"]))
    return grouped


def bulletin_title(db: Session, reference: str) -> str:
    payload = payload_of(get_cache(db, "certfr", "bulletins"))
    raw = payload.get("items")
    if not raw:
        raw = payload_of(get_cache(db, "certfr", "catalog")).get("bulletins") or []
    for row in raw:
        if isinstance(row, dict) and str(row.get("reference") or "") == reference:
            return str(row.get("title") or "")
    return ""


def _installed_slugs(db: Session) -> set[str]:
    """Systèmes et logiciels réellement présents sur le parc visible."""
    run = visible_run(db)
    if run is None:
        return set()
    found: set[str] = set()
    for computer in _computers(db, run):
        for label in (computer.os_name, f"{computer.os_name} {computer.os_version}".strip()):
            slug = resolve_slug(db, label)
            if slug:
                found.add(slug)
        for software in computer.software:
            slug = resolve_slug(db, software.name)
            if slug:
                found.add(slug)
    return found


def software_rollout(db: Session) -> list[dict]:
    """Pour chaque mise à jour, nombre de postes et services concernés."""
    run = latest_successful(db)
    if run is None:
        return []
    grouped = actions_by_computer(db, run)
    buckets: dict[str, dict] = {}
    for computer in _computers(db, run):
        for action in grouped.get(computer.glpi_id, []):
            if action.severity in {"autre", "a_verifier"} or not action.product_slug:
                continue
            bucket = buckets.setdefault(
                action.product_slug,
                {
                    "slug": action.product_slug,
                    "nom": PRODUCTS[action.product_slug].label if action.product_slug in PRODUCTS else action.title,
                    "postes": set(),
                    "services": set(),
                    "cible": action.target_version,
                    "titre": action.title,
                },
            )
            bucket["postes"].add(computer.name)
            if computer.group_name:
                bucket["services"].add(computer.group_name)
            if action.target_version:
                bucket["cible"] = action.target_version
    from app.actions.guides import apercu_logiciel

    rows = []
    for bucket in buckets.values():
        apercu = apercu_logiciel(db, bucket["slug"], bucket["titre"], bucket["cible"])
        rows.append(
            {
                "nom": bucket["nom"],
                "titre": bucket["titre"],
                "cible": bucket["cible"],
                "postes": len(bucket["postes"]),
                "services": sorted(bucket["services"]),
                "commande": apercu["commande"],
                "conseil": apercu["conseil"],
                "lien": apercu["lien"],
            }
        )
    rows.sort(key=lambda item: (-item["postes"], item["nom"].casefold()))
    return rows


def _parc_installs(db: Session) -> dict[str, list[dict]]:
    """Versions installées du parc, indexées par produit du catalogue."""
    run = visible_run(db)
    if run is None:
        return {}
    found: dict[str, list[dict]] = defaultdict(list)
    for computer in _computers(db, run):
        labels: list[tuple[str, str]] = []
        if computer.os_name:
            labels.append((f"{computer.os_name} {computer.os_version}".strip(), computer.os_build or computer.os_version))
            labels.append((computer.os_name, computer.os_version or computer.os_build))
        for software in computer.software:
            labels.append((software.name, software.version))
        seen: set[str] = set()
        for name, version in labels:
            slug = resolve_slug(db, name)
            if not slug or slug in seen:
                continue
            seen.add(slug)
            found[slug].append(
                {
                    "id": computer.glpi_id,
                    "nom": computer.name,
                    "service": computer.group_name,
                    "version": version or "",
                }
            )
    return found


def _cve_rows_by_reference(db: Session) -> dict[str, list[dict]]:
    catalog = payload_of(get_cache(db, "certfr", "catalog")).get("cves") or {}
    if not isinstance(catalog, dict):
        return {}
    grouped: dict[str, list[dict]] = defaultdict(list)
    for row in catalog.values():
        if isinstance(row, dict) and row.get("reference"):
            grouped[str(row["reference"])].append(row)
    return grouped


def _postes_du_bulletin(title: str, reference: str, installs: dict[str, list[dict]], cves_by_ref: dict[str, list[dict]]) -> list[dict]:
    """Postes dont un logiciel cité est dans la plage du bulletin. Sans plage, toute installation compte."""
    rows = cves_by_ref.get(reference) or []
    ranges_by_product: dict[str, list] = defaultdict(list)
    products: set[str] = set()
    for row in rows:
        for slug in row.get("products") or []:
            if slug in installs:
                products.add(slug)
                ranges_by_product[slug].extend(row.get("ranges") or [])
    if not products:
        products = set(_cited_on_park(title, set(installs)))
    postes: dict[int, dict] = {}
    for slug in products:
        ranges = ranges_by_product.get(slug) or []
        label = PRODUCTS[slug].label if slug in PRODUCTS else slug
        for install in installs.get(slug, []):
            if ranges and version_in_ranges(install["version"], ranges) is False:
                continue
            current = postes.get(install["id"])
            if current is None:
                postes[install["id"]] = {
                    "id": install["id"],
                    "nom": install["nom"],
                    "service": install["service"],
                    "version": install["version"],
                    "logiciel": label,
                }
            elif label not in current["logiciel"]:
                current["logiciel"] = f"{current['logiciel']}, {label}"
    return sorted(postes.values(), key=lambda item: (item["service"].casefold(), item["nom"].casefold()))


def _cited_on_park(title: str, installed: set[str]) -> list[str]:
    """Produits du parc cités nommément. « Windows » seul ne retient pas Windows 10 ni Windows 11."""
    key = match_key(title)
    if not key or not installed:
        return []
    found: list[str] = []
    for slug in installed:
        product = PRODUCTS.get(slug)
        if product is None:
            continue
        if any(re.search(rf"(?<![\w+]){re.escape(alias)}(?![\w+])", key) for alias in product.aliases):
            found.append(slug)
    found.sort(key=lambda slug: PRODUCTS[slug].label.lower())
    return found
