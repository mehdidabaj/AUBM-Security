from __future__ import annotations

import json
import logging
import re
from collections import defaultdict
from datetime import datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

from app.actions.mapping import resolve_match, seed_mappings
from app.actions.ranges import version_in_ranges
from app.actions.rules import (
    OFFICE_SLUGS,
    SEVERITY_RANK,
    fixed_rules,
    threshold,
)
from app.actions.versions import (
    adobe_file_version_hides_track,
    compare_versions,
    highest_version,
    is_outdated,
    parse_version,
    windows_beyond_history,
    windows_update_level,
)
from app.glpi.normalize import canonical_windows_build
from app.models.actions import ActionFollowUp, AlertDisposition, ComputedAction
from app.models.inventory import CheckRun, ComputerRecord
from app.sources.cache import is_end_of_life, msrc_build_history, payload_of, version_target
from app.sources.cache import get_cache
from app.sources.catalog import PRODUCTS
from app.sources.parsers import severity_name
from app.timeutils import utcnow

WINDOWS_GUIDE = "https://learn.microsoft.com/windows/release-health/windows11-release-information"
OFFICE_GUIDE = "https://learn.microsoft.com/lifecycle/products/?products=office"
MSRC_GUIDE = "https://msrc.microsoft.com/update-guide"
BUILD_FEATURES = {
    26300: "26H2",
    26200: "25H2",
    26100: "24H2",
    22631: "23H2",
    22621: "22H2",
    22000: "21H2",
}


def compute_check(db: Session, run: CheckRun, previous: CheckRun | None = None) -> list[ComputedAction]:
    from app.exceptions import reactiver_exceptions

    reactiver_exceptions(db)
    seed_mappings(db)
    rules = fixed_rules(db)
    critical = threshold(db, "severity_critical", 9)
    important = threshold(db, "severity_important", 7)
    db.info.pop("waived_cves", None)
    db.execute(delete(ComputedAction).where(ComputedAction.check_run_id == run.id))
    from sqlalchemy.orm import selectinload

    computers = db.scalars(
        select(ComputerRecord)
        .where(ComputerRecord.check_run_id == run.id)
        .options(selectinload(ComputerRecord.software), selectinload(ComputerRecord.agent))
        .order_by(ComputerRecord.glpi_id)
    ).all()
    created: list[ComputedAction] = []
    for computer in computers:
        _repair_windows_build(computer)
        created.extend(_computer_actions(db, run, computer, rules, critical, important))
    db.add_all(created)
    db.flush()
    _mark_corrected(db, computers)
    _update_summary(db, run, previous, created)
    confirmer_suivis(db, run, created)
    from app.history import constater_corrections

    constater_corrections(db, run, previous, created, computers)
    from app.actions.risque import enregistrer_risque

    enregistrer_risque(db, run, computers, created)
    try:
        from app.indicateurs import enregistrer_jour

        enregistrer_jour(db, run)
    except Exception:
        logger.exception("Les indicateurs n'ont pas été enregistrés")
    try:
        from app.notifications import publier_evenements

        publier_evenements(db, run, computers, created, previous)
    except Exception:
        logger.exception("Les notifications n'ont pas été publiées")
    db.commit()
    return created


def compute_computers(db: Session, run: CheckRun, glpi_ids: set[int]) -> None:
    """Recalcule les actions des postes indiqués, sans clôturer la vérification."""
    if not glpi_ids:
        return
    from sqlalchemy.orm import selectinload

    seed_mappings(db)
    rules = fixed_rules(db)
    critical = threshold(db, "severity_critical", 9)
    important = threshold(db, "severity_important", 7)
    db.execute(
        delete(ComputedAction).where(
            ComputedAction.check_run_id == run.id,
            ComputedAction.glpi_computer_id.in_(glpi_ids),
        )
    )
    records = db.scalars(
        select(ComputerRecord)
        .where(ComputerRecord.check_run_id == run.id, ComputerRecord.glpi_id.in_(glpi_ids))
        .options(selectinload(ComputerRecord.software), selectinload(ComputerRecord.agent))
    ).all()
    created: list[ComputedAction] = []
    for computer in records:
        _repair_windows_build(computer)
        created.extend(_computer_actions(db, run, computer, rules, critical, important))
    if created:
        db.add_all(created)
    db.flush()


def set_follow_up(
    db: Session,
    action_key: str,
    *,
    status: str,
    technician: str = "",
    comment: str = "",
    followed_on: datetime | None = None,
) -> ActionFollowUp:
    if status == "fait":
        # « Marquer comme fait » attend le prochain inventaire avant d'être confirmé.
        status = "attente"
    if status not in {"a_faire", "en_cours", "attente"}:
        raise ValueError("État de suivi inconnu.")
    row = db.scalar(select(ActionFollowUp).where(ActionFollowUp.action_key == action_key))
    if row is None:
        row = ActionFollowUp(action_key=action_key)
        db.add(row)
        changed = True
    else:
        changed = (
            row.status != status
            or row.technician != technician
            or row.comment != comment
            or row.followed_on != followed_on
        )
    row.status = status
    row.technician = technician
    row.comment = comment
    row.followed_on = followed_on
    row.updated_at = utcnow()
    if status == "attente":
        from app.models.inventory import CheckRun

        courant = db.scalar(select(CheckRun.id).order_by(CheckRun.id.desc()))
        if row.marque_run_id != courant:
            changed = True
        row.marque_run_id = courant
    else:
        if row.marque_run_id is not None:
            changed = True
        row.marque_run_id = None
    if changed and (status in {"en_cours", "fait"} or comment.strip()):
        from app.history import record_manual_change

        record_manual_change(db, action_key, status=status, technician=technician, comment=comment)
    if changed:
        from app.auditlog import record_audit

        record_audit(
            db,
            category="action",
            account=technician or "système",
            summary=f"Suivi {action_key} : {status}",
            detail=comment,
        )
    db.commit()
    return row


def follow_up_for(db: Session, action_key: str) -> ActionFollowUp | None:
    return db.scalar(select(ActionFollowUp).where(ActionFollowUp.action_key == action_key))


def confirmer_suivis(db: Session, run: CheckRun, actions: list[ComputedAction]) -> None:
    """Après un inventaire plus récent : confirme le suivi, ou signale qu'il est encore vulnérable."""
    cles = {action.action_key for action in actions}
    lignes = list(
        db.scalars(select(ActionFollowUp).where(ActionFollowUp.status.in_(("attente", "ecart"))))
    )
    for ligne in lignes:
        if ligne.marque_run_id is None or ligne.marque_run_id >= run.id:
            continue
        if ligne.action_key in cles:
            if ligne.status == "ecart":
                continue
            ligne.status = "ecart"
            ligne.updated_at = utcnow()
            from app.auditlog import record_audit

            record_audit(
                db,
                category="action",
                account="système",
                summary=f"Suivi {ligne.action_key} : marquée faite mais toujours vulnérable",
            )
            continue
        ligne.status = "fait"
        ligne.updated_at = utcnow()
        from app.auditlog import record_audit

        record_audit(
            db,
            category="action",
            account="système",
            summary=f"Suivi {ligne.action_key} : confirmé par l'inventaire",
        )


def done_action_keys(db: Session) -> set[str]:
    """Actions déjà faites, à la main. Elles ne restent pas dans la liste à traiter."""
    return set(db.scalars(select(ActionFollowUp.action_key).where(ActionFollowUp.status == "fait")))


def priority_of(actions: list[ComputedAction]) -> str:
    rank = 0
    label = "a_jour"
    for action in actions:
        if action.severity == "autre":
            continue
        current = SEVERITY_RANK.get(action.severity, 0)
        if current > rank:
            rank = current
            label = action.severity
    return label


def is_up_to_date(actions: list[ComputedAction], count_low: bool) -> bool:
    """À jour seulement sans critique, important, faible, à vérifier, ni non évalué."""
    return priority_of(actions) == "a_jour"


def _computer_actions(db, run, computer, rules, critical, important) -> list[ComputedAction]:
    actions: list[ComputedAction] = []
    actions.extend(_windows_actions(db, run, computer, rules))
    grouped: dict[str, list] = defaultdict(list)
    matches: dict[str, object] = {}
    for software in computer.software:
        match = resolve_match(db, software.name, software.publisher, persist=True)
        if not match.slug or match.status == "rejete":
            continue
        grouped[match.slug].append(software)
        current = matches.get(match.slug)
        if current is None or match.confidence >= current.confidence:
            matches[match.slug] = match
    for slug, installs in grouped.items():
        doubtful = matches.get(slug) is not None and matches[slug].status == "a_verifier"
        if slug == "advanced-ip":
            action = _fixed_software(run, computer, slug, installs, "advanced_ip", rules["advanced_ip_title"], rules["advanced_ip_severity"], "")
            if doubtful:
                action.severity = "a_verifier"
            actions.append(action)
            continue
        if slug in OFFICE_SLUGS:
            action = _fixed_software(
                run, computer, slug, installs, "office_migration", rules["office_title"], rules["office_severity"], OFFICE_GUIDE
            )
            if doubtful:
                action.severity = "a_verifier"
            actions.append(action)
            continue
        if slug in {"windows-10", "windows-11"}:
            continue
        version_action = _version_action(db, run, computer, slug, installs, critical, important, matches.get(slug))
        if version_action is not None:
            actions.append(version_action)
    actions.extend(_eol_actions(run, computer, actions))
    actions.extend(_other_actions(db, run, computer, critical, important))
    from app.politique import actions_politique

    actions.extend(actions_politique(db, run, computer, actions))
    return actions


def _windows_actions(db, run, computer, rules) -> list[ComputedAction]:
    feature = windows_feature(computer.os_name, computer.os_version, computer.os_build)
    if feature is None:
        return []
    actions = []
    required = rules["required_feature"]
    installed = " ".join(part for part in (computer.os_name, computer.os_version, computer.os_build) if part)
    if feature == "server-inconnu":
        return [
            _make(
                run,
                computer,
                "windows-server",
                "windows_server",
                "a_verifier",
                "Version de Windows Server non reconnue",
                installed,
                "",
                [],
                WINDOWS_GUIDE,
                "Le nom, la version ou le build ne permettent pas d'identifier l'édition. Le serveur n'est pas à jour.",
            )
        ]
    if feature.startswith("server-"):
        from app.referentiel.support import entry_for_key

        ended = entry_for_key(feature)
        if ended is not None:
            return [
                _make(
                    run,
                    computer,
                    ended["cle"],
                    "windows_server",
                    "critique",
                    f"Fin de support : {ended['nom']}",
                    installed,
                    "",
                    [],
                    WINDOWS_GUIDE,
                    f"Fin de support le {ended['fin']} (GMT).",
                )
            ]
        patch = _windows_patch(db, run, computer, feature)
        return [patch] if patch is not None else []
    if feature == "10" or _is_windows_10(computer.os_name, feature):
        actions.append(
            _make(
                run,
                computer,
                "windows-10",
                "windows_migration",
                rules["windows_10_severity"],
                rules["windows_10_title"],
                installed,
                f"Windows 11 {required}",
                [],
                WINDOWS_GUIDE,
            )
        )
        return actions
    if feature != required:
        actions.append(
            _make(
                run,
                computer,
                f"windows-{feature.lower()}",
                "windows_upgrade",
                rules["windows_upgrade_severity"],
                rules["windows_upgrade_title"],
                installed,
                f"Windows 11 {required}",
                [],
                WINDOWS_GUIDE,
            )
        )
    patch = _windows_patch(db, run, computer, feature)
    if patch is not None:
        actions.append(patch)
    return actions


def _windows_patch(db, run, computer, feature: str):
    """Correctif cumulatif. Un build sans révision n'est jamais considéré à jour."""
    slug = f"windows-{feature.lower()}"
    build = canonical_windows_build(computer.os_build)
    if not build:
        return None
    target = version_target(db, slug) or {}
    target = _with_build_history(db, feature, target)
    if "." not in build:
        return _make(
            run,
            computer,
            slug,
            "windows_update",
            _runtime().unknown_cve_severity,
            "Version inconnue du correctif Windows",
            "version inconnue",
            str(target.get("version") or ""),
            [],
            target.get("url") or MSRC_GUIDE,
            "Le build GLPI n'a pas de révision. Le correctif cumulatif ne peut pas être comparé.",
        )
    if not target.get("version"):
        return None
    moment = utcnow()
    grace = _runtime().windows_patch_grace_days
    beyond = windows_beyond_history(build, target, now=moment, grace_days=grace)
    level = windows_update_level(
        build,
        target,
        kev_ids=_kev_ids(db),
        now=moment,
        grace_days=grace,
    )
    if level is None:
        return None
    title = "Installer le dernier correctif Windows Update"
    explanation = ""
    if beyond:
        title = "Retard supérieur à l'historique connu"
        explanation = (
            f"Le build {build} est plus ancien que le plus ancien build connu de la branche {feature}. "
            "Retard supérieur à l'historique connu."
        )
    return _make(
        run,
        computer,
        slug,
        "windows_update",
        level,
        title,
        build,
        str(target.get("version") or ""),
        [],
        target.get("url") or MSRC_GUIDE,
        explanation,
    )


def _version_action(db, run, computer, slug, installs, critical, important, match=None) -> ComputedAction | None:
    versions = [item.version for item in installs if parse_version(item.version)]
    product = PRODUCTS.get(slug)
    label = product.label if product else slug
    if not versions:
        # Une version illisible n'est jamais « à jour ». Une correspondance douteuse ne suffit pas à alerter fort.
        severity = "a_verifier" if match is not None and match.status == "a_verifier" else _runtime().unknown_cve_severity
        title = f"Version inconnue de {label}"
        return _make(
            run,
            computer,
            slug,
            "version",
            severity,
            title,
            "version inconnue",
            "",
            [],
            "",
            _explain(match, "version inconnue", "", [], severity),
        )
    installed = highest_version(versions)
    target = version_target(db, slug, installed)
    if slug == "m365" and target is not None:
        chosen = _m365_channel_version(target, installs)
        if chosen:
            target = {**target, "version": chosen}
    if installed is None or target is None:
        return None
    if slug in {"reader", "acrobat"} and adobe_file_version_hides_track(installed, target["version"]):
        return None
    applicable, uncertain, contextual = _split_cves(installed, _without_waived(db, slug, installed, _cves_for(db, slug)))
    outdated = is_outdated(installed, target["version"], target.get("mode") or "ge")
    if not outdated and not applicable and not uncertain:
        return None
    eol = is_end_of_life(db, slug)
    if applicable or (outdated and contextual):
        cves = applicable + (contextual if outdated else [])
        severity = _severity(cves, eol, critical, important)
    elif uncertain and not outdated:
        cves = uncertain
        severity = "a_verifier"
    else:
        cves = uncertain
        severity = "critique" if eol else "faible"
    if match is not None and match.status == "a_verifier":
        severity = "a_verifier"
    shown = _display_target(target)
    title = _action_title(label, shown, cves)
    if not applicable and uncertain and severity == "a_verifier":
        title = f"Vérifier {label} : bulletin ancien sans plage ni version corrigée"[:255]
    from app.referentiel.support import entry_for_key, entry_for_name

    ended = entry_for_key(slug) or entry_for_name(installs[0].name if installs else "")
    if ended is not None:
        severity = "critique"
        title = f"Fin de support : {ended['nom']}"[:255]
    url = _best_url(cves, target.get("url") or "")
    return _make(
        run,
        computer,
        slug,
        "version",
        severity,
        title,
        installed,
        shown,
        cves,
        url,
        _explain(match, installed, shown, cves, severity),
    )


def _eol_actions(run, computer, existing: list[ComputedAction]) -> list[ComputedAction]:
    from app.referentiel.support import entry_for_name

    covered = {action.product_slug for action in existing}
    actions = []
    for software in computer.software:
        entry = entry_for_name(software.name)
        if entry is None or entry["cle"] in covered:
            continue
        covered.add(entry["cle"])
        actions.append(
            _make(
                run,
                computer,
                entry["cle"],
                "eol",
                "critique",
                f"Fin de support : {entry['nom']}",
                software.version or "",
                "",
                [],
                "",
                f"Fin de support le {entry['fin']} (GMT).",
            )
        )
    return actions


def _m365_channel_version(target: dict, installs) -> str | None:
    channels = target.get("channels") or {}
    blob = " ".join(f"{item.name} {item.version}" for item in installs).lower()
    chosen = None
    if "monthly" in blob or "mensuel" in blob:
        chosen = channels.get("monthly")
    elif "semi-annual" in blob or "semi annual" in blob or "semi-annuel" in blob:
        chosen = channels.get("sac")
    elif "current" in blob or "actuel" in blob:
        chosen = channels.get("current")
    if chosen:
        return chosen
    known = [value for key, value in channels.items() if key in {"current", "monthly", "sac"} and value]
    if not known:
        return None
    return min(known, key=lambda item: parse_version(item) or ())


def _debian_actions(db, run, computer, critical: float, important: float) -> list[ComputedAction]:
    from app.sources.debian import vulnerable_packages

    findings = vulnerable_packages(db, computer.os_name, computer.os_version, computer.software)
    if findings is None:
        return [
            _make(
                run,
                computer,
                "",
                "linux",
                "non_evalue",
                "Non évalué : paquets Debian non contrôlés",
                computer.os_name,
                "",
                [],
                "",
                "Aucun paquet exploitable, version de Debian inconnue, ou Debian Security Tracker indisponible sans cache.",
            )
        ]
    kev = _kev_ids(db)
    actions = []
    for finding in findings:
        cves = [
            {
                "id": item.get("id"),
                "cvss": item.get("cvss") if isinstance(item.get("cvss"), (int, float)) else None,
                "kev": item.get("id") in kev,
                "epss": item.get("epss") if isinstance(item.get("epss"), (int, float)) else None,
            }
            for item in finding["cves"]
        ]
        severity = _severity(cves, False, critical, important)
        title = f"Mettre à jour le paquet {finding['paquet']}"
        if not finding["correctif"]:
            severity = "a_verifier"
            title = f"Vérifier le paquet {finding['paquet']} : pas de correctif annoncé"
        actions.append(
            _make(
                run,
                computer,
                finding["paquet"],
                "debian_paquet",
                severity,
                title,
                finding["version"],
                finding["correctif"],
                cves,
                "https://security-tracker.debian.org/",
                f"Le correctif Debian est {finding['correctif']}.",
            )
        )
    return actions


def _other_actions(db, run, computer, critical: float, important: float) -> list[ComputedAction]:
    actions = []
    linux = _linux_server(computer)
    if linux:
        if computer.software:
            return _debian_actions(db, run, computer, critical, important)
        actions.append(
            _make(
                run,
                computer,
                "",
                "linux",
                "non_evalue",
                "Non évalué : paquets Debian non contrôlés",
                computer.os_name,
                "",
                [],
                "",
                "Les paquets installés ne sont pas comparés à un référentiel. Le poste n'est pas à jour.",
            )
        )
    elif not computer.software:
        actions.append(
            _make(
                run,
                computer,
                "",
                "sans_logiciel",
                "non_evalue",
                "Non évalué : aucun logiciel remonté",
                "",
                "",
                [],
                "",
                "GLPI ne remonte aucun logiciel. Le poste n'est pas à jour.",
            )
        )
    return actions


def _fixed_software(run, computer, slug, installs, kind, title, severity, url) -> ComputedAction:
    versions = [item.version for item in installs if parse_version(item.version)]
    installed = highest_version(versions) if versions else (installs[0].version if installs else "")
    target = "Microsoft 365 Apps" if kind == "office_migration" else "Désinstallation"
    return _make(run, computer, slug, kind, severity, title, installed or "", target, [], url)


def _make(run, computer, slug, kind, severity, title, installed, target, cves, url, explanation: str = "") -> ComputedAction:
    shown_target = target
    if kind == "version" and str(target).startswith(">"):
        detail = f"{installed} → version supérieure à {str(target).lstrip('>').strip()}"
    else:
        detail = f"{installed} → {shown_target}".strip(" →") if installed or shown_target else title
    return ComputedAction(
        check_run_id=run.id,
        glpi_computer_id=computer.glpi_id,
        product_slug=slug,
        action_key=f"{computer.glpi_id}:{kind}:{slug or '-'}",
        kind=kind,
        severity=severity,
        title=title,
        detail=detail,
        installed_version=installed or "",
        target_version=shown_target or "",
        cves_json=json.dumps(cves, ensure_ascii=False),
        source_url=url or "",
        explanation=explanation or "",
    )


def _display_target(target: dict) -> str:
    version = str(target.get("version") or "")
    if target.get("mode") == "gt":
        return f">{version}"
    return version


def _severity(cves: list[dict], eol: bool, critical: float, important: float) -> str:
    """Une CVE sans note n'est jamais faible. KEV ou alerte CERT-FR reste critique."""
    scores = [float(item["cvss"]) for item in cves if isinstance(item.get("cvss"), (int, float))]
    highest = max(scores) if scores else None
    missing = any(not isinstance(item.get("cvss"), (int, float)) for item in cves)
    if (
        eol
        or any(item.get("kev") or item.get("certfr_alert") for item in cves)
        or (highest is not None and highest >= critical)
        or (missing and _runtime().unknown_cve_severity == "critique")
    ):
        return "critique"
    if (highest is not None and highest >= important) or missing or _epss_high(cves):
        return "important"
    return "faible"


def _cves_for(db: Session, slug: str) -> list[dict]:
    certfr = db.info.get("certfr_cves")
    if certfr is None:
        certfr = payload_of(get_cache(db, "certfr", "catalog")).get("cves") or {}
        db.info["certfr_cves"] = certfr
    if not isinstance(certfr, dict):
        return []
    found = []
    now = utcnow()
    max_age = _runtime().cve_max_age_days
    for cve_id, row in certfr.items():
        if not isinstance(row, dict) or slug not in (row.get("products") or []):
            continue
        if not cve_within_policy(row, now, max_age):
            continue
        alert = bool(row.get("alert"))
        cvss = row.get("cvss")
        noted = row.get("severite") or severity_name(cvss, alert=alert)
        if not noted and not isinstance(cvss, (int, float)):
            noted = "inconnue"
        found.append(
            {
                "id": cve_id,
                "cvss": cvss if isinstance(cvss, (int, float)) else None,
                "summary": row.get("summary") or row.get("title") or "",
                "url": row.get("url") or "",
                "certfr": True,
                "certfr_alert": alert,
                "certfr_url": row.get("url") or "",
                "severite": noted,
                "kev": bool(row.get("kev")),
                "epss": row.get("epss") if isinstance(row.get("epss"), (int, float)) else None,
                "ranges": row.get("ranges") or [],
                "reference": row.get("reference") or "",
                "cvss_origin": row.get("cvss_origin") or "",
                "revised": row.get("revised") or row.get("published") or "",
                "fixed_version": row.get("fixed_version") or "",
            }
        )
    rank = {"critique": 0, "important": 1, "moyenne": 2, "faible": 3}
    found.sort(key=lambda item: (rank.get(item.get("severite") or "", 9), -(item.get("cvss") or 0), item.get("id") or ""))
    return found


def cve_within_policy(row: dict, now: datetime, max_age_days: int) -> bool:
    """KEV, CVSS ≥ 7 ou absence de note : pas de limite d'âge. Les autres suivent la date du bulletin."""
    if row.get("kev"):
        return True
    cvss = row.get("cvss")
    if not isinstance(cvss, (int, float)) or float(cvss) >= 7:
        return True
    if max_age_days == 0:
        return True
    published = _bulletin_date(row)
    if published is None:
        return False
    return now - published < timedelta(days=max_age_days)


def _bulletin_date(row: dict) -> datetime | None:
    for key in ("published", "revised"):
        text = str(row.get(key) or "").strip()
        if not text:
            continue
        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                return datetime.strptime(text[:19], fmt)
            except ValueError:
                continue
    return None


def _kev_ids(db: Session) -> set[str]:
    catalog = payload_of(get_cache(db, "certfr", "catalog")).get("cves") or {}
    if not isinstance(catalog, dict):
        return set()
    return {str(cve_id) for cve_id, row in catalog.items() if isinstance(row, dict) and row.get("kev")}


def _with_build_history(db: Session, feature: str, target: dict) -> dict:
    """Complète le dernier build MSRC avec les cumuls déjà enregistrés pour la branche."""
    merged = dict(target)
    builds = [item for item in merged.get("builds") or [] if isinstance(item, dict)]
    known = {str(item.get("version")) for item in builds if item.get("version")}
    for item in msrc_build_history(db, feature):
        if item["version"] not in known:
            builds.append(item)
            known.add(item["version"])
    merged["builds"] = builds
    return merged


def _split_cves(installed: str, cves: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    applicable: list[dict] = []
    uncertain: list[dict] = []
    contextual: list[dict] = []
    now = utcnow()
    max_age = _runtime().cve_max_age_days
    for item in cves:
        effect = _cve_effect(installed, item, now, max_age)
        if effect == "applique":
            applicable.append(item)
        elif effect == "incertain":
            uncertain.append(item)
        elif effect == "contexte":
            contextual.append(item)
    return applicable, uncertain, contextual


def _cve_effect(installed: str, item: dict, now: datetime, max_age_days: int) -> str:
    """Applique, ignore, ou laisse à vérifier quand ni la plage ni la version corrigée ne sont connues."""
    ranges = item.get("ranges") or []
    verdict = version_in_ranges(installed, ranges) if ranges else None
    if verdict is True:
        return "applique"
    if verdict is False:
        return "ignore"
    fixed = str(item.get("fixed_version") or "").strip()
    if fixed:
        compared = compare_versions(installed, fixed)
        if compared is not None:
            return "ignore" if compared >= 0 else "applique"
    published = _bulletin_date(item)
    aged = (
        max_age_days != 0
        and published is not None
        and now - published >= timedelta(days=max_age_days)
    )
    if aged:
        return "incertain"
    return "contexte"


def _best_url(cves: list[dict], fallback: str) -> str:
    for item in cves:
        if item.get("kev") and item.get("url"):
            return item["url"]
    for item in cves:
        if item.get("certfr_alert") and item.get("certfr_url"):
            return item["certfr_url"]
    for item in cves:
        if item.get("url"):
            return item["url"]
    return fallback


def _update_summary(db, run, previous, created) -> None:
    summary = json.loads(run.summary_json or "{}")
    previous_actions = []
    if previous is not None:
        previous_actions = list(db.scalars(select(ComputedAction).where(ComputedAction.check_run_id == previous.id)))
    previous_blocking = {item.glpi_computer_id for item in previous_actions if item.severity in {"critique", "important"}}
    current_blocking = {item.glpi_computer_id for item in created if item.severity in {"critique", "important"}}
    present = {computer.glpi_id for computer in run.computers}
    summary["postes_corriges"] = sorted((previous_blocking - current_blocking) & present)
    previous_keys = {item.action_key for item in previous_actions}
    current_keys = {item.action_key for item in created}
    summary["nouvelles_actions"] = sorted(current_keys - previous_keys)
    summary["persistantes"] = sorted(current_keys & previous_keys)
    summary["compteurs"] = {
        "actions": len([item for item in created if item.severity != "autre"]),
        "critiques": len({item.glpi_computer_id for item in created if item.severity == "critique"}),
    }
    run.summary_json = json.dumps(summary, ensure_ascii=False)


def _repair_windows_build(computer) -> None:
    repaired = canonical_windows_build(computer.os_build)
    if repaired and repaired != computer.os_build:
        computer.os_build = repaired


def windows_feature(os_name: str, os_version: str, os_build: str) -> str | None:
    blob = f"{os_name} {os_version}".lower()
    if "windows" not in blob and "debian" not in blob and not os_build:
        return None
    if "windows" not in blob:
        return None
    if "server" in blob:
        return _server_feature(blob, os_build)
    if "windows 10" in blob:
        return "10"
    for feature in ("26H2", "25H2", "24H2", "23H2", "22H2", "21H2"):
        if feature.lower() in blob:
            return feature
    if "windows 10" in blob:
        return "10"
    parsed = parse_version(os_build)
    if not parsed:
        return "10" if "windows 10" in blob else None
    major = parsed[0]
    if major < 20000:
        return "10"
    return BUILD_FEATURES.get(major)


def _server_feature(blob: str, os_build: str) -> str:
    if "2012 r2" in blob or "2012r2" in blob:
        return "server-2012r2"
    if "2008" in blob:
        return "server-2008"
    if "2012" in blob:
        return "server-2012"
    parsed = parse_version(os_build)
    major = parsed[0] if parsed else 0
    if "2016" in blob or "1607" in blob or major == 14393:
        return "server-2016"
    if "2019" in blob or "1809" in blob or major == 17763:
        return "server-2019"
    if "2022" in blob or major == 20348:
        return "server-2022"
    if "2025" in blob or major == 26100:
        return "server-2025"
    return "server-inconnu"


def _is_windows_10(os_name: str, feature: str) -> bool:
    return feature == "10" or "windows 10" in os_name.lower()


def _linux_server(computer) -> bool:
    os_name = computer.os_name.lower()
    kind = computer.computer_type.lower()
    name = computer.name.lower()
    linux = any(token in os_name for token in ("linux", "debian", "ubuntu"))
    if not linux:
        return False
    if not kind:
        return True
    return "serveur" in kind or name.startswith("srv")


_DISPOSITIONS = {"nouveau", "confirme", "a_verifier", "faux_positif", "risque_accepte", "corrige"}
_SILENT = {"faux_positif", "risque_accepte"}


def set_alert_disposition(
    db: Session,
    *,
    product_slug: str,
    installed_version: str,
    cve_id: str,
    status: str,
    comment: str = "",
    technician: str = "",
    responsable: str = "",
    jours: int | None = None,
) -> AlertDisposition:
    """Mémorise une décision. Un faux positif exige un commentaire et ne revient pas pour ce trio."""
    if status not in _DISPOSITIONS:
        raise ValueError("État d'alerte inconnu.")
    if status in _SILENT and not comment.strip():
        raise ValueError("Un commentaire est obligatoire pour écarter ou accepter cette faille.")
    fingerprint = _fingerprint(product_slug, installed_version, cve_id)
    row = db.scalar(select(AlertDisposition).where(AlertDisposition.fingerprint == fingerprint))
    old_status = ""
    if row is None:
        row = AlertDisposition(fingerprint=fingerprint)
        db.add(row)
    else:
        old_status = row.status
    from app.auditlog import record_alert_change

    record_alert_change(
        db,
        fingerprint=fingerprint,
        product_slug=product_slug,
        installed_version=installed_version,
        cve_id=cve_id,
        old_status=old_status,
        new_status=status,
        comment=comment,
        account=technician or "système",
    )
    row.product_slug = product_slug
    row.installed_version = installed_version
    row.cve_id = cve_id
    row.status = status
    row.comment = comment
    row.technician = technician
    row.updated_at = utcnow()
    from app.exceptions import appliquer_echeance

    appliquer_echeance(row, status, responsable, jours, row.updated_at)
    db.commit()
    return row


def _fingerprint(slug: str, version: str, cve_id: str) -> str:
    return f"{slug}|{version}|{cve_id}"


def _runtime():
    from app.config import load_settings

    return load_settings()


def _epss_high(cves: list[dict]) -> bool:
    limit = _runtime().epss_important
    return any(isinstance(item.get("epss"), (int, float)) and float(item["epss"]) >= limit for item in cves)


def _without_waived(db: Session, slug: str, version: str, cves: list[dict]) -> list[dict]:
    blocked = db.info.get("waived_cves")
    if blocked is None:
        blocked = set(
            db.scalars(select(AlertDisposition.fingerprint).where(AlertDisposition.status.in_(_SILENT)))
        )
        db.info["waived_cves"] = blocked
    return [item for item in cves if _fingerprint(slug, version, str(item.get("id") or "")) not in blocked]


def _action_title(label: str, target: str, cves: list[dict]) -> str:
    reference = ""
    for item in cves:
        reference = str(item.get("reference") or "")
        if reference:
            break
        match = re.search(r"CERTFR-\d{4}-(?:AVI|ALE)-\d+", str(item.get("url") or ""), re.IGNORECASE)
        if match:
            reference = match.group(0).upper()
            break
    if target.startswith(">"):
        goal = f"vers une version supérieure à {target[1:].strip()}"
    elif target:
        goal = f"vers {target} ou plus"
    else:
        goal = ""
    source = f" (CERT-FR {reference})" if reference else ""
    title = f"Mettre à jour {label} {goal}{source}".replace("  ", " ").strip()
    return title[:255]


def _explain(match, installed: str, target: str, cves: list[dict], severity: str) -> str:
    method = match.method if match is not None else "catalogue"
    confidence = match.confidence if match is not None else 100
    parts = [f"Correspondance {method} ({confidence}/100).", f"Version installée {installed or 'inconnue'}."]
    if target:
        parts.append(f"Version corrigée {target}.")
    if cves:
        bits = []
        for item in cves[:6]:
            note = item.get("severite") or "inconnue"
            extra = []
            if item.get("kev"):
                extra.append("KEV")
            if isinstance(item.get("epss"), (int, float)):
                extra.append(f"EPSS {item['epss']}")
            if item.get("cvss_origin"):
                extra.append(f"score {item['cvss_origin']}")
            suffix = f" ({', '.join(extra)})" if extra else ""
            bits.append(f"{item.get('id')} {note}{suffix}")
        parts.append("Failles : " + " ; ".join(bits) + ".")
    parts.append(f"Classement {severity}.")
    return " ".join(parts)


def _mark_corrected(db: Session, computers) -> None:
    """Passe en corrigé une décision dont la version installée n'est plus sur le parc."""
    rows = list(db.scalars(select(AlertDisposition).where(AlertDisposition.status.notin_(["corrige", *_SILENT]))))
    if not rows:
        return
    present: set[tuple[str, str]] = set()
    for computer in computers:
        for software in computer.software:
            match = resolve_match(db, software.name, software.publisher)
            if match.slug and software.version:
                present.add((match.slug, software.version))
    for row in rows:
        if (row.product_slug, row.installed_version) not in present:
            from app.auditlog import record_alert_change

            record_alert_change(
                db,
                fingerprint=row.fingerprint,
                product_slug=row.product_slug,
                installed_version=row.installed_version,
                cve_id=row.cve_id,
                old_status=row.status,
                new_status="corrige",
                comment=row.comment,
                account="système",
            )
            row.status = "corrige"
            row.updated_at = utcnow()
