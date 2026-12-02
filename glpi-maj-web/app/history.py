from __future__ import annotations

from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.actions.mapping import resolve_slug
from app.actions.versions import compare_versions, highest_version
from app.glpi.normalize import canonical_windows_build, normalize_name
from app.models.actions import ComputedAction
from app.models.history import SoftwareChange
from app.models.inventory import CheckRun, ComputerRecord
from app.sources.catalog import PRODUCTS
from app.timeutils import utcnow

_STATUS = {
    "a_faire": "À faire",
    "en_cours": "En cours",
    "attente": "En attente de confirmation",
    "ecart": "Marquée faite mais toujours vulnérable",
    "fait": "Fait",
}


def record_collection_changes(db: Session, run: CheckRun, previous: CheckRun | None) -> int:
    """Compare les versions lues à la vérification précédente et garde les écarts.

    La première lecture d'un logiciel ne compte pas comme une mise à jour.
    Une version identique, y compris 157 et 157.0, est ignorée.
    """
    if previous is None or previous.id == run.id:
        return 0
    before = _snapshots(db, previous.id)
    after = _snapshots(db, run.id)
    created = 0
    moment = utcnow()
    for glpi_id, current in after.items():
        prior = before.get(glpi_id)
        if prior is None:
            continue
        computer_name = str(current.get("__name__", ""))
        for key, value in current.items():
            if key == "__name__":
                continue
            name, new_version = value
            old = prior.get(key)
            if old is None:
                continue
            _old_name, old_version = old
            if _unchanged(old_version, new_version):
                continue
            compared = compare_versions(new_version, old_version)
            if compared == 0:
                continue
            if compared is not None and compared < 0:
                note = "Version inférieure à la précédente"
            elif compared is None:
                note = "Version modifiée"
            else:
                note = "Mise à jour"
            db.add(
                SoftwareChange(
                    glpi_computer_id=glpi_id,
                    computer_name=str(computer_name),
                    software_key=key,
                    software_name=name,
                    previous_version=old_version,
                    new_version=new_version,
                    origin="automatique",
                    actor="",
                    note=note,
                    detected_at=moment,
                )
            )
            created += 1
    if created:
        db.flush()
    return created


def record_manual_change(
    db: Session,
    action_key: str,
    *,
    status: str,
    technician: str,
    comment: str,
) -> None:
    """Garde la décision de l'administrateur, même si la version du poste n'a pas encore bougé."""
    parts = action_key.split(":")
    if len(parts) < 3:
        return
    try:
        glpi_id = int(parts[0])
    except ValueError:
        return
    slug = parts[-1]
    if slug in {"", "-"}:
        return
    action = db.scalar(
        select(ComputedAction).where(ComputedAction.action_key == action_key).order_by(ComputedAction.id.desc())
    )
    if slug in PRODUCTS:
        name = PRODUCTS[slug].label
    elif action is not None and action.title:
        name = action.title
    else:
        name = slug
    previous = action.installed_version if action is not None else ""
    new_version = action.target_version if action is not None and status == "fait" else previous
    label = _STATUS.get(status, status)
    note = f"Suivi : {label}"
    if comment.strip():
        note = f"{note}. {comment.strip()}"
    computer_name = ""
    if action is not None:
        computer_name = db.scalar(
            select(ComputerRecord.name).where(
                ComputerRecord.check_run_id == action.check_run_id,
                ComputerRecord.glpi_id == glpi_id,
            )
        ) or ""
    db.add(
        SoftwareChange(
            glpi_computer_id=glpi_id,
            computer_name=computer_name,
            software_key=slug,
            software_name=name,
            previous_version=previous,
            new_version=new_version,
            origin="manuel",
            actor=technician.strip(),
            note=note,
            detected_at=utcnow(),
        )
    )


def _snapshots(db: Session, run_id: int) -> dict[int, dict]:
    records = db.scalars(
        select(ComputerRecord)
        .where(ComputerRecord.check_run_id == run_id)
        .options(selectinload(ComputerRecord.software))
    ).all()
    found: dict[int, dict] = {}
    for record in records:
        versions: dict[str, list[str]] = defaultdict(list)
        names: dict[str, str] = {}
        for software in record.software:
            version = normalize_name(software.version)
            if not version:
                continue
            slug = resolve_slug(db, software.name)
            key = slug or normalize_name(software.name).lower()
            if not key:
                continue
            versions[key].append(version)
            names.setdefault(key, PRODUCTS[slug].label if slug in PRODUCTS else software.name)
        snapshot: dict = {"__name__": record.name}
        for key, values in versions.items():
            best = highest_version(values) or values[0]
            snapshot[key] = (names[key], best)
        build = canonical_windows_build(record.os_build)
        system = " ".join(part for part in (record.os_name, record.os_version, build) if part).strip()
        if system:
            snapshot["systeme"] = (record.os_name or "Système", system)
        found[record.glpi_id] = snapshot
    return found


def _unchanged(previous: str, current: str) -> bool:
    return normalize_name(previous).lower() == normalize_name(current).lower()


_NOTES_CORRECTION = ("Corrigé automatiquement", "Corrigé et confirmé")


def constater_corrections(db: Session, run: CheckRun, previous: CheckRun | None, actions: list, computers) -> None:
    """Une version nouvelle et non vulnérable sort du plan. Un retour rouvre l'action."""
    if previous is None:
        return
    anciens = {
        action.action_key: action
        for action in db.scalars(select(ComputedAction).where(ComputedAction.check_run_id == previous.id))
    }
    nouveaux = {action.action_key: action for action in actions}
    postes = {computer.glpi_id: computer for computer in computers}
    for cle, ancien in anciens.items():
        if cle in nouveaux:
            _fermer_cves_partielles(db, ancien, nouveaux[cle], postes.get(ancien.glpi_computer_id))
            continue
        poste = postes.get(ancien.glpi_computer_id)
        if poste is None or not _version_corrigee(db, poste, ancien):
            continue
        _ecrire_correction(db, run, poste, ancien)
    for cle, action in nouveaux.items():
        if cle in anciens:
            continue
        _rouvrir_si_retour(db, action)


def corrections_recentes(db: Session, previous: CheckRun | None) -> dict:
    """Comptes depuis la vérification précédente et sur 30 jours, plus les logiciels autonomes."""
    from datetime import timedelta

    seuil = utcnow() - timedelta(days=30)
    notes = _NOTES_CORRECTION
    jours = db.scalar(
        select(func_count()).select_from(SoftwareChange).where(
            SoftwareChange.note.like("Corrigé %"),
            SoftwareChange.detected_at >= seuil,
        )
    ) or 0
    dernieres = 0
    if previous is not None and previous.finished_at is not None:
        dernieres = db.scalar(
            select(func_count()).select_from(SoftwareChange).where(
                SoftwareChange.note.like("Corrigé %"),
                SoftwareChange.detected_at >= previous.finished_at,
            )
        ) or 0
    comptes: dict[str, int] = defaultdict(int)
    lignes = db.execute(
        select(SoftwareChange.software_name).where(
            SoftwareChange.origin == "automatique",
            SoftwareChange.note == "Mise à jour",
            SoftwareChange.detected_at >= seuil,
        )
    )
    for (nom,) in lignes:
        if nom:
            comptes[nom] += 1
    seuls = sorted(comptes.items(), key=lambda item: (-item[1], item[0].casefold()))[:8]
    return {"dernieres": int(dernieres), "jours": int(jours), "seuls": seuls}


def memoriser_document(db: Session, cible: str, genre: str, run_id: int, empreinte: str) -> None:
    from app.models.history import DocumentGenere

    ligne = db.scalar(select(DocumentGenere).where(DocumentGenere.cible == cible, DocumentGenere.genre == genre))
    if ligne is None:
        ligne = DocumentGenere(cible=cible, genre=genre)
        db.add(ligne)
    ligne.run_id = run_id
    ligne.empreinte = empreinte
    ligne.generated_at = utcnow()
    db.commit()


def document_perime(db: Session, cible: str, genre: str, run_id: int, empreinte: str) -> bool:
    from app.models.history import DocumentGenere

    ligne = db.scalar(select(DocumentGenere).where(DocumentGenere.cible == cible, DocumentGenere.genre == genre))
    if ligne is None:
        return False
    return ligne.run_id != run_id or ligne.empreinte != empreinte


def func_count():
    from sqlalchemy import func

    return func.count()


def _version_corrigee(db: Session, poste: ComputerRecord, ancien: ComputedAction) -> bool:
    actuelle = _version_actuelle(db, poste, ancien)
    if not actuelle or _unchanged(ancien.installed_version, actuelle):
        return False
    if ancien.installed_version:
        compared = compare_versions(actuelle, ancien.installed_version)
        if compared is not None and compared <= 0:
            return False
    return True


def _version_actuelle(db: Session, poste: ComputerRecord, action: ComputedAction) -> str:
    slug = action.product_slug or ""
    if action.kind.startswith("windows") or slug.startswith("windows"):
        return canonical_windows_build(poste.os_build) or (poste.os_version or "")
    trouves: list[str] = []
    for software in poste.software:
        trouve = resolve_slug(db, software.name)
        if trouve == slug or normalize_name(software.name).lower() == slug:
            if software.version:
                trouves.append(software.version)
    if not trouves:
        return ""
    return highest_version(trouves) or trouves[0]


def _ecrire_correction(db: Session, run: CheckRun, poste: ComputerRecord, ancien: ComputedAction) -> None:
    from app.models.actions import ActionFollowUp
    from app.timeutils import format_gmt

    suivi = db.scalar(select(ActionFollowUp).where(ActionFollowUp.action_key == ancien.action_key))
    marque = suivi is not None and (
        bool((suivi.technician or "").strip()) or suivi.status in {"en_cours", "attente", "ecart", "fait"}
    )
    libelle = "Corrigé et confirmé" if marque else "Corrigé automatiquement"
    actuelle = _version_actuelle(db, poste, ancien)
    moment = poste.last_inventory_at or run.finished_at or utcnow()
    slug = ancien.product_slug or ancien.action_key.split(":")[-1]
    nom = PRODUCTS[slug].label if slug in PRODUCTS else (ancien.title or slug)
    db.add(
        SoftwareChange(
            glpi_computer_id=poste.glpi_id,
            computer_name=poste.name or "",
            software_key=slug,
            software_name=nom,
            previous_version=ancien.installed_version or "",
            new_version=actuelle,
            origin="automatique",
            actor="système",
            note=f"{libelle}. Inventaire du {format_gmt(moment)} (heure GMT).",
            severity=ancien.severity or "",
            detected_at=utcnow(),
        )
    )
    if suivi is not None and suivi.status != "fait":
        suivi.status = "fait"
        suivi.updated_at = utcnow()


def _fermer_cves_partielles(db: Session, ancien: ComputedAction, nouveau: ComputedAction, poste) -> None:
    import json

    from app.auditlog import record_alert_change
    from app.models.actions import AlertDisposition

    avant = {item.get("id") for item in json.loads(ancien.cves_json or "[]") if isinstance(item, dict) and item.get("id")}
    apres = {item.get("id") for item in json.loads(nouveau.cves_json or "[]") if isinstance(item, dict) and item.get("id")}
    fermees = sorted(avant - apres)
    if not fermees:
        return
    slug = ancien.product_slug or ""
    lignes = list(
        db.scalars(
            select(AlertDisposition).where(
                AlertDisposition.product_slug == slug,
                AlertDisposition.cve_id.in_(fermees),
                AlertDisposition.status != "corrige",
            )
        )
    )
    for ligne in lignes:
        record_alert_change(
            db,
            fingerprint=ligne.fingerprint,
            product_slug=ligne.product_slug,
            installed_version=ligne.installed_version,
            cve_id=ligne.cve_id,
            old_status=ligne.status,
            new_status="corrige",
            comment="Correction partielle constatée à l'inventaire.",
            account="système",
        )
        ligne.status = "corrige"
        ligne.updated_at = utcnow()
    if not lignes:
        return
    nom = PRODUCTS[slug].label if slug in PRODUCTS else (ancien.title or slug)
    db.add(
        SoftwareChange(
            glpi_computer_id=ancien.glpi_computer_id,
            computer_name=getattr(poste, "name", "") or "",
            software_key=slug,
            software_name=nom,
            previous_version=ancien.installed_version or "",
            new_version=nouveau.installed_version or "",
            origin="automatique",
            actor="système",
            note="Correction partielle : " + ", ".join(fermees),
            severity=ancien.severity or "",
            detected_at=utcnow(),
        )
    )


def _rouvrir_si_retour(db: Session, action: ComputedAction) -> None:
    from app.models.actions import ActionFollowUp

    slug = action.product_slug or action.action_key.split(":")[-1]
    deja = db.scalar(
        select(SoftwareChange.id).where(
            SoftwareChange.glpi_computer_id == action.glpi_computer_id,
            SoftwareChange.software_key == slug,
            SoftwareChange.note.like("Corrigé %"),
        )
    )
    if deja is None:
        return
    prefix = "Réapparue après correction."
    if prefix not in (action.explanation or ""):
        action.explanation = f"{prefix} {action.explanation or ''}".strip()
    suivi = db.scalar(select(ActionFollowUp).where(ActionFollowUp.action_key == action.action_key))
    if suivi is not None and suivi.status == "fait":
        suivi.status = "a_faire"
        suivi.marque_run_id = None
        suivi.updated_at = utcnow()
        if "réapparue après correction" not in (suivi.comment or ""):
            suivi.comment = ("réapparue après correction. " + (suivi.comment or "")).strip()
