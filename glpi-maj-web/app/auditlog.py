"""Écritures du journal d'audit et de l'historique des failles."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.models.audit import AlertDecision, AuditEvent
from app.timeutils import utcnow


def record_audit(db: Session, *, category: str, account: str, summary: str, detail: str = "") -> None:
    db.add(
        AuditEvent(
            category=category,
            account=account or "système",
            summary=summary[:255],
            detail=detail,
            happened_at=utcnow(),
        )
    )


def record_alert_change(
    db: Session,
    *,
    fingerprint: str,
    product_slug: str,
    installed_version: str,
    cve_id: str,
    old_status: str,
    new_status: str,
    comment: str,
    account: str,
) -> None:
    moment = utcnow()
    db.add(
        AlertDecision(
            fingerprint=fingerprint,
            product_slug=product_slug,
            installed_version=installed_version,
            cve_id=cve_id,
            old_status=old_status,
            new_status=new_status,
            comment=comment,
            account=account or "système",
            decided_at=moment,
        )
    )
    record_audit(
        db,
        category="faille",
        account=account or "système",
        summary=f"{cve_id or fingerprint} : {old_status or 'aucun'} → {new_status}",
        detail=comment,
    )
