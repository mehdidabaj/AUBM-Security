"""Historique des décisions et journal d'audit. Les tables courantes gardent le dernier état."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class AlertDecision(Base):
    """Chaque changement de statut d'une faille, y compris le passage automatique en corrigé."""

    __tablename__ = "alert_decisions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(220), nullable=False, index=True)
    product_slug: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    installed_version: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    cve_id: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    old_status: Mapped[str] = mapped_column(String(20), nullable=False, default="")
    new_status: Mapped[str] = mapped_column(String(20), nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    account: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    decided_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class AuditEvent(Base):
    """Journal consultable par l'administrateur."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    category: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    account: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    happened_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
