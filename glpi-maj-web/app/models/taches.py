"""File des tâches longues et synthèse du tableau de bord."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.timeutils import utcnow


class Tache(Base):
    """Travail long : vérification, source, forçage, export, historique MSRC, courriel."""

    __tablename__ = "taches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    genre: Mapped[str] = mapped_column(String(40), nullable=False)
    etat: Mapped[str] = mapped_column(String(20), nullable=False, default="en_attente")
    charge: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    acteur: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    creee_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    demarree_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    battement_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    terminee_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Synthese(Base):
    """Chiffres du tableau de bord, recalculés quand le parc ou un suivi change."""

    __tablename__ = "syntheses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    check_run_id: Mapped[int] = mapped_column(Integer, nullable=False, unique=True, index=True)
    empreinte: Mapped[str] = mapped_column(String(240), nullable=False, default="")
    corps: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    calcule_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
