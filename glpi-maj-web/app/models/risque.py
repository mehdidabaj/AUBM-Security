"""Criticité, score, échéances, assignations et campagnes."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.timeutils import utcnow


class Portee(Base):
    """Criticité, exposition et responsable d'un service ou d'un poste."""

    __tablename__ = "portees"
    __table_args__ = (UniqueConstraint("genre", "cle", name="uq_portees_genre_cle"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    genre: Mapped[str] = mapped_column(String(20), nullable=False)
    cle: Mapped[str] = mapped_column(String(255), nullable=False)
    criticite: Mapped[str] = mapped_column(String(20), nullable=False, default="")
    exposition: Mapped[str] = mapped_column(String(20), nullable=False, default="")
    responsable: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class Ouverture(Base):
    """Première fois où une action a été vue. La date reste si elle revient."""

    __tablename__ = "ouvertures"

    action_key: Mapped[str] = mapped_column(String(200), primary_key=True)
    opened_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class Assignation(Base):
    """Action ou poste confié à un compte."""

    __tablename__ = "assignations"
    __table_args__ = (UniqueConstraint("genre", "cle", name="uq_assignations_genre_cle"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    genre: Mapped[str] = mapped_column(String(20), nullable=False)
    cle: Mapped[str] = mapped_column(String(200), nullable=False)
    assignee: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class Campagne(Base):
    """Vague de correction, manuelle ou ouverte par un correctif ou une alerte."""

    __tablename__ = "campagnes"
    __table_args__ = (UniqueConstraint("reference", name="uq_campagnes_reference"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    titre: Mapped[str] = mapped_column(String(255), nullable=False)
    origine: Mapped[str] = mapped_column(String(20), nullable=False, default="manuelle")
    reference: Mapped[str] = mapped_column(String(160), nullable=False)
    responsable: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    date_cible: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    cles_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    cloturee: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class ScorePoste(Base):
    """Score 0-100 du dernier calcul, pour trier sans relire toutes les failles."""

    __tablename__ = "scores_postes"
    __table_args__ = (UniqueConstraint("glpi_id", name="uq_scores_glpi"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    check_run_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    glpi_id: Mapped[int] = mapped_column(Integer, nullable=False)
    score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    priorite: Mapped[str] = mapped_column(String(20), nullable=False, default="a_jour")
    explication: Mapped[str] = mapped_column(Text, nullable=False, default="")


class Echeance(Base):
    """Délai d'une action encore ouverte."""

    __tablename__ = "echeances"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    check_run_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    glpi_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    computer_name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    action_key: Mapped[str] = mapped_column(String(200), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    opened_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    delai_jours: Mapped[int] = mapped_column(Integer, nullable=False)
