"""Agrégat d'une journée GMT. Il reste quand les anciennes vérifications sont effacées."""

from __future__ import annotations

from sqlalchemy import Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class IndicateurJour(Base):
    __tablename__ = "indicateurs_jours"
    __table_args__ = (UniqueConstraint("jour", name="uq_indicateurs_jour"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    jour: Mapped[str] = mapped_column(String(10), nullable=False)
    analyses: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    conformes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    conformite: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    couverture: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    age_moyen: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    retards: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    corrections: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    mttr_critique: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mttr_important: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mttr_faible: Mapped[int | None] = mapped_column(Integer, nullable=True)
