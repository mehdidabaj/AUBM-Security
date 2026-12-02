"""Centre de notifications, lectures et mode crise."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.timeutils import utcnow


class Notification(Base):
    __tablename__ = "notifications"
    __table_args__ = (UniqueConstraint("empreinte", name="uq_notifications_empreinte"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    empreinte: Mapped[str] = mapped_column(String(300), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    cible_role: Mapped[str] = mapped_column(String(20), nullable=False, default="lecture")
    cible_service: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    cible_compte: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    titre: Mapped[str] = mapped_column(String(255), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    lien: Mapped[str] = mapped_column(String(255), nullable=False, default="/")


class Lecture(Base):
    __tablename__ = "lectures_notifications"
    __table_args__ = (UniqueConstraint("notification_id", "username", name="uq_lecture_compte"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    notification_id: Mapped[int] = mapped_column(ForeignKey("notifications.id", ondelete="CASCADE"), nullable=False)
    username: Mapped[str] = mapped_column(String(80), nullable=False)
    read_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class Crise(Base):
    __tablename__ = "crises"
    __table_args__ = (UniqueConstraint("reference", name="uq_crises_reference"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    reference: Mapped[str] = mapped_column(String(160), nullable=False)
    titre: Mapped[str] = mapped_column(String(255), nullable=False)
    cve: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    resume: Mapped[str] = mapped_column(Text, nullable=False, default="")
    origine: Mapped[str] = mapped_column(String(20), nullable=False, default="auto")
    cles_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    opened_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    closed_by: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    cloturee: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class PreferenceCourriel(Base):
    __tablename__ = "preferences_courriel"

    username: Mapped[str] = mapped_column(String(80), primary_key=True)
    email: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    immediat: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    synthese: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    rapport: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class CourrielEnvoi(Base):
    """Empêche d'envoyer deux fois le même message."""

    __tablename__ = "courriels_envoyes"
    __table_args__ = (UniqueConstraint("empreinte", name="uq_courriels_empreinte"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    empreinte: Mapped[str] = mapped_column(String(300), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False, default="immediat")
    statut: Mapped[str] = mapped_column(String(20), nullable=False, default="envoye")
    sent_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
