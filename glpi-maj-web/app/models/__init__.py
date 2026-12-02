"""Modèles SQLAlchemy. Chaque module est importé pour l'enregistrement sur Base."""

from app.models.actions import ActionFollowUp, AlertDisposition, ComputedAction, Guide, SoftwareMapping
from app.models.audit import AlertDecision, AuditEvent
from app.models.auth import AppSetting, BackupCode, SessionToken, User
from app.models.history import DocumentGenere, SecurityWatch, SoftwareChange
from app.models.indicateurs import IndicateurJour
from app.models.inventory import AgentRecord, CheckRun, ComputerRecord, SoftwareInstall
from app.models.notifications import CourrielEnvoi, Crise, Lecture, Notification, PreferenceCourriel
from app.models.risque import Assignation, Campagne, Echeance, Ouverture, Portee, ScorePoste
from app.models.sources import BulletinForce, MsrcBuild, SourceCache, SourceRun
from app.models.taches import Synthese, Tache

__all__ = [
    "ActionFollowUp",
    "Assignation",
    "Campagne",
    "Echeance",
    "Ouverture",
    "Portee",
    "ScorePoste",
    "AlertDecision",
    "AlertDisposition",
    "AuditEvent",
    "AgentRecord",
    "BackupCode",
    "BulletinForce",
    "MsrcBuild",
    "AppSetting",
    "ComputedAction",
    "DocumentGenere",
    "Guide",
    "IndicateurJour",
    "CheckRun",
    "CourrielEnvoi",
    "Crise",
    "Lecture",
    "Notification",
    "PreferenceCourriel",
    "ComputerRecord",
    "SecurityWatch",
    "SessionToken",
    "SoftwareChange",
    "SoftwareMapping",
    "SoftwareInstall",
    "SourceCache",
    "SourceRun",
    "Synthese",
    "Tache",
    "User",
]
