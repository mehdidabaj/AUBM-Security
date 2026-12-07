"""Réglages lus dans /etc/glpi-maj-web/config.env (les variables d'environnement l'emportent).

Les réglages des anciennes versions encore présents dans config.env sont simplement ignorés.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_CONFIG = "/etc/glpi-maj-web/config.env"


def read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :]
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def _int(value: str, default: int, minimum: int = 1) -> int:
    try:
        number = int(str(value).strip())
    except ValueError:
        return default
    return number if number >= minimum else default


def _bool(value: str) -> bool:
    return str(value).strip().lower() in {"1", "oui", "yes", "true", "on"}


@dataclass
class Settings:
    database_path: Path
    glpi_url: str
    glpi_app_token: str
    glpi_user_token: str
    glpi_base_url: str
    demo_mode: str
    certfr_months: int
    kev_enabled: bool
    msrc_enabled: bool
    cccs_enabled: bool
    editeurs_enabled: bool
    session_hours: int
    cookie_secure: bool
    admin_user: str
    admin_password: str

    @property
    def demo(self) -> bool:
        mode = self.demo_mode.strip().lower()
        if mode in {"on", "oui", "1", "true"}:
            return True
        if mode in {"off", "non", "0", "false"}:
            return False
        return not (self.glpi_app_token.strip() and self.glpi_user_token.strip())


def database_path_from(url: str, data_dir: str) -> Path:
    if url.startswith("sqlite:////"):
        return Path("/" + url[len("sqlite:////") :])
    if url.startswith("sqlite:///"):
        return Path(url[len("sqlite:///") :])
    return Path(data_dir) / "glpi-maj.db"


def load_settings(config_file: str | None = None) -> Settings:
    path = Path(config_file or os.environ.get("GLPI_MAJ_CONFIG", DEFAULT_CONFIG))
    file_values = read_env_file(path)

    def get(key: str, default: str = "") -> str:
        if key in os.environ:
            return os.environ[key]
        return file_values.get(key, default)

    data_dir = get("DATA_DIR", "/var/lib/glpi-maj-web")
    return Settings(
        database_path=database_path_from(get("DATABASE_URL", ""), data_dir),
        glpi_url=get("GLPI_URL", "http://127.0.0.1/apirest.php").rstrip("/"),
        glpi_app_token=get("GLPI_APP_TOKEN"),
        glpi_user_token=get("GLPI_USER_TOKEN"),
        glpi_base_url=get("GLPI_BASE_URL", "").rstrip("/"),
        demo_mode=get("DEMO_MODE", "auto"),
        certfr_months=_int(get("CERTFR_MOIS", "6"), 6),
        kev_enabled=get("KEV", "oui").strip().lower() not in {"non", "0", "off", "false", "no"},
        msrc_enabled=get("MSRC", "oui").strip().lower() not in {"non", "0", "off", "false", "no"},
        cccs_enabled=get("CCCS", "oui").strip().lower() not in {"non", "0", "off", "false", "no"},
        editeurs_enabled=get("EDITEURS", "oui").strip().lower() not in {"non", "0", "off", "false", "no"},
        session_hours=_int(get("SESSION_HOURS", "8"), 8),
        cookie_secure=_bool(get("SESSION_COOKIE_SECURE", "0")) or _bool(get("HTTPS_ENABLED", "non")),
        admin_user=get("ADMIN_USER", "admin").strip() or "admin",
        admin_password=get("ADMIN_PASSWORD"),
    )
