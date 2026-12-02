from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT_ALLOWED_NETWORKS = "195.200.200.0/24 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.1"
_NETWORK_RE = re.compile(r"^[0-9A-Fa-f.:/ ]+$")


def _load_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :]
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        values[key.strip()] = value
    return values


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on", "oui"}


def sqlite_url(path: Path) -> str:
    return "sqlite:///" + path.resolve().as_posix()


@dataclass
class Settings:
    app_port: int
    web_port: int
    secret_key: str
    database_url: str
    data_dir: Path
    glpi_url: str
    glpi_app_token: str
    glpi_user_token: str
    glpi_base_url: str
    demo_mode: str
    nvd_api_key: str
    github_token: str
    session_cookie_secure: bool
    session_hours: int
    admin_user: str
    admin_password: str
    winget_max_age_hours: int
    match_threshold: int
    unknown_cve_severity: str
    inventory_stale_days: int
    epss_important: float
    bulletin_min_count: int
    bulletin_min_ratio: float
    cve_max_age_days: int
    windows_patch_grace_days: int
    msrc_history_months: int
    debian_tracker_url: str
    debian_tracker_hours: int
    auto_check_hours: int
    refresh_certfr_hours: int
    refresh_kev_hours: int
    refresh_debian_hours: int
    refresh_msrc_hours: int
    refresh_epss_hours: int
    refresh_github_hours: int
    allowed_networks: str
    https_enabled: bool
    https_cert: str
    https_key: str
    web_workers: int
    taches_externe: bool
    smtp_enabled: bool
    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_password: str
    smtp_from: str
    smtp_to: str
    smtp_tls: bool
    smtp_digest_hour: int
    risque_max_jours: int
    faux_positif_revue_jours: int
    session_idle_minutes: int
    backup_copy_dir: str

    @property
    def demo_active(self) -> bool:
        mode = (self.demo_mode or "auto").strip().lower()
        if mode in {"on", "1", "true", "oui"}:
            return True
        if mode in {"off", "0", "false", "non"}:
            return False
        return not (self.glpi_app_token.strip() and self.glpi_user_token.strip())


def load_settings(env_file: str | None = None) -> Settings:
    """Les variables d'environnement écrasent le fichier de configuration."""
    configured = env_file or os.environ.get("GLPI_MAJ_CONFIG", "/etc/glpi-maj-web/config.env")
    file_values = _load_env_file(Path(configured))

    def get(key: str, default: str = "") -> str:
        if key in os.environ:
            return os.environ[key]
        return file_values.get(key, default)

    data_dir = Path(get("DATA_DIR", "/var/lib/glpi-maj-web"))
    database_url = get("DATABASE_URL", f"sqlite:///{data_dir}/glpi-maj.db")
    return Settings(
        app_port=int(get("APP_PORT", "8001") or "8001"),
        web_port=int(get("WEB_PORT", "8090") or "8090"),
        secret_key=get("SECRET_KEY", "dev-secret-a-remplacer"),
        database_url=database_url,
        data_dir=data_dir,
        glpi_url=get("GLPI_URL", "http://127.0.0.1/apirest.php").rstrip("/"),
        glpi_app_token=get("GLPI_APP_TOKEN", ""),
        glpi_user_token=get("GLPI_USER_TOKEN", ""),
        glpi_base_url=get("GLPI_BASE_URL", "http://195.200.200.16").rstrip("/"),
        demo_mode=get("DEMO_MODE", "auto"),
        nvd_api_key=get("NVD_API_KEY", ""),
        github_token=get("GITHUB_TOKEN", ""),
        session_cookie_secure=_bool(get("SESSION_COOKIE_SECURE", "0")),
        session_hours=int(get("SESSION_HOURS", "8") or "8"),
        admin_user=get("ADMIN_USER", "admin"),
        admin_password=get("ADMIN_PASSWORD", ""),
        winget_max_age_hours=_positive(get("WINGET_MAX_AGE_HOURS", "24"), 24),
        match_threshold=min(100, _positive(get("MATCH_THRESHOLD", "85"), 85)),
        unknown_cve_severity=_severity(get("UNKNOWN_CVE_SEVERITY", "important")),
        inventory_stale_days=_positive(get("INVENTORY_STALE_DAYS", "15"), 15),
        epss_important=_ratio(get("EPSS_IMPORTANT", "0.1")),
        bulletin_min_count=_positive(get("BULLETIN_MIN_COUNT", "1"), 1),
        bulletin_min_ratio=_ratio(get("BULLETIN_MIN_RATIO", "0.8"), 0.8),
        cve_max_age_days=_non_negative(get("CVE_MAX_AGE_DAYS", "365"), 365),
        windows_patch_grace_days=_non_negative(get("WINDOWS_PATCH_GRACE_DAYS", "14"), 14),
        msrc_history_months=_positive(get("MSRC_HISTORY_MONTHS", "12"), 12),
        debian_tracker_url=get(
            "DEBIAN_TRACKER_URL",
            "https://security-tracker.debian.org/tracker/data/json",
        ),
        debian_tracker_hours=_positive(get("DEBIAN_TRACKER_HOURS", "24"), 24),
        auto_check_hours=_auto_check_hours(get, file_values),
        refresh_certfr_hours=_positive(get("REFRESH_CERTFR_HOURS", "4"), 4),
        refresh_kev_hours=_positive(get("REFRESH_KEV_HOURS", "6"), 6),
        refresh_debian_hours=_positive(get("REFRESH_DEBIAN_HOURS", "12"), 12),
        refresh_msrc_hours=_positive(get("REFRESH_MSRC_HOURS", "24"), 24),
        refresh_epss_hours=_positive(get("REFRESH_EPSS_HOURS", "24"), 24),
        refresh_github_hours=_positive(get("REFRESH_GITHUB_HOURS", "24"), 24),
        allowed_networks=_allowed_networks(get, file_values),
        https_enabled=_bool(get("HTTPS_ENABLED", "non")),
        https_cert=get("HTTPS_CERT", "").strip(),
        https_key=get("HTTPS_KEY", "").strip(),
        web_workers=_positive(get("WEB_WORKERS", "2"), 2),
        taches_externe=_bool(get("TACHES_EXTERNE", "non")),
        smtp_enabled=_bool(get("SMTP_ENABLED", "non")),
        smtp_host=get("SMTP_HOST", "").strip(),
        smtp_port=_positive(get("SMTP_PORT", "25"), 25),
        smtp_user=get("SMTP_USER", ""),
        smtp_password=get("SMTP_PASSWORD", ""),
        smtp_from=get("SMTP_FROM", "").strip(),
        smtp_to=get("SMTP_TO", "").strip(),
        smtp_tls=_bool(get("SMTP_TLS", "non")),
        smtp_digest_hour=_heure(get("SMTP_DIGEST_HOUR", "7")),
        risque_max_jours=_positive(get("RISQUE_MAX_JOURS", "90"), 90),
        faux_positif_revue_jours=_positive(get("FAUX_POSITIF_REVUE_JOURS", "180"), 180),
        session_idle_minutes=_positive(get("SESSION_IDLE_MINUTES", "30"), 30),
        backup_copy_dir=get("BACKUP_COPY_DIR", "").strip(),
    )


def _allowed_networks(get, file_values: dict[str, str]) -> str:
    """Réseaux autorisés. Absent, vide ou invalide : réseau du serveur et plages privées."""
    present = "ALLOWED_NETWORKS" in os.environ or "ALLOWED_NETWORKS" in file_values
    raw = " ".join(get("ALLOWED_NETWORKS", "").split())
    if not present or not raw or _NETWORK_RE.fullmatch(raw) is None:
        return DEFAULT_ALLOWED_NETWORKS
    return raw


def _auto_check_hours(get, file_values: dict[str, str]) -> int:
    """Heures entre deux vérifications. 0 désactive. Défaut : 1, dès le démarrage."""
    if "AUTO_CHECK_HOURS" in os.environ or "AUTO_CHECK_HOURS" in file_values:
        raw = get("AUTO_CHECK_HOURS", "1").strip()
        if not raw:
            return 0
        return _non_negative(raw, 1)
    if ("AUTO_CHECK_TIME" in os.environ or "AUTO_CHECK_TIME" in file_values) and not get("AUTO_CHECK_TIME", "").strip():
        return 0
    return 1


def _heure(value: str) -> int:
    """Heure GMT de la synthèse, de 0 à 23. Une valeur illisible reste 7."""
    try:
        parsed = int(str(value).strip())
    except ValueError:
        return 7
    if 0 <= parsed <= 23:
        return parsed
    return 7


def _positive(value: str, default: int) -> int:
    try:
        parsed = int(str(value).strip())
    except ValueError:
        return default
    return parsed if parsed > 0 else default


def _non_negative(value: str, default: int) -> int:
    """0 est une valeur valide : pas de limite d'âge, ou pas de délai de grâce."""
    try:
        parsed = int(str(value).strip())
    except ValueError:
        return default
    return parsed if parsed >= 0 else default


def _ratio(value: str, default: float = 0.1) -> float:
    try:
        parsed = float(str(value).strip().replace(",", "."))
    except ValueError:
        return default
    if parsed < 0:
        return 0.0
    if parsed > 1:
        return 1.0
    return parsed


def _severity(value: str) -> str:
    text = (value or "").strip().lower()
    if text in {"important", "critique"}:
        return text
    return "important"
