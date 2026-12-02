from __future__ import annotations

import json
from copy import deepcopy
from datetime import timedelta
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.glpi.normalize import normalize_name
from app.glpi.service import save_check
from app.glpi.types import AgentItem, ComputerItem, SoftwareItem
from app.models.inventory import CheckRun
from app.timeutils import utcnow

DATA_PATH = Path(__file__).with_name("parc.json")


class DemoCatalog:
    def __init__(self, previous: list[ComputerItem], current: list[ComputerItem]):
        self.previous = previous
        self.current = current


def load_catalog(path: Path | None = None, now=None) -> DemoCatalog:
    raw = json.loads((path or DATA_PATH).read_text(encoding="utf-8"))
    moment = now or utcnow()
    current = [_computer(row, moment) for row in raw["computers"]]
    skipped = set(raw.get("previous_without", []))
    overrides = {int(key): value for key, value in raw.get("previous_overrides", {}).items()}
    previous = []
    for computer in current:
        if computer.glpi_id in skipped:
            continue
        clone = deepcopy(computer)
        if computer.glpi_id in overrides:
            override = overrides[computer.glpi_id]
            if "software" in override:
                clone.software = [_software(item) for item in override["software"]]
        previous.append(clone)
    for row in raw.get("previous_extra", []):
        previous.append(_computer(row, moment))
    return DemoCatalog(previous=previous, current=current)


def seed_demo_if_needed(db: Session, path: Path | None = None) -> None:
    count = db.scalar(select(func.count()).select_from(CheckRun)) or 0
    if count:
        return
    from app.sources.service import load_fallback_if_needed

    load_fallback_if_needed(db)
    _seed_sources(db)
    catalog = load_catalog(path)
    save_check(db, catalog.previous, "demo")
    save_check(db, catalog.current, "demo")


def _seed_sources(db: Session) -> None:
    """Sources simulées : CERT-FR, KEV, EPSS, historique MSRC et Debian."""
    from app.models.actions import AlertDisposition, SoftwareMapping
    from app.sources.cache import put_cache, remember_msrc_build
    from app.sources.catalog import match_key
    from app.sources.debian import compact_tracker
    from app.timeutils import utcnow

    moment = utcnow()
    put_cache(
        db,
        "certfr",
        "catalog",
        {
            "cves": {
                "CVE-2018-1001": {
                    "id": "CVE-2018-1001",
                    "products": ["chrome"],
                    "cvss": 9.8,
                    "kev": True,
                    "epss": 0.42,
                    "ranges": [{"kind": "lt", "high": "130"}],
                    "revised": "2018-03-01",
                    "fixed_version": "",
                    "title": "Chrome, KEV ancienne dans la plage",
                },
                "CVE-2017-5001": {
                    "id": "CVE-2017-5001",
                    "products": ["firefox"],
                    "cvss": 8.1,
                    "kev": True,
                    "epss": 0.2,
                    "ranges": [],
                    "revised": "2017-06-01",
                    "fixed_version": "",
                    "title": "Firefox, KEV ancienne sans plage ni version corrigée",
                },
                "CVE-2016-1001": {
                    "id": "CVE-2016-1001",
                    "products": ["winrar"],
                    "cvss": 7.5,
                    "kev": True,
                    "ranges": [],
                    "revised": "2016-01-15",
                    "fixed_version": "",
                    "title": "WinRAR, faux positif",
                },
                "CVE-2016-2001": {
                    "id": "CVE-2016-2001",
                    "products": ["brave"],
                    "cvss": 7.2,
                    "kev": True,
                    "epss": 0.31,
                    "ranges": [],
                    "revised": "2016-02-01",
                    "fixed_version": "",
                    "title": "Brave, risque accepté",
                },
            }
        },
        origin="live",
        now=moment,
    )
    builds = [
        ("26300.1000", "2024-01-10"),
        ("26300.2000", "2024-02-13"),
        ("26300.3000", "2024-03-12"),
        ("26300.9974", "2024-04-09"),
    ]
    for version, day in builds:
        remember_msrc_build(db, "26H2", version, day, moment)
    put_cache(
        db,
        "msrc",
        "windows-26h2",
        {
            "version": "26300.9974",
            "release_date": "2024-04-09",
            "url": "https://msrc.microsoft.com/update-guide",
            "builds": [{"version": version, "date": day} for version, day in builds],
        },
        origin="live",
        now=moment,
    )
    remember_msrc_build(db, "server-2022", "20348.1000", "2024-05-14", moment)
    remember_msrc_build(db, "server-2022", "20348.2000", "2024-06-11", moment)
    put_cache(
        db,
        "msrc",
        "windows-server-2022",
        {
            "version": "20348.2000",
            "release_date": "2024-06-11",
            "url": "https://msrc.microsoft.com/update-guide",
            "builds": [
                {"version": "20348.1000", "date": "2024-05-14"},
                {"version": "20348.2000", "date": "2024-06-11"},
            ],
        },
        origin="live",
        now=moment,
    )
    put_cache(
        db,
        "debian",
        "tracker",
        compact_tracker(
            {
                "openssl": {
                    "CVE-2024-1000": {
                        "releases": {
                            "bookworm": {"status": "resolved", "fixed_version": "3.0.14", "urgency": "high", "cvss": 9.8}
                        }
                    }
                }
            }
        ),
        origin="live",
        now=moment,
    )
    key = match_key("TeamViewer Client")
    if db.scalar(select(SoftwareMapping).where(SoftwareMapping.glpi_name == key)) is None:
        db.add(
            SoftwareMapping(
                glpi_name=key,
                product_slug="teamviewer",
                manual=1,
                confidence=60,
                method="approximatif",
                review_status="a_verifier",
                original_name="TeamViewer Client",
            )
        )
    for slug, version, cve, status, comment in (
        ("winrar", "7.23", "CVE-2016-1001", "faux_positif", "Signalement déjà écarté."),
        ("brave", "1.99.56", "CVE-2016-2001", "risque_accepte", "Risque accepté par la direction."),
    ):
        fingerprint = f"{slug}|{version}|{cve}"
        if db.scalar(select(AlertDisposition).where(AlertDisposition.fingerprint == fingerprint)) is None:
            db.add(
                AlertDisposition(
                    fingerprint=fingerprint,
                    product_slug=slug,
                    installed_version=version,
                    cve_id=cve,
                    status=status,
                    comment=comment,
                    technician="nina",
                    updated_at=moment,
                )
            )
    db.commit()


def _computer(row: dict, moment) -> ComputerItem:
    agent = None
    if row.get("agent_days") is not None or row.get("agent_version"):
        if row.get("agent_days") is not None or row.get("agent_id") is not None:
            agent = AgentItem(
                glpi_id=row.get("agent_id"),
                last_contact=_shift(moment, row.get("agent_days")),
                version=normalize_name(row.get("agent_version")),
                itemtype="Agent",
            )
    return ComputerItem(
        glpi_id=int(row["glpi_id"]),
        name=normalize_name(row.get("name")),
        group_name=normalize_name(row.get("group")),
        location=normalize_name(row.get("location")),
        computer_type=normalize_name(row.get("type")),
        os_name=normalize_name(row.get("os_name")),
        os_version=normalize_name(row.get("os_version")),
        os_build=normalize_name(row.get("os_build")),
        last_inventory_at=_shift(moment, row.get("inventory_days")),
        inventory_updated_at=_shift(moment, row.get("inventory_days")),
        agent_known=True,
        software=[_software(item) for item in row.get("software", [])],
        agent=agent,
        serial=normalize_name(row.get("serial")),
    )


def _software(item: dict) -> SoftwareItem:
    return SoftwareItem(
        name=normalize_name(item.get("name")),
        publisher=normalize_name(item.get("publisher")),
        version=normalize_name(item.get("version")),
    )


def _shift(moment, days):
    if days is None:
        return None
    return moment + timedelta(days=int(days))
