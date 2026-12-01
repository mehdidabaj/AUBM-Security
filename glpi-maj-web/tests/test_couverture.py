from __future__ import annotations

from datetime import timedelta

from app.actions.engine import windows_feature
from app.glpi.service import save_check
from app.glpi.types import AgentItem, ComputerItem, SoftwareItem
from app.actions.mapping import set_mapping
from app.sources.cache import put_cache
from app.sources.service import load_fallback_if_needed
from app.sources.debian import compact_tracker
from app.sources.parsers import parse_msrc
from app.timeutils import utcnow


def _poste(**overrides) -> ComputerItem:
    now = utcnow()
    data = dict(
        glpi_id=1,
        name="SRV",
        group_name="Informatique",
        location="",
        computer_type="Serveur",
        os_name="Windows Server 2016",
        os_version="1607",
        os_build="14393.7000",
        last_inventory_at=now - timedelta(days=1),
        software=[],
        agent=AgentItem(glpi_id=1, last_contact=now - timedelta(days=1), version="1.21"),
    )
    data.update(overrides)
    return ComputerItem(**data)


def _kinds(db, glpi_id: int) -> dict:
    from sqlalchemy import select

    from app.glpi.service import latest_successful
    from app.models.actions import ComputedAction

    run = latest_successful(db)
    rows = db.scalars(
        select(ComputedAction).where(
            ComputedAction.check_run_id == run.id,
            ComputedAction.glpi_computer_id == glpi_id,
        )
    )
    return {row.kind + ":" + row.product_slug: row for row in rows}


def test_reconnaissance_des_windows_server():
    assert windows_feature("Windows Server 2016", "1607", "14393.1000") == "server-2016"
    assert windows_feature("Windows Server", "2019", "17763.1000") == "server-2019"
    assert windows_feature("Windows Server 2022", "21H2", "20348.1000") == "server-2022"
    assert windows_feature("Windows Server 2025", "24H2", "26100.1000") == "server-2025"
    assert windows_feature("Windows Server 2008 R2", "6.1", "7601") == "server-2008"
    assert windows_feature("Windows Server 2012", "6.2", "9200") == "server-2012"
    assert windows_feature("Windows Server 2012 R2", "6.3", "9600") == "server-2012r2"
    assert windows_feature("Windows 11", "26H2", "26300.9974") == "26H2"


def test_serveur_supportes_suivent_les_regles_msrc(app):
    db = app.state.SessionLocal()
    try:
        put_cache(
            db,
            "msrc",
            "windows-server-2016",
            {
                "version": "14393.8000",
                "release_date": "2020-01-01",
                "builds": [
                    {"version": "14393.6000", "date": "2019-01-01"},
                    {"version": "14393.7000", "date": "2019-06-01"},
                    {"version": "14393.8000", "date": "2020-01-01"},
                ],
            },
            origin="live",
        )
        save_check(
            db,
            [
                _poste(glpi_id=1, name="UN", os_build="14393.7000"),
                _poste(glpi_id=2, name="DEUX", os_build="14393.6000"),
                _poste(glpi_id=3, name="TROP", os_build="14393.5000"),
            ],
            "demo",
        )
        assert _kinds(db, 1)["windows_update:windows-server-2016"].severity == "important"
        assert _kinds(db, 2)["windows_update:windows-server-2016"].severity == "critique"
        late = _kinds(db, 3)["windows_update:windows-server-2016"]
        assert late.severity == "critique"
        assert late.title == "Retard supérieur à l'historique connu"
    finally:
        db.close()


def test_serveurs_en_fin_de_support_sont_critiques(app):
    db = app.state.SessionLocal()
    try:
        save_check(
            db,
            [
                _poste(glpi_id=1, os_name="Windows Server 2012", os_version="6.2", os_build="9200"),
                _poste(glpi_id=2, os_name="Windows Server 2012 R2", os_version="6.3", os_build="9600"),
                _poste(glpi_id=3, os_name="Windows Server 2008", os_version="6.0", os_build="6003"),
            ],
            "demo",
        )
        for glpi_id, slug in ((1, "windows-server-2012"), (2, "windows-server-2012r2"), (3, "windows-server-2008")):
            action = _kinds(db, glpi_id)[f"windows_server:{slug}"]
            assert action.severity == "critique"
            assert action.title.startswith("Fin de support")
    finally:
        db.close()


def test_debian_paquet_vulnerable_et_sans_referentiel(app):
    db = app.state.SessionLocal()
    try:
        compact = compact_tracker(
            {
                "openssl": {
                    "CVE-2026-9": {
                        "releases": {"bookworm": {"status": "resolved", "fixed_version": "3.0.14", "urgency": "high", "cvss": 9.8}}
                    }
                }
            }
        )
        put_cache(db, "debian", "tracker", compact, origin="live")
        paquet = SoftwareItem("openssl", "Debian", "3.0.11")
        save_check(
            db,
            [
                _poste(glpi_id=1, os_name="Debian", os_version="12", os_build="", software=[paquet]),
                _poste(glpi_id=2, os_name="Debian", os_version="12", os_build="", software=[]),
            ],
            "demo",
        )
        action = _kinds(db, 1)["debian_paquet:openssl"]
        assert action.severity == "critique"
        assert action.target_version == "3.0.14"
        assert _kinds(db, 2)["linux:"].severity == "non_evalue"
    finally:
        db.close()


def test_debian_sans_cache_reste_non_evalue(app):
    db = app.state.SessionLocal()
    try:
        save_check(
            db,
            [_poste(glpi_id=1, os_name="Debian", os_version="12", os_build="", software=[SoftwareItem("openssl", "Debian", "3.0.11")])],
            "demo",
        )
        assert _kinds(db, 1)["linux:"].severity == "non_evalue"
    finally:
        db.close()


def test_microsoft_365_par_canal_ou_plus_ancien(app):
    db = app.state.SessionLocal()
    try:
        load_fallback_if_needed(db)
        set_mapping(db, "Microsoft 365 Apps Monthly Enterprise", "m365")
        put_cache(
            db,
            "msrc",
            "m365",
            {
                "version": "16.0.18000.100",
                "channels": {
                    "current": "16.0.18000.100",
                    "monthly": "16.0.17000.100",
                    "sac": "16.0.16000.100",
                },
            },
            origin="live",
        )
        save_check(
            db,
            [
                _poste(
                    glpi_id=1,
                    computer_type="Portable",
                    os_name="Windows 11",
                    os_version="26H2",
                    os_build="26300.9974",
                    software=[SoftwareItem("Microsoft 365 Apps Monthly Enterprise", "Microsoft", "16.0.16000.100")],
                ),
                _poste(
                    glpi_id=2,
                    computer_type="Portable",
                    os_name="Windows 11",
                    os_version="26H2",
                    os_build="26300.9974",
                    software=[SoftwareItem("Microsoft 365 Apps", "Microsoft", "16.0.15000.100")],
                ),
            ],
            "demo",
        )
        monthly = _kinds(db, 1)["version:m365"]
        assert monthly.target_version == "16.0.17000.100"
        oldest = _kinds(db, 2)["version:m365"]
        assert oldest.target_version == "16.0.16000.100"
    finally:
        db.close()


def test_referentiel_local_des_fins_de_support(app):
    db = app.state.SessionLocal()
    try:
        load_fallback_if_needed(db)
        save_check(
            db,
            [
                _poste(
                    glpi_id=1,
                    computer_type="Portable",
                    os_name="Windows 11",
                    os_version="26H2",
                    os_build="26300.9974",
                    software=[
                        SoftwareItem("SQL Server 2014", "Microsoft", "12.0"),
                        SoftwareItem("Adobe Reader XI", "Adobe", "11.0.23"),
                        SoftwareItem("PHP 8.1.2", "PHP", "8.1.2"),
                        SoftwareItem("Python 3.8.10", "Python", "3.8.10"),
                        SoftwareItem("Java 8 Update 401", "Oracle", "8u401"),
                        SoftwareItem("Windows 10 Professionnel", "Microsoft", "22H2"),
                        SoftwareItem("Windows 11 Entreprise", "Microsoft", "26H2"),
                    ],
                )
            ],
            "demo",
        )
        kinds = _kinds(db, 1)
        for key in ("eol:sql-server-2014", "eol:reader-xi", "eol:php-8.1", "eol:python-3.8"):
            assert kinds[key].severity == "critique"
            assert kinds[key].title.startswith("Fin de support")
        assert kinds["eol:windows-10"].severity == "critique"
        assert "eol:windows-11" not in kinds
        assert kinds["version:java8"].severity == "critique"
        assert kinds["version:java8"].title.startswith("Fin de support")
    finally:
        db.close()


def test_parse_msrc_distingue_serveur_et_canaux():
    parsed = parse_msrc(
        {
            "ProductTree": {
                "FullProductName": [
                    {"ProductID": "1", "Value": "Windows Server 2022"},
                    {"ProductID": "2", "Value": "Microsoft 365 Apps for Enterprise Current Channel"},
                    {"ProductID": "3", "Value": "Microsoft 365 Apps Monthly Enterprise Channel"},
                ]
            },
            "Vulnerability": [
                {
                    "CVE": "CVE-2026-1",
                    "Remediations": [
                        {"ProductID": ["1"], "Description": {"Value": "10.0.20348.4000"}},
                        {"ProductID": ["2"], "Description": {"Value": "16.0.18000.200"}},
                        {"ProductID": ["3"], "Description": {"Value": "16.0.17000.200"}},
                    ],
                }
            ],
        }
    )
    assert parsed["windows"]["server-2022"] == "20348.4000"
    assert parsed["m365_channels"]["current"] == "16.0.18000.200"
    assert parsed["m365_channels"]["monthly"] == "16.0.17000.200"
