"""Fiabilité des sources, des correspondances, des versions et du classement."""

from __future__ import annotations

from datetime import datetime, timedelta

import httpx

from app.actions.engine import cve_within_policy, is_up_to_date, set_alert_disposition
from app.actions.mapping import resolve_match, set_review
from app.actions.normalize import normalize_software_name, original_name
from app.actions.ranges import parse_ranges, version_in_ranges
from app.actions.rules import inventory_is_old
from app.actions.versions import compare_versions, parse_version, windows_update_level
from app.glpi.service import latest_successful, save_check
from app.glpi.types import AgentItem, SoftwareItem
from app.sources.cache import get_cache, payload_of, put_cache, remember_msrc_build
from app.sources.parsers import parse_cve_score
from app.sources.service import (
    _merge_cves,
    force_bulletin_replacement,
    load_fallback_if_needed,
    replace_security_bulletins,
)
from app.web.queries import _postes_du_bulletin
from app.timeutils import utcnow
from tests.test_actions import _kinds, _machine


NOMS = [
    "Mozilla Firefox (x64 fr-FR)",
    "Google Chrome",
    "Microsoft Edge",
    "7-Zip 24.08 (x64)",
    "Microsoft 365 Apps",
    "Adobe Acrobat Reader DC (64-bit)",
    "Java 8 Update 401",
    "VLC media player",
    "Notepad++",
    "WinRAR",
    "PuTTY",
    "Zoom Meetings",
    "Microsoft Teams",
    "Brave",
    "TeamViewer",
    "Adobe Photoshop",
    "PowerShell 7.4.6",
    "GLPI Agent",
    "Advanced IP Scanner",
    "ESET Endpoint Security",
]


def test_comparaison_numerique_et_suffixes():
    assert compare_versions("10.2", "9.1") > 0
    assert compare_versions("1.10", "1.9") > 0
    assert compare_versions("115.3.1", "115.4") < 0
    assert compare_versions("16.0.17928.20114", "16.0.18025.20104") < 0
    assert compare_versions("1.0rc1", "1.0") < 0
    assert compare_versions("115.3.1esr", "115.4") < 0
    assert parse_version("voir site") is None
    assert parse_version("1.2.3-beta1") == (1, 2, 3)


def test_plages_de_bulletins():
    ranges = parse_ranges("versions antérieures à 115.4 ; de 102.0 à 115.3 ; jusqu'à 120 incluse ; toutes versions")
    assert version_in_ranges("115.3", ranges) is True
    assert version_in_ranges("115.4", [item for item in ranges if item["kind"] == "lt"]) is False
    assert version_in_ranges("120", [item for item in ranges if item["kind"] == "le"]) is True
    assert any(item["kind"] == "all" for item in ranges)


def test_un_bulletin_ne_liste_que_les_postes_dans_la_plage():
    installs = {
        "firefox": [
            {"id": 10, "nom": "PC-INFO-02", "service": "Informatique", "version": "115.0"},
            {"id": 3, "nom": "PC-RH-01", "service": "RH", "version": "140.0"},
        ]
    }
    cves = {
        "CERTFR-2026-AVI-0009": [
            {"products": ["firefox"], "ranges": [{"kind": "lt", "high": "120"}]},
        ]
    }
    postes = _postes_du_bulletin("Vulnérabilité dans Firefox", "CERTFR-2026-AVI-0009", installs, cves)
    assert [item["nom"] for item in postes] == ["PC-INFO-02"]
    tous = _postes_du_bulletin("Vulnérabilité dans Firefox", "CERTFR-2026-AVI-0099", installs, {})
    assert {item["nom"] for item in tous} == {"PC-INFO-02", "PC-RH-01"}


def test_normalisation_et_vingt_logiciels(app):
    assert original_name(" Mozilla Firefox ") == "Mozilla Firefox"
    assert normalize_software_name("Mozilla Firefox (x64 fr-FR)") == "mozilla firefox"
    assert normalize_software_name("Adobe Acrobat Reader DC (64-bit)") == "adobe acrobat reader dc"
    db = app.state.SessionLocal()
    try:
        from app.actions.mapping import seed_mappings

        seed_mappings(db)
        attendus = {
            "Mozilla Firefox (x64 fr-FR)": "firefox",
            "Google Chrome": "chrome",
            "Microsoft Edge": "edge",
            "7-Zip 24.08 (x64)": "7zip",
            "Microsoft 365 Apps": "m365",
            "Adobe Acrobat Reader DC (64-bit)": "reader",
            "Java 8 Update 401": "java8",
            "VLC media player": "vlc",
            "Notepad++": "notepadpp",
            "WinRAR": "winrar",
            "PuTTY": "putty",
            "Zoom Meetings": "zoom",
            "Microsoft Teams": "teams",
            "Brave": "brave",
            "TeamViewer": "teamviewer",
            "Adobe Photoshop": "photoshop",
            "PowerShell 7.4.6": "powershell",
            "GLPI Agent": "glpi-agent",
            "Advanced IP Scanner": "advanced-ip",
            "ESET Endpoint Security": "eset-endpoint",
        }
        assert len(attendus) >= 20
        for nom, slug in attendus.items():
            match = resolve_match(db, nom, "")
            assert match.slug == slug, nom
            assert match.confidence >= 85
            assert match.status == "valide"
        doute = resolve_match(db, "Google Crom", "Google", persist=True)
        assert doute.slug == "chrome"
        assert doute.status in {"valide", "a_verifier"}
        if doute.status == "a_verifier":
            assert doute.confidence < 85
        set_review(db, "Google Crom", "rejete", "chrome")
        assert resolve_match(db, "Google Crom", "Google").status == "rejete"
    finally:
        db.close()


def test_echec_de_source_conserve_le_catalogue(app):
    db = app.state.SessionLocal()
    try:
        moment = datetime(2026, 11, 1, 8, 30)
        put_cache(
            db,
            "certfr",
            "catalog",
            {"cves": {"CVE-2026-1": {"id": "CVE-2026-1", "products": ["firefox"], "cvss": 9.8, "ranges": [{"kind": "lt", "high": "140"}]}}},
            origin="live",
            now=moment,
        )
        put_cache(db, "certfr", "bulletins", {"items": [{"reference": "CERTFR-2026-AVI-0001", "title": "Firefox"}]}, origin="live", now=moment)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="indisponible")

        notes: list[str] = []
        replace_security_bulletins(
            db,
            app.state.settings,
            names=["Mozilla Firefox"],
            http=httpx.Client(transport=httpx.MockTransport(handler)),
            sleep=lambda _seconds: None,
            now=datetime(2026, 12, 1, 9, 0),
            note=notes.append,
        )
        kept = payload_of(get_cache(db, "certfr", "catalog"))["cves"]
        assert "CVE-2026-1" in kept
        assert any("CERT-FR non actualisée" in line and "01/11/2026 08:30" in line for line in notes)
        assert get_cache(db, "certfr", "catalog").last_error
    finally:
        db.close()


def test_une_cve_ancienne_non_couverte_est_conservee():
    merged = _merge_cves(
        {"CVE-OLD": {"id": "CVE-OLD", "products": ["firefox"], "ranges": [{"kind": "lt", "high": "120"}]}},
        {"CVE-NEW": {"id": "CVE-NEW", "products": ["firefox"]}},
    )
    assert set(merged) == {"CVE-OLD", "CVE-NEW"}
    assert merged["CVE-OLD"]["retenue"] is True


def test_version_inconnue_et_inventaire_ancien_et_faux_positif(app):
    db = app.state.SessionLocal()
    try:
        load_fallback_if_needed(db)
        put_cache(
            db,
            "certfr",
            "catalog",
            {"cves": {"CVE-2026-4000": {"id": "CVE-2026-4000", "products": ["firefox"], "alert": False, "reference": "CERTFR-2026-AVI-0009"}}},
            origin="live",
        )
        now = utcnow()
        machine = _machine(
            software=[SoftwareItem("Mozilla Firefox", "Mozilla", "voir site")],
            agent=AgentItem(1, now - timedelta(days=40), "1.0"),
            inventory_updated_at=now - timedelta(days=40),
        )
        save_check(db, [machine], "demo")
        action = _kinds(db, 1)["version:firefox"]
        assert action.installed_version == "version inconnue"
        assert action.severity == "important"
        assert is_up_to_date([action], False) is False
        assert inventory_is_old(latest_successful(db).computers[0], now) is True

        readable = _machine(software=[SoftwareItem("Mozilla Firefox", "Mozilla", "115.0")])
        save_check(db, [readable], "demo")
        set_alert_disposition(
            db,
            product_slug="firefox",
            installed_version="115.0",
            cve_id="CVE-2026-4000",
            status="confirme",
            comment="Vu sur le poste",
            technician="Nina",
        )
        set_alert_disposition(
            db,
            product_slug="firefox",
            installed_version="115.0",
            cve_id="CVE-2026-4000",
            status="faux_positif",
            comment="Mauvais produit",
            technician="Nina",
        )
        save_check(db, [readable], "demo")
        encore = _kinds(db, 1)["version:firefox"]
        assert "CVE-2026-4000" not in encore.cves_json
        assert encore.severity == "faible"
        set_alert_disposition(
            db,
            product_slug="firefox",
            installed_version="115.0",
            cve_id="CVE-2026-4000",
            status="confirme",
            comment="Toujours là",
            technician="Nina",
        )
        save_check(db, [_machine(software=[SoftwareItem("Mozilla Firefox", "Mozilla", "160.0.1")])], "demo")
        from sqlalchemy import select

        from app.models.actions import AlertDisposition

        row = db.scalar(select(AlertDisposition))
        assert row.status == "corrige"
    finally:
        db.close()


def test_age_des_cve_selon_kev_score_et_date():
    moment = datetime(2026, 12, 1)
    assert cve_within_policy({"kev": True, "cvss": 5.0, "revised": "2023-02-01"}, moment, 365) is True
    assert cve_within_policy({"kev": False, "cvss": 5.0, "revised": "2023-02-01"}, moment, 365) is False
    assert cve_within_policy({"cvss": 5.0, "revised": "2025-01-15"}, moment, 365) is False
    assert cve_within_policy({"cvss": 5.0, "revised": "2026-06-01"}, moment, 365) is True
    assert cve_within_policy({"cvss": 5.0, "revised": "2023-02-01"}, moment, 0) is True


def test_une_cve_kev_ancienne_cree_une_action_si_la_version_est_dans_la_plage(app):
    db = app.state.SessionLocal()
    try:
        load_fallback_if_needed(db)
        put_cache(
            db,
            "certfr",
            "catalog",
            {
                "cves": {
                    "CVE-2023-0001": {
                        "id": "CVE-2023-0001",
                        "products": ["firefox"],
                        "kev": True,
                        "cvss": 5.0,
                        "cvss_origin": "ADP-CISA",
                        "revised": "2023-02-01",
                        "ranges": [{"kind": "lt", "high": "161"}],
                        "reference": "CERTFR-2023-AVI-0001",
                    }
                }
            },
            origin="live",
        )
        save_check(db, [_machine(software=[SoftwareItem("Mozilla Firefox", "Mozilla", "160.0.1")])], "demo")
        action = _kinds(db, 1)["version:firefox"]
        assert "CVE-2023-0001" in action.cves_json
        assert "score ADP-CISA" in action.explanation
    finally:
        db.close()


def test_index_trop_court_conserve_le_catalogue(app):
    from app.settings_store import set_setting

    db = app.state.SessionLocal()
    try:
        set_setting(db, "sources_enabled", {"certfr": True, "msrc": False, "winget": False, "github": False})
        moment = datetime(2026, 11, 1, 8, 30)
        put_cache(
            db,
            "certfr",
            "catalog",
            {"cves": {"CVE-2026-1": {"id": "CVE-2026-1", "products": ["firefox"], "cvss": 9.8}}},
            origin="live",
            now=moment,
        )
        put_cache(
            db,
            "certfr",
            "bulletins",
            {"items": [{"reference": f"CERTFR-2026-AVI-{index:04d}", "title": "Firefox"} for index in range(100)]},
            origin="live",
            now=moment,
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).rstrip("/").endswith("/avis/json"):
                return httpx.Response(
                    200,
                    json=[
                        {"reference": "CERTFR-2026-AVI-0001", "title": "Vulnérabilité dans Firefox", "last_revision_date": "2026-11-20"},
                        {"reference": "CERTFR-2026-AVI-0002", "title": "Vulnérabilité dans Chrome", "last_revision_date": "2026-11-20"},
                    ],
                )
            if str(request.url).rstrip("/").endswith("/alerte/json"):
                return httpx.Response(200, json=[])
            return httpx.Response(500, text="indisponible")

        notes: list[str] = []
        replace_security_bulletins(
            db,
            app.state.settings,
            names=["Mozilla Firefox"],
            http=httpx.Client(transport=httpx.MockTransport(handler)),
            sleep=lambda _seconds: None,
            now=datetime(2026, 12, 1, 9, 0),
            note=notes.append,
        )
        assert "CVE-2026-1" in payload_of(get_cache(db, "certfr", "catalog"))["cves"]
        assert len(payload_of(get_cache(db, "certfr", "bulletins"))["items"]) == 100
        assert any("CERT-FR non actualisée" in line for line in notes)
    finally:
        db.close()


def test_correctif_windows_grace_retard_et_kev(app):
    moment = utcnow()
    recent = (moment - timedelta(days=3)).date().isoformat()
    ancien = (moment - timedelta(days=40)).date().isoformat()
    assert windows_update_level("26300.1", {"version": "26300.9974", "release_date": recent}, now=moment, grace_days=14) is None
    assert (
        windows_update_level(
            "26300.1",
            {"version": "26300.9974", "release_date": ancien, "builds": [{"version": "26300.9974"}]},
            now=moment,
            grace_days=14,
        )
        == "critique"
    )
    assert (
        windows_update_level(
            "26300.1",
            {
                "version": "26300.9974",
                "release_date": ancien,
                "builds": [{"version": "26300.5000"}, {"version": "26300.9974"}],
            },
            now=moment,
            grace_days=14,
        )
        == "critique"
    )
    assert (
        windows_update_level(
            "26300.1",
            {"version": "26300.9974", "release_date": ancien, "builds": [{"version": "26300.9974"}], "fixed_cves": ["CVE-2024-1"]},
            kev_ids={"CVE-2024-1"},
            now=moment,
            grace_days=14,
        )
        == "critique"
    )

    db = app.state.SessionLocal()
    try:
        load_fallback_if_needed(db)
        save_check(db, [_machine(os_build="10.0.26300")], "demo")
        action = _kinds(db, 1)["windows_update:windows-26h2"]
        assert action.installed_version == "version inconnue"
        assert is_up_to_date([action], False) is False
    finally:
        db.close()


def test_origine_du_score_cvss():
    both = parse_cve_score(
        {
            "containers": {
                "cna": {"metrics": [{"cvssV3_1": {"baseScore": 4.0, "baseSeverity": "MEDIUM"}}]},
                "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 8.8, "baseSeverity": "HIGH"}}]}],
            }
        }
    )
    assert both["cvss"] == 8.8
    assert both["cvss_origin"] == "ADP-CISA"
    cna = parse_cve_score({"containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 9.1, "baseSeverity": "CRITICAL"}}]}}})
    assert cna["cvss_origin"] == "CNA"


def _vieille_kev(**extra) -> dict:
    row = {
        "id": "CVE-2023-0001",
        "products": ["firefox"],
        "kev": True,
        "cvss": 9.8,
        "revised": "2023-02-01",
        "reference": "CERTFR-2023-AVI-0001",
        "ranges": [],
    }
    row.update(extra)
    return row


def test_vieille_kev_sans_plage_selon_la_version_corrigee(app):
    db = app.state.SessionLocal()
    try:
        load_fallback_if_needed(db)
        put_cache(db, "certfr", "catalog", {"cves": {"CVE-2023-0001": _vieille_kev(fixed_version="150.0")}}, origin="live")
        save_check(db, [_machine(software=[SoftwareItem("Mozilla Firefox", "Mozilla", "160.0.1")])], "demo")
        assert "version:firefox" not in _kinds(db, 1)

        put_cache(db, "certfr", "catalog", {"cves": {"CVE-2023-0001": _vieille_kev()}}, origin="live")
        db.info.pop("certfr_cves", None)
        save_check(db, [_machine(software=[SoftwareItem("Mozilla Firefox", "Mozilla", "160.0.1")])], "demo")
        action = _kinds(db, 1)["version:firefox"]
        assert action.severity == "a_verifier"
        assert "CVE-2023-0001" in action.cves_json
    finally:
        db.close()


def test_grace_compare_au_cumul_precedent_et_historique(app):
    moment = utcnow()
    recent = (moment - timedelta(days=2)).date().isoformat()
    builds = [
        {"version": "26300.1000", "date": "2026-08-01"},
        {"version": "26300.2000", "date": "2026-09-01"},
        {"version": "26300.3000", "date": "2026-10-01"},
        {"version": "26300.9974", "date": recent},
    ]
    assert (
        windows_update_level(
            "26300.1",
            {"version": "26300.9974", "release_date": recent, "builds": builds},
            now=moment,
            grace_days=14,
        )
        == "critique"
    )
    db = app.state.SessionLocal()
    try:
        load_fallback_if_needed(db)
        for item in builds[:-1]:
            remember_msrc_build(db, "26H2", item["version"], item["date"])
        db.commit()
        put_cache(
            db,
            "msrc",
            "windows-26h2",
            {"version": "26300.9974", "release_date": recent, "url": "https://msrc.microsoft.com/update-guide"},
            origin="live",
        )
        save_check(db, [_machine(os_build="26300.1")], "demo")
        assert _kinds(db, 1)["windows_update:windows-26h2"].severity == "critique"
    finally:
        db.close()


def test_forcer_le_remplacement_ignore_le_ratio_et_journalise(app):
    from app.models.sources import BulletinForce
    from app.settings_store import set_setting
    from sqlalchemy import select

    db = app.state.SessionLocal()
    try:
        set_setting(db, "sources_enabled", {"certfr": True, "msrc": False, "winget": False, "github": False})
        moment = datetime(2026, 11, 1, 8, 30)
        put_cache(
            db,
            "certfr",
            "catalog",
            {"cves": {"CVE-2026-1": {"id": "CVE-2026-1", "products": ["firefox"], "cvss": 9.8}}},
            origin="live",
            now=moment,
        )
        put_cache(
            db,
            "certfr",
            "bulletins",
            {"items": [{"reference": f"CERTFR-2026-AVI-{index:04d}", "title": "Firefox"} for index in range(100)]},
            origin="live",
            now=moment,
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).rstrip("/").endswith("/avis/json"):
                return httpx.Response(
                    200,
                    json=[
                        {"reference": "CERTFR-2026-AVI-0001", "title": "Vulnérabilité dans Firefox", "last_revision_date": "2026-11-20"},
                        {"reference": "CERTFR-2026-AVI-0002", "title": "Vulnérabilité dans Chrome", "last_revision_date": "2026-11-20"},
                    ],
                )
            if str(request.url).rstrip("/").endswith("/alerte/json"):
                return httpx.Response(200, json=[])
            return httpx.Response(500, text="indisponible")

        before, after = force_bulletin_replacement(
            db,
            app.state.settings,
            "admin",
            names=["Mozilla Firefox"],
            http=httpx.Client(transport=httpx.MockTransport(handler)),
            sleep=lambda _seconds: None,
            now=datetime(2026, 12, 1, 9, 0),
        )
        assert (before, after) == (100, 2)
        journal = db.scalar(select(BulletinForce))
        assert journal.account == "admin"
        assert journal.count_before == 100
        assert journal.count_after == 2
        assert journal.forced_at is not None
    finally:
        db.close()


def test_le_bouton_forcer_est_reserve_a_l_admin(client, app, admin):
    from tests.conftest import csrf_from, login
    from app.auth.service import create_user

    db = app.state.SessionLocal()
    try:
        create_user(db, "tech-force", "motdepasse-tech", "technicien")
    finally:
        db.close()
    login(client, "admin", "motdepasse-admin")
    admin_page = client.get("/sources")
    assert "Forcer le remplacement" in admin_page.text
    assert "Remplacer les bulletins même si le nouvel index est plus court" in admin_page.text
    login(client, "tech-force", "motdepasse-tech")
    hidden = client.get("/sources")
    assert "Forcer le remplacement" not in hidden.text
    refused = client.post("/sources/forcer", data={"csrf_token": csrf_from(hidden.text)})
    assert refused.status_code == 403


def _bulletin_26h2(build: str) -> dict:
    return {
        "ProductTree": {
            "FullProductName": [{"ProductID": "1", "Value": "Windows 11 Version 26H2 for x64-based Systems"}]
        },
        "Vulnerability": [
            {
                "CVE": "CVE-2026-1",
                "Remediations": [{"ProductID": ["1"], "Description": {"Value": build}}],
            }
        ],
    }


def test_remplissage_initial_de_douze_mois_sans_doublon(app):
    from sqlalchemy import func, select

    from app.models.sources import MsrcBuild
    from app.sources.service import fill_msrc_history

    moment = datetime(2026, 12, 15)
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append(url)
        if url.rstrip("/").endswith("/updates"):
            updates = [
                {
                    "ID": f"2026-{month:02d}",
                    "CurrentReleaseDate": f"2026-{month:02d}-10T00:00:00",
                    "DocumentTitle": "Security Updates",
                }
                for month in range(1, 13)
            ]
            updates.append(
                {
                    "ID": "2026-Dec-Preview",
                    "CurrentReleaseDate": "2026-12-12T00:00:00",
                    "DocumentTitle": "December 2026 Preview Updates",
                }
            )
            return httpx.Response(200, json={"value": updates})
        month = int(url.rstrip("/").rsplit("-", 1)[-1])
        return httpx.Response(200, json=_bulletin_26h2(f"10.0.26300.{1000 + month}"))

    db = app.state.SessionLocal()
    try:
        http = httpx.Client(transport=httpx.MockTransport(handler))
        fill_msrc_history(db, http, lambda _seconds: None, moment, quick=True)
        assert db.scalar(select(func.count()).select_from(MsrcBuild)) == 12
        versions = set(db.scalars(select(MsrcBuild.version)))
        assert len(versions) == 12
        assert "26300.1012" in versions
        seen = len(calls)
        fill_msrc_history(db, http, lambda _seconds: None, moment, quick=True)
        assert db.scalar(select(func.count()).select_from(MsrcBuild)) == 12
        assert len(calls) == seen
    finally:
        db.close()


def test_build_plus_ancien_que_l_historique_est_critique(app):
    db = app.state.SessionLocal()
    try:
        load_fallback_if_needed(db)
        remember_msrc_build(db, "26H2", "26300.4000", "2026-06-10")
        remember_msrc_build(db, "26H2", "26300.8000", "2026-10-14")
        db.commit()
        put_cache(
            db,
            "msrc",
            "windows-26h2",
            {"version": "26300.9974", "release_date": "2026-11-10", "url": "https://msrc.microsoft.com/update-guide"},
            origin="live",
        )
        save_check(db, [_machine(os_build="26300.1000")], "demo")
        action = _kinds(db, 1)["windows_update:windows-26h2"]
        assert action.severity == "critique"
        assert action.title == "Retard supérieur à l'historique connu"
        assert "retard supérieur à l'historique connu" in action.explanation.lower()
    finally:
        db.close()


def test_echec_msrc_termine_la_verification_sans_toucher_l_historique(app):
    import json
    from sqlalchemy import func, select

    from app.glpi.service import run_verification
    from app.models.sources import MsrcBuild, SourceRun
    from tests.test_glpi import FIXTURE, _client_factory

    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    app.state.settings.demo_mode = "off"
    app.state.settings.glpi_app_token = "app-token"
    app.state.settings.glpi_user_token = "user-token"
    glpi = _client_factory(payload, {})

    def handler(request: httpx.Request) -> httpx.Response:
        if "msrc.microsoft.com" in str(request.url):
            return httpx.Response(500, text="panne")
        return glpi(request)

    db = app.state.SessionLocal()
    try:
        remember_msrc_build(db, "26H2", "26300.1000", "2026-01-14", datetime(2026, 1, 14))
        db.commit()
        run = run_verification(
            db,
            app.state.settings,
            http=httpx.Client(transport=httpx.MockTransport(handler)),
        )
        assert run.status == "success"
        assert db.scalar(select(func.count()).select_from(MsrcBuild)) == 1
        assert db.scalar(select(MsrcBuild.version)) == "26300.1000"
        journal = db.scalar(select(SourceRun).where(SourceRun.source == "msrc"))
        assert journal is not None
        assert journal.status == "error"
        assert "Historique MSRC" in (journal.error or "")
    finally:
        db.close()


def test_sources_affiche_les_mois_par_branche(client, app, admin):
    from tests.conftest import login

    db = app.state.SessionLocal()
    try:
        remember_msrc_build(db, "26H2", "26300.1000", "2026-01-14")
        remember_msrc_build(db, "26H2", "26300.2000", "2026-02-10")
        remember_msrc_build(db, "25H2", "26200.1000", "2026-03-10")
        db.commit()
    finally:
        db.close()
    login(client, "admin", "motdepasse-admin")
    page = client.get("/sources")
    assert "Historique MSRC" in page.text
    assert "26H2" in page.text
    assert "25H2" in page.text
    assert ">2<" in page.text
    assert ">1<" in page.text
