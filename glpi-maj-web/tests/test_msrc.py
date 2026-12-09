from datetime import datetime

import pytest

from app import msrc
from app.http import HttpError
from app.matching import A_VERIFIER, NON_TOUCHE, TOUCHE, Matcher, load_catalog

DOCUMENT = {
    "ProductTree": {"FullProductName": [{"ProductID": "1", "Value": "Windows 11 Version 24H2 for x64-based Systems"}]},
    "Vulnerability": [
        {
            "CVE": "CVE-2026-1",
            "Remediations": [
                {"Type": 2, "Description": {"Value": "5046617"}, "FixedBuild": "10.0.26100.2314", "ProductID": ["1"],
                 "URL": "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5046617"},
                {"Type": 2, "Description": {"Value": "5046612"}, "FixedBuild": "10.0.20348.2849", "ProductID": ["2"]},
                {"Type": 2, "Description": {"Value": "Preview 10.0.26100.2400"}, "ProductID": ["1"]},
            ],
        },
        {
            "CVE": "CVE-2026-2",
            "Remediations": [
                {"Type": 2, "Description": {"Value": "5046613"}, "FixedBuild": "10.0.26100.2300", "ProductID": ["1"]},
                {"Type": 2, "Description": {"Value": "5046630"}, "FixedBuild": "6.3.9600.22270", "ProductID": ["3"]},
            ],
        },
    ],
}


def test_parse_document_keeps_highest_revision_and_kb():
    fixes = msrc.parse_document(DOCUMENT)
    assert fixes[26100] == (2314, "KB5046617")
    assert fixes[20348] == (2849, "KB5046612")
    assert fixes[9600] == (22270, "KB5046630")


def test_months_and_month_for():
    payload = {"value": [
        {"ID": "2026-Oct", "InitialReleaseDate": "2026-10-13T07:00:00Z", "CurrentReleaseDate": "2026-10-20T07:00:00Z"},
        {"ID": "2026-Nov", "InitialReleaseDate": "2026-11-10T08:00:00Z", "CurrentReleaseDate": "2026-11-10T08:00:00Z"},
        {"ID": "2026-Nov-OOB", "InitialReleaseDate": "2026-11-20T08:00:00Z"},
    ]}
    available = msrc.months(lambda url: payload)
    assert [item["month"] for item in available] == ["2026-Nov", "2026-Oct"]
    assert msrc.month_for(datetime(2026, 11, 11), available)["month"] == "2026-Nov"
    assert msrc.month_for(datetime(2026, 10, 30), available)["month"] == "2026-Oct"
    assert msrc.month_for(datetime(2026, 9, 1), available) is None
    with pytest.raises(msrc.MsrcError):
        msrc.months(lambda url: (_ for _ in ()).throw(HttpError("HTTP 503", status=503)))


def test_installed_build_forms():
    assert msrc.installed_build("26100.4061") == (26100, 4061)
    assert msrc.installed_build("10.0.26100.4061") == (26100, 4061)
    assert msrc.installed_build("6.3.9600.21620") == (9600, 21620)
    assert msrc.installed_build("26100") == (26100, None)
    assert msrc.installed_build("") is None


def windows_poste(build):
    return {"os_name": "Microsoft Windows 11 Professionnel", "os_version": "24H2", "os_build": build, "software": []}


def test_windows_compared_to_microsoft_fix():
    bulletins = [{"reference": "W", "systems": [{"vendor": "Microsoft", "product": "Windows", "description": "Windows 11 Version 24H2 pour systèmes x64"}]}]
    fixes = {"W": {"month": "2026-Nov", "fixes": {26100: (2314, "KB5046617")}}}
    matcher = Matcher(load_catalog(), bulletins, fixes)
    late = matcher.evaluate(windows_poste("26100.2033"))["W"][0]
    assert late.status == TOUCHE and late.target == "26100.2314 (KB5046617)" and "2026-Nov" in late.ranges
    assert matcher.evaluate(windows_poste("26100.2314"))["W"][0].status == NON_TOUCHE
    incomplete = matcher.evaluate(windows_poste("26100"))["W"][0]
    assert incomplete.status == A_VERIFIER and "incomplet" in incomplete.reason
    old = Matcher(load_catalog(), bulletins, {"W": {"month": "2026-Nov", "fixes": {}}}).evaluate(windows_poste("26100.1"))["W"][0]
    assert old.status == A_VERIFIER and "plus maintenue" in old.reason
    # Sans données Microsoft : comportement précédent (à vérifier).
    assert Matcher(load_catalog(), bulletins, None).evaluate(windows_poste("26100.2033"))["W"][0].status == A_VERIFIER


def test_build_missing_from_bulletin_month_uses_next_cumulative_fix():
    bulletins = [{"reference": "W", "systems": [{"vendor": "Microsoft", "product": "Windows", "description": "Windows 11 Version 24H2 pour systèmes x64"}]}]
    fixes = {"W": {"month": "2026-Jul", "fixes": {22631: (5000, "KB1")}, "later": {26100: (2314, "KB5046617", "2026-Aug")}}}
    matcher = Matcher(load_catalog(), bulletins, fixes)
    assert matcher.evaluate(windows_poste("26100.10075"))["W"][0].status == NON_TOUCHE
    late = matcher.evaluate(windows_poste("26100.2000"))["W"][0]
    assert late.status == TOUCHE and "2026-Aug" in late.ranges and late.target == "26100.2314 (KB5046617)"


def test_windows_fixes_collects_later_months(tmp_path):
    from app.db import connect, upgrade
    from app.verification import windows_fixes

    path = tmp_path / "glpi-maj.db"
    upgrade(path)
    connection = connect(path)
    connection.executemany("INSERT INTO msrc_months(month, released) VALUES (?, ?)", [("2026-Jul", "2026-07-14 00:00:00"), ("2026-Aug", "2026-08-11 00:00:00")])
    connection.executemany("INSERT INTO msrc(month, build, revision, kb) VALUES (?, ?, ?, ?)", [("2026-Jul", 22631, 5000, "KB1"), ("2026-Aug", 26300, 9000, "KB2"), ("2026-Aug", 22631, 5100, "KB3")])
    connection.execute(
        "INSERT INTO bulletins(reference, kind, title, url, published, systems_json) VALUES ('W', 'avis', 't', 'u', '2026-07-15 00:00:00', ?)",
        ('[{"vendor": "Microsoft", "product": "Windows", "description": "Windows 11 Version 26H2"}]',),
    )
    connection.commit()
    found = windows_fixes(connection)["W"]
    assert found["month"] == "2026-Jul" and 26300 not in found["fixes"]
    assert found["later"][26300] == (9000, "KB2", "2026-Aug")
    assert found["later"][22631] == (5000, "KB1", "2026-Jul")
    connection.close()


def test_month_not_yet_published_for_a_maintained_build():
    """Patch Tuesday : le document Microsoft du mois existe avant d'être complet (failles Edge seulement)."""
    from app.queries import reason_key

    bulletins = [{"reference": "W", "systems": [{"vendor": "Microsoft", "product": "Windows", "description": "Windows 11 Version 24H2 pour systèmes x64"}]}]
    fixes = {"W": {"month": "2026-Dec", "fixes": {}, "later": {}, "earlier": {26100, 22631}}}
    found = Matcher(load_catalog(), bulletins, fixes).evaluate(windows_poste("26100.10075"))["W"][0]
    assert found.status == A_VERIFIER and "pas encore publié" in found.reason
    assert reason_key(found.reason) == "windows-attente"
    # Build jamais corrigé les mois précédents : version plus maintenue, comme avant.
    old = Matcher(load_catalog(), bulletins, {"W": {"month": "2026-Dec", "fixes": {}, "earlier": set()}}).evaluate(windows_poste("26100.1"))["W"][0]
    assert reason_key(old.reason) == "windows-ancien"


def test_latest_month_is_read_again_until_windows_fixes_appear(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone

    from app import msrc, verification
    from app.db import connect, upgrade

    path = tmp_path / "glpi-maj.db"
    upgrade(path)
    connection = connect(path)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    months = [
        {"month": "2026-Dec", "released": now - timedelta(days=3), "revised": "r1"},
        {"month": "2026-Nov", "released": now - timedelta(days=30), "revised": "r1"},
    ]
    content = {"2026-Dec": {}, "2026-Nov": {26300: (9974, "KB1")}}
    reads = []
    monkeypatch.setattr(msrc, "months", lambda: months)
    monkeypatch.setattr(msrc, "document", lambda month: reads.append(month) or content[month])
    monkeypatch.setattr(verification, "_step_office", lambda *args: "")

    class Settings:
        msrc_enabled = True
        demo = False
        certfr_months = 6

    class Progress:
        def update(self, *args):
            pass

        def check(self):
            pass

    verification._step_msrc(Settings, connection, Progress())
    assert sorted(reads) == ["2026-Dec", "2026-Nov"]
    reads.clear()
    content["2026-Dec"] = {26300: (10100, "KB2")}  # Microsoft complète le mois, même date de révision
    verification._step_msrc(Settings, connection, Progress())
    assert reads == []  # relu au plus une fois par heure tant que le mois est incomplet
    from app.db import set_meta

    set_meta(connection, "msrc_mis_a_jour", (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S"))
    connection.commit()
    verification._step_msrc(Settings, connection, Progress())
    assert reads == ["2026-Dec"]
    assert connection.execute("SELECT revision FROM msrc WHERE month = '2026-Dec' AND build = 26300").fetchone()[0] == 10100
    connection.close()


def test_other_vendor_product_for_windows_does_not_concern_the_system():
    """CERTFR-2026-AVI-1689 : un logiciel Schneider Electric « pour Windows 11 » ne concerne pas Windows lui-même."""
    bulletins = [
        {"reference": "SE", "systems": [
            {"vendor": "Schneider Electric", "product": "EcoStruxure", "description": "EcoStruxure Machine Expert pour Windows 11 Version 24H2 versions antérieures à 2.3"},
        ]},
        {"reference": "W", "systems": [{"vendor": "Microsoft", "product": "Windows", "description": "Windows 11 Version 24H2 pour systèmes x64"}]},
    ]
    fixes = {"W": {"month": "2026-Nov", "fixes": {26100: (2314, "KB5046617")}, "earlier": set()}}
    found = Matcher(load_catalog(), bulletins, fixes).evaluate(windows_poste("26100.2033"))
    assert "SE" not in found and found["W"][0].status == TOUCHE
