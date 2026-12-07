from datetime import datetime

import pytest

from app import certfr
from app.glpi import GlpiClient, GlpiError
from app.http import HttpError

NOW = datetime(2026, 12, 1, 12, 0, 0)


def certfr_site(detail_errors=(), index_error=False):
    calls = []
    avis = [
        {"reference": "CERTFR-2026-AVI-0100", "title": "Vulnérabilité dans Google Chrome", "last_revision_date": "2026-11-20T00:00:00", "json_url": "/avis/CERTFR-2026-AVI-0100/json/"},
        {"reference": "CERTFR-2026-AVI-0050", "title": "Vulnérabilité dans Mozilla Firefox", "last_revision_date": "2026-10-01T00:00:00", "json_url": "/avis/CERTFR-2026-AVI-0050/json/"},
        {"reference": "CERTFR-2024-AVI-0001", "title": "Ancien avis", "last_revision_date": "2024-01-02T00:00:00", "json_url": "/avis/CERTFR-2024-AVI-0001/json/"},
    ]
    alertes = [
        {"reference": "CERTFR-2026-ALE-0010", "title": "Alerte Edge", "last_revision_date": "2026-11-25T00:00:00", "json_url": "/alerte/CERTFR-2026-ALE-0010/json/"},
    ]

    def get(url):
        calls.append(url)
        if url == certfr.INDEX_URLS["avis"]:
            if index_error:
                raise HttpError("HTTP 503", status=503)
            return avis
        if url == certfr.INDEX_URLS["alerte"]:
            return alertes
        reference = url.rstrip("/").split("/")[-2]
        if reference in detail_errors:
            raise HttpError("HTTP 500", status=500)
        return {
            "reference": reference,
            "title": f"Titre {reference}",
            "initial_release_date": "2026-10-01T00:00:00",
            "last_revision_date": "2026-11-20T00:00:00",
            "cves": [{"name": "cve-2026-1"}, "CVE-2026-2"],
            "affected_systems": [{"description": "Chrome versions antérieures à 142", "product": {"name": "Chrome", "vendor": {"name": "Google"}}}],
        }

    return get, calls


def test_refresh_keeps_window_and_parses_details():
    get, calls = certfr_site()
    bulletins, stats = certfr.refresh({}, months=6, now=NOW, get=get, pause=0)
    references = sorted(item["reference"] for item in bulletins)
    assert references == ["CERTFR-2026-ALE-0010", "CERTFR-2026-AVI-0050", "CERTFR-2026-AVI-0100"]
    alert = next(item for item in bulletins if item["reference"] == "CERTFR-2026-ALE-0010")
    assert alert["kind"] == "alerte"
    assert alert["cves"] == ["CVE-2026-1", "CVE-2026-2"]
    assert alert["systems"][0] == {"vendor": "Google", "product": "Chrome", "description": "Chrome versions antérieures à 142"}
    assert stats["lus"] == 3


def test_refresh_reuses_known_details():
    get, _ = certfr_site()
    first, _ = certfr.refresh({}, months=6, now=NOW, get=get, pause=0)
    known = {item["reference"]: item for item in first}
    get, calls = certfr_site()
    _, stats = certfr.refresh(known, months=6, now=NOW, get=get, pause=0)
    assert stats["repris"] == 3 and stats["lus"] == 0
    assert len(calls) == 2


def test_failed_detail_keeps_previous_or_marks_unread():
    get, _ = certfr_site(detail_errors={"CERTFR-2026-AVI-0050"})
    bulletins, stats = certfr.refresh({}, months=6, now=NOW, get=get, pause=0)
    unread = next(item for item in bulletins if item["reference"] == "CERTFR-2026-AVI-0050")
    assert unread["detail_ok"] is False and stats["echecs"] == 1


def test_index_error_raises_so_old_catalog_is_kept():
    get, _ = certfr_site(index_error=True)
    with pytest.raises(certfr.CertfrError):
        certfr.refresh({}, months=6, now=NOW, get=get, pause=0)


def test_too_many_detail_failures_raise():
    rows = [{"reference": f"CERTFR-2026-AVI-{n:04d}", "title": "t", "last_revision_date": "2026-11-01T00:00:00"} for n in range(12)]

    def get(url):
        if url == certfr.INDEX_URLS["avis"]:
            return rows
        if url == certfr.INDEX_URLS["alerte"]:
            return []
        raise HttpError("HTTP 500", status=500)

    with pytest.raises(certfr.CertfrError):
        certfr.refresh({}, months=6, now=NOW, get=get, pause=0)


class FakeGlpi:
    """Imite l'API REST de GLPI pour deux postes."""

    def __init__(self):
        self.calls = []
        self.computers = {
            1: {"id": 1, "name": "PC-1", "groups_id": 7, "date_mod": "2026-11-30 10:00:00", "is_template": 0},
            2: {"id": 2, "name": "PC-2", "groups_id": 0, "date_mod": "2026-11-30 11:00:00", "is_template": 0},
        }

    def __call__(self, method, url, params=None, headers=None, timeout=30, attempts=3, pause=0.5):
        resource = url.split("/apirest.php/", 1)[1]
        self.calls.append(resource)
        if resource == "initSession":
            if headers.get("Authorization") != "user_token bon":
                raise HttpError("HTTP 401", status=401, body='["ERROR_GLPI_LOGIN_USER_TOKEN","x"]')
            return {"session_token": "s"}, {}
        assert headers.get("Session-Token") == "s"
        if resource == "killSession":
            return None, {}
        if resource == "search/Computer":
            data = [{"2": key, "19": value["date_mod"]} for key, value in self.computers.items()]
            return {"totalcount": len(data), "data": data}, {}
        if resource.startswith("Computer/") and resource.count("/") == 1:
            return self.computers[int(resource.split("/")[1])], {}
        if resource.endswith("/Item_OperatingSystem"):
            return [{"items_id": 1, "itemtype": "Computer", "operatingsystems_id": "Windows 11", "operatingsystemversions_id": "24H2", "operatingsystemkernelversions_id": "10.0.26100.4061"}], {"content-range": "0-0/1"}
        if resource.endswith("/Item_SoftwareVersion"):
            computer = int(resource.split("/")[1])
            return [{"items_id": computer, "itemtype": "Computer", "softwareversions_id": 10 + computer}], {"content-range": "0-0/1"}
        if resource == "getMultipleItems":
            itemtype = params["items[0][itemtype]"]
            ids = [int(value) for key, value in params.items() if key.endswith("[items_id]")]
            if itemtype == "Group":
                return [{"id": 7, "completename": "Comptabilité"}], {}
            if itemtype == "SoftwareVersion":
                return [{"id": number, "name": f"1.{number}", "softwares_id": "Google Chrome"} for number in ids], {}
            return [], {}
        raise AssertionError(resource)


def test_glpi_collect_reads_changed_postes_only():
    fake = FakeGlpi()
    with GlpiClient("http://glpi/apirest.php", "app", "bon", request=fake) as client:
        all_ids, postes = client.collect({})
    assert sorted(all_ids) == [1, 2]
    first = next(poste for poste in postes if poste["glpi_id"] == 1)
    assert first["group"] == "Comptabilité"
    assert first["os_name"] == "Windows 11" and first["os_version"] == "24H2" and first["os_build"] == "26100.4061"
    assert first["software"] == [{"name": "Google Chrome", "version": "1.11", "publisher": ""}]
    fake.calls.clear()
    with GlpiClient("http://glpi/apirest.php", "app", "bon", request=fake) as client:
        all_ids, postes = client.collect({1: "2026-11-30 10:00:00", 2: "2026-11-30 11:00:00"})
    assert sorted(all_ids) == [1, 2] and postes == []
    assert not any(call.startswith("Computer/") for call in fake.calls)


def test_glpi_bad_token_gives_clear_message():
    with pytest.raises(GlpiError) as error:
        with GlpiClient("http://glpi/apirest.php", "app", "mauvais", request=FakeGlpi()):
            pass
    assert "Jeton utilisateur refusé" in str(error.value)


def kev_payload(count=600, ransomware=("CVE-2026-0005",)):
    items = [{"cveID": f"CVE-2026-{n:04d}", "dateAdded": "2026-11-01", "vulnerabilityName": f"Faille {n}",
              "knownRansomwareCampaignUse": "Known" if f"CVE-2026-{n:04d}" in ransomware else "Unknown"} for n in range(count)]
    items.append({"cveID": "pas-une-cve"})
    return {"vulnerabilities": items}


def test_kev_fetch_parses_catalogue():
    from app import kev

    found = kev.fetch(lambda url: kev_payload())
    assert len(found) == 600
    assert found["CVE-2026-0005"]["ransomware"] is True
    assert found["CVE-2026-0006"]["ransomware"] is False
    assert found["CVE-2026-0006"]["date_added"] == "2026-11-01"


def test_kev_incomplete_or_unreachable_raises():
    from app import kev

    with pytest.raises(kev.KevError):
        kev.fetch(lambda url: kev_payload(count=3))
    with pytest.raises(kev.KevError):
        kev.fetch(lambda url: {"autre": []})

    def offline(url):
        raise HttpError("HTTP 503", status=503)

    with pytest.raises(kev.KevError):
        kev.fetch(offline)


def test_windows_build_uses_service_pack_revision():
    from app.glpi import windows_build

    assert windows_build("10.0.26300", "9711") == "26300.9711"
    assert windows_build("10.0.26300", "26300.10075") == "26300.10075"
    assert windows_build("10.0.26300", {"name": "10.0.26300.10075"}) == "26300.10075"
    assert windows_build("10.0.26300", "19045.10075") == "26300"
    assert windows_build("10.0.26300", {"name": "UBR 9711"}) == "26300.9711"
    assert windows_build("10.0.19045", "") == "19045"
    assert windows_build("10.0.19045.7548", "") == "19045.7548"
    assert windows_build("6.1.7601", "Service Pack 1") == "6.1.7601"


def test_glpi_item_deleted_during_read_is_skipped():
    class Deleted(FakeGlpi):
        def __call__(self, method, url, params=None, headers=None, timeout=30, attempts=3, pause=0.5):
            resource = url.split("/apirest.php/", 1)[1]
            if resource == "Computer/2":
                raise HttpError("HTTP 404", status=404, body='["ERROR_ITEM_NOT_FOUND","x"]')
            if resource == "getMultipleItems" and params["items[0][itemtype]"] == "SoftwareVersion":
                raise HttpError("HTTP 404", status=404, body='["ERROR_ITEM_NOT_FOUND","x"]')
            if resource.startswith("SoftwareVersion/"):
                number = int(resource.split("/")[1])
                return {"id": number, "name": f"1.{number}", "softwares_id": "Google Chrome"}, {}
            return super().__call__(method, url, params, headers, timeout, attempts, pause)

    with GlpiClient("http://glpi/apirest.php", "app", "bon", request=Deleted()) as client:
        all_ids, postes = client.collect({})
    assert all_ids == [1] and [poste["glpi_id"] for poste in postes] == [1]
    assert postes[0]["software"] == [{"name": "Google Chrome", "version": "1.11", "publisher": ""}]


def test_glpi_wrong_url_gives_clear_message():
    def missing(method, url, params=None, headers=None, timeout=30, attempts=3, pause=0.5):
        raise HttpError("HTTP 404", status=404, body="<html>Not Found</html>")

    with pytest.raises(GlpiError) as error:
        with GlpiClient("http://glpi/mauvais/apirest.php", "app", "bon", request=missing):
            pass
    assert "GLPI_URL" in str(error.value)


CCCS_FEED = """<?xml version="1.0"?><rss><channel>
<item><title>Bulletin de sécurité TeamViewer (AV26-1093)</title><link>https://www.cyber.gc.ca/fr/alertes-avis/av26-1093</link><pubDate>Wed, 28 Oct 2026 14:00:00 GMT</pubDate></item>
<item><title>Bulletin de sécurité Microsoft (AV26-1100)</title><link>https://www.cyber.gc.ca/fr/alertes-avis/av26-1100</link><pubDate>Wed, 11 Nov 2026 14:00:00 GMT</pubDate></item>
</channel></rss>"""
CCCS_PAGE = """<main><h1>Bulletin de sécurité TeamViewer (AV26-1093)</h1><p>Date : 28 octobre 2026</p>
<p>TeamViewer a publié un bulletin de sécurité visant à corriger des vulnérabilités liées aux produits suivants :</p>
<ul><li>TeamViewer Full Client &amp; Host (Windows)<ul><li>Versions antérieures à la version 15.83</li></ul></li>
<li>TeamViewer QuickSupport<ul><li>Multiples versions et plateformes</li></ul></li>
<li>TeamViewer Remote Full Client (Windows) – versions antérieures à 15.69;</li></ul>
<p>Lisez les pages suivantes :</p><ul><li>TV-2026-1008</li></ul><p>CVE-2026-16444</p></main>"""


def test_cccs_reads_only_new_bulletins_with_versions():
    from app import cccs

    calls = []

    def get(url):
        calls.append(url)
        if url == cccs.FEED_URL:
            return CCCS_FEED
        if url.endswith("av26-1093"):
            return CCCS_PAGE
        raise AssertionError(url)  # bulletin Microsoft : page jamais lue

    bulletins = cccs.refresh({}, months=6, now=NOW, get_text=get, pause=0)
    teamviewer = next(item for item in bulletins if item["reference"] == "AV26-1093")
    assert [system["description"] for system in teamviewer["systems"]] == [
        "TeamViewer Full Client & Host (Windows) Versions antérieures à 15.83",
        "TeamViewer Remote Full Client (Windows) versions antérieures à 15.69",
    ]
    assert teamviewer["cves"] == ["CVE-2026-16444"] and teamviewer["published"].day == 28
    microsoft = next(item for item in bulletins if item["reference"] == "AV26-1100")
    assert microsoft["systems"] == []
    calls.clear()
    again = cccs.refresh({item["reference"]: item for item in bulletins}, months=6, now=NOW, get_text=get, pause=0)
    assert calls == [cccs.FEED_URL] and len(again) == 2


TEAMVIEWER_LIST = '<a href="/en/resources/trust-center/security-bulletins/tv-2026-1017/">TV-2026-1017</a> <a href="x">TV-2023-1001</a>'
TEAMVIEWER_PAGE = '''<h1>Critical Vulnerability Chain in TeamViewer Clients</h1><p>Issue Date: Dec 7, 2026</p><p>CVE-2026-125690</p>
<table><tr><th>Product</th><th>Platforms</th><th>Fixed version</th><th>Info</th></tr>
<tr><td>TeamViewer Full Client</td><td>Windows, Linux, macOS</td><td>15.84.7</td><td>Download available</td></tr>
<tr><td>TeamViewer Host</td><td>Windows, Linux, macOS</td><td>15.84.7</td><td>Download available</td></tr>
<tr><td>TeamViewer Host Android</td><td>Android</td><td>15.84.326</td><td></td></tr></table>'''


def teamviewer_site(url):
    from app import editeurs

    if url == editeurs.TEAMVIEWER_LIST:
        return TEAMVIEWER_LIST
    if url.endswith("tv-2026-1017/"):
        return TEAMVIEWER_PAGE
    raise AssertionError(url)  # bulletins trop anciens : jamais lus


def test_vendor_advisories_from_github():
    from app import editeurs
    from app.matching import load_catalog

    assert editeurs.bounds_text("< 8.8.2", "8.8.2") == "versions antérieures à 8.8.2"
    assert editeurs.bounds_text("<= 8.8.1", "") == "versions antérieures ou égales à 8.8.1"
    assert editeurs.bounds_text(">= 3.0.0, < 3.1.2", "3.1.2, 2.9.9") == "versions antérieures à 3.1.2 et 2.9.9"
    assert editeurs.bounds_text("*", "") == ""

    def get(url):
        if "notepad-plus-plus" in url:
            return [
                {
                    "ghsa_id": "GHSA-aaaa-bbbb-cccc",
                    "cve_id": "CVE-2026-11111",
                    "summary": "Élévation de privilèges dans l'installateur",
                    "severity": "high",
                    "html_url": "https://github.com/notepad-plus-plus/notepad-plus-plus/security/advisories/GHSA-aaaa-bbbb-cccc",
                    "published_at": "2026-11-20T10:00:00Z",
                    "updated_at": "2026-11-21T10:00:00Z",
                    "vulnerabilities": [{"package": {"ecosystem": "", "name": "Notepad++"}, "vulnerable_version_range": "< 8.9.9", "patched_versions": "8.9.9"}],
                }
            ]
        if "glpi-agent" in url:
            raise HttpError("HTTP 403", status=403)
        return []

    bulletins, failed = editeurs.refresh(load_catalog(), get_json=get, get_text=teamviewer_site, now=NOW)
    assert failed == ["glpi-project/glpi-agent"]
    advisory = next(item for item in bulletins if item["reference"] == "GHSA-aaaa-bbbb-cccc")
    assert advisory["cves"] == ["CVE-2026-11111"]
    from app.matching import evaluate_poste

    found = evaluate_poste(load_catalog(), {"os_name": "Windows 11", "software": [{"name": "Notepad++ (64-bit x64)", "version": "8.9.8.1"}]}, advisory["systems"])
    assert found[0].status == "touche" and found[0].target == "8.9.9"


def test_teamviewer_trust_center_bulletin():
    from app import editeurs
    from app.matching import evaluate_poste, load_catalog

    bulletins = editeurs.teamviewer({}, datetime(2026, 12, 7), teamviewer_site)
    assert [item["reference"] for item in bulletins] == ["TV-2026-1017"]
    bulletin = bulletins[0]
    assert bulletin["cves"] == ["CVE-2026-125690"] and bulletin["published"] == datetime(2026, 12, 7)
    assert len(bulletin["systems"]) == 2  # Android ignoré
    catalog = load_catalog()
    for name, version, status in [("TeamViewer", "15.83.7", "touche"), ("TeamViewer Host", "15.84.6", "touche"), ("TeamViewer Host", "15.84.7", "non_touche")]:
        found = evaluate_poste(catalog, {"os_name": "Windows 11", "software": [{"name": name, "version": version}]}, bulletin["systems"])
        assert found[0].status == status
    # Déjà connu : la page n'est pas relue.
    calls = []
    again = editeurs.teamviewer({"TV-2026-1017": bulletin}, datetime(2026, 12, 8), lambda url: calls.append(url) or TEAMVIEWER_LIST)
    assert again == [bulletin] and calls == [editeurs.TEAMVIEWER_LIST]


def test_teamviewer_bulletin_built_with_div_blocks():
    from app import editeurs

    page = (
        '<div class="row"><div><p>Desktop Clients</p></div><div><p>Platforms</p></div><div><p>Fixed version</p></div></div>'
        '<div class="row"><div><p>TeamViewer Full Client</p></div><div><p>Windows, Linux, macOS</p></div><div><p>15.84.7</p></div>'
        '<div><p>Download available</p></div></div>'
        '<div class="row"><div><p>TeamViewer Host</p></div><div><p>Windows, Linux, macOS</p></div><div><p>15.84.7</p></div></div>'
        '<div class="row"><div><p>TeamViewer Quick Support Android</p></div><div><p>Android</p></div><div><p>15.84.325</p></div></div>'
        '<div class="row"><div><p>TeamViewer Full Client v15.64</p></div><div><p>Windows 7, 8</p></div><div><p>15.64.12</p></div></div>'
    )
    assert editeurs.teamviewer_lines(page) == [
        "TeamViewer Full Client (Windows, Linux, macOS) versions antérieures à 15.84.7",
        "TeamViewer Host (Windows, Linux, macOS) versions antérieures à 15.84.7",
        "TeamViewer Full Client (Windows 7, 8) versions antérieures à 15.64.12",
    ]
    # Un bulletin récent lu sans versions est relu.
    empty = {"reference": "TV-2026-1017", "published": datetime(2026, 12, 7), "systems": []}
    again = editeurs.teamviewer({"TV-2026-1017": empty}, datetime(2026, 12, 7), teamviewer_site)
    assert again[0]["systems"]


def test_teamviewer_trust_center_layouts():
    from app import editeurs

    spans = (
        "<div><div><span>TeamViewer Full Client</span></div><div><span>Windows</span><span>Linux</span><span>macOS</span></div>"
        "<div><span>15.84.7</span></div><div>Download available</div></div>"
        "<div><div>TeamViewer Host</div><div><span>Windows</span><span>Linux</span><span>macOS</span></div><div>15.84.7</div></div>"
        "<div><div>TeamViewer Quick Support Android</div><div>Android</div><div>15.84.325</div></div>"
        "<div><div>TeamViewer Full Client V15.64</div><div>Windows 7, 8</div><div>15.64.12</div></div>"
        "<div><div>TeamViewer Host V14.7</div><div>Windows</div><div>14.7.48883</div></div>"
        "<p>TeamViewer strongly recommends that all users update to the latest version 15.84.7 as soon as possible.</p>"
    )
    assert editeurs.teamviewer_lines(spans) == [
        "TeamViewer Full Client (Windows, Linux, macOS) versions antérieures à 15.84.7",
        "TeamViewer Host (Windows, Linux, macOS) versions antérieures à 15.84.7",
        "TeamViewer Full Client (Windows 7, 8) versions antérieures à 15.64.12",
        "TeamViewer Host (Windows) versions antérieures à 14.7.48883",
    ]
    older = "<table><tr><td>TeamViewer Full Client (Windows)</td><td>&lt; 15.82</td></tr></table>"
    assert editeurs.teamviewer_lines(older) == ["TeamViewer Full Client (Windows) versions antérieures à 15.82"]
    prose = "<p>TeamViewer Full Client and Host for Linux prior version 15.82 contains an improper path validation vulnerability.</p>"
    assert editeurs.teamviewer_lines(prose) == []


def test_teamviewer_rows_as_on_the_site():
    """Lignes telles qu'elles apparaissent sur la page TV-2026-1017 (cellules collées)."""
    from app import editeurs

    rows = [
        "TeamViewer Full Client Windows, Linux, macOS 15.84.7 Download available",
        "TeamViewer Full Client v15.64 (Windows 7 & 8) Windows 15.64.12 Download available",
        "TeamViewer Full Client v14.7 Linux 14.7.48883 In-product update only",
        "TeamViewer Host Windows, Linux, macOS 15.84.7 Download available",
        "TeamViewer Portable Windows 15.84.7 Download available",
    ]
    lines = editeurs.teamviewer_lines("<div>" + " ".join(rows) + "</div>")
    assert lines[0] == "TeamViewer Full Client (Windows, Linux, macOS) versions antérieures à 15.84.7"
    assert "TeamViewer Full Client (Windows) versions antérieures à 15.64.12" in lines
    assert "TeamViewer Host (Windows, Linux, macOS) versions antérieures à 15.84.7" in lines
    assert not any("5.64" in line.split("à ")[-1][:4] for line in lines)
