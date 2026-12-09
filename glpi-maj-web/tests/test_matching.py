from app.matching import (
    A_VERIFIER,
    NON_TOUCHE,
    TOUCHE,
    Bound,
    Matcher,
    evaluate_poste,
    load_catalog,
    normalize_name,
    parse_bounds,
    version_vulnerable,
    windows_concerned,
    windows_label,
)
from app.versions import compare_versions, version_key


def bounds(*descriptions):
    return [bound for text in descriptions for bound in parse_bounds(text)]


def test_compare_versions_numeric():
    assert compare_versions("10.2", "9.1") == 1
    assert compare_versions("1.10", "1.9") == 1
    assert compare_versions("115.3.1", "115.4") == -1
    assert compare_versions("16.0.17928.20114", "16.0.18025.20104") == -1
    assert compare_versions("142", "142.0.0") == 0
    assert compare_versions("2.0rc1", "2.0") == -1
    assert compare_versions("128.13.0esr", "128.13.0") == 0
    assert compare_versions("8u401", "1.8.0_391") == 1
    assert compare_versions("23.01 (x64)", "23.01") == 0
    assert version_key("voir site") is None
    assert compare_versions("voir site", "1.0") is None


def test_normalize_names():
    assert normalize_name("Mozilla Firefox (x64 fr)") == "mozilla firefox"
    assert normalize_name("Mozilla Firefox 128.13.0 ESR (x64 fr)") == "mozilla firefox esr"
    assert normalize_name("7-Zip 23.01 (x64)") == "7-zip"
    assert normalize_name("Adobe Acrobat Reader DC - Français") == "adobe acrobat reader dc"
    assert normalize_name("VLC\tmedia   player") == "vlc media player"
    assert normalize_name("Microsoft® Edge™") == "microsoft edge"


def test_parse_bounds_forms():
    assert parse_bounds("Firefox versions antérieures à 128.8.1") == [Bound("lt", high="128.8.1")]
    assert parse_bounds("Tomcat versions 9.0.x antérieures à 9.0.98") == [Bound("lt", high="9.0.98", branch="9.0")]
    assert parse_bounds("Produit versions antérieures ou égales à 3.1") == [Bound("le", high="3.1")]
    assert parse_bounds("Produit versions 9.1 et antérieures") == [Bound("le", high="9.1")]
    assert parse_bounds("Produit versions de 1.0 à 1.4.2") == [Bound("between", low="1.0", high="1.4.2")]
    assert parse_bounds("Produit jusqu'à 5.2 incluse") == [Bound("le", high="5.2")]
    assert parse_bounds("Produit toutes versions") == [Bound("all")]
    assert parse_bounds("Produit version 1.2.3") == [Bound("eq", high="1.2.3")]
    assert parse_bounds("Windows 11 Version 24H2 pour systèmes x64") == []
    assert parse_bounds("") == []


def test_firefox_esr_branches_are_not_mixed():
    esr = bounds(
        "Firefox ESR versions antérieures à 115.27",
        "Firefox ESR versions antérieures à 128.14",
        "Firefox ESR versions antérieures à 140.2",
    )
    assert version_vulnerable("128.13.0", esr) is True
    assert version_vulnerable("128.14.0", esr) is False
    assert version_vulnerable("115.27", esr) is False
    assert version_vulnerable("140.1", esr) is True
    assert version_vulnerable("102.0", esr) is True


def test_single_bound_and_unreadable():
    chrome = bounds("Chrome versions antérieures à 142.0.7444.59 pour Windows et Mac")
    assert version_vulnerable("141.0.1", chrome) is True
    assert version_vulnerable("142.0.7444.58", chrome) is True
    assert version_vulnerable("142.0.7444.59", chrome) is False
    assert version_vulnerable("143.0", chrome) is False
    assert version_vulnerable("voir site", chrome) is None
    assert version_vulnerable("1.0", []) is None
    assert version_vulnerable("1.0", bounds("Produit toutes versions")) is True


def test_explicit_branches():
    tomcat = bounds("Tomcat versions 9.0.x antérieures à 9.0.98", "Tomcat versions 10.1.x antérieures à 10.1.34")
    assert version_vulnerable("9.0.97", tomcat) is True
    assert version_vulnerable("9.0.98", tomcat) is False
    assert version_vulnerable("10.1.33", tomcat) is True
    assert version_vulnerable("11.0.1", tomcat) is False
    # Branche plus ancienne que celles citées : à vérifier, jamais « non touché ».
    assert version_vulnerable("8.5.1", tomcat) is None


def test_evaluate_software_and_mobile_entries():
    catalog = load_catalog()
    systems = [
        {"vendor": "Mozilla", "product": "Firefox ESR", "description": "Firefox ESR versions antérieures à 128.14"},
        {"vendor": "Mozilla", "product": "Firefox", "description": "Firefox versions antérieures à 142"},
        {"vendor": "Mozilla", "product": "Firefox", "description": "Firefox pour iOS versions antérieures à 150"},
    ]
    poste = {
        "software": [
            {"name": "Mozilla Firefox (x64 fr)", "version": "141.0"},
            {"name": "Mozilla Firefox ESR (x64 fr)", "version": "128.14.0"},
            {"name": "Mozilla Thunderbird", "version": "1.0"},
        ]
    }
    findings = {finding.software: finding for finding in evaluate_poste(catalog, poste, systems)}
    assert findings["Mozilla Firefox (x64 fr)"].status == TOUCHE
    assert findings["Mozilla Firefox ESR (x64 fr)"].status == NON_TOUCHE
    assert "Mozilla Thunderbird" not in findings
    assert "iOS" not in findings["Mozilla Firefox (x64 fr)"].ranges


def test_unknown_product_matched_on_words_with_vendor():
    catalog = load_catalog()
    systems = [{"vendor": "OpenSSL", "product": "OpenSSL", "description": "OpenSSL versions 3.0.x antérieures à 3.0.15"}]
    findings = evaluate_poste(catalog, {"software": [{"name": "OpenSSL", "version": "3.0.11"}]}, systems)
    assert [finding.status for finding in findings] == [TOUCHE]
    # Un mot générique seul ne suffit pas pour rapprocher deux produits.
    generic = [{"vendor": "Microsoft", "product": "Office", "description": "Office versions antérieures à 99"}]
    assert evaluate_poste(catalog, {"software": [{"name": "Office", "version": "1"}]}, generic) == []
    # Edge WebView2 n'est pas Edge.
    edge = [{"vendor": "Microsoft", "product": "Edge", "description": "Edge versions antérieures à 999"}]
    assert evaluate_poste(catalog, {"software": [{"name": "Microsoft Edge WebView2 Runtime", "version": "1"}]}, edge) == []


def test_unreadable_version_or_range_is_to_check():
    catalog = load_catalog()
    systems = [{"vendor": "Notepad++", "product": "Notepad++", "description": "Notepad++ versions antérieures à 8.7"}]
    findings = evaluate_poste(catalog, {"software": [{"name": "Notepad++", "version": "voir site"}]}, systems)
    assert findings[0].status == A_VERIFIER and "illisible" in findings[0].reason
    unread = [{"vendor": "Notepad++", "product": "Notepad++", "description": "Notepad++ (se référer au bulletin de l'éditeur)"}]
    findings = evaluate_poste(catalog, {"software": [{"name": "Notepad++", "version": "8.6"}]}, unread)
    assert findings[0].status == A_VERIFIER and "non lue" in findings[0].reason


def test_alias_file_is_used(tmp_path):
    (tmp_path / "produits.json").write_text('[{"cle": "chrome", "glpi": ["google chrome"], "certfr": ["chrome"]}]', encoding="utf-8")
    (tmp_path / "alias.json").write_text('{"_aide": "x", "Navigateur Maison (x64)": "chrome"}', encoding="utf-8")
    catalog = load_catalog(tmp_path)
    systems = [{"vendor": "Google", "product": "Chrome", "description": "Chrome versions antérieures à 100"}]
    findings = evaluate_poste(catalog, {"software": [{"name": "Navigateur Maison", "version": "99"}]}, systems)
    assert [finding.status for finding in findings] == [TOUCHE]


def test_windows_rules():
    assert windows_label("Microsoft Windows 11 Professionnel") == "windows 11"
    assert windows_label("Microsoft Windows Server 2012 R2 Standard") == "windows server 2012 r2"
    assert windows_label("Debian GNU/Linux 12") == ""
    assert windows_concerned("Windows 11 Pro", "24H2", "Microsoft", "Windows", "Windows 11 Version 24H2 pour systèmes x64")
    assert not windows_concerned("Windows 11 Pro", "23H2", "Microsoft", "Windows", "Windows 11 Version 24H2 pour systèmes x64")
    assert not windows_concerned("Windows 11 Pro", "24H2", "Microsoft", "Windows", "Windows")
    assert not windows_concerned("Windows 10 Pro", "22H2", "Microsoft", "Windows", "Windows 11 Version 24H2")
    assert not windows_concerned("Windows Server 2012", "", "Microsoft", "Windows", "Windows Server 2012 R2")
    assert windows_concerned("Windows Server 2012 R2", "", "Microsoft", "Windows", "Windows Server 2012 R2 (Server Core installation)")
    assert windows_concerned("Windows 11", "24H2", "Microsoft", "Windows", "Windows 11 version 24H2 build 10.0.26100.1234")


def test_matcher_groups_by_bulletin_and_flags_windows():
    catalog = load_catalog()
    bulletins = [
        {"reference": "A", "systems": [{"vendor": "Google", "product": "Chrome", "description": "Chrome versions antérieures à 120"}]},
        {"reference": "B", "systems": [{"vendor": "Microsoft", "product": "Windows", "description": "Windows 11 Version 24H2 pour systèmes x64"}]},
        {"reference": "C", "systems": [{"vendor": "Google", "product": "Chrome", "description": "Chrome versions antérieures à 100"}]},
    ]
    poste = {"os_name": "Microsoft Windows 11 Entreprise", "os_version": "24H2", "os_build": "26100.1", "software": [{"name": "Google Chrome", "version": "110.0"}]}
    result = Matcher(catalog, bulletins).evaluate(poste)
    assert result["A"][0].status == TOUCHE
    assert result["B"][0].status == A_VERIFIER
    assert result["C"][0].status == NON_TOUCHE


def test_fixed_version_follows_the_right_branch():
    from app.matching import fixed_version

    esr = bounds(
        "Firefox ESR versions antérieures à 115.27",
        "Firefox ESR versions antérieures à 128.14",
        "Firefox ESR versions antérieures à 140.2",
    )
    assert fixed_version("128.13.0", esr) == "128.14"
    assert fixed_version("102.0", esr) == "140.2"
    assert fixed_version("140.2", esr) == ""
    tomcat = bounds("Tomcat versions 9.0.x antérieures à 9.0.98")
    assert fixed_version("9.0.97", tomcat) == "9.0.98"
    assert fixed_version("1.0", bounds("Produit toutes versions")) == ""
    assert fixed_version("1.2", bounds("Produit versions de 1.0 à 1.4.2")) == ""


def test_touched_finding_carries_target():
    catalog = load_catalog()
    systems = [{"vendor": "Google", "product": "Chrome", "description": "Chrome versions antérieures à 142.0.7444.59"}]
    finding = evaluate_poste(catalog, {"software": [{"name": "Google Chrome", "version": "141.0"}]}, systems)[0]
    assert finding.status == TOUCHE and finding.target == "142.0.7444.59"


def test_old_version_kept_by_glpi_is_ignored_for_single_install_products():
    from app.matching import select_versions

    catalog = load_catalog()
    systems = [{"vendor": "Google", "product": "Chrome", "description": "Chrome versions antérieures à 142.0.7444.59"}]
    poste = {"software": [
        {"name": "Google Chrome", "version": "120.0.6099.71"},
        {"name": "Google Chrome", "version": "143.0.1"},
    ]}
    findings = evaluate_poste(catalog, poste, systems)
    assert [(finding.version, finding.status) for finding in findings] == [("143.0.1", NON_TOUCHE)]
    choice = select_versions(catalog, poste["software"])
    assert ("Google Chrome", "120.0.6099.71") in choice.ignored
    # Si la version la plus récente est elle-même vulnérable, le poste reste touché.
    poste["software"][1]["version"] = "141.0"
    findings = evaluate_poste(catalog, poste, systems)
    assert [(finding.version, finding.status) for finding in findings] == [("141.0", TOUCHE)]
    # Une version illisible à côté d'une version lisible ne crée plus de « à vérifier ».
    poste = {"software": [{"name": "Google Chrome", "version": "voir site"}, {"name": "Google Chrome", "version": "143.0"}]}
    assert [finding.status for finding in evaluate_poste(catalog, poste, systems)] == [NON_TOUCHE]


def test_old_version_of_unknown_product_becomes_to_check():
    catalog = load_catalog()
    systems = [{"vendor": "OpenSSL", "product": "OpenSSL", "description": "OpenSSL versions 3.0.x antérieures à 3.0.15"}]
    poste = {"software": [{"name": "OpenSSL", "version": "3.0.11"}, {"name": "OpenSSL", "version": "3.0.16"}]}
    findings = {finding.version: finding for finding in evaluate_poste(catalog, poste, systems)}
    assert findings["3.0.16"].status == NON_TOUCHE
    assert findings["3.0.11"].status == A_VERIFIER and "reste d'inventaire" in findings["3.0.11"].reason
    # Deux versions vulnérables : le poste reste touché.
    poste["software"][1]["version"] = "3.0.12"
    statuses = {finding.version: finding.status for finding in evaluate_poste(catalog, poste, systems)}
    assert statuses == {"3.0.11": TOUCHE, "3.0.12": TOUCHE}


def test_products_marked_multiple_are_all_compared(tmp_path):
    (tmp_path / "produits.json").write_text(
        '[{"cle": "java", "glpi": ["java"], "certfr": ["java se"], "plusieurs": true}]', encoding="utf-8"
    )
    catalog = load_catalog(tmp_path)
    systems = [{"vendor": "Oracle", "product": "Java SE", "description": "Java SE versions antérieures à 17.0.10"}]
    poste = {"software": [{"name": "Java", "version": "17.0.2"}, {"name": "Java", "version": "21.0.1"}]}
    statuses = {finding.version: finding.status for finding in evaluate_poste(catalog, poste, systems)}
    assert statuses["17.0.2"] == A_VERIFIER and statuses["21.0.1"] == NON_TOUCHE


def test_acrobat_and_reader_are_one_product_with_tracks():
    from app.matching import select_versions

    catalog = load_catalog()
    for name in ("Adobe Acrobat (64-bit)", "Adobe Acrobat Reader", "Adobe Acrobat Reader DC - Français", "Adobe Acrobat 2024", "Adobe Reader XI"):
        assert catalog.installed_identity(name) == ("cle", "acrobat"), name
    assert catalog.installed_identity("Adobe Acrobat Sign")[0] == "mots"
    systems = [
        {"vendor": "Adobe", "product": "Acrobat DC", "description": "Acrobat DC Continuous versions antérieures à 25.001.20531 pour Windows"},
        {"vendor": "Adobe", "product": "Acrobat Reader DC", "description": "Acrobat Reader DC Continuous versions antérieures à 25.001.20531 pour Windows"},
        {"vendor": "Adobe", "product": "Acrobat Reader DC", "description": "Acrobat Reader DC Continuous versions antérieures à 25.001.20529 pour macOS"},
        {"vendor": "Adobe", "product": "Acrobat 2024", "description": "Acrobat 2024 Classic versions antérieures à 24.001.30264 pour Windows"},
        {"vendor": "Adobe", "product": "Acrobat 2020", "description": "Acrobat 2020 Classic versions antérieures à 20.005.30774 pour Windows"},
    ]
    # Cas réel : « Adobe Acrobat (64-bit) » à jour et ancienne entrée « Adobe Acrobat Reader » restée dans GLPI.
    poste = {"software": [
        {"name": "Adobe Acrobat (64-bit)", "version": "25.001.20531"},
        {"name": "Adobe Acrobat Reader", "version": "23.008.20470"},
    ]}
    findings = evaluate_poste(catalog, poste, systems)
    assert [(finding.software, finding.status) for finding in findings] == [("Adobe Acrobat (64-bit)", NON_TOUCHE)]
    assert ("Adobe Acrobat Reader", "23.008.20470") in select_versions(catalog, poste["software"]).ignored
    # Piste Continuous en retard : touché, version à installer 25.001.20531.
    late = evaluate_poste(catalog, {"software": [{"name": "Adobe Acrobat (64-bit)", "version": "25.001.20400"}]}, systems)
    assert late[0].status == TOUCHE and late[0].target == "25.001.20531"
    # Pistes Classic : comparées à leur propre borne.
    assert evaluate_poste(catalog, {"software": [{"name": "Adobe Acrobat 2024", "version": "24.001.30264"}]}, systems)[0].status == NON_TOUCHE
    classic = evaluate_poste(catalog, {"software": [{"name": "Adobe Acrobat Reader 2020", "version": "20.005.30700"}]}, systems)
    assert classic[0].status == TOUCHE and classic[0].target == "20.005.30774"


def test_platform_specific_lines_are_filtered():
    catalog = load_catalog()
    systems = [
        {"vendor": "Google", "product": "Chrome", "description": "Chrome versions antérieures à 149.0.7827.102 pour Linux"},
        {"vendor": "Google", "product": "Chrome", "description": "Chrome versions antérieures à 149.0.7827.102 pour Windows"},
        {"vendor": "Google", "product": "Chrome", "description": "Chrome versions antérieures à 149.0.7827.103 pour Mac"},
    ]
    poste = {"os_name": "Microsoft Windows 11 Professionnel", "software": [{"name": "Google Chrome", "version": "149.0.7827.102"}]}
    finding = evaluate_poste(catalog, poste, systems)[0]
    assert finding.status == NON_TOUCHE and "Mac" not in finding.ranges
    poste["software"][0]["version"] = "145.0.1"
    assert evaluate_poste(catalog, poste, systems)[0].target == "149.0.7827.102"


def test_linux_distribution_packages_are_to_check_not_touched():
    from app.matching import distribution_package

    assert distribution_package("1:2.39.5-0+deb12u3") == "2.39.5"
    assert distribution_package("1.4.6+dfsg-0+deb12u1") == "1.4.6"
    assert distribution_package("2:8.2+93") == "8.2"
    assert distribution_package("2.39.5") is None
    catalog = load_catalog()
    git = [{"vendor": "Git", "product": "Git", "description": "Git versions antérieures à 2.39.6"}]
    finding = evaluate_poste(catalog, {"os_name": "Debian GNU/Linux 12", "software": [{"name": "git", "version": "1:2.39.5-0+deb12u3"}]}, git)[0]
    assert finding.status == A_VERIFIER and "apt" in finding.reason
    ok = evaluate_poste(catalog, {"os_name": "Debian GNU/Linux 12", "software": [{"name": "git", "version": "1:2.40.0-1"}]}, git)[0]
    assert ok.status == NON_TOUCHE


def test_windows_uses_build_from_certfr_bulletin():
    from app.matching import Matcher

    bulletins = [{"reference": "W", "systems": [
        {"vendor": "Microsoft", "product": "Windows", "description": "Windows 11 Version 26H2 pour systèmes x64 versions antérieures à 10.0.26300.9711"},
        {"vendor": "Microsoft", "product": "Windows", "description": "Windows 10 Version 22H2 pour systèmes ARM64 versions antérieures à 10.0.19044.7548"},
    ]}]
    matcher = Matcher(load_catalog(), bulletins, None)
    poste = {"os_name": "Microsoft Windows 11 Professionnel", "os_version": "26H2", "software": []}
    late = matcher.evaluate(dict(poste, os_build="26300.9500"))["W"][0]
    assert late.status == TOUCHE and late.target == "26300.9711"
    assert matcher.evaluate(dict(poste, os_build="26300.9711"))["W"][0].status == NON_TOUCHE
    assert matcher.evaluate(dict(poste, os_build="26300"))["W"][0].status == A_VERIFIER


def test_similar_name_with_very_different_versions_is_to_check():
    catalog = load_catalog()
    # Cas réel : Visual Studio 2026 (18.x) rapproché de Visual Studio Code (1.x).
    vs = [{"vendor": "Microsoft", "product": "Visual Studio Code", "description": "Visual Studio 2026 versions 18.x antérieures à 18.11.3"}]
    found = evaluate_poste(catalog, {"software": [{"name": "Microsoft Visual Studio Code", "version": "1.148.0"}]}, vs)
    assert all(finding.status != TOUCHE for finding in found)
    # Les lignes « Microsoft Visual Studio 20xx » rangées par CERT-FR sous « Visual Studio Code »
    # ne concernent pas VS Code : ni touché, ni à vérifier.
    plain = [
        {"vendor": "Microsoft", "product": "Visual Studio Code", "description": "Microsoft Visual Studio 2017 version 15.9 antérieures à 15.9.84"},
        {"vendor": "Microsoft", "product": "Visual Studio Code", "description": "Microsoft Visual Studio 2026 version 18.11 antérieures à 18.11.3"},
    ]
    assert evaluate_poste(catalog, {"software": [{"name": "Microsoft Visual Studio Code", "version": "1.148.0"}]}, plain) == []
    # Même produit voisin sans version proche : l'heuristique « numéros très éloignés » reste en filet de sécurité.
    other = [{"vendor": "Microsoft", "product": "Visual Studio Code", "description": "Versions antérieures à 18.11.3"}]
    finding = evaluate_poste(catalog, {"software": [{"name": "Visual Studio Code", "version": "1.148.0"}]}, other)[0]
    assert finding.status == A_VERIFIER and "même produit" in finding.reason
    # Un bulletin qui cite VS Code et Visual Studio : seule la ligne VS Code compte.
    mixed = plain + [{"vendor": "Microsoft", "product": "Visual Studio Code", "description": "Visual Studio Code versions antérieures à 1.150.0"}]
    finding = evaluate_poste(catalog, {"software": [{"name": "Microsoft Visual Studio Code", "version": "1.148.0"}]}, mixed)[0]
    assert finding.status == TOUCHE and finding.target == "1.150.0"
    # Foxit PDF Editor n'est pas Foxit PDF Reader.
    editor = [{"vendor": "Foxit", "product": "Foxit PDF Reader", "description": "Foxit PDF Editor versions antérieures à 2025.2"}]
    assert evaluate_poste(catalog, {"software": [{"name": "Foxit PDF Reader", "version": "2024.1"}]}, editor) == []
    # Un vrai bulletin VS Code reste comparé normalement.
    code = [{"vendor": "Microsoft", "product": "Visual Studio Code", "description": "Visual Studio Code versions antérieures à 1.119.1"}]
    assert evaluate_poste(catalog, {"software": [{"name": "Visual Studio Code", "version": "1.100.0"}]}, code)[0].status == TOUCHE
    # Écart normal (Chrome 120 contre 158) : toujours touché.
    chrome = [{"vendor": "Google", "product": "Chrome", "description": "Chrome versions antérieures à 158.0.1"}]
    assert evaluate_poste(catalog, {"software": [{"name": "Google Chrome", "version": "120.0"}]}, chrome)[0].status == TOUCHE


def test_windows_10_touched_asks_for_migration():
    from app.matching import Matcher

    bulletins = [{"reference": "W", "systems": [{"vendor": "Microsoft", "product": "Windows", "description": "Windows 10 Version 22H2 pour systèmes x64 versions antérieures à 10.0.19045.7846"}]}]
    matcher = Matcher(load_catalog(), bulletins, None)
    poste = {"os_name": "Microsoft Windows 10 Professionnel", "os_version": "22H2", "software": []}
    late = matcher.evaluate(dict(poste, os_build="19045.6456"))["W"][0]
    assert late.status == TOUCHE and late.target == "Windows 11 (migration)"
    assert "ESU" in late.reason and "19045.7846" in late.ranges
    # Poste inscrit à ESU et à jour : non touché.
    assert matcher.evaluate(dict(poste, os_build="19045.7846"))["W"][0].status == NON_TOUCHE


def test_office_editions_and_microsoft_builds():
    from datetime import date

    from app import office
    from app.matching import Matcher

    page = """<h2 id="november-10-2026">November 10, 2026</h2>
<p>Current Channel: Version 2610 (Build 20527.20196)<br>
Monthly Enterprise Channel: Version 2609 (Build 20430.20264)<br>
Semi-Annual Enterprise Channel (receives Monthly Enterprise Channel builds): Version 2609 (Build 20430.20262)<br>
Office LTSC 2024 Volume Licensed: Version 2408 (Build 17932.21140)</p>
<h2 id="october-13-2026">October 13, 2026</h2>
<p>Current Channel: Version 2609 (Build 20430.20182)<br>
Monthly Enterprise Channel: Version 2608 (Build 20326.20232)</p>"""
    releases = office.parse(page)
    assert [release["date"] for release in releases] == [date(2026, 11, 10), date(2026, 10, 13)]
    assert ("Current Channel", "2610", 20527, 20196) in releases[0]["builds"]
    assert releases[0]["builds"][2][2:] == (20430, 20262)

    assert office.edition("Microsoft 365 Apps for enterprise - fr-fr", "16.0.20527.20100") == "m365"
    assert office.edition("Microsoft Office LTSC Professionnel Plus 2024 - fr-fr", "16.0.17932.21000") == "ltsc2024"
    assert office.edition("Microsoft Office Professionnel Plus 2016", "16.0.4266.1001") == "2016"
    assert office.edition("Office 16 Click-to-Run Extensibility Component", "16.0.20527.20196") is None
    assert office.edition("Microsoft Office Proofing Tools 2016 - Français", "16.0.4266.1001") is None
    assert office.edition("LibreOffice", "25.2") is None

    systems = [
        {"vendor": "Microsoft", "product": "Office", "description": "Microsoft 365 Apps pour Enterprise pour systèmes 64 bits"},
        {"vendor": "Microsoft", "product": "Office", "description": "Microsoft Office LTSC 2024 pour éditions 64 bits"},
        {"vendor": "Microsoft", "product": "Office", "description": "Microsoft Office LTSC pour Mac 2024"},
    ]
    matcher = Matcher(load_catalog(), [{"reference": "AVI-OFFICE", "systems": systems, "published": "2026-11-11"}], None, releases)

    def check(name, version):
        found = matcher.evaluate({"os_name": "Windows 11", "software": [{"name": name, "version": version}]}).get("AVI-OFFICE", [])
        return found[0] if found else None

    old = check("Microsoft 365 Apps for enterprise - fr-fr", "16.0.20527.20100")
    assert old.status == TOUCHE and old.target == "16.0.20527.20196"
    assert check("Microsoft 365 Apps for enterprise - fr-fr", "16.0.20527.20196").status == NON_TOUCHE
    # Canal Entreprise semestriel : son propre build corrigé.
    assert check("Microsoft 365 Apps for enterprise - fr-fr", "16.0.20430.20262").status == NON_TOUCHE
    # Version plus récente que le Patch Tuesday du bulletin.
    assert check("Microsoft 365 Apps for enterprise - fr-fr", "16.0.20600.20010").status == NON_TOUCHE
    # Version qui ne reçoit plus de correctifs.
    gone = check("Microsoft 365 Apps for enterprise - fr-fr", "16.0.19127.20264")
    assert gone.status == TOUCHE and gone.target == "16.0.20527.20196" and "plus maintenue" in gone.reason
    lts = check("Microsoft Office LTSC Professionnel Plus 2024 - fr-fr", "16.0.17932.21056")
    assert lts.status == TOUCHE and lts.target == "16.0.17932.21140"
    # Office 2016 : fin de support le 14/10/2025, plus aucun correctif.
    eol = check("Microsoft Office Professionnel Plus 2016", "16.0.4266.1001")
    assert eol.status == TOUCHE and "migration" in eol.target and "14/10/2025" in eol.reason
    # Ligne avec version explicite (bulletin hors Patch Tuesday).
    explicit = [{"vendor": "Microsoft", "product": "Office", "description": "Microsoft Office LTSC 2024 pour éditions 64 bits versions antérieures à 16.0.17932.21200"}]
    matcher = Matcher(load_catalog(), [{"reference": "OOB", "systems": explicit, "published": "2026-11-23"}], None, releases)
    found = matcher.evaluate({"software": [{"name": "Microsoft Office LTSC Professionnel Plus 2024", "version": "16.0.17932.21140"}]})["OOB"][0]
    assert found.status == TOUCHE and found.target == "16.0.17932.21200"
    # Microsoft 365 Apps n'est pas cité par cette ligne LTSC.
    assert matcher.evaluate({"software": [{"name": "Microsoft 365 Apps for enterprise", "version": "16.0.20527.20100"}]}) == {}


def test_eset_lines():
    catalog = load_catalog()
    windows = {"os_name": "Microsoft Windows 11 Professionnel"}

    def check(systems, name, version):
        found = evaluate_poste(catalog, {**windows, "software": [{"name": name, "version": version}]}, systems)
        return found[0] if found else None

    # Une ligne par branche : 12.0 et 11.1 ont chacune leur version corrigée.
    branches = [
        {"vendor": "ESET", "product": "Endpoint Security", "description": "Endpoint Security versions antérieures à 12.0.2045.0"},
        {"vendor": "ESET", "product": "Endpoint Security", "description": "Endpoint Security versions antérieures à 11.1.2059.0"},
        {"vendor": "ESET", "product": "Endpoint Antivirus", "description": "Endpoint Antivirus versions antérieures à 12.0.2045.0"},
    ]
    assert check(branches, "ESET Endpoint Security", "11.1.2050.0").target == "11.1.2059.0"
    assert check(branches, "ESET Endpoint Security", "12.0.2045.0").status == NON_TOUCHE
    assert check(branches, "ESET Endpoint Security", "12.0.2030.0").target == "12.0.2045.0"
    assert check(branches, "ESET Management Agent", "11.0.503.0") is None
    # Produit « N/A » : noms lus dans la description, branche « 11.0.x.x ».
    na = [{"vendor": "ESET", "product": "N/A", "description": "ESET Endpoint Antivirus pour Windows et ESET Endpoint Security pour Windows versions 11.0.x.x antérieures à 11.0.2032.0"}]
    found = check(na, "ESET Endpoint Security", "11.0.2000.0")
    assert found.status == TOUCHE and found.target == "11.0.2032.0"
    assert check(na, "ESET Endpoint Antivirus", "11.0.2032.0").status == NON_TOUCHE
    # Plusieurs versions corrigées dans une même ligne : une par branche.
    listed = [{"vendor": "ESET", "product": "Server Security", "description": "Server Security versions antérieures à 11.1.12009.0, 11.0.12012.0 et 10.0.12020.0 pour Windows Server"}]
    assert check(listed, "ESET Server Security", "11.0.12015.0").status == NON_TOUCHE
    assert check(listed, "ESET Server Security", "11.0.12010.0").target == "11.0.12012.0"
    # Les lignes Linux ne s'appliquent pas à un poste Windows.
    linux = [
        {"vendor": "ESET", "product": "Endpoint Antivirus", "description": "ESET Endpoint Antivirus pour Linux versions antérieures à 12.0.10.0"},
        {"vendor": "ESET", "product": "Endpoint Antivirus", "description": "ESET Endpoint Antivirus pour Windows versions antérieures à 12.0.2058.0"},
    ]
    assert check(linux, "ESET Endpoint Antivirus", "12.0.2058.0").status == NON_TOUCHE


def test_real_report_december():
    from app import office

    catalog = load_catalog()
    windows = {"os_name": "Microsoft Windows 11 Professionnel"}
    # PowerShell : la branche 7.6 a sa propre version corrigée, 7.7.0 ne concerne que la 7.7.
    ps = [
        {"vendor": "Microsoft", "product": "PowerShell", "description": "PowerShell 7.6 versions antérieures à 7.6.11"},
        {"vendor": "Microsoft", "product": "PowerShell", "description": "PowerShell versions antérieures à 7.7.0"},
    ]
    found = evaluate_poste(catalog, {**windows, "software": [{"name": "PowerShell 7.6.10.0-x64", "version": "7.6.10.0"}]}, ps)[0]
    assert found.status == TOUCHE and found.target == "7.6.11"
    plain = [{"vendor": "Microsoft", "product": "PowerShell", "description": "PowerShell versions antérieures à 7.6.11 et 7.7.1"}]
    assert evaluate_poste(catalog, {**windows, "software": [{"name": "PowerShell 7-x64", "version": "7.6.11.0"}]}, plain)[0].status == NON_TOUCHE
    # Ancienne version restée dans GLPI et version « 1000.x » d'une application intégrée à Windows.
    software = [
        {"name": "PowerShell", "version": "7.6.3.0"},
        {"name": "PowerShell 7.6.10.0-x64", "version": "7.6.10.0"},
        {"name": "PowerShell", "version": "1000.26100.8737.0"},
    ]
    found = evaluate_poste(catalog, {**windows, "software": software}, [{"vendor": "Microsoft", "product": "PowerShell", "description": "PowerShell 7.6 versions antérieures à 7.6.9"}])
    assert [finding.status for finding in found if finding.status != NON_TOUCHE] == []
    # Les « Microsoft 365 companion apps » ne sont pas Office.
    assert office.edition("Microsoft 365 companion apps", "1000.26100.8737.0") is None
    assert office.edition("Microsoft Office Standard 2013", "15.0.4569.1506") == "2013"
    # Paquet Debian « onedrive » : n'est pas Microsoft OneDrive.
    debian = {"os_name": "Debian GNU/Linux 12 (bookworm)", "software": [{"name": "onedrive", "version": "2.4.23-1"}]}
    assert evaluate_poste(catalog, debian, [{"vendor": "Microsoft", "product": "OneDrive", "description": "OneDrive versions antérieures à 26.095.0519.0003"}]) == []


def test_same_version_twice_gives_one_line():
    catalog = load_catalog()
    software = [{"name": "PowerShell 7-x64", "version": "7.6.9.0"}, {"name": "PowerShell 7.6.9.0-x64", "version": "7.6.9.0"}]
    bulletin = [{"vendor": "Microsoft", "product": "PowerShell", "description": "PowerShell 7.6 versions antérieures à 7.6.10"}]
    found = evaluate_poste(catalog, {"os_name": "Windows 11", "software": software}, bulletin)
    assert len(found) == 1 and found[0].target == "7.6.10"


def test_teamviewer_names():
    catalog = load_catalog()
    windows = {"os_name": "Windows 11"}

    def check(name, version, product, description):
        found = evaluate_poste(catalog, {**windows, "software": [{"name": name, "version": version}]}, [{"vendor": "TeamViewer", "product": product, "description": description}])
        return found[0] if found else None

    full = ("TeamViewer Full Client", "TeamViewer Full Client versions antérieures à 15.83 pour Windows")
    host = ("TeamViewer Remote Host", "TeamViewer Remote Host versions antérieures à 15.69 pour Windows")
    both = ("N/A", "TeamViewer Full Client & Host pour Windows versions antérieures à 15.83")
    # « TeamViewer 15 » (nom GLPI avec la version majeure) est bien TeamViewer.
    assert check("TeamViewer 15", "15.80.3", *full).target == "15.83"
    assert check("TeamViewer", "15.83.4", *full).status == NON_TOUCHE
    # TeamViewer Host est un produit à part, cité sous « Host » ou « Remote Host ».
    assert check("TeamViewer Host", "15.60.3", *host).target == "15.69"
    assert check("TeamViewer Host", "15.60.3", *full) is None
    assert check("TeamViewer Host", "15.60.3", *both).target == "15.83"
    assert check("TeamViewer", "15.80.3", *both).target == "15.83"
    # QuickSupport (sans installation) n'est pas le client complet.
    assert check("TeamViewer QuickSupport", "15.80", *full) is None


def test_year_and_language_words_in_glpi_names():
    catalog = load_catalog()
    bulletin = [{"vendor": "Adobe", "product": "Photoshop", "description": "Photoshop 2025 versions antérieures à 26.11.9"}]
    found = evaluate_poste(catalog, {"os_name": "Windows 11", "software": [{"name": "Adobe Photoshop 2025", "version": "26.11.8.318"}]}, bulletin)
    assert found and found[0].status == TOUCHE and found[0].target == "26.11.9"
    autocad = [{"vendor": "Autodesk", "product": "AutoCAD", "description": "AutoCAD 2025 versions antérieures à 25.0.60"}]
    found = evaluate_poste(catalog, {"os_name": "Windows 11", "software": [{"name": "AutoCAD 2025 - Français (French)", "version": "25.0.58.0"}]}, autocad)
    assert found and found[0].status == TOUCHE
    # Un mot qui change le produit reste bloquant.
    code = [{"vendor": "Microsoft", "product": "Visual Studio", "description": "Visual Studio 2022 versions antérieures à 17.14.44"}]
    assert evaluate_poste(catalog, {"os_name": "Windows 11", "software": [{"name": "Microsoft Visual Studio Code", "version": "1.148.0"}]}, code) == []


def test_vscode_version_written_with_extra_zero():
    from app.matching import evaluate_poste, installed_version, load_catalog

    assert installed_version("Visual Studio Code", "1.0.143.1") == "1.143.1"
    assert installed_version("Microsoft Visual Studio Code", "1.145.3") == "1.145.3"
    assert installed_version("Python 3.12", "1.0.143.1") == "1.0.143.1"
    systems = [{"vendor": "Microsoft", "product": "Visual Studio Code", "description": "Visual Studio Code versions antérieures à 1.145.3"}]
    for version, status, shown in (("1.0.143.1", "touche", "1.143.1"), ("1.0.146.0", "non_touche", "1.146.0")):
        found = evaluate_poste(load_catalog(), {"os_name": "Windows 11", "software": [{"name": "Visual Studio Code", "version": version}]}, systems)
        assert (found[0].status, found[0].version) == (status, shown)


def test_office_version_released_after_the_bulletin_patch_is_not_judged_on_a_later_patch():
    """CERTFR-2026-AVI-1620 du 25/11 : version 2611 (build 20625) sortie après le Patch Tuesday du 10/11.
    Le correctif Microsoft du 08/12 relève du bulletin suivant, pas de celui-ci."""
    from datetime import date

    from app.matching import Matcher

    releases = [
        {"date": date(2026, 12, 8), "builds": [("Current Channel", "2611", 20625, 20206), ("Monthly Enterprise Channel", "2611", 20625, 20202)]},
        {"date": date(2026, 11, 10), "builds": [("Current Channel", "2610", 20527, 20192), ("Monthly Enterprise Channel", "2609", 20430, 20264)]},
    ]
    systems = [{"vendor": "Microsoft", "product": "Office", "description": "Microsoft 365 Apps pour Enterprise pour systèmes 64 bits"}]
    matcher = Matcher(load_catalog(), [{"reference": "AVI-1620", "systems": systems, "published": "2026-11-25"}], None, releases)

    def check(version):
        return matcher.evaluate({"os_name": "Windows 11", "software": [{"name": "Microsoft 365 Apps for business - fr-fr", "version": version}]})["AVI-1620"][0]

    assert check("16.0.20625.20174").status == NON_TOUCHE
    late = check("16.0.20527.20150")
    assert late.status == TOUCHE and late.target == "16.0.20527.20192"
    # Bulletin de décembre : le build 20625 doit avoir le correctif du 08/12.
    matcher = Matcher(load_catalog(), [{"reference": "AVI-DEC", "systems": systems, "published": "2026-12-09"}], None, releases)
    found = matcher.evaluate({"os_name": "Windows 11", "software": [{"name": "Microsoft 365 Apps for business", "version": "16.0.20625.20174"}]})["AVI-DEC"][0]
    assert found.status == TOUCHE and found.target == "16.0.20625.20202"
