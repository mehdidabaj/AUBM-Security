"""Correspondance entre les logiciels GLPI et les produits cités par CERT-FR.

Règle de prudence : un logiciel cité par un bulletin dont la version ne peut pas être
comparée n'est jamais déclaré « non touché ». Il est classé « à vérifier ».
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path

from app import office
from app.versions import clean, compare_versions, major, starts_with, version_key

DATA_DIR = Path(__file__).resolve().parent / "data"

TOUCHE = "touche"
NON_TOUCHE = "non_touche"
A_VERIFIER = "a_verifier"

_PARENS = re.compile(r"\([^)]*\)|\[[^\]]*\]")
_ARCH = re.compile(
    r"\b(?:x64|x86|x86_64|64-bit|32-bit|64 bits?|32 bits?|amd64|arm64|win64|win32)\b", re.IGNORECASE
)
_LANG = re.compile(r"\b[a-z]{2}-[a-z]{2}\b", re.IGNORECASE)
_LANG_SUFFIX = re.compile(r"\s+-\s+(?:francais|french|english|anglais|fr|en|fr-fr|en-us|mui)\s*$")
_VERSION_IN_NAME = re.compile(r"\bv?\d+(?:\.\d+){1,4}[a-z]*\b", re.IGNORECASE)
_MOBILE = re.compile(r"\b(?:ios|ipados|android|iphone|ipad|watchos|tvos)\b")
_TOKEN = r"(\d+(?:\.[0-9a-z]+)*)"
_BRANCH = r"(\d+(?:\.\d+)*)(?:\.x)+"
# Mots trop génériques pour rapprocher un logiciel inconnu d'un produit sur ce seul mot.
_GENERIC = frozenset(
    {
        "windows", "office", "server", "serveur", "client", "agent", "application", "applications",
        "produit", "produits", "linux", "noyau", "kernel", "microsoft", "update", "runtime",
        "driver", "pilote", "plugin", "extension", "service", "services", "tools", "outils",
    }
)


# --- Noms -------------------------------------------------------------------------------


def strip_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(char for char in decomposed if not unicodedata.combining(char))


def normalize_name(value: object) -> str:
    """Minuscules, sans accents, architecture, langue ni numéro de version collé au nom."""
    text = clean(value)
    if not text:
        return ""
    text = text.replace("®", "").replace("™", "").replace("©", "")
    text = strip_accents(text).lower().replace("(r)", "").replace("(tm)", "")
    text = _PARENS.sub(" ", text)
    text = _ARCH.sub(" ", text)
    text = _LANG.sub(" ", text)
    text = _VERSION_IN_NAME.sub(" ", text)
    text = re.sub(r"[^a-z0-9+.\- ]", " ", text)
    text = re.sub(r"\s+", " ", text).strip(" .-")
    text = _LANG_SUFFIX.sub("", text)
    return re.sub(r"\s+", " ", text).strip(" .-")


def tokens(value: str) -> frozenset[str]:
    return frozenset(part for part in re.split(r"[\s\-]+", value) if part)


# --- Catalogue et alias -----------------------------------------------------------------


@dataclass(frozen=True)
class Product:
    key: str
    label: str
    glpi: tuple[str, ...]
    certfr: tuple[str, ...]
    multiple: bool = False
    glpi_prefixes: tuple[str, ...] = ()
    certfr_prefixes: tuple[str, ...] = ()
    excluded_words: tuple[str, ...] = ()


@dataclass
class Catalog:
    products: list[Product] = field(default_factory=list)
    aliases: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._by_key = {product.key: product for product in self.products}
        self._glpi = {}
        self._certfr = {}
        for product in self.products:
            for name in product.glpi:
                self._glpi.setdefault(normalize_name(name), product.key)
            for name in product.certfr:
                self._certfr.setdefault(normalize_name(name), product.key)
        # Préfixes : « adobe acrobat » couvre « adobe acrobat reader dc », « adobe acrobat 2024 »…
        self._glpi_prefixes = sorted(
            ((normalize_name(prefix), product.key) for product in self.products for prefix in product.glpi_prefixes),
            key=lambda item: -len(item[0]),
        )
        self._excluded = {product.key: tuple(normalize_name(word) for word in product.excluded_words) for product in self.products}
        self._certfr_prefixes = sorted(
            ((normalize_name(prefix), product.key) for product in self.products for prefix in product.certfr_prefixes),
            key=lambda item: -len(item[0]),
        )

    @staticmethod
    def _by_prefix(value: str, prefixes: list[tuple[str, str]]) -> str | None:
        for prefix, key in prefixes:
            if prefix and (value == prefix or value.startswith(prefix + " ")):
                return key
        return None

    def allows_multiple(self, key: str) -> bool:
        product = self._by_key.get(key)
        return bool(product and product.multiple)

    def label(self, key: str) -> str:
        product = self._by_key.get(key)
        return product.label if product else key

    def installed_identity(self, name: str) -> tuple[str, str | frozenset[str]]:
        """Identité d'un logiciel GLPI : produit du catalogue, nom imposé par alias, ou mots du nom."""
        normalized = normalize_name(name)
        target = self.aliases.get(normalized)
        if target:
            target_norm = normalize_name(target)
            if target in self._by_key:
                return ("cle", target)
            if target_norm in self._certfr:
                return ("cle", self._certfr[target_norm])
            return ("nom", target_norm)
        if normalized in self._glpi:
            return ("cle", self._glpi[normalized])
        key = self._by_prefix(normalized, self._glpi_prefixes)
        if key and not any(f" {word} " in f" {normalized} " for word in self._excluded.get(key, ())):
            return ("cle", key)
        return ("mots", tokens(normalized))

    def names_other_product(self, key: str, description: str) -> bool:
        """CERT-FR range parfois des lignes sous un produit voisin : « Microsoft Visual Studio 2026 version 18.11
        antérieures à 18.11.3 » classé sous « Visual Studio Code ». Si la ligne cite le début du nom du produit
        (« visual studio ») suivi d'autre chose que la suite du nom (« code »), elle parle d'un autre produit."""
        text = f" {normalize_name(description)} "
        product = self._by_key.get(key)
        if not product or not text.strip():
            return False
        names = [normalize_name(name) for name in product.certfr + product.glpi]
        if any(f" {name} " in text for name in names if name):
            return False
        for name in names:
            words = name.split()
            for size in range(len(words) - 1, 1, -1):
                start = " ".join(words[:size])
                if f" {start} " in text:
                    return True
        return False

    def system_identity(self, vendor: str, product: str) -> tuple[str, str]:
        """Identité d'un produit cité par CERT-FR."""
        product_norm = normalize_name(product)
        both = normalize_name(f"{vendor} {product}")
        for candidate in (both, product_norm):
            if candidate in self._certfr:
                return ("cle", self._certfr[candidate])
        for candidate in (both, product_norm):
            key = self._by_prefix(candidate, self._certfr_prefixes)
            if key and not any(f" {word} " in f" {candidate} " for word in self._excluded.get(key, ())):
                return ("cle", key)
        return ("nom", product_norm)


def load_catalog(data_dir: Path | None = None) -> Catalog:
    folder = data_dir or DATA_DIR
    products: list[Product] = []
    raw_products = _read_json(folder / "produits.json", [])
    for item in raw_products:
        if not isinstance(item, dict) or not item.get("cle"):
            continue
        products.append(
            Product(
                key=str(item["cle"]),
                label=str(item.get("libelle") or item["cle"]),
                glpi=tuple(str(name) for name in item.get("glpi") or []),
                certfr=tuple(str(name) for name in item.get("certfr") or []),
                multiple=bool(item.get("plusieurs", False)),
                glpi_prefixes=tuple(str(name) for name in item.get("glpi_prefixes") or []),
                certfr_prefixes=tuple(str(name) for name in item.get("certfr_prefixes") or []),
                excluded_words=tuple(str(name) for name in item.get("mots_exclus") or []),
            )
        )
    aliases: dict[str, str] = {}
    raw_aliases = _read_json(folder / "alias.json", {})
    if isinstance(raw_aliases, dict):
        for source, target in raw_aliases.items():
            if str(source).startswith("_"):
                continue
            if isinstance(target, str) and normalize_name(source):
                aliases[normalize_name(source)] = target.strip()
    return Catalog(products=products, aliases=aliases)


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


# --- Plages de versions -----------------------------------------------------------------


@dataclass(frozen=True)
class Bound:
    kind: str  # lt, le, between, eq, all
    high: str = ""
    low: str = ""
    branch: str = ""


# Mots du nom GLPI qui ne changent pas le produit : millésime (« Photoshop 2025 ») et langue
# (« AutoCAD 2025 - Français (French) »).
_NAME_NOISE = {"francais", "french", "fra", "fr", "english", "anglais", "en", "us", "x64", "x86", "64", "32", "bit", "bits"}


def _only_noise(extra: set[str] | frozenset[str]) -> bool:
    return all(word in _NAME_NOISE or re.fullmatch(r"(19|20)\d\d", word) for word in extra)


_NO_PRODUCT = {"", "n a", "na", "n.a", "none", "aucun", "divers", "multiples", "produits"}


def products_cited(vendor: object, product: object, description: object) -> list[str]:
    """Noms de produits d'une ligne de bulletin. Quand CERT-FR ne renseigne pas le produit (« N/A »),
    ils sont lus dans la description : « ESET Endpoint Antivirus pour Windows et ESET Endpoint Security
    pour Windows versions … » donne « ESET Endpoint Antivirus » et « ESET Endpoint Security »."""
    name = clean(product)
    if normalize_name(name) not in _NO_PRODUCT:
        return [name]
    text = clean(description)
    head = re.split(r"\b(?:versions?|ant[ée]rieures?|inf[ée]rieures?|jusqu'|toutes|de la version)\b", text, maxsplit=1, flags=re.I)[0]
    head = re.sub(r"\([^)]*\)", " ", head)  # « (Windows, Linux, macOS) » : plateformes, pas des produits
    names = []
    for part in re.split(r",\s*|\s+et\s+|\s+and\s+|\s*&\s*", head):
        part = re.split(r"\s+(?:pour|for|sur|on)\s+", part.strip(), maxsplit=1, flags=re.I)[0]
        part = re.sub(r"\s+\d+(?:\.[\dx]+)*\s*$", "", part).strip(" -")
        if part and normalize_name(part) not in _NO_PRODUCT and part not in names:
            names.append(part)
    return names


def parse_bounds(description: object) -> list[Bound]:
    """Lit les formulations CERT-FR : antérieures à X, X.x antérieures à Y, de X à Y, toutes versions…"""
    text = strip_accents(clean(description)).lower().replace("’", "'")
    if not text:
        return []
    found: list[Bound] = []
    if re.search(r"\btoutes (?:les )?versions\b", text):
        found.append(Bound("all"))
    consumed: list[tuple[int, int]] = []

    def free(match: re.Match) -> bool:
        return not any(start <= match.start() < end for start, end in consumed)

    def take(match: re.Match) -> None:
        consumed.append((match.start(), match.end()))

    for match in re.finditer(rf"versions? {_BRANCH} (?:anterieures|inferieures) (?:ou egales )?a {_TOKEN}", text):
        inclusive = "ou egales" in match.group(0)
        found.append(Bound("le" if inclusive else "lt", high=match.group(2), branch=match.group(1)))
        take(match)
    for match in re.finditer(rf"\b(\d+\.\d+) versions? (?:anterieures|inferieures) a {_TOKEN}", text):
        if free(match) and match.group(2).startswith(match.group(1) + "."):
            found.append(Bound("lt", high=match.group(2), branch=match.group(1)))
            take(match)
    for match in re.finditer(rf"(?:anterieures|inferieures) ou egales a {_TOKEN}", text):
        if free(match):
            found.append(Bound("le", high=match.group(1)))
            take(match)
    for match in re.finditer(rf"(?:anterieures|inferieures) a {_TOKEN}((?:(?:, | et )\d+(?:\.[0-9a-z]+)+)*)", text):
        if free(match):
            others = [value for value in re.split(r", | et ", match.group(2)) if value]
            if others:
                # « antérieures à 11.1.15003.0, 11.0.15007.0 et 10.0.15008.0 » : une version corrigée par branche.
                # Plusieurs versions d'une même branche (variantes 32/64 bits…) : la plus basse suffit.
                lowest: dict[str, str] = {}
                for value in [match.group(1), *others]:
                    parts = value.split(".")
                    branch = ".".join(parts[:2]) if len(parts) > 2 else ""
                    if branch not in lowest or (compare_versions(value, lowest[branch]) or 0) < 0:
                        lowest[branch] = value
                for branch, value in lowest.items():
                    found.append(Bound("lt", high=value, branch=branch))
            else:
                found.append(Bound("lt", high=match.group(1)))
            take(match)
    for match in re.finditer(rf"versions? {_TOKEN} et (?:anterieures|inferieures)", text):
        if free(match):
            found.append(Bound("le", high=match.group(1)))
            take(match)
    for match in re.finditer(rf"jusqu'a (?:la version )?{_TOKEN}( (?:incluse?|inclus))?", text):
        if free(match):
            found.append(Bound("le" if match.group(2) else "lt", high=match.group(1)))
            take(match)
    for match in re.finditer(rf"\bde(?: la version)? {_TOKEN} a(?: la version)? {_TOKEN}( (?:incluse?|inclus))?", text):
        if free(match):
            found.append(Bound("between", low=match.group(1), high=match.group(2)))
            take(match)
    if not found:
        # « Produit version 1.2.3 » ou « versions 1.2.3 et 1.2.4 » : versions précises.
        for match in re.finditer(rf"\bversions? ({_TOKEN[1:-1]}(?:(?:, | et ){_TOKEN[1:-1]})*)", text):
            for value in re.split(r", | et ", match.group(1)):
                if version_key(value) is not None and "." in value:
                    found.append(Bound("eq", high=value))
    return found


def version_vulnerable(installed: object, bounds: list[Bound]) -> bool | None:
    """True : la version est dans une plage vulnérable. False : hors de toutes les plages.
    None : aucune plage lisible, ou version installée illisible."""
    if not bounds:
        return None
    if any(bound.kind == "all" for bound in bounds):
        return True
    if version_key(installed) is None:
        return None
    readable = False
    plain_lt: list[str] = []
    branches = [bound for bound in bounds if bound.branch and version_key(bound.high) is not None]
    for bound in bounds:
        if bound.branch:
            if version_key(bound.high) is None:
                continue
            readable = True
            if starts_with(installed, bound.branch):
                compared = compare_versions(installed, bound.high)
                if compared is not None and (compared < 0 or (bound.kind == "le" and compared == 0)):
                    return True
            continue
        if bound.kind == "lt":
            if version_key(bound.high) is not None:
                readable = True
                plain_lt.append(bound.high)
            continue
        if bound.kind == "le":
            compared = compare_versions(installed, bound.high)
            if compared is not None:
                readable = True
                if compared <= 0:
                    return True
            continue
        if bound.kind == "between":
            low = compare_versions(installed, bound.low)
            high = compare_versions(installed, bound.high)
            if low is not None and high is not None:
                readable = True
                if low >= 0 and high <= 0:
                    return True
            continue
        if bound.kind == "eq":
            compared = compare_versions(installed, bound.high)
            if compared is not None:
                readable = True
                if compared == 0:
                    return True
    if plain_lt:
        if _below_plain_bounds(installed, plain_lt):
            return True
        if branches and not any(starts_with(installed, bound.branch) for bound in branches):
            # Branche intermédiaire non citée : au-dessus de « antérieures à 156.0.4314.98 » (branche
            # étendue) mais sous « 158.x antérieures à 158.0.4370.33 ». Ex. Edge 157 : cette branche
            # n'est plus maintenue, la version est vulnérable (à passer sur la branche suivante).
            above = [bound.branch for bound in branches if (compare_versions(installed, bound.branch) or 0) < 0]
            if above:
                return True
    if not readable:
        return None
    if branches and not plain_lt and not any(starts_with(installed, bound.branch) for bound in branches):
        # Branche plus ancienne que celles citées : souvent plus maintenue, donc à vérifier.
        lowest = min((bound.branch for bound in branches), key=lambda value: version_key(value) or ((), 0, 0))
        if (compare_versions(installed, lowest) or 0) < 0:
            return None
    return False


def fixed_version(installed: object, bounds: list[Bound]) -> str:
    """Version à installer pour sortir de la plage vulnérable, quand le bulletin permet de la déduire."""
    for bound in bounds:
        if bound.branch and bound.kind == "lt" and starts_with(installed, bound.branch):
            if (compare_versions(installed, bound.high) or 0) < 0:
                return bound.high
    highs = [bound.high for bound in bounds if bound.kind == "lt" and not bound.branch and version_key(bound.high) is not None]
    branches = [bound for bound in bounds if bound.branch and bound.kind == "lt" and version_key(bound.high) is not None]
    if branches and highs and all((compare_versions(installed, high) or 0) >= 0 for high in highs):
        # Branche intermédiaire non maintenue : la borne de la branche citée juste au-dessus.
        above = [bound.high for bound in branches if (compare_versions(installed, bound.branch) or 0) < 0]
        if above:
            return min(above, key=lambda value: version_key(value) or ((), 0, 0))
    if not highs:
        return ""
    candidates = _same_branch(installed, highs) or highs
    best = candidates[0]
    for high in candidates[1:]:
        if (compare_versions(high, best) or 0) > 0:
            best = high
    return best if (compare_versions(installed, best) or 0) < 0 else ""


def _same_branch(installed: object, highs: list[str]) -> list[str]:
    """Bornes de la même branche que la version installée : même « majeur.mineur » si le bulletin
    en donne (PowerShell 7.6.11 et 7.7.0 : 7.6.10 relève de 7.6.11), sinon même majeur."""
    key = version_key(installed)
    if key is None or not key[0]:
        return []
    same_major = [high for high in highs if major(high) == key[0][0]]
    if len(key[0]) >= 2:
        same_minor = [high for high in same_major if (version_key(high) or ((),))[0][:2] == key[0][:2]]
        if same_minor:
            return same_minor
    return same_major


def _below_plain_bounds(installed: object, highs: list[str]) -> bool:
    """Plusieurs « antérieures à » pour un même produit désignent souvent des branches (ESR 115, 128, 140).

    Si une borne a la même version majeure que la version installée, c'est elle qui compte.
    Sinon, la version est vulnérable si elle est sous la borne la plus haute.
    """
    same_branch = _same_branch(installed, highs)
    if same_branch:
        best = same_branch[0]
        for high in same_branch[1:]:
            if (compare_versions(high, best) or 0) > 0:
                best = high
        return (compare_versions(installed, best) or 0) < 0
    top = highs[0]
    for high in highs[1:]:
        if (compare_versions(high, top) or 0) > 0:
            top = high
    return (compare_versions(installed, top) or 0) < 0


# --- Plateformes et paquets Linux --------------------------------------------------------

_PLATFORMS = {
    "windows": re.compile(r"\bwindows\b"),
    "mac": re.compile(r"\b(?:mac|macos|mac os|os x)\b"),
    "linux": re.compile(r"\blinux\b"),
}


def poste_platform(os_name: object) -> str:
    text = normalize_name(os_name)
    if "windows" in text:
        return "windows"
    if re.search(r"\b(?:mac|macos|os x)\b", text):
        return "mac"
    if re.search(r"\b(?:linux|debian|ubuntu|centos|red hat|redhat|rocky|alma|suse|fedora)\b", text):
        return "linux"
    return ""


def for_platform(systems: list[dict], platform: str) -> list[dict]:
    """Garde les lignes du bulletin qui concernent la plateforme du poste.

    « Chrome versions antérieures à X pour Mac » ne s'applique pas à un poste Windows.
    Une ligne sans plateforme citée s'applique à tous. Si aucune ligne ne convient, toutes sont gardées.
    """
    if not platform:
        return systems
    kept = []
    for system in systems:
        text = normalize_name(system.get("description", ""))
        cited = {name for name, pattern in _PLATFORMS.items() if pattern.search(text)}
        if not cited or platform in cited:
            kept.append(system)
    return kept or systems


_DISTRIBUTION = re.compile(r"^\d+:|[+~-][^ ]*(?:deb\d+u?\d*|ubuntu|el\d|dfsg)|\+deb|\+dfsg", re.IGNORECASE)


def distribution_package(version: object) -> str | None:
    """Version amont d'un paquet Linux : « 1:2.39.5-0+deb12u3 » donne « 2.39.5 ». None si ce n'en est pas un."""
    text = clean(version)
    if not text or not _DISTRIBUTION.search(text):
        return None
    upstream = re.sub(r"^\d+:", "", text)
    upstream = re.split(r"[-~+]", upstream, maxsplit=1)[0]
    return upstream if version_key(upstream) is not None else None


# --- Windows ----------------------------------------------------------------------------

WINDOWS10_NOTE = (
    "Windows 10 n'est plus supporté depuis le 14/10/2025 : sans abonnement ESU, ce correctif n'arrivera pas. "
    "Migrer vers Windows 11."
)

_WINDOWS = re.compile(r"windows (?:server )?(?:11|10|20(?:08|12|16|19|22|25)(?: r2)?)")
_FEATURE = re.compile(r"\b(\d{2}h\d|1507|1511|1607|1703|1709|1803|1809|1903|1909)\b")


_VSCODE_VERSION = re.compile(r"^1\.0\.(\d{2,3})\.(\d+)$")


def installed_version(name: object, version: str) -> str:
    """Corrige les numéros que certains inventaires écrivent autrement que l'éditeur.

    Visual Studio Code installé pour l'utilisateur est parfois remonté « 1.0.143.1 » au lieu de
    « 1.143.1 » : sans correction, 1.146 (« 1.0.146.0 ») paraîtrait plus ancien que 1.145.3."""
    if "visual studio code" in normalize_name(name):
        match = _VSCODE_VERSION.match(version or "")
        if match:
            return f"1.{match.group(1)}.{match.group(2)}"
    return version


def is_windows_line(vendor: object, product: object) -> bool:
    """Ligne de bulletin sur Windows lui-même : publiée par Microsoft (ou sans éditeur, produit « Windows »).

    Un logiciel d'un autre éditeur « pour Windows 11 » (Schneider Electric, Siemens…) ne concerne pas le
    système du poste : seul ce logiciel est concerné, s'il est installé."""
    vendor_text = normalize_name(vendor)
    if "microsoft" in vendor_text:
        return True
    return vendor_text in {"", "n a", "na"} and normalize_name(product).startswith("windows")


def windows_label(os_name: object) -> str:
    """« Microsoft Windows 11 Professionnel » donne « windows 11 ». Vide si ce n'est pas Windows."""
    text = normalize_name(os_name)
    match = _WINDOWS.search(text)
    return match.group(0) if match else ""


def windows_feature(os_version: object) -> str:
    """Version de fonctionnalités : 24H2, 22H2, 1809…"""
    text = clean(os_version).lower()
    match = _FEATURE.search(text)
    return match.group(1) if match else ""


def windows_concerned(os_name: object, os_version: object, vendor: str, product: str, description: str) -> bool:
    """Le bulletin cite-t-il la version de Windows du poste ? « Windows » seul ne suffit pas."""
    label = windows_label(os_name)
    if not label or not is_windows_line(vendor, product):
        return False
    text = normalize_name(f"{vendor} {product} {description}")
    cited = {match.group(0) for match in _WINDOWS.finditer(text)}
    if label not in cited:
        return False
    features = set(_FEATURE.findall(text))
    if not features:
        return True
    feature = windows_feature(os_version)
    return not feature or feature in features


# --- Plusieurs versions d'un même logiciel ----------------------------------------------


@dataclass
class VersionChoice:
    kept: list[dict]
    ignored: dict[tuple[str, str], str]  # (nom, version) -> explication
    doubtful: dict[tuple[str, str], str]  # (nom, version) -> version plus récente remontée


def select_versions(catalog: Catalog, software: list[dict], identity=None) -> VersionChoice:
    """GLPI garde parfois l'ancienne version d'un logiciel après sa mise à jour.

    Pour un produit connu qui ne s'installe qu'une fois (navigateur, lecteur PDF…), seule la version
    la plus récente est comparée ; les autres sont ignorées. Pour un produit inconnu ou marqué
    « plusieurs » dans produits.json, toutes sont comparées, mais une ancienne version vulnérable
    alors qu'une version plus récente non vulnérable est remontée devient « à vérifier ».
    """
    identity = identity or catalog.installed_identity
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for item in software:
        name = clean(item.get("name"))
        if name:
            groups[identity(name)].append(item)
    kept: list[dict] = []
    ignored: dict[tuple[str, str], str] = {}
    doubtful: dict[tuple[str, str], str] = {}
    for key, items in groups.items():
        readable = [item for item in items if version_key(item.get("version")) is not None]
        # « 1000.26100.8737.0 » : numérotation des applications intégrées à Windows, pas celle du logiciel.
        packaged = [item for item in readable if clean(item.get("version")).startswith("1000.")]
        if packaged and len(packaged) < len(readable):
            kept.extend(packaged)
            items = [item for item in items if item not in packaged]
            readable = [item for item in readable if item not in packaged]
        # Même logiciel remonté deux fois avec la même version (« PowerShell 7-x64 » et
        # « PowerShell 7.6.9.0-x64 ») : une seule ligne suffit.
        seen: set = set()
        unique_items = []
        for item in items:
            mark = version_key(item.get("version")) or ("texte", clean(item.get("version")))
            if mark not in seen:
                seen.add(mark)
                unique_items.append(item)
        items = unique_items
        readable = [item for item in readable if item in items]
        versions = {version_key(item.get("version")) for item in readable}
        if len(items) < 2 or not readable or (len(versions) < 2 and len(readable) == len(items)):
            kept.extend(items)
            continue
        newest = max(readable, key=lambda item: version_key(item.get("version")))
        newest_label = f"{clean(newest.get('name'))} {clean(newest.get('version'))}"
        unique = key[0] == "cle" and not catalog.allows_multiple(str(key[1]))
        for item in items:
            label = (clean(item.get("name")), clean(item.get("version")))
            if item is newest:
                kept.append(item)
            elif unique:
                what = "Version illisible ignorée" if version_key(item.get("version")) is None else "Ancienne version ignorée"
                ignored[label] = f"{what} : {newest_label} est aussi remontée par GLPI"
            else:
                kept.append(item)
                if version_key(item.get("version")) is not None:
                    doubtful[label] = clean(newest.get("version"))
    return VersionChoice(kept, ignored, doubtful)


# --- Évaluation ------------------------------------------------------------------------


@dataclass
class Finding:
    status: str
    software: str
    version: str
    product: str
    ranges: str
    reason: str = ""
    target: str = ""


class Matcher:
    """Index des produits cités par les bulletins, pour évaluer chaque poste rapidement."""

    def __init__(
        self,
        catalog: Catalog,
        bulletins: list[dict],
        windows_fixes: dict[str, dict] | None = None,
        office_releases: list[dict] | None = None,
    ):
        """windows_fixes : pour chaque bulletin qui cite Windows, le correctif Microsoft du mois
        ({"month": "2026-Nov", "fixes": {build: (révision, KB)}}). None : pas de données Microsoft."""
        self.catalog = catalog
        self.windows_fixes = windows_fixes
        # Office : lignes de bulletin par référence, date de publication, builds corrigés publiés par Microsoft.
        self.office: dict[str, list[int]] = defaultdict(list)
        self.published: dict[str, object] = {}
        self.office_releases = office_releases
        self.systems: dict[str, list[dict]] = {}
        self.bounds: dict[tuple[str, int], list[Bound]] = {}
        self.by_key: dict[str, list[tuple[str, int]]] = defaultdict(list)
        self.by_name: dict[str, list[tuple[str, int]]] = defaultdict(list)
        self.by_token: dict[str, list[tuple[str, int, frozenset[str], frozenset[str]]]] = defaultdict(list)
        self.windows: dict[str, list[tuple[str, int, frozenset[str]]]] = defaultdict(list)
        self._identities: dict[str, tuple] = {}
        self._findings: dict[tuple, Finding] = {}
        for bulletin in bulletins:
            reference = bulletin["reference"]
            systems = bulletin.get("systems") or []
            self.systems[reference] = systems
            self.published[reference] = bulletin.get("published")
            for position, system in enumerate(systems):
                vendor = system.get("vendor", "")
                product = system.get("product", "")
                description = system.get("description", "")
                if _MOBILE.search(normalize_name(f"{product} {description}")):
                    continue
                self.bounds[(reference, position)] = parse_bounds(description)
                if office.is_office_system(vendor, product, description):
                    # Office est comparé à part (édition, canal, build corrigé Microsoft).
                    self.office[reference].append(position)
                    continue
                text = normalize_name(f"{vendor} {product} {description}")
                features = frozenset(_FEATURE.findall(text))
                if is_windows_line(vendor, product):
                    for label in {match.group(0) for match in _WINDOWS.finditer(text)}:
                        self.windows[label].append((reference, position, features))
                for name in products_cited(vendor, product, description):
                    self._index(reference, position, vendor, name, description)

    def _index(self, reference: str, position: int, vendor: str, product: str, description: str) -> None:
        kind, value = self.catalog.system_identity(vendor, product)
        if kind == "cle":
            if not self.catalog.names_other_product(value, description):
                self.by_key[value].append((reference, position))
            return
        if not value:
            return
        self.by_name[value].append((reference, position))
        with_vendor = normalize_name(f"{vendor} {value}")
        if with_vendor != value:
            self.by_name[with_vendor].append((reference, position))
        product_tokens = tokens(value)
        if len(product_tokens) == 1 and product_tokens <= _GENERIC:
            return
        anchor = sorted(product_tokens)[0]
        self.by_token[anchor].append((reference, position, product_tokens, tokens(normalize_name(vendor))))

    def _identity(self, name: str) -> tuple:
        identity = self._identities.get(name)
        if identity is None:
            identity = self.catalog.installed_identity(name)
            self._identities[name] = identity
        return identity

    def _candidates(self, identity: tuple) -> list[tuple[str, int]]:
        kind, value = identity
        if kind == "cle":
            return self.by_key.get(value, [])
        if kind == "nom":
            return self.by_name.get(value, [])
        found: list[tuple[str, int]] = []
        for token in value:
            for reference, position, product_tokens, vendor_tokens in self.by_token.get(token, []):
                if product_tokens <= value and _only_noise(value - product_tokens - vendor_tokens):
                    found.append((reference, position))
        return found

    def _finding(self, name: str, version: str, reference: str, positions: tuple[int, ...]) -> Finding:
        key = (name, version, reference, positions)
        cached = self._findings.get(key)
        if cached is None:
            systems = [self.systems[reference][position] for position in positions]
            bounds = [bound for position in positions for bound in self.bounds.get((reference, position), [])]
            cached = _finding(name, version, systems, bounds)
            self._findings[key] = cached
        return cached

    def evaluate(self, poste: dict) -> dict[str, list[Finding]]:
        """Résultats d'un poste, par référence de bulletin. Les logiciels non cités n'apparaissent pas."""
        results: dict[str, list[Finding]] = defaultdict(list)
        choice = select_versions(self.catalog, poste.get("software") or [], self._identity)
        platform = poste_platform(poste.get("os_name"))
        for software in choice.kept:
            name = clean(software.get("name"))
            if not name:
                continue
            grouped: dict[str, list[int]] = defaultdict(list)
            for reference, position in self._candidates(self._identity(name)):
                if position not in grouped[reference]:
                    grouped[reference].append(position)
            version = installed_version(name, clean(software.get("version")))
            for reference, positions in grouped.items():
                if platform:
                    systems = self.systems[reference]
                    kept = for_platform([systems[position] for position in positions], platform)
                    positions = [position for position in positions if systems[position] in kept]
                    if platform == "linux" and (distribution_package(version) is not None or re.search(r"-\d+(?:ubuntu\S*)?$", version)):
                        # Paquet de la distribution (« onedrive 2.4.23-1 ») : une ligne Microsoft qui ne cite
                        # pas Linux parle du logiciel Microsoft pour Windows/Mac, pas de ce paquet.
                        positions = [
                            position for position in positions
                            if "microsoft" not in normalize_name(systems[position].get("vendor"))
                            or "linux" in normalize_name(systems[position].get("description"))
                        ]
                    if not positions:
                        continue
                results[reference].append(self._finding(name, version, reference, tuple(positions)))
        if choice.doubtful:
            for reference, findings in results.items():
                safe_versions = {(finding.software, finding.version) for finding in findings if finding.status == NON_TOUCHE}
                safe_names = {name for name, _ in safe_versions}
                for index, finding in enumerate(findings):
                    newest = choice.doubtful.get((finding.software, finding.version))
                    if finding.status == TOUCHE and newest and any((name, newest) in safe_versions for name in safe_names):
                        findings[index] = replace(
                            finding,
                            status=A_VERIFIER,
                            reason=(
                                f"GLPI remonte aussi la version {newest}, non vulnérable : "
                                "cette ancienne version est peut-être un reste d'inventaire"
                            ),
                        )
        os_name = clean(poste.get("os_name"))
        label = windows_label(os_name)
        if label:
            feature = windows_feature(poste.get("os_version"))
            grouped_systems: dict[str, list[dict]] = defaultdict(list)
            for reference, position, features in self.windows.get(label, []):
                if not features or not feature or feature in features:
                    grouped_systems[reference].append(self.systems[reference][position])
            system_label = " ".join(part for part in (os_name, clean(poste.get("os_version"))) if part)
            for reference, systems in grouped_systems.items():
                finding = self._windows_finding(reference, system_label, poste, systems)
                if finding is not None:
                    results[reference].append(finding)
        self._office_findings(poste, results)
        return dict(results)

    # --- Office ---------------------------------------------------------------------------

    def _office_findings(self, poste: dict, results: dict[str, list[Finding]]) -> None:
        if not self.office:
            return
        installs: dict[str, tuple[str, str]] = {}
        for software in poste.get("software") or []:
            name, version = clean(software.get("name")), clean(software.get("version"))
            found = office.edition(name, version)
            if found is None:
                continue
            kept = installs.get(found)
            if kept is None or (version_key(version) or ((), 0, 0)) > (version_key(kept[1]) or ((), 0, 0)):
                installs[found] = (name, version)
        for found, (name, version) in installs.items():
            for reference, positions in self.office.items():
                systems = [self.systems[reference][position] for position in positions]
                finding = self._office_finding(reference, found, name, version, systems)
                if finding is not None:
                    results[reference].append(finding)

    def _office_finding(self, reference: str, found: str, name: str, version: str, systems: list[dict]) -> Finding | None:
        published = office.as_date(self.published.get(reference))
        desktop = [system for system in systems if office.cited_editions(system.get("description", ""))]
        if not desktop:
            return None
        label = office.LABELS.get(found, "Office")
        end = office.END_OF_SUPPORT.get(found)
        if end and published and published > end:
            return Finding(
                TOUCHE, name, version, "Office", _ranges_text(desktop),
                f"{label} n'est plus supporté depuis le {end:%d/%m/%Y} : plus aucun correctif de sécurité. "
                "Migrer vers Microsoft 365 Apps ou Office LTSC 2024.",
                target=office.MIGRATION,
            )
        cited = [system for system in desktop if found in office.cited_editions(system.get("description", ""))]
        if not cited:
            return None
        ranges = _ranges_text(cited)
        bounds = [bound for system in cited for bound in parse_bounds(system.get("description", ""))]
        if any(bound.kind in {"lt", "le", "between"} and clean(bound.high).startswith("16.0.") for bound in bounds):
            return _finding(name, version, cited, bounds)
        build = office.installed_build(version)
        if build is None or build[0] < 10000:
            return Finding(
                A_VERIFIER, name, version, "Office", ranges,
                f"Office installé en MSI ({label}) : la version remontée par GLPI ne change pas avec les correctifs, "
                "vérifiez Windows Update sur le poste",
            )
        releases = self.office_releases or []
        release = office.release_for(published, releases) if published else None
        if release is None:
            return Finding(
                A_VERIFIER, name, version, "Office", ranges,
                "Correctifs Office publiés par Microsoft pas encore lus : relancer une vérification",
            )
        if build[0] > max(major for _, _, major, _ in release["builds"]):
            # Version d'Office sortie après le Patch Tuesday du bulletin : elle contient déjà ce correctif.
            # (Les correctifs Microsoft suivants relèvent des bulletins CERT-FR suivants.)
            return Finding(
                NON_TOUCHE, name, version, "Office",
                f"{ranges} · build {build[0]} plus récent que le correctif Microsoft du {release['date']:%d/%m/%Y}",
            )
        newer = sorted((item for item in releases if item["date"] >= release["date"]), key=lambda item: item["date"])
        for item in newer:
            minors = [minor for _, _, major, minor in item["builds"] if major == build[0]]
            if minors:
                fixed = min(minors)
                details = f"{ranges} · correctif Microsoft du {item['date']:%d/%m/%Y} : build {build[0]}.{fixed}"
                if build[1] < fixed:
                    return Finding(TOUCHE, name, version, "Office", details, target=f"16.0.{build[0]}.{fixed}")
                return Finding(NON_TOUCHE, name, version, "Office", details)
        latest = releases[0]
        wanted = {"ltsc2024": "ltsc 2024", "ltsc2021": "ltsc 2021", "2019": "2019"}.get(found, "current channel")
        lines = [line for line in latest["builds"] if wanted in line[0].lower()] or latest["builds"]
        channel, office_version, major, minor = lines[0]
        return Finding(
            TOUCHE, name, version, "Office", ranges,
            f"Version d'Office (build {build[0]}) plus maintenue par Microsoft : mettre à jour vers la version {office_version} ou plus récente",
            target=f"16.0.{major}.{minor}",
        )

    def _windows_finding(self, reference: str, system_label: str, poste: dict, systems: list[dict]) -> Finding | None:
        finding = self._windows_finding_raw(reference, system_label, poste, systems)
        if finding is not None and finding.status == TOUCHE and windows_label(poste.get("os_name")) == "windows 10":
            # Fin de support le 14/10/2025 : le correctif n'arrive qu'avec l'abonnement ESU.
            return replace(
                finding,
                target="Windows 11 (migration)",
                reason=WINDOWS10_NOTE,
                ranges=finding.ranges + (f" · build corrigé avec l'abonnement ESU : {finding.target}" if finding.target else ""),
            )
        return finding

    def _windows_finding_raw(self, reference: str, system_label: str, poste: dict, systems: list[dict]) -> Finding | None:
        from app.msrc import installed_build

        version = clean(poste.get("os_build")) or clean(poste.get("os_version"))
        product = clean(systems[0].get("product")) or "Windows"
        ranges = _ranges_text(systems)
        build = installed_build(poste.get("os_build"))
        # 1. Le bulletin CERT-FR donne souvent le build corrigé : « … versions antérieures à 10.0.26300.9711 ».
        cited = []
        for system in systems:
            for bound in parse_bounds(system.get("description", "")):
                numbers = [int(value) for value in re.findall(r"\d+", bound.high)]
                if bound.kind in {"lt", "le"} and len(numbers) >= 4 and build and numbers[2] == build[0]:
                    cited.append((numbers[3], bound.kind))
        if cited and build:
            if build[1] is None:
                return Finding(
                    A_VERIFIER, system_label, version, product, ranges,
                    "Numéro de build Windows incomplet dans GLPI : le correctif ne peut pas être comparé",
                )
            revision, kind = max(cited)
            vulnerable = build[1] < revision or (kind == "le" and build[1] == revision)
            if vulnerable:
                return Finding(TOUCHE, system_label, f"{build[0]}.{build[1]}", product, ranges, target=f"{build[0]}.{revision}")
            return Finding(NON_TOUCHE, system_label, f"{build[0]}.{build[1]}", product, ranges)
        # 2. Sinon, le correctif Microsoft du mois du bulletin.
        month = (self.windows_fixes or {}).get(reference)
        if month is None:
            return Finding(A_VERIFIER, system_label, version, product, ranges, "Système cité par le bulletin : vérifier que le correctif est installé")
        if build is None or build[1] is None:
            return Finding(
                A_VERIFIER, system_label, version, product, ranges,
                "Numéro de build Windows incomplet dans GLPI : le correctif ne peut pas être comparé",
            )
        fix = month["fixes"].get(build[0])
        fix_month = month["month"]
        if fix is None and build[0] in month.get("later", {}):
            revision, kb, fix_month = month["later"][build[0]]
            fix = (revision, kb)
        if fix is None and build[0] in month.get("earlier", set()):
            return Finding(
                A_VERIFIER, system_label, f"{build[0]}.{build[1]}", product, ranges,
                f"Correctif Microsoft {month['month']} pas encore publié pour le build {build[0]} : relu à chaque vérification",
            )
        if fix is None:
            return Finding(
                A_VERIFIER, system_label, version, product, ranges,
                f"Aucun correctif Microsoft {month['month']} pour le build {build[0]} : version de Windows peut-être plus maintenue",
            )
        revision, kb = fix
        details = f"{ranges} · correctif Microsoft {fix_month} : build {build[0]}.{revision}{f' ({kb})' if kb else ''}"
        if build[1] < revision:
            return Finding(TOUCHE, system_label, f"{build[0]}.{build[1]}", product, details, target=f"{build[0]}.{revision}{f' ({kb})' if kb else ''}")
        return Finding(NON_TOUCHE, system_label, f"{build[0]}.{build[1]}", product, details)


def _ranges_text(systems: list[dict]) -> str:
    return " ; ".join(sorted({clean(system.get("description")) for system in systems if clean(system.get("description"))}))


def _finding(name: str, version: str, systems: list[dict], bounds: list[Bound]) -> Finding:
    ranges = _ranges_text(systems)
    product = clean(systems[0].get("product")) or name
    upstream = distribution_package(version)
    if upstream is not None:
        verdict = version_vulnerable(upstream, bounds)
        if verdict is False:
            return Finding(NON_TOUCHE, name, version, product, ranges)
        return Finding(
            A_VERIFIER, name, version, product, ranges,
            f"Paquet Linux (version amont {upstream}) : la distribution corrige souvent sans changer de version, "
            "vérifiez les mises à jour du paquet (apt)",
        )
    if version_key(version) is None and not any(bound.kind == "all" for bound in bounds):
        return Finding(A_VERIFIER, name, version, product, ranges, "Version installée illisible")
    verdict = version_vulnerable(version, bounds)
    if verdict is None:
        reason = (
            "Version plus ancienne que les branches citées par le bulletin"
            if bounds
            else "Plage de versions non lue dans le bulletin"
        )
        return Finding(A_VERIFIER, name, version, product, ranges, reason)
    if verdict:
        if _different_product(version, bounds):
            return Finding(
                A_VERIFIER, name, version, product, ranges,
                "Numéros de version très éloignés de ceux du bulletin : vérifiez qu'il s'agit bien du même produit",
            )
        return Finding(TOUCHE, name, version, product, ranges, target=fixed_version(version, bounds))
    return Finding(NON_TOUCHE, name, version, product, ranges)


def _different_product(installed: object, bounds: list[Bound]) -> bool:
    """Exemple : Visual Studio Code 1.148 comparé à « Visual Studio 2026 versions antérieures à 18.11.3 ».
    Quand toutes les versions citées sont d'un tout autre ordre de grandeur, il s'agit
    probablement d'un autre produit portant un nom proche."""
    installed_major = major(installed)
    majors = [major(bound.high) for bound in bounds if bound.kind in {"lt", "le", "between"} and major(bound.high) is not None]
    if installed_major is None or not majors or any(bound.kind == "all" for bound in bounds):
        return False
    if any(bound.branch and starts_with(installed, bound.branch) for bound in bounds):
        return False
    lowest = min(majors)
    return lowest >= 10 and installed_major * 4 <= lowest and lowest - installed_major >= 8


def evaluate_poste(catalog: Catalog, poste: dict, systems: list[dict]) -> list[Finding]:
    """Raccourci pour un seul bulletin (tests)."""
    return Matcher(catalog, [{"reference": "_", "systems": systems}]).evaluate(poste).get("_", [])


def worst(findings: list[Finding]) -> str | None:
    statuses = {finding.status for finding in findings}
    for status in (TOUCHE, A_VERIFIER, NON_TOUCHE):
        if status in statuses:
            return status
    return None
