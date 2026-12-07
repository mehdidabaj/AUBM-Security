"""Lecture du parc dans l'API REST de GLPI : postes, service, système, logiciels et versions."""

from __future__ import annotations

import json
import re

from app.http import HttpError, request_json
from app.versions import clean

PAGE_SIZE = 500
BATCH = 50
_RANGE = re.compile(r"(\d+)-(\d+)/(\d+|\*)")
_SESSION_ERRORS = {"ERROR_SESSION_TOKEN_INVALID", "ERROR_SESSION_TOKEN_MISSING"}
MESSAGES = {
    "ERROR_NOT_ALLOWED_IP": (
        "GLPI refuse l'adresse de cette machine (ERROR_NOT_ALLOWED_IP). Le client API doit autoriser 127.0.0.1."
    ),
    "ERROR_APP_TOKEN_PARAMETERS_MISSING": (
        "Jeton d'application absent ou refusé. Vérifiez GLPI_APP_TOKEN dans /etc/glpi-maj-web/config.env."
    ),
    "ERROR_WRONG_APP_TOKEN_PARAMETER": (
        "Jeton d'application refusé. Vérifiez GLPI_APP_TOKEN dans /etc/glpi-maj-web/config.env."
    ),
    "ERROR_GLPI_LOGIN_USER_TOKEN": (
        "Jeton utilisateur refusé. Vérifiez GLPI_USER_TOKEN et la connexion par jeton dans GLPI."
    ),
    "ERROR_RIGHT_MISSING": (
        "Droit manquant : le profil de l'utilisateur API doit pouvoir lire les ordinateurs, leur système et leurs logiciels."
    ),
    "ERROR_SESSION_TOKEN_INVALID": "La session GLPI a expiré. Relancez la vérification.",
    "ERROR_SESSION_TOKEN_MISSING": "Session GLPI absente. Relancez la vérification.",
}
_OS_FIELDS = {
    "operatingsystems_id": "OperatingSystem",
    "operatingsystemversions_id": "OperatingSystemVersion",
    "operatingsystemkernelversions_id": "OperatingSystemKernelVersion",
}


class GlpiError(Exception):
    pass


class GlpiNotFound(GlpiError):
    """GLPI répond 404 sur un élément précis (poste, version… supprimé ou mis à la corbeille entre-temps)."""

    def __init__(self, message: str, resource: str):
        super().__init__(message)
        self.resource = resource


def _resource_label(resource: str) -> str:
    """Ressource lisible, sans paramètres ni jetons : « Computer/123 », « getMultipleItems »."""
    return resource.split("?", 1)[0]


def _label(value: object) -> str:
    if isinstance(value, dict):
        return clean(value.get("completename") or value.get("name"))
    if value is None or value in (0, "0"):
        return ""
    return clean(value)


def _bare_id(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        number = int(value)
        return number if number > 0 else None
    return None


def _ref_id(value: object) -> int | None:
    if isinstance(value, dict):
        value = value.get("id")
    return _bare_id(value)


def _error_code(text: str) -> str | None:
    for code in MESSAGES:
        if code in text:
            return code
    return None


def windows_build(kernel: object, service_pack: object) -> str:
    """Build Windows complet : « 26300.10075 ».

    L'agent GLPI met le numéro de build dans la version du noyau (10.0.26300) et la révision du
    correctif (UBR) dans le champ « service pack » de GLPI, sous la forme « 26300.10075 »,
    « 10.0.26300.10075 », « 10075 » ou « UBR 10075 » selon les versions de l'agent.
    """
    build = extract_build(kernel)
    if not build or "." in build or not build.isdigit():
        return build
    pack = _label(service_pack)
    if not pack or "service pack" in pack.lower():
        return build
    numbers = [int(value) for value in re.findall(r"\d+", pack)]
    if len(numbers) == 1 and re.fullmatch(r"(?:UBR\s*)?\d{1,6}", pack.strip(), flags=re.IGNORECASE):
        return f"{build}.{numbers[0]}"
    if len(numbers) >= 2 and numbers[-2] == int(build):
        return f"{build}.{numbers[-1]}"
    return build


def extract_build(kernel: object) -> str:
    """10.0.26100.4061 devient 26100.4061."""
    text = _label(kernel)
    if not text:
        return ""
    numbers = [int(part) for part in re.findall(r"\d+", text.split()[-1])]
    if len(numbers) >= 3 and numbers[0] == 10 and numbers[1] == 0 and numbers[2] >= 10240:
        return f"{numbers[2]}.{numbers[3]}" if len(numbers) >= 4 else str(numbers[2])
    return text


class GlpiClient:
    def __init__(self, url: str, app_token: str, user_token: str, *, timeout: float = 30.0, request=request_json):
        self.base = url.rstrip("/")
        self.app_token = app_token
        self.user_token = user_token
        self.timeout = timeout
        self._request_json = request
        self.session_token: str | None = None
        self._names: dict[tuple[str, int], str] = {}

    # --- session ---

    def __enter__(self) -> "GlpiClient":
        self.init_session()
        return self

    def __exit__(self, *_exc) -> None:
        self.kill_session()

    def init_session(self) -> None:
        try:
            body, _ = self._request_json(
                "GET",
                f"{self.base}/initSession",
                headers={"App-Token": self.app_token, "Authorization": f"user_token {self.user_token}"},
                timeout=self.timeout,
                attempts=2,
            )
        except HttpError as error:
            if error.status == 404 and not _error_code(error.body or ""):
                raise GlpiError(
                    "L'adresse de l'API GLPI ne répond pas (HTTP 404). Vérifiez GLPI_URL dans /etc/glpi-maj-web/config.env "
                    "(elle doit finir par /apirest.php) et que l'API REST est toujours activée dans GLPI "
                    "(Configuration > Générale > API), par exemple après une mise à jour de GLPI."
                ) from error
            raise GlpiError(self._message(error)) from error
        token = body.get("session_token") if isinstance(body, dict) else None
        if not token:
            raise GlpiError(MESSAGES["ERROR_GLPI_LOGIN_USER_TOKEN"])
        self.session_token = str(token)

    def kill_session(self) -> None:
        if not self.session_token:
            return
        try:
            self._get("killSession", renew=False)
        except (GlpiError, HttpError):
            pass
        finally:
            self.session_token = None

    def _message(self, error: HttpError) -> str:
        code = _error_code(error.body or "")
        if code:
            return MESSAGES[code]
        if error.status:
            return f"GLPI a répondu HTTP {error.status}."
        return f"GLPI est injoignable : {error}"

    def _get(self, resource: str, params: dict | None = None, *, renew: bool = True) -> tuple[object, dict]:
        headers = {"App-Token": self.app_token}
        if self.session_token:
            headers["Session-Token"] = self.session_token
        try:
            return self._request_json("GET", f"{self.base}/{resource}", params=params, headers=headers, timeout=self.timeout)
        except HttpError as error:
            if renew and _error_code(error.body or "") in _SESSION_ERRORS:
                self.session_token = None
                self.init_session()
                return self._get(resource, params, renew=False)
            if error.status == 404:
                label = _resource_label(resource)
                raise GlpiNotFound(f"GLPI a répondu HTTP 404 sur « {label} » (élément introuvable).", label) from error
            raise GlpiError(f"{self._message(error)} (requête « {_resource_label(resource)} »)") from error

    # --- lectures ---

    def paginate(self, resource: str, params: dict | None = None) -> list[dict]:
        rows: list[dict] = []
        start = 0
        while True:
            query = dict(params or {})
            query["range"] = f"{start}-{start + PAGE_SIZE - 1}"
            body, headers = self._get(resource, query)
            chunk = body.get("data") if isinstance(body, dict) else body
            if not isinstance(chunk, list) or not chunk:
                break
            rows.extend(item for item in chunk if isinstance(item, dict))
            start += len(chunk)
            total = _total(headers.get("content-range"))
            if total is not None and start >= total:
                break
            if total is None and len(chunk) < PAGE_SIZE:
                break
        return rows

    def index(self) -> list[dict]:
        """Identifiant et date de modification de chaque poste (recherche GLPI)."""
        rows: list[dict] = []
        start = 0
        while True:
            params = {
                "forcedisplay[0]": "2",
                "forcedisplay[1]": "19",
                "range": f"{start}-{start + PAGE_SIZE - 1}",
            }
            body, headers = self._get("search/Computer", params)
            if not isinstance(body, dict):
                break
            chunk = body.get("data") or []
            if not isinstance(chunk, list) or not chunk:
                break
            for item in chunk:
                if not isinstance(item, dict):
                    continue
                glpi_id = _bare_id(item.get("2", item.get("id")))
                if glpi_id is not None:
                    rows.append({"id": glpi_id, "date_mod": clean(item.get("19", item.get("date_mod")))})
            start += len(chunk)
            total = body.get("totalcount")
            if total is None:
                total = _total(headers.get("content-range"))
            if total is not None and start >= int(total):
                break
            if total is None and len(chunk) < PAGE_SIZE:
                break
        return rows

    def fetch_many(self, itemtype: str, ids: list[int]) -> list[dict]:
        rows: list[dict] = []
        for offset in range(0, len(ids), BATCH):
            params: dict[str, str] = {"expand_dropdowns": "true"}
            for position, item_id in enumerate(ids[offset : offset + BATCH]):
                params[f"items[{position}][itemtype]"] = itemtype
                params[f"items[{position}][items_id]"] = str(item_id)
            try:
                body, _ = self._get("getMultipleItems", params)
            except GlpiNotFound:
                # Un élément du lot a été supprimé dans GLPI : lecture une par une, en sautant les absents.
                body = []
                for item_id in ids[offset : offset + BATCH]:
                    try:
                        single, _ = self._get(f"{itemtype}/{item_id}", {"expand_dropdowns": "true"})
                    except GlpiNotFound:
                        continue
                    if isinstance(single, dict):
                        body.append(single)
            if isinstance(body, dict):
                body = body.get("data") or [item for item in body.values() if isinstance(item, dict)]
            if isinstance(body, list):
                rows.extend(item for item in body if isinstance(item, dict))
        return rows

    def subitems(self, computer_id: int, itemtype: str, params: dict | None = None) -> list[dict]:
        kept = []
        try:
            rows = self.paginate(f"Computer/{computer_id}/{itemtype}", params)
        except GlpiNotFound:
            return []  # pas d'élément de ce type, ou poste supprimé entre-temps
        for row in rows:
            if row.get("itemtype") not in (None, "", "Computer"):
                continue
            linked = _ref_id(row.get("items_id"))
            if linked is not None and linked != computer_id:
                continue
            kept.append(row)
        return kept

    def computer(self, computer_id: int) -> dict:
        body, _ = self._get(f"Computer/{computer_id}")
        if isinstance(body, list):
            body = body[0] if body else {}
        if not isinstance(body, dict) or "id" not in body:
            raise GlpiError(f"Le poste {computer_id} est illisible dans GLPI.")
        return body

    def _names_for(self, itemtype: str, ids: set[int]) -> None:
        missing = sorted(number for number in ids if (itemtype, number) not in self._names)
        if not missing:
            return
        for item in self.fetch_many(itemtype, missing):
            number = _bare_id(item.get("id"))
            if number is not None:
                self._names[(itemtype, number)] = _label(item.get("completename") or item.get("name"))
        for number in missing:
            self._names.setdefault((itemtype, number), "")

    def _resolve(self, value: object, itemtype: str) -> str:
        if isinstance(value, list):
            names = [self._resolve(item, itemtype) for item in value]
            return ", ".join(name for name in names if name)
        number = _bare_id(value)
        if number is None:
            return _label(value)
        self._names_for(itemtype, {number})
        return self._names.get((itemtype, number), "")

    # --- collecte ---

    def collect(self, known: dict[int, str], on_progress=None, should_stop=None) -> tuple[list[int], list[dict]]:
        """Renvoie (identifiants de tous les postes, postes nouveaux ou modifiés lus en détail)."""

        def say(step: str, done: int, total: int) -> None:
            if on_progress:
                on_progress(step, done, total)

        try:
            index = self.index()
        except GlpiError:
            index = []
        if not index:
            listed = [row for row in self.paginate("Computer") if str(row.get("is_template", "0")) != "1"]
            index = [{"id": _bare_id(row.get("id")), "date_mod": clean(row.get("date_mod"))} for row in listed]
            index = [row for row in index if row["id"] is not None]
        all_ids = [row["id"] for row in index]
        pending = [row for row in index if not row["date_mod"] or known.get(row["id"]) != row["date_mod"]]
        say("Lecture des postes", 0, len(pending))
        postes: list[dict] = []
        links: dict[int, list[int]] = {}
        for position, row in enumerate(pending, start=1):
            if should_stop and should_stop():
                raise GlpiError("Vérification arrêtée.")
            glpi_id = row["id"]
            try:
                raw = self.computer(glpi_id)
            except GlpiNotFound:
                # Poste supprimé ou mis à la corbeille pendant la lecture : il est simplement ignoré.
                all_ids.remove(glpi_id)
                continue
            if str(raw.get("is_template", "0")) == "1":
                all_ids.remove(glpi_id)
                continue
            systems = self.subitems(glpi_id, "Item_OperatingSystem", {"expand_dropdowns": "true"})
            system = systems[0] if systems else {}
            installed = self.subitems(glpi_id, "Item_SoftwareVersion")
            links[glpi_id] = [number for number in (_ref_id(item.get("softwareversions_id")) for item in installed) if number]
            postes.append(
                {
                    "glpi_id": glpi_id,
                    "name": clean(raw.get("name")) or f"Poste {glpi_id}",
                    "group": self._resolve(raw.get("groups_id"), "Group"),
                    "os_name": self._resolve(system.get("operatingsystems_id"), "OperatingSystem"),
                    "os_version": self._resolve(system.get("operatingsystemversions_id"), "OperatingSystemVersion"),
                    "os_build": windows_build(
                        self._resolve(system.get("operatingsystemkernelversions_id"), "OperatingSystemKernelVersion"),
                        self._resolve(system.get("operatingsystemservicepacks_id"), "OperatingSystemServicePack"),
                    ),
                    "date_mod": clean(raw.get("date_mod")) or row["date_mod"],
                    "software": [],
                }
            )
            say("Lecture des postes", position, len(pending))
        version_ids = sorted({number for numbers in links.values() for number in numbers})
        say("Lecture des versions installées", 0, len(version_ids))
        versions = {(_bare_id(item.get("id")) or 0): item for item in self.fetch_many("SoftwareVersion", version_ids)}
        software_ids = sorted(
            {number for number in (_ref_id(item.get("softwares_id")) for item in versions.values()) if number}
        )
        softwares = {(_bare_id(item.get("id")) or 0): item for item in self.fetch_many("Software", software_ids)}
        for poste in postes:
            seen: set[tuple[str, str]] = set()
            for version_id in links.get(poste["glpi_id"], []):
                version_row = versions.get(version_id)
                if not version_row:
                    continue
                software_ref = version_row.get("softwares_id")
                software_row = softwares.get(_ref_id(software_ref) or 0, {})
                name = clean(software_row.get("name")) or _label(software_ref)
                version = clean(version_row.get("name") or version_row.get("version"))
                if not name or (name, version) in seen:
                    continue
                seen.add((name, version))
                poste["software"].append(
                    {"name": name, "version": version, "publisher": _label(software_row.get("manufacturers_id"))}
                )
        say("Lecture des versions installées", len(version_ids), len(version_ids))
        return all_ids, postes


def _total(header: str | None) -> int | None:
    if not header:
        return None
    match = _RANGE.search(header)
    if not match or match.group(3) == "*":
        return None
    return int(match.group(3))


def dumps(value: object) -> str:
    return json.dumps(value, ensure_ascii=False)
