"""Guides de mise à jour. L'application les affiche et les copie, elle ne les exécute jamais."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.actions import ComputedAction, Guide
from app.sources.catalog import PRODUCTS
from app.timeutils import utcnow

DOMAINES = (
    "microsoft.com",
    "catalog.update.microsoft.com",
    "debian.org",
    "cert.cyber.gouv.fr",
    "cisa.gov",
    "adobe.com",
    "google.com",
    "googleblog.com",
    "mozilla.org",
    "videolan.org",
    "oracle.com",
    "notepad-plus-plus.org",
    "7-zip.org",
    "putty.org",
    "zoom.us",
    "teamviewer.com",
    "brave.com",
    "eset.com",
    "rarlab.com",
    "github.com",
)

METHODES = (
    "winget",
    "windows",
    "migration",
    "m365",
    "debian",
    "editeur",
    "desinstallation",
    "lecture",
)

LIBELLES = {
    "winget": "winget",
    "windows": "Windows Update",
    "migration": "Mise à niveau",
    "m365": "Microsoft 365",
    "debian": "Debian",
    "editeur": "Éditeur",
    "desinstallation": "Désinstallation",
    "lecture": "À vérifier",
}

_DEFAUTS = {
    "winget": {
        "etapes": "1. Ouvrir un terminal sur le poste.\n2. Lancer la commande.\n3. Relancer l'inventaire GLPI, puis une vérification ici.",
        "commande": "winget upgrade --id {winget_id} -e",
        "redemarrage": "non",
        "duree": "15 min",
        "lien": "https://learn.microsoft.com/windows/package-manager/winget/",
        "verification": "La version installée atteint la cible après le prochain inventaire.",
        "conseil": "Tester la commande sur un poste du service, puis la déployer par anneau (GPO ou Intune). Ne pas l'envoyer à tout le parc d'un coup.",
    },
    "windows": {
        "etapes": "1. Ouvrir Windows Update sur le poste.\n2. Installer le dernier cumul, ou le KB indiqué, depuis le catalogue Microsoft.\n3. Redémarrer.\n4. Relancer l'inventaire GLPI, puis une vérification ici.",
        "commande": "UsoClient StartInteractiveScan",
        "redemarrage": "oui",
        "duree": "45 min",
        "lien": "https://www.catalog.update.microsoft.com/",
        "verification": "Le build GLPI correspond au cumul attendu.",
        "conseil": "Déployer le KB par WSUS ou le catalogue, service par service, après un poste d'essai.",
    },
    "migration": {
        "etapes": "1. Planifier la migration (matériel, licences, fenêtre).\n2. Ne pas lancer de commande de mise à niveau depuis cette application.\n3. Après la bascule, relancer l'inventaire GLPI, puis une vérification ici.",
        "commande": "",
        "redemarrage": "oui",
        "duree": "à planifier",
        "lien": "https://learn.microsoft.com/windows/release-health/windows11-release-information",
        "verification": "Le système ou le logiciel de remplacement apparaît dans l'inventaire.",
        "conseil": "Traiter les postes par service, avec une date et un responsable. Une fin de support ne se corrige pas par un simple correctif.",
    },
    "m365": {
        "etapes": "1. Lancer la mise à jour Click-to-Run sur le poste.\n2. Fermer les applications Office pendant l'opération.\n3. Relancer l'inventaire GLPI, puis une vérification ici.",
        "commande": '"C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeC2RClient.exe" /update user',
        "redemarrage": "non",
        "duree": "20 min",
        "lien": "https://learn.microsoft.com/microsoft-365/admin/admin-overview/office-client-update-channel",
        "verification": "Le canal et le build Office correspondent à la cible.",
        "conseil": "Pousser la même commande par GPO après un essai sur un poste du service.",
    },
    "debian": {
        "etapes": "1. Mettre à jour l'index des paquets.\n2. Mettre à niveau seulement le paquet cité.\n3. Lire needrestart et redémarrer si un service le demande.\n4. Relancer l'inventaire GLPI, puis une vérification ici.",
        "commande": "apt update && apt install --only-upgrade {paquet}\nneedrestart",
        "redemarrage": "selon",
        "duree": "20 min",
        "lien": "https://www.debian.org/security/",
        "verification": "La version du paquet dépasse la version corrigée du Security Tracker.",
        "conseil": "Un playbook ou une fenêtre de maintenance par service. Ne pas lancer un dist-upgrade complet sans l'avoir relu.",
    },
    "editeur": {
        "etapes": "1. Ouvrir le lien officiel de l'éditeur.\n2. Installer la version cible.\n3. Relancer l'inventaire GLPI, puis une vérification ici.",
        "commande": "",
        "redemarrage": "non",
        "duree": "20 min",
        "lien": "",
        "verification": "La version installée atteint la cible.",
        "conseil": "Récupérer l'installeur depuis le lien officiel seulement, puis le déposer sur le partage interne habituel.",
    },
    "desinstallation": {
        "etapes": "1. Désinstaller le logiciel sur le poste.\n2. Vérifier qu'il n'est plus proposé au démarrage.\n3. Relancer l'inventaire GLPI, puis une vérification ici.",
        "commande": "winget uninstall --id {winget_id} -e",
        "redemarrage": "non",
        "duree": "10 min",
        "lien": "https://learn.microsoft.com/windows/package-manager/winget/",
        "verification": "Le logiciel n'apparaît plus dans l'inventaire.",
        "conseil": "Retirer le logiciel des postes concernés avant d'élargir au service. Confirmer qu'aucun métier n'en dépend.",
    },
    "lecture": {
        "etapes": "1. Lire la raison affichée.\n2. Compléter l'inventaire ou la correspondance.\n3. Relancer une vérification.",
        "commande": "",
        "redemarrage": "non",
        "duree": "à planifier",
        "lien": "",
        "verification": "Le poste n'est plus « non évalué » ou « à vérifier » sans fait manquant.",
        "conseil": "Pas de déploiement tant que le fait manquant n'est pas rétabli.",
    },
}

_KB = re.compile(r"KB\d{6,}", re.IGNORECASE)


def lien_officiel(url: str) -> bool:
    """Vrai si le lien est vide ou https vers un domaine d'éditeur connu."""
    texte = (url or "").strip()
    if not texte:
        return True
    parsed = urlparse(texte)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host == "github.com":
        chemin = parsed.path.strip("/")
        depots = {produit.github for produit in PRODUCTS.values() if produit.github}
        return any(chemin == depot or chemin.startswith(depot + "/") for depot in depots)
    return any(host == domaine or host.endswith("." + domaine) for domaine in DOMAINES)


def methode_de(action: ComputedAction) -> str:
    kind = action.kind or ""
    slug = action.product_slug or ""
    if kind in {"windows_migration", "windows_upgrade", "windows_server", "eol", "office_migration"}:
        return "migration"
    if kind == "windows_update":
        return "windows"
    if kind == "debian_paquet":
        return "debian"
    if kind in {"linux", "sans_logiciel", "agent_silencieux"}:
        return "lecture"
    if kind == "advanced_ip" or "désinstall" in (action.title or "").lower():
        return "desinstallation"
    if slug == "m365":
        return "m365"
    produit = PRODUCTS.get(slug)
    if produit is not None and produit.winget_id and kind == "version":
        return "winget"
    return "editeur"


def index_guides(db: Session) -> dict[tuple[str, str], Guide]:
    return {(ligne.methode, ligne.logiciel): ligne for ligne in db.scalars(select(Guide))}


def decrire(db: Session, action: ComputedAction, *, index: dict[tuple[str, str], Guide] | None = None) -> dict:
    """Guide applicable à une action, après surcharge admin et remplacement des variables."""
    methode = methode_de(action)
    base = dict(_DEFAUTS[methode])
    trouves = index if index is not None else index_guides(db)
    for cle in ((methode, ""), (methode, action.product_slug or "")):
        surcharge = trouves.get(cle)
        if surcharge is None:
            continue
        for champ in ("etapes", "commande", "redemarrage", "duree", "lien", "verification"):
            valeur = getattr(surcharge, champ) or ""
            if valeur.strip():
                base[champ] = valeur
    variables = _variables(action)
    etapes = _remplir(base["etapes"], variables)
    if "{winget_id}" in base["commande"] and not variables["winget_id"]:
        commande = ""
    else:
        commande = _remplir(base["commande"], variables)
    if "{" in commande:
        commande = ""
    lien = _remplir(base["lien"], variables).strip()
    if not lien_officiel(lien):
        lien = ""
    if methode == "windows":
        kb = variables["kb"]
        if kb and "catalog.update.microsoft.com" in lien:
            lien = f"https://www.catalog.update.microsoft.com/Search.aspx?q={kb}"
    return {
        "methode": methode,
        "libelle": LIBELLES[methode],
        "etapes": [ligne.strip() for ligne in etapes.splitlines() if ligne.strip()],
        "commande": commande.strip(),
        "redemarrage": base["redemarrage"],
        "duree": base["duree"],
        "lien": lien,
        "verification": _remplir(base["verification"], variables),
        "conseil": base["conseil"],
    }


def apercu_logiciel(db: Session, slug: str, titre: str, cible: str) -> dict:
    """Commande et conseil pour la vue par logiciel, sans poste précis."""
    produit = PRODUCTS.get(slug)
    fantome = ComputedAction(
        check_run_id=0,
        glpi_computer_id=0,
        product_slug=slug,
        action_key=f"0:version:{slug}",
        kind="debian_paquet" if slug not in PRODUCTS else ("advanced_ip" if slug == "advanced-ip" else "version"),
        severity="important",
        title=titre,
        target_version=cible or "",
    )
    if slug in {"windows-10", "windows-11"} or slug.startswith("windows-"):
        fantome.kind = "windows_update" if "correctif" in titre.lower() or "retard" in titre.lower() else "windows_migration"
    if "migr" in titre.lower() or titre.lower().startswith("fin de support"):
        fantome.kind = "office_migration" if "365" in titre or "office" in titre.lower() else "windows_migration"
    guide = decrire(db, fantome)
    return {"commande": guide["commande"], "conseil": guide["conseil"], "lien": guide["lien"]}


def enregistrer(
    db: Session,
    *,
    methode: str,
    logiciel: str,
    etapes: str,
    commande: str,
    redemarrage: str,
    duree: str,
    lien: str,
    verification: str,
    acteur: str,
) -> Guide:
    if methode not in METHODES:
        raise ValueError("Méthode de guide inconnue.")
    logiciel = (logiciel or "").strip().lower()
    if logiciel and not re.fullmatch(r"[a-z0-9][a-z0-9._+-]{0,78}", logiciel):
        raise ValueError("Le logiciel de la surcharge est illisible.")
    if redemarrage not in {"oui", "non", "selon"}:
        raise ValueError("Le redémarrage doit être oui, non ou selon.")
    if not lien_officiel(lien):
        raise ValueError("Le lien doit être vide ou https vers un site officiel déjà connu.")
    ligne = db.scalar(select(Guide).where(Guide.methode == methode, Guide.logiciel == logiciel))
    if ligne is None:
        ligne = Guide(methode=methode, logiciel=logiciel)
        db.add(ligne)
    ligne.etapes = (etapes or "").strip()
    ligne.commande = (commande or "").strip()
    ligne.redemarrage = redemarrage
    ligne.duree = (duree or "").strip() or "à planifier"
    ligne.lien = (lien or "").strip()
    ligne.verification = (verification or "").strip()
    ligne.acteur = acteur or ""
    ligne.updated_at = utcnow()
    from app.auditlog import record_audit

    record_audit(
        db,
        category="guide",
        account=acteur or "système",
        summary=f"Guide {methode}" + (f" pour {logiciel}" if logiciel else " (défaut)"),
        detail=ligne.lien,
    )
    db.commit()
    db.refresh(ligne)
    return ligne


def script_pour(nom: str, systeme: str, guides: list[dict], moment: str) -> tuple[str, str]:
    """Texte du script et extension. Rien n'est lancé."""
    linux = "debian" in systeme.lower() or "linux" in systeme.lower()
    entete = [
        "# À relire par un technicien.",
        "# Ce script n'est pas exécuté par l'application.",
        f"# Poste {nom} — généré le {moment} (heure GMT)",
        "",
    ]
    corps = []
    for indice, guide in enumerate(guides, start=1):
        corps.append(f"# {indice}. {guide['libelle']} — redémarrage : {guide['redemarrage']} — {guide['duree']}")
        if guide["commande"]:
            corps.append(guide["commande"])
        else:
            corps.append("# Pas de commande : suivre les étapes du plan.")
        corps.append("")
    texte = "\n".join(entete + corps).rstrip() + "\n"
    return texte, ("sh" if linux else "ps1")


def _variables(action: ComputedAction) -> dict[str, str]:
    produit = PRODUCTS.get(action.product_slug or "")
    texte = " ".join((action.title or "", action.detail or "", action.explanation or ""))
    kb = ""
    trouve = _KB.search(texte)
    if trouve:
        kb = trouve.group(0).upper()
    paquet = action.product_slug or ""
    if produit is not None and action.kind == "debian_paquet":
        paquet = action.product_slug
    return {
        "winget_id": produit.winget_id if produit is not None and produit.winget_id else "",
        "paquet": paquet,
        "cible": action.target_version or "",
        "kb": kb,
        "nom": produit.label if produit is not None else (action.title or ""),
    }


def _remplir(texte: str, variables: dict[str, str]) -> str:
    rendu = texte or ""
    for cle, valeur in variables.items():
        rendu = rendu.replace("{" + cle + "}", valeur)
    return rendu
