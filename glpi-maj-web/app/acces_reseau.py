"""Réseaux autorisés sur le port 8090. Ne modifie jamais config.env."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from app.config import DEFAULT_ALLOWED_NETWORKS, _NETWORK_RE, _load_env_file

RESEAU_DOCUMENTE = ipaddress.ip_network("195.200.200.0/24")
PLAGES_PRIVEES = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.1/32"),
)
_INTERFACES_IGNOREES = ("lo", "docker0")
_PREFIXES_IGNORES = ("docker", "br-", "veth", "virbr", "cni", "flannel", "tun", "tap")
_LIGNE_IP = re.compile(r"^\d+:\s+(\S+)\s+inet\s+(\S+)")


class ReseauRefuse(Exception):
    """ALLOWED_NETWORKS ouvrirait le service au-delà du réseau du serveur."""


def analyser(texte: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    trouve = []
    for morceau in texte.split():
        try:
            trouve.append(ipaddress.ip_network(morceau, strict=False))
        except ValueError:
            continue
    return trouve


def _couvert(cible, autorises) -> bool:
    return any(cible.version == autorise.version and (cible == autorise or cible.subnet_of(autorise)) for autorise in autorises)


def _public_interdit(reseau, serveurs) -> bool:
    if reseau.prefixlen == 0:
        return True
    if reseau.is_private or reseau.is_loopback or reseau.is_link_local:
        return False
    if reseau.version == 4 and (reseau == RESEAU_DOCUMENTE or reseau.subnet_of(RESEAU_DOCUMENTE)):
        return False
    return not any(
        reseau.version == serveur.version and (reseau == serveur or reseau.subnet_of(serveur)) for serveur in serveurs
    )


def reseaux_serveur() -> list:
    """Réseaux IPv4 des interfaces physiques. RESEAUX_SERVEUR force la liste pour les tests."""
    if "RESEAUX_SERVEUR" in os.environ:
        return analyser(os.environ["RESEAUX_SERVEUR"])
    if shutil.which("ip") is None:
        return []
    try:
        resultat = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True, text=True, check=False)
    except OSError:
        return []
    trouve = []
    for ligne in resultat.stdout.splitlines():
        correspondance = _LIGNE_IP.match(ligne.strip())
        if correspondance is None:
            continue
        interface, adresse = correspondance.group(1), correspondance.group(2)
        if interface in _INTERFACES_IGNOREES or interface.startswith(_PREFIXES_IGNORES):
            continue
        try:
            trouve.append(ipaddress.ip_interface(adresse).network)
        except ValueError:
            continue
    return trouve


def ligne_presente(config: Path) -> bool:
    if not config.is_file():
        return False
    return any(line.strip().startswith("ALLOWED_NETWORKS=") for line in config.read_text(encoding="utf-8").splitlines())


def effectifs(config: Path | None = None) -> str:
    """Réseaux à écrire dans Apache. Lève ReseauRefuse sans toucher au fichier."""
    fichier = config or Path("/etc/glpi-maj-web/config.env")
    valeurs = _load_env_file(fichier) if fichier.is_file() else {}
    serveurs = reseaux_serveur()
    if "ALLOWED_NETWORKS" in valeurs:
        brut = " ".join(valeurs["ALLOWED_NETWORKS"].split())
        if not brut or _NETWORK_RE.fullmatch(brut) is None:
            print("ALLOWED_NETWORKS est illisible : réseaux par défaut, le fichier n'est pas modifié.", file=sys.stderr)
            choisi = DEFAULT_ALLOWED_NETWORKS
        else:
            choisi = brut
            _refuser_si_ouvert(choisi, serveurs)
            manquants = [str(reseau) for reseau in serveurs if not _couvert(reseau, analyser(choisi))]
            if manquants:
                print(
                    "ALLOWED_NETWORKS existe déjà et n'est pas modifié. "
                    f"Le réseau du serveur n'y est pas : {' '.join(manquants)}.",
                    file=sys.stderr,
                )
            return choisi
    else:
        print(
            "ALLOWED_NETWORKS n'est pas renseigné : "
            f"{DEFAULT_ALLOWED_NETWORKS}.",
            file=sys.stderr,
        )
        choisi = DEFAULT_ALLOWED_NETWORKS
    morceaux = choisi.split()
    ajouts = []
    for reseau in serveurs:
        if not _couvert(reseau, analyser(" ".join(morceaux))):
            morceaux.append(str(reseau))
            ajouts.append(str(reseau))
    if ajouts:
        print(f"Réseau du serveur ajouté à la valeur par défaut : {' '.join(ajouts)}.", file=sys.stderr)
    resultat = " ".join(morceaux)
    _refuser_si_ouvert(resultat, serveurs)
    return resultat


def _refuser_si_ouvert(texte: str, serveurs) -> None:
    for reseau in analyser(texte):
        if _public_interdit(reseau, serveurs):
            raise ReseauRefuse(
                f"ALLOWED_NETWORKS refusé : {reseau} ouvre le port au-delà du réseau du serveur. "
                "0.0.0.0/0 et les plages publiques autres que ce réseau sont interdites."
            )


def adresse_autorisee(adresse: str, reseaux: str) -> bool:
    try:
        ip = ipaddress.ip_address(adresse)
    except ValueError:
        return False
    return any(ip in reseau for reseau in analyser(reseaux) if ip.version == reseau.version)


def lignes_acces(reglages=None, config: Path | None = None, vhost: Path | None = None) -> list[tuple[str, str]]:
    """Contrôle lu par check.sh. N'écrit rien."""
    fichier = config or Path(os.environ.get("GLPI_MAJ_CONFIG", "/etc/glpi-maj-web/config.env"))
    applique = _reseaux_appliques(fichier, vhost, reglages)
    serveurs = reseaux_serveur()
    resultat = []
    if not serveurs:
        serveurs = [RESEAU_DOCUMENTE]
        resultat.append(("ATTENTION", "Réseau du serveur non détecté : le contrôle utilise 195.200.200.0/24."))
    manquants = [str(reseau) for reseau in serveurs if not _couvert(reseau, analyser(applique))]
    if manquants:
        resultat.append(("ÉCHEC", f"Le réseau du serveur n'est pas autorisé : {' '.join(manquants)}."))
    else:
        resultat.append(("OK", "Le réseau du serveur est autorisé."))
    privees_absentes = [str(reseau) for reseau in PLAGES_PRIVEES if not _couvert(reseau, analyser(applique))]
    if privees_absentes:
        resultat.append(("ATTENTION", f"Plages privées absentes : {' '.join(privees_absentes)}."))
    else:
        resultat.append(("OK", "Les plages privées et 127.0.0.1 sont autorisées."))
    resultat.extend(lignes_parefeu(applique))
    return resultat


def _reseaux_appliques(config: Path, vhost: Path | None, reglages=None) -> str:
    chemin = vhost or Path(os.environ.get("CHECK_VHOST", "/etc/apache2/sites-available/glpi-maj.conf"))
    if chemin.is_file():
        for ligne in chemin.read_text(encoding="utf-8").splitlines():
            if "Require ip" in ligne:
                return ligne.split("Require ip", 1)[1].strip()
    if reglages is not None and getattr(reglages, "allowed_networks", ""):
        return reglages.allowed_networks
    try:
        return effectifs(config)
    except ReseauRefuse as exc:
        print(str(exc), file=sys.stderr)
        return ""


def lignes_parefeu(reseaux: str, sondes=None) -> list[tuple[str, str]]:
    """Signale un pare-feu actif sans jamais le modifier."""
    sondes = sondes or {
        "ufw": lambda: _commande(["ufw", "status"]),
        "nft": lambda: _commande(["nft", "list", "ruleset"]),
        "iptables": lambda: _commande(["iptables", "-S"]),
    }
    actif = False
    ouvert = False
    for nom, sonde in sondes.items():
        code, texte = sonde()
        if code != 0 or not texte.strip():
            continue
        if nom == "ufw" and "inactive" in texte.lower():
            continue
        if nom == "nft" and not any(mot in texte for mot in ("hook input", "policy drop")):
            continue
        if nom == "iptables" and "DROP" not in texte and "REJECT" not in texte:
            continue
        actif = True
        if "8090" in texte:
            ouvert = True
    if not actif:
        return [("OK", "Aucun pare-feu local actif.")]
    if ouvert:
        return [("OK", "Le pare-feu local mentionne le port 8090.")]
    commandes = " ; ".join(
        f"sudo ufw allow from {reseau} to any port 8090 proto tcp" for reseau in reseaux.split()
    )
    return [("ATTENTION", f"Pare-feu actif, port 8090 non mentionné. Commande proposée, non exécutée : {commandes}.")]


def _commande(argv: list[str]) -> tuple[int, str]:
    if shutil.which(argv[0]) is None:
        return 1, ""
    try:
        resultat = subprocess.run(argv, capture_output=True, text=True, check=False)
    except OSError:
        return 1, ""
    return resultat.returncode, resultat.stdout + resultat.stderr


def main(argv: list[str] | None = None) -> int:
    arguments = argv if argv is not None else sys.argv[1:]
    config = Path("/etc/glpi-maj-web/config.env")
    if "--config" in arguments:
        config = Path(arguments[arguments.index("--config") + 1])
    commande = arguments[0] if arguments else "effectifs"
    try:
        if commande == "effectifs":
            print(effectifs(config))
            return 0
        if commande == "controle":
            echecs = 0
            for niveau, message in lignes_acces(config):
                print(f"{niveau} — {message}")
                if niveau == "ÉCHEC":
                    echecs += 1
            return 1 if echecs else 0
    except ReseauRefuse as exc:
        print(f"Mise à jour arrêtée : {exc}", file=sys.stderr)
        return 2
    print(f"Commande inconnue : {commande}.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
