# Suivi des mises à jour du parc GLPI

Application interne qui lit, pour chaque poste GLPI, son nom, son service, son système et ses logiciels, les compare à des sources publiques (winget, GitHub Releases, MSRC, CERT-FR et, pour Debian, le Security Tracker) et présente les actions à mener. Elle tourne sur le serveur Debian qui héberge déjà GLPI, sans Docker. Le détail des évolutions est dans `CHANGELOG.md`.

L'interface est en français : tableau de bord, postes, sécurité, alertes qui me concernent, sources, paramètres, export Excel et rapport PDF. Le détail visuel est dans `docs/DESIGN.md`. Le guide par rôle est dans `docs/GUIDE_UTILISATEUR.md`. Les logiciels restent sur la fiche de chaque poste. Le bouton « Lancer une vérification » lit le parc en arrière-plan. La première collecte interroge les ordinateurs, puis seulement les versions qu'ils installent. La suivante ne redemande pas le parc entier : elle lit seulement la date de chaque poste, puis le système et les logiciels des postes nouveaux ou modifiés. Les autres sont repris sans nouvel appel GLPI. Le pourcentage suit le volume annoncé par GLPI. Les pages se mettent à jour quand un poste ou un logiciel apparaît. « Arrêter la vérification » interrompt la lecture. Les dix dernières vérifications sont conservées (réglable dans Paramètres). À 100 %, le tableau de bord se recharge.

## Prérequis

- Debian 12, Python 3.11, droits root pour l'installation.
- Apache déjà en place pour GLPI. Le port 8080 est occupé par une autre application et ne doit pas être réutilisé.
- Paquets installés par `deploy/install.sh` : `python3-venv`, `python3-pip`, `git`, `sqlite3`, `fonts-dejavu`, `curl`, `rsync`, `openssl`.
- Accès sortant HTTPS vers les sources publiques. Un proxy éventuel se déclare avec `HTTPS_PROXY` dans `config.env`.

## Configurer l'API GLPI

Dans GLPI, compte administrateur :

1. **Configuration > Générale > API**
   - activer l'API REST ;
   - désactiver la connexion par identifiants ;
   - activer la connexion par jeton externe ;
   - l'URL de l'API sur ce serveur est `http://195.200.200.16/apirest.php`.
2. Ajouter un client API nommé `glpi-maj-web`.
   - le limiter aux adresses `127.0.0.1` et `::1` (l'application l'appelle depuis le serveur lui-même) ;
   - régénérer l'App-Token et le copier dans `GLPI_APP_TOKEN`.
3. Créer un compte `api-maj`.
   - profil **Observer** sur l'entité racine, récursif, avec lecture des ordinateurs, de leur système et de leurs logiciels ;
   - générer un User-Token (jeton distant) et le copier dans `GLPI_USER_TOKEN`.

Tant que ces deux jetons sont vides, `DEMO_MODE=auto` affiche un parc d'exemple de 20 postes. Renseigner les jetons, puis relancer le service, pour interroger le vrai GLPI.

## Tester l'API avec curl

Depuis le serveur, en remplaçant les jetons :

```bash
SESSION=$(curl -sS -X POST 'http://127.0.0.1/apirest.php/initSession' \
  -H 'Content-Type: application/json' \
  -H 'App-Token: VOTRE_APP_TOKEN' \
  -H 'Authorization: user_token VOTRE_USER_TOKEN' \
  -H 'User-Agent: glpi-maj-web/1.0' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["session_token"])')

curl -sS 'http://127.0.0.1/apirest.php/Computer?range=0-1&expand_dropdowns=true' \
  -H "App-Token: VOTRE_APP_TOKEN" \
  -H "Session-Token: ${SESSION}" \
  -H 'User-Agent: glpi-maj-web/1.0'

curl -sS 'http://127.0.0.1/apirest.php/killSession' \
  -H "App-Token: VOTRE_APP_TOKEN" \
  -H "Session-Token: ${SESSION}" \
  -H 'User-Agent: glpi-maj-web/1.0'
```

`initSession` doit renvoyer un `session_token`. La lecture des ordinateurs doit renvoyer un tableau JSON. `killSession` doit répondre sans erreur.

## Installation

Le script n'est pas sur le serveur tant que le dépôt n'y a pas été cloné. Depuis n'importe quel dossier, y compris `/root` :

```bash
sudo mkdir -p /opt/src
sudo git clone --branch feature/glpi-maj-web \
  https://github.com/mehdidabaj/AUBM-Security.git /opt/src/AUBM-Security
sudo bash /opt/src/AUBM-Security/glpi-maj-web/deploy/install.sh
```

Après la fusion de cette branche dans `main`, remplacez `--branch feature/glpi-maj-web` par `--branch main`.

L'installation recopie le dossier `glpi-maj-web` vers `/opt/glpi-maj-web` et mémorise l'emplacement du clone. Elle ne se lance pas avec un chemin relatif depuis le dossier personnel.

Le script est idempotent. S'il trouve le service déjà démarré, il l'arrête, puis refuse de continuer si le port 8001 ou 8090 est encore pris. Il refuse aussi le port 8080. Il crée l'utilisateur système `glpimaj`, le virtualenv, `/etc/glpi-maj-web/config.env` (mode `0600`) et la base dans `/var/lib/glpi-maj-web/`. Il applique les migrations, crée le premier administrateur, active systemd et Apache, puis affiche les sources qui ne répondent pas.

Éditez ensuite `/etc/glpi-maj-web/config.env` (jetons GLPI, et éventuellement le proxy), puis :

```bash
sudo systemctl restart glpi-maj-web
```

L'interface est servie par Apache sur `http://195.200.200.16:8090/`. Uvicorn n'écoute que sur `127.0.0.1:8001`.

Si `ADMIN_PASSWORD` est vide, le mot de passe généré s'affiche une seule fois dans la sortie de l'installation. On peut le recréer avec :

```bash
sudo -u glpimaj env GLPI_MAJ_CONFIG=/etc/glpi-maj-web/config.env \
  bash -c 'cd /opt/glpi-maj-web && .venv/bin/python -m app.cli create-admin --force'
```

## Déployer

Une commande, sur le serveur, après avoir aligné le clone sur `main` :

```bash
sudo bash /opt/glpi-maj-web/deploy/update.sh
```

Elle sauvegarde la base, refuse un dépôt modifié, une sauvegarde illisible, un disque trop plein ou une vérification encore en cours, puis met à jour. Si la migration ou le contrôle de santé échoue, la version précédente est restaurée. La fin affiche `Mise à jour terminée`, la version, les fréquences et l'adresse `http://195.200.200.16:8090/`. `config.env` n'est pas écrasé. `--force-reset` copie les modifications locales avant de les écarter.

## Revenir en arrière

```bash
sudo bash /opt/glpi-maj-web/deploy/rollback.sh
sudo bash /opt/glpi-maj-web/deploy/rollback.sh sauvegarde-avant-phases
```

Sans argument, le code et la base reviennent au couple noté dans `dernier-deploiement.json`. Avec un tag ou un commit, la sauvegarde choisie n'est pas plus récente que cette version. `config.env` n'est pas modifié.

## Vérifier l'état

```bash
sudo bash /opt/glpi-maj-web/deploy/check.sh
```

Chaque ligne commence par `OK`, `ATTENTION` ou `ÉCHEC`. `Aucun ÉCHEC.` et un code de sortie 0 indiquent que le contrôle passe. Une ligne `ÉCHEC` donne un code de sortie non nul. `ATTENTION — parc d'exemple affiché` signifie que les jetons GLPI sont vides. Quand ils sont renseignés, le contrôle ouvre une session GLPI (cinq secondes au plus) puis la ferme : un refus est un `ÉCHEC`. L'envoi d'e-mails, tant qu'il est désactivé, est un `OK`. `pip-audit` est une information : une vulnérabilité de dépendance est une `ATTENTION`, jamais un `ÉCHEC`.

## Sécuriser l'accès

Apache écoute sur le port 8090 de toutes les interfaces. Uvicorn reste sur `127.0.0.1:8001`. Le défaut de `ALLOWED_NETWORKS` est `195.200.200.0/24 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.1` : le réseau du serveur, les plages privées et le serveur lui-même. Si la ligne est absente, `update.sh` détecte le réseau réel (`ip -4 addr`), l'ajoute à ce défaut s'il n'y est pas, et l'affiche. Si la ligne existe déjà, elle n'est jamais réécrite ; un avertissement signale un réseau de serveur absent. `0.0.0.0/0` et toute plage publique autre que le réseau du serveur arrêtent `update.sh`.

Pour un autre site ou un VPN, ajoutez son sous-réseau à la ligne existante, par exemple `10.50.0.0/16`, puis relancez `update.sh`. Une adresse hors liste reçoit un refus 403.

Si un pare-feu local est actif et ne mentionne pas le port 8090, `check.sh` affiche la commande `ufw` à lancer. Il ne modifie pas le pare-feu.

`HTTPS_ENABLED` vaut `non` par défaut : le port 8090 reste en HTTP et l'administrateur voit le bandeau « Connexion non chiffrée ». Pour passer en HTTPS, générez un certificat auto-signé ou déposez celui de l'organisation :

```bash
sudo bash /opt/glpi-maj-web/deploy/https.sh
```

Le script écrit `/etc/glpi-maj-web/tls/certificat.pem` et `cle.pem`. Il ne modifie pas `config.env`. Ajoutez ensuite `HTTPS_ENABLED=oui`, `HTTPS_CERT` et `HTTPS_KEY`, puis relancez `update.sh`. Le cookie de session devient `Secure`, l'en-tête HSTS est envoyé et HTTP/2 est activé. Si `HTTPS_ENABLED=oui` mais que le certificat ou la clé manque, le port reste en HTTP et un avertissement est affiché.

Les réponses portent `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` et une politique de contenu qui n'autorise que les scripts servis par l'application (htmx et Chart.js). `/docs`, `/redoc` et `/openapi.json` répondent 404.

## Fréquences

`AUTO_CHECK_HOURS` (défaut `1`) relit le parc en mode incrémental : seuls les postes nouveaux ou modifiés sont redemandés à GLPI, puis le classement de tous les postes est recalculé avec les sources déjà en cache. `0` coupe la vérification automatique. Au démarrage du serveur, ce passage n'a lieu que si la dernière vérification réussie est plus ancienne que ce délai.

Les sources ont leur propre délai. Un échec conserve les données précédentes (« source non actualisée ») et est retenté au passage suivant, trois fois de suite au plus, puis au délai normal.

| Source | Réglage | Défaut |
| --- | --- | --- |
| CERT-FR | `REFRESH_CERTFR_HOURS` | 4 |
| CISA KEV | `REFRESH_KEV_HOURS` | 6 |
| Debian Security Tracker | `REFRESH_DEBIAN_HOURS` | 12 |
| MSRC | `REFRESH_MSRC_HOURS` | 24 |
| EPSS | `REFRESH_EPSS_HOURS` | 24 |
| winget | `WINGET_MAX_AGE_HOURS` | 24 |
| GitHub Releases | `REFRESH_GITHUB_HOURS` | 24 |

GitHub Releases fonctionne sans jeton : au plus 60 appels par heure, en lisant `X-RateLimit-Remaining` et `X-RateLimit-Reset`, avec des requêtes conditionnelles (ETag). Les logiciels installés sur le plus de postes passent d'abord, puis les caches les plus anciens. Aucun appel n'est fait si Winget, MSRC, CERT-FR ou Debian couvre déjà le logiciel. L'écran Sources indique les appels restants. Les notes MITRE ne sont demandées que pour une CVE nouvelle ou encore sans score. Le bouton « Lancer une vérification » ne change pas. Sur l'écran Sources, « Actualiser maintenant » ignore le délai d'une source, pour un technicien ou un administrateur, et laisse une ligne d'audit.

## Vérification automatique

`AUTO_CHECK_HOURS` (défaut `1`) lance une vérification une minute après le démarrage du serveur, puis toutes les heures. `0` ou une valeur vide la désactive. Le bandeau « Vérification automatique terminée le … (heure GMT) » s'affiche ensuite sur les pages. `python -m app.cli verifier` ne démarre rien si une vérification est déjà en cours. L'ancien réglage `AUTO_CHECK_TIME` n'est plus une heure fixe : une ligne vide continue de désactiver le minuteur.

`WEB_WORKERS` (défaut `2`) est le nombre de processus Uvicorn. `TACHES_EXTERNE=oui`, posé par le service web, met la vérification, le rafraîchissement des sources, le forçage, l'historique MSRC, les exports lourds et les courriels dans une file. Le service `glpi-maj-web-taches` la vide. Une tâche sans nouveau battement depuis 15 minutes est un échec. Au redémarrage, une tâche restée en cours est marquée interrompue. Sans ce service (tests, lancement manuel), le processus web exécute encore la vérification lui-même. Les appels externes ont 5 secondes pour se connecter et 30 secondes pour répondre. Après trois échecs, une source reste coupée pendant son délai normal. Les objectifs de temps sont dans `docs/PERFORMANCE.md`.

## Restauration

`sudo bash /opt/glpi-maj-web/deploy/restore.sh /var/backups/glpi-maj-web/glpi-maj-AAAAMMJJ-HHMMSS.db` arrête le service, remplace la base par la sauvegarde choisie, puis redémarre le service. L'ancienne base est copiée à côté, avec le suffixe `.avant-restauration`.

## Mise à jour

Depuis le clone d'origine enregistré dans `/etc/glpi-maj-web/repo_root` :

```bash
sudo bash /opt/glpi-maj-web/deploy/update.sh
```

La commande fait un `git pull --ff-only`, recopie le dossier de l'application, réinstalle les dépendances, migre la base et redémarre le service. `config.env` n'est pas écrasé.

## Sauvegarde et restauration

Un timer systemd copie la base chaque jour dans `/var/backups/glpi-maj-web/`, contrôle `PRAGMA integrity_check` et supprime les copies de plus de 30 jours. `BACKUP_COPY_DIR` reçoit une deuxième copie. Un échec prévient l'administrateur.

```bash
sudo systemctl start glpi-maj-web-backup.service
sudo journalctl -u glpi-maj-web -u glpi-maj-web-backup
```

Pour restaurer une copie :

```bash
sudo systemctl stop glpi-maj-web
sudo -u glpimaj sqlite3 /var/lib/glpi-maj-web/glpi-maj.db \
  ".restore '/var/backups/glpi-maj-web/glpi-maj-AAAAMMJJ-HHMMSS.db'"
sudo systemctl start glpi-maj-web
```

## Désinstallation

```bash
sudo bash /opt/glpi-maj-web/deploy/uninstall.sh
```

Le service, le timer et le VirtualHost de cette application sont retirés. GLPI et le port 8080 ne sont pas modifiés. La base, les sauvegardes et `config.env` restent en place. Ajoutez `--purge` pour les supprimer aussi.

## Clé GitHub, plus tard

Les collectes fonctionnent sans clé. Une clé augmente seulement le quota GitHub.

- **GitHub** : créer un jeton classique sur <https://github.com/settings/tokens> (aucun droit sur les dépôts privés n'est nécessaire pour les dépôts publics), puis le coller dans `GITHUB_TOKEN`.

Laissez le champ vide pour conserver l'accès anonyme. Redémarrez le service après modification.

## Dépannage

- **ERROR_NOT_ALLOWED_IP** : le client API `glpi-maj-web` n'autorise pas l'adresse qui l'appelle. N'autorisez que `127.0.0.1` et `::1`, et n'interrogez pas GLPI depuis un autre poste.
- **ERROR_APP_TOKEN_PARAMETERS_MISSING** : `GLPI_APP_TOKEN` est vide ou ne correspond pas au client API. Régénérez le jeton et recopiez-le.
- **ERROR_GLPI_LOGIN_USER_TOKEN** : `GLPI_USER_TOKEN` est refusé, ou la connexion par jeton externe n'est pas activée. Vérifiez aussi que le compte `api-maj` n'est pas désactivé.
- **ERROR_RIGHT_MISSING** : le profil ouvert par la session API ne peut pas lire les ordinateurs, leur système ou leurs logiciels. Sur `api-maj`, le profil par défaut doit être Super-Admin, récursif, sur l'entité racine.
- **Port occupé** : `ss -tlnp` montre qui écoute sur 8001 ou 8090. L'installation s'arrête avec le numéro du port. Ne libérez pas 8080 pour cette application.
- **Source injoignable** : la page Sources et la fin de `install.sh` nomment la source. Vérifiez le pare-feu sortant et, s'il y a un proxy, `HTTPS_PROXY`. La dernière réponse connue reste utilisée.
- **Droits** : le rôle `lecture` consulte, `technicien` lance une vérification et met à jour le suivi, `admin` modifie les paramètres et les comptes. Un compte technique GLPI doit rester en Observer récursif : un profil sans lecture des logiciels produit des postes « sans logiciel ».

## Parc d'exemple

Les vingt postes couvrent les cas suivants. La répartition (critique, important, faible, à vérifier, non évalué, à jour) a pour somme le nombre de postes analysés.

| Poste | Cas | Priorité |
| --- | --- | --- |
| PC-COMPTA-01 | Logiciels courants, inventaire ancien | À jour |
| PC-COMPTA-02 | Windows, un cumul de retard | Important |
| PC-RH-01 | Windows 11 25H2 plus ancien que l'historique connu | Critique |
| PC-RH-02 | Windows 10 | Critique |
| PC-DIR-01 | Windows Server 2012, fin de support | Critique |
| PC-DIR-02 | Windows Server 2022, un cumul de retard | Important |
| PC-JUR-01 | Office 2021 | Critique |
| PC-JUR-02 | Build Windows sans révision | Important |
| PC-INFO-01 | KEV ancienne dans la plage Chrome | Critique |
| PC-INFO-02 | Windows, deux cumuls de retard | Critique |
| PC-INFO-03 | Java 8 public | Critique |
| PC-MAINT-01 | Advanced IP Scanner | Important |
| PC-MAINT-02 | Correspondance sous le seuil | À vérifier |
| PC-LAB-01 | Windows, trois cumuls de retard | Critique |
| PC-LAB-02 | VLC en retard, sans faille haute | Faible |
| SRV-FICHIERS | Debian 12, paquet openssl vulnérable | Critique |
| PC-ACCUEIL-01 | KEV ancienne sans plage ni version corrigée | À vérifier |
| PC-ACCUEIL-02 | Faux positif sur WinRAR courant | À jour |
| PC-STOCK-01 | Aucun logiciel remonté | Non évalué |
| PC-STOCK-02 | Risque accepté sur Brave courant | À jour |

Les bulletins CERT-FR, les scores EPSS, l'historique MSRC et le cache Debian sont enregistrés avec le parc. Ils ne sortent pas du mode démo.

## Plan d'action

Chaque poste affiche ses actions, regroupées quand une mise à jour corrige plusieurs failles. L'ordre suit la faille exploitée, puis la priorité, puis le score de 0 à 100. Ce score et les délais se règlent dans Paramètres. Un serveur est Haute par défaut. Le délai d'un poste Vital ou accessible depuis l'extérieur est divisé par deux. Un technicien copie la commande, télécharge un script à relire (il n'est jamais lancé) ou une fiche PDF. « Marquer comme fait » reste en attente jusqu'au prochain inventaire. L'administrateur peut remplacer un guide ; le lien doit être https et déjà connu. Une version corrigée lue dans GLPI retire l'action du plan et l'écrit dans l'historique, acteur « système ».

## Exceptions et indicateurs

Un risque accepté porte un motif, un responsable et une durée d'au plus `RISQUE_MAX_JOURS` (90). À l'échéance, la faille redevient ouverte et l'historique note la décision du « système ». Un faux positif porte un motif et une revue à `FAUX_POSITIF_REVUE_JOURS` (180) : il reste écarté. La page Indicateurs suit la conformité, la couverture, l'âge des failles, les retards et les corrections. Ces totaux du jour restent même si les anciennes vérifications sont effacées. Le rapport de direction est un PDF court, mensuel et à la demande. Le classeur Excel reste le rapport technique.

## Inventaire et politique

La page Qualité signale un contact agent ancien, un poste sans logiciel ni système, un doublon de nom ou de numéro de série, un système non reconnu et un agent GLPI plus ancien que les autres. Ce sont des constats. La politique logicielle, réservée à l'administrateur, propose des exemples désactivés : les cocher crée une action « Désinstaller » ou une version minimale, même sans CVE. La liste autorisée reste une information. Le fil Changements compare les deux dernières vérifications.

## Notifications

La cloche est active par défaut. Elle se met à jour sans recharger la page et garde les événements 90 jours. Une faille exploitée ou une alerte CERT-FR qui touche le parc ouvre le mode crise : bandeau rouge, page des postes triés par score, campagne d'un jour. Le courriel SMTP est désactivé (`SMTP_ENABLED=non`). Sans serveur, rien n'est envoyé et le centre continue. La synthèse part au premier passage de vérification dont l'heure GMT atteint `SMTP_DIGEST_HOUR` (7). Les messages ne portent que le poste, le service, le logiciel, la CVE et un lien interne.

## Limites

- Un poste n'est jamais classé « à jour » par défaut. Sans fait contrôlable, il est « non évalué » ou « à vérifier ».
- Le Security Tracker Debian ne fournit pas le CVSS. Sans score, sans KEV et sans EPSS, le paquet est traité comme une CVE sans note.
- Windows Server 2022 « version 23H2 » n'est pas comparé au build LTSC 20348.
- Une correspondance sous le seuil de `MATCH_THRESHOLD` (85) ne crée une action « à vérifier » que si le logiciel est par ailleurs en retard ou cité par un bulletin.
- Les heures affichées sont en GMT, sans conversion vers un fuseau local. Le décalage civil peut changer dans l'année.

## Choix techniques

- **HTTP interne.** Les cookies sont `HttpOnly` et `SameSite=Strict`. L'attribut `Secure` est posé lorsque `HTTPS_ENABLED=oui`, ou lorsque `SESSION_COOKIE_SECURE=1`. Sans HTTPS, l'administrateur voit « Connexion non chiffrée ».
- **Comptes.** Mot de passe de 12 caractères au minimum, refus d'un mot courant. Cinq échecs verrouillent le compte 15 minutes. La session expire après `SESSION_HOURS` (8) ou après `SESSION_IDLE_MINUTES` (30) sans activité. L'administrateur déconnecte toutes les sessions depuis Paramètres. La double authentification est obligatoire pour un administrateur et facultative sinon. Les codes de secours ne s'affichent qu'une fois. Le journal d'audit s'ajoute seulement et s'exporte en CSV.
- **Verrouillage.** Cinq échecs de connexion bloquent le compte 15 minutes. Les sessions sont stockées en base, ce qui permet la déconnexion et l'invalidation.
- **Premier admin.** `install.sh` lit `ADMIN_USER` et `ADMIN_PASSWORD`. Sans mot de passe, il en génère un et l'affiche une seule fois. `python -m app.cli create-admin` reprend le même rôle.
- **Configuration.** Un chargeur de la bibliothèque standard lit `config.env`, puis les variables d'environnement l'emportent. `HTTPS_PROXY` est honoré par httpx. Le fichier d'exemple est versionné ; le fichier réel est en `chmod 600` et ignoré par Git.
- **Règles de travail.** `.cursor/rules/projet.mdc` rappelle l'architecture, les commandes, le classement et les règles de modification. Il s'applique à chaque session.
- **Base.** SQLite `glpi-maj.db` dans `/var/lib/glpi-maj-web/`, chemin surchargeable pour les tests. L'URL absolue s'écrit `sqlite:////var/lib/glpi-maj-web/glpi-maj.db` (les trois slashs du schéma, plus celui du chemin). Migrations Alembic, une révision par grande étape. Mode WAL activé à chaque connexion.
- **Vérifications.** La collecte des sources et la lecture du parc se lancent à la main, depuis les pages Sources et Postes. `AUTO_CHECK_HOURS` ajoute un passage au démarrage du serveur, puis toutes les heures.
- **Mode démo.** `DEMO_MODE=auto` est actif lorsque `GLPI_APP_TOKEN` et `GLPI_USER_TOKEN` sont vides. Vingt postes, les sources simulées et une vérification précédente sont enregistrés. Le bandeau « DONNÉES D'EXEMPLE » reste affiché tant qu'un jeton GLPI est vide.
- **Versions.** Comparateur maison par tuples numériques : builds Windows (`26300.9974`), Java (`8u511` et `1.8.0_511`), versions à quatre composants. Les formats non reconnus, dont « voir site », sont ignorés pour l'action de version.
- **Manifests winget.** Lecture de la clé `PackageVersion` sans PyYAML. Clone superficiel `git clone --depth 1 --filter=blob:none --sparse`, puis sparse-checkout du seul dossier du paquet `manifests/{lettre}/{éditeur}/{paquet}`. Une commande git qui dépasse cinq minutes est abandonnée. Les flux RSS et Atom sont lus avec `xml.etree`, sans `feedparser`.
- **Sources retenues.** winget, GitHub Releases, MSRC et CERT-FR. Les fins de support (Windows 10 et anciennes versions d'Office) viennent du référentiel local, pas d'endoflife.date. NVD, CISA KEV et les flux d'éditeurs ne sont plus interrogés.
- **Limites d'API.** CERT-FR : les deux index une fois par jour. La page Sécurité liste les avis et les alertes des 120 derniers jours, liés au parc ou non, triés en rançongiciel, matériel et logiciel. L'affichage « Liés au parc » ne garde que les bulletins qui citent nommément un système ou un logiciel installé : le mot « Windows » seul ne retient pas Windows 10 ni Windows 11. Chaque avis ou alerte liste les postes dont la version installée tombe dans la plage du bulletin ; sans plage, tous les postes qui ont le logiciel cité sont listés. « Me concerne » suit ensuite ce sujet même s'il n'est pas installé. La page Me concerne n'affiche que le dernier bulletin de chaque sujet suivi, qu'il concerne le parc ou non. À chaque lecture des sources, un bulletin plus récent remplace l'ancien, et une fiche clôturée par le CERT-FR est signalée. L'historique d'un poste garde chaque changement de version constaté entre deux collectes, et chaque suivi enregistré par un administrateur ; il n'est pas effacé avec les anciennes vérifications. Cette liste est enregistrée dès la lecture des index : une fiche CVE inaccessible ne la vide pas, et la page se remplit pendant la mise à jour des sources. Pour les logiciels du parc, un seul bulletin par logiciel est retenu, le plus récent, et une seule CVE. Sa note CVSS est lue sur la fiche CVE (une requête) et affichée en Critique, Important, Moyenne ou Faible. Une alerte CERT-FR reste Critique. MSRC : le document du mois n'est relu qu'une fois par jour. GitHub Releases : au plus une requête par produit et par jour UTC, avec ETag ; un dépôt absent n'arrête pas les autres. La clé GitHub reste vide par défaut. La liste des ordinateurs GLPI ne développe plus tous les liens : seul le nom du service est résolu.
- **Versions de référence.** Le référentiel de secours est chargé au premier démarrage et conservé comme plancher : pour Reader, Java 8 et Photoshop, la comparaison reste stricte (`gt`) tant que la version publiée ne dépasse pas ce plancher, puis devient `ge` sur la version obtenue. Les titres des actions Windows, Office et Advanced IP Scanner sont intégrés au moteur.
- **Suivi des actions.** La clé stable est `glpi_id:kind:slug`. L'état, le technicien, la date et le commentaire survivent aux vérifications suivantes.
- **« Tout est à jour ? ».** Oui seulement si le poste n'a ni action critique, ni importante, ni faible, ni « à vérifier », ni « non évalué ». Un serveur Debian dont les paquets ne sont pas contrôlés, et un poste sans logiciel remonté, sont « non évalué » : ils ne sont pas à jour. Le tableau de bord répartit les postes en critique, important, faible, à vérifier, non évalué et à jour ; la somme égale les postes analysés. Chaque changement de statut d'une faille est conservé (ancien statut, nouveau statut, commentaire, compte, date GMT), y compris le passage automatique en corrigé par le compte « système ». Le journal d'audit, réservé à l'administrateur, reprend ces décisions, les actions faites, les alias, les forçages de source, les paramètres et les comptes.
- **Interface.** htmx 2.0.4 et Chart.js 4.4.6 sont copiés dans `app/web/static/vendor/`. Le PDF A4 paysage utilise DejaVu Sans, copié dans le dépôt, en plus du paquet `fonts-dejavu` installé sur le serveur.
- **Service.** Uvicorn est lancé par `sh -c` pour développer `$APP_PORT` lu dans `EnvironmentFile`. `PYTHONDONTWRITEBYTECODE=1` évite d'écrire des fichiers `.pyc` sous `ProtectSystem=strict`. Le fuseau du service est `UTC` : les heures affichées sont en GMT.
- **Mise à jour du code.** Le clone Git est noté dans `/etc/glpi-maj-web/repo_root` et le dossier de l'application dans `app_dir`. `update.sh` fait `git pull` puis `rsync`. `uninstall.sh` laisse `/var/lib/glpi-maj-web` et les sauvegardes, sauf avec `--purge`.
- **Dépendances.** FastAPI, Uvicorn, SQLAlchemy 2, Alembic, httpx, bcrypt, openpyxl, reportlab, Jinja2, python-multipart, pytest, versions épinglées dans `requirements.txt`. Python 3.11. Pas de Node.js, pas de CDN, pas de Docker.
- **Intouchable.** Le VirtualHost GLPI, l'application du port 8080, et toute source DGSSI.

## Correspondances, versions et fraîcheur

Le nom GLPI est comparé sans perdre l'original : minuscules, accents, architecture, langue et numéro collé au nom. La cascade est l'identifiant Winget ou CPE, puis les alias (`app/data/aliases.json` et la table, modifiables sans redeployer le moteur), puis le nom exact, puis une approximation. Sous le seuil `MATCH_THRESHOLD` (85), le statut est « à vérifier » et ne rend pas le poste critique ou important à lui seul. Une validation sur la page Correspondances alimente les alias.

Les versions se comparent par nombres, y compris beta, rc et ESR. Une version illisible devient « version inconnue » et n'est jamais à jour. Les plages « antérieures à », « jusqu'à » et « de X à Y » restent attachées aux CVE. Le bulletin le plus récent est relu, et les CVE qu'il ne couvre plus sont conservées.

Le remplacement des bulletins valide le format puis écrit la liste et le catalogue dans une seule transaction. `BULLETIN_MIN_COUNT` est un plancher absolu. `BULLETIN_MIN_RATIO` (0,8) refuse aussi un index plus petit que cette part du nombre déjà en cache pour la même source. Un administrateur peut forcer ce remplacement une fois depuis la page Sources : la confirmation est demandée, et le compte, l'heure GMT et les nombres avant et après sont journalisés. Si CERT-FR ou Microsoft ne répond pas, ou si cet index est refusé, les données précédentes restent, avec le message « source non actualisée, données du JJ/MM/AAAA HH:MM GMT ».

Une CVE dans CISA KEV, avec un CVSS d'au moins 7, ou sans note, reste prise en compte quel que soit son âge, à condition que la version installée soit dans sa plage quand une plage est connue. Les autres CVE ne créent une action que si la date du bulletin a moins de `CVE_MAX_AGE_DAYS` jours (365 ; 0 supprime la limite). L'explication indique si le score vient du conteneur CNA ou ADP-CISA.

Un build Windows sans révision (par exemple 10.0.26300) donne « version inconnue » pour le correctif et n'est jamais à jour. Chaque cumul MSRC rencontré est conservé par branche dans la table `msrc_builds`. Au premier passage, ou lorsqu'une branche a moins de `MSRC_HISTORY_MONTHS` (12) mois, les bulletins mensuels de cette fenêtre sont lus sur la même API MSRC et le build le plus élevé de chaque branche est enregistré, sans doublon. Un échec est journalisé et retenté à la vérification suivante, sans l'interrompre. La page Sources indique le nombre de mois connus par branche. Le retard se compte sur cette liste : un build plus ancien que le plus ancien cumul connu est critique (« retard supérieur à l'historique connu ») ; sinon deux cumuls de retard, ou plus, sont critiques et un seul est important. Pendant `WINDOWS_PATCH_GRACE_DAYS` (14) jours après la publication du dernier cumul, ce dernier n'est pas exigé et la comparaison se fait avec le cumul précédent. Une CVE sans plage lisible est comparée à la version corrigée du bulletin quand elle est citée. Si ni la plage ni la version corrigée ne sont connues et que le bulletin dépasse `CVE_MAX_AGE_DAYS`, l'action est « à vérifier », même si la CVE est dans KEV. Winget se met à jour par `git pull` lorsque le cache dépasse `WINGET_MAX_AGE_HOURS` (24 h), pas pendant le remplacement des bulletins. Le tableau de bord affiche la fraîcheur de CERT-FR, Microsoft, Winget et MITRE.

Windows Server 2016, 2019, 2022 et 2025 sont reconnus par le nom, la version ou le build et comparés au correctif MSRC de leur branche, avec les mêmes règles que Windows 11 (délai de grâce, un cumul important, deux cumuls, KEV ou retard hors historique critique). Windows Server 2008, 2012 et 2012 R2 sont en fin de support et critiques. Une édition serveur non reconnue est « à vérifier ».

Si GLPI remonte les paquets d'un Debian, ils sont comparés au [Debian Security Tracker](https://security-tracker.debian.org/tracker/data/json), mis en cache `DEBIAN_TRACKER_HOURS` heures (24). Un paquet dont le correctif est plus récent est classé selon KEV, CVSS et EPSS. Le tracker ne fournit pas le CVSS : sans score, sans KEV et sans EPSS, la faille est traitée comme une CVE sans note. Sans paquets, ou si le tracker est indisponible et qu'aucun cache n'existe, le serveur reste « non évalué ».

Microsoft 365 Apps est comparé au canal Current, Monthly Enterprise ou Semi-Annual lorsque le canal est lisible dans le nom. Sinon, la comparaison utilise le build le plus ancien encore connu parmi ces canaux.

Le fichier `app/referentiel/fins_de_support.json` liste les produits hors support. Chaque entrée a une `cle`, un `nom`, une date `fin` au format AAAA-MM-JJ (GMT) et des `indices` cherchés dans le nom GLPI. L'indice ne correspond pas s'il est suivi d'un chiffre. Une date future n'est pas encore une fin de support. Le fichier couvre Windows 10 (Windows 11 a une date future, donc pas encore une fin de support), Windows Server 2008, 2012 et 2012 R2, SQL Server hors support, Office 2013, 2016, 2019 et 2021, Java 8 public, Adobe Reader XI et DC Classic, ainsi que les branches PHP et Python hors support. Modifier une date dans ce fichier suffit : aucun changement de code. Ces produits sont critiques.

Une CVE sans note est au moins importante (`UNKNOWN_CVE_SEVERITY`). Une présence dans CISA KEV est critique. EPSS est lu par petits lots et n'arrête pas la vérification. Un contact agent ou une mise à jour d'inventaire plus vieux que `INVENTORY_STALE_DAYS` (15 jours) affiche « inventaire ancien », y compris sur un poste à jour. Un faux positif ou un risque accepté, avec commentaire, ne revient pas pour le même logiciel, la même version et la même CVE.

## Tests

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pytest
```

Les tests utilisent une base SQLite temporaire, le parc démo et des réponses JSON enregistrées. Ils ne contactent ni le réseau interne ni les API réelles. L'installation Debian n'est pas exécutée : seuls la syntaxe des scripts et le contrôle des ports sont vérifiés.
