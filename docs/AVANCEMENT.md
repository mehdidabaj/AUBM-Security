# Avancement des phases

Tag de départ sur `main` : `sauvegarde-avant-phases` (commit `ab5d54a`).

Décision de départ : la pull request #8 était déjà fusionnée dans `feature/glpi-maj-web` (`fc02bd1`), pas dans `main`. GitHub n'accepte pas de nouveaux commits sur une pull request fusionnée. `main` ne contenait pas les pull requests 4 à 8. L'étape A emporte donc cet arbre, puis l'historique MSRC. Le comportement retenu est celui déjà testé sur `feature/glpi-maj-web`.

| Étape | État | Pull request | Commit dans main |
| --- | --- | --- | --- |
| 0 — tag et ce fichier | fait | — | — |
| A — fin de la phase 1 | fait | [#10](https://github.com/mehdidabaj/AUBM-Security/pull/10) | `7c4ef7e` |
| B — classement et traçabilité | fait | [#11](https://github.com/mehdidabaj/AUBM-Security/pull/11) | `fdb99b6` |
| C — couverture | fait | [#12](https://github.com/mehdidabaj/AUBM-Security/pull/12) | `bf43221` |
| D — exploitation et sécurité | fait | [#13](https://github.com/mehdidabaj/AUBM-Security/pull/13) | `2686aba` |
| E — parc d'exemple et documentation | fait | [#14](https://github.com/mehdidabaj/AUBM-Security/pull/14) | `a42ad98` |
| F — nettoyage du code | fait | [#15](https://github.com/mehdidabaj/AUBM-Security/pull/15) | `be7c519` |
| G — règles permanentes | fait | [#16](https://github.com/mehdidabaj/AUBM-Security/pull/16) | `112cb1a` |
| H — test virtuel | fait | [#17](https://github.com/mehdidabaj/AUBM-Security/pull/17) | `250a78d` |
| I — branches et clôture | fait | pull request de cette branche | squash « Étape I » |
| F1 — accès et HTTPS | fait | [#20](https://github.com/mehdidabaj/AUBM-Security/pull/20) | `a3cbec9` |
| F2 — fréquences | fait | [#21](https://github.com/mehdidabaj/AUBM-Security/pull/21) | `e1ddada` |
| F3 — déploiement sûr | fait | [#22](https://github.com/mehdidabaj/AUBM-Security/pull/22) | `c4475f3` |
| F4 — retour en arrière | fait | [#23](https://github.com/mehdidabaj/AUBM-Security/pull/23) | `3cd7d85` |
| F5 — contrôle après déploiement | fait | [#24](https://github.com/mehdidabaj/AUBM-Security/pull/24) | `3d3f223` |
| F6 — corrections diverses | fait | [#25](https://github.com/mehdidabaj/AUBM-Security/pull/25) | `f253673` |
| F7 — test virtuel et clôture | fait | [#26](https://github.com/mehdidabaj/AUBM-Security/pull/26) | `1de04ef` |
| 1 — accès réseau (prompt maître) | fait | [#27](https://github.com/mehdidabaj/AUBM-Security/pull/27) | `0d8c5a6` |
| 2 — GitHub sans jeton | fait | [#28](https://github.com/mehdidabaj/AUBM-Security/pull/28) | `776c070` |
| 3 — contrôle GLPI, courriel, pip-audit | fait | [#29](https://github.com/mehdidabaj/AUBM-Security/pull/29) | `ef13c6e` |
| 4 — détection et classement | fait | [#30](https://github.com/mehdidabaj/AUBM-Security/pull/30) | `e2980fd` |
| 5 — design | fait | [#31](https://github.com/mehdidabaj/AUBM-Security/pull/31) | `5776073` |
| 6 — performance | fait | [#32](https://github.com/mehdidabaj/AUBM-Security/pull/32) | `05a60b6` |
| 7 — plan et guides | fait | [#33](https://github.com/mehdidabaj/AUBM-Security/pull/33) | `b1e7686` |
| 8 — corrections | en cours | pull request de cette branche | squash « Étape 8 » |

## Décisions

- Un build plus ancien que le plus ancien cumul exigé de sa branche est critique (« retard supérieur à l'historique connu »). Pendant le délai de grâce, le dernier cumul publié n'est pas encore exigé.
- `MSRC_HISTORY_MONTHS` vaut 12. Un échec de l'API MSRC est journalisé et n'interrompt pas la vérification.
- Aucune modification du serveur de production.
- Aucun workflow d'intégration continue n'existe dans le dépôt. La porte de fusion est `python3 -m pytest -q`. Un statut CI « indisponible » n'est pas un échec.
- « À jour » exige l'absence de critique, d'important, de faible, d'à vérifier et de non évalué. Un serveur Debian sans contrôle des paquets et un poste sans logiciel sont non évalués. L'historique des décisions est une table ajoutée ; la table courante garde le dernier état. Le passage automatique en corrigé est signé « système ».
- Le compteur d'actions compte aussi les actions « non évalué », puisqu'elles ne sont plus de sévérité « autre ».
- Windows Server 2022 « version 23H2 » n'est pas mélangé au build LTSC 20348. Une édition serveur non reconnue est « à vérifier ».
- Le Security Tracker ne fournit pas le CVSS. Sans score, sans KEV et sans EPSS, le paquet est classé comme une CVE sans note. Un paquet vulnérable sans version corrigée est « à vérifier ».
- Microsoft 365 sans canal lisible est comparé au build le plus ancien des canaux connus.
- `DEBIAN_TRACKER_URL` et `DEBIAN_TRACKER_HOURS` (24). Au démarrage, une source nouvelle est cochée.
- `ALLOWED_NETWORKS` absent : `195.200.200.0/24` et les plages privées. Le réseau détecté par `ip -4 addr` (hors loopback et ponts Docker) est ajouté à ce défaut s'il n'y est pas, et affiché. Une ligne déjà écrite n'est jamais modifiée : on avertit seulement si le réseau du serveur en est absent. `0.0.0.0/0` et une plage publique qui n'est pas le réseau du serveur arrêtent `update.sh`. Le pare-feu local n'est pas modifié : `check.sh` propose la commande s'il est actif et ne mentionne pas le port 8090. Aucune branche Teams, Power Automate ou de retrait de GitHub n'existait.
- `style-src` n'autorise plus les styles en ligne. La barre de progression utilise des classes, et les données du graphique sont dans un attribut. Contrôle Apache du 1er décembre 2026, 22:33 GMT : 200 depuis 195.200.200.10, 10.1.2.3, 172.16.5.5, 192.168.1.9 et 127.0.0.1 ; 403 depuis 203.0.113.10, avec les en-têtes et sans `unsafe-inline`.
- `HTTPS_ENABLED=oui` sans certificat ou clé lisible laisse le port en HTTP et avertit, pour ne pas couper le service. HSTS (`max-age=31536000`, sans `includeSubDomains`) n'est envoyé que lorsque le certificat est réellement servi. Le cookie `Secure` est posé si HTTPS est actif ou si `SESSION_COOKIE_SECURE=1`.
- `/docs`, `/redoc` et `/openapi.json` sont toujours fermés : l'application créée est celle de production. `style-src 'unsafe-inline'` reste autorisé pour la barre de progression déjà écrite en attribut `style`.
- `AUTO_CHECK_HOURS` vaut 1. La vérification horaire relit GLPI en incrémental et recalcule tous les postes avec le cache. Au démarrage, elle ne part que si la dernière réussite est plus ancienne que ce délai (au plus égal : on ne relance pas). `0` ou vide désactive, sans avertissement si la valeur `1` est déjà dans `config.env`.
- Jetons GLPI absents : `check.sh` dit ATTENTION « parc d'exemple affiché », ce n'est pas un ÉCHEC. Jetons présents : une session est ouverte puis fermée (5 secondes). Un refus est un ÉCHEC. L'envoi d'e-mails désactivé est un OK. `pip-audit` est une information : absent ou vulnérable donne une ATTENTION, jamais un ÉCHEC. Un poste non évalué reste une ATTENTION.
- Les heures restent libellées « heure GMT ». Aucun texte ne les présente comme l'heure civile d'un fuseau, celui-ci pouvant changer dans l'année. La fiche d'un poste non évalué reprend l'explication déjà calculée et conseille d'activer l'inventaire des logiciels, ou des paquets pour un système Debian ou Linux. Le bandeau « DONNÉES D'EXEMPLE » des exports était déjà lié à l'absence des jetons : le test le verrouille.
- Une migration qui échoue ne doit pas laisser le nouveau code sur une base à moitié migrée. `update.sh` appelle donc le retour en arrière dès que `alembic upgrade` échoue, avant le redémarrage. Le contrôle de santé en échec continue de faire la même chose.
- `rollback.sh` sans argument reprend le couple commit + sauvegarde de `dernier-deploiement.json`. Avec un tag, la sauvegarde retenue est la plus récente dont l'horodatage du nom n'est pas postérieur au commit : une base plus récente n'est pas ouverte par un code plus ancien. L'état courant est copié dans `glpi-maj-avant-retour-….db` avant le retour. `config.env` n'est pas modifié.
- `update.sh` exige 200 Mo libres, une sauvegarde du jour dont `PRAGMA integrity_check` vaut `ok`, un dépôt sans modification locale et aucune vérification `running` (attente de 10 minutes). Le commit d'avant la mise à jour et le fichier de sauvegarde sont écrits dans `dernier-deploiement.json`. Le contrôle de santé et le retour en arrière sont appelés dès que `check.sh` et `rollback.sh` sont en place (étapes F5 et F4).
- Les sources suivent `REFRESH_CERTFR_HOURS` 4, `REFRESH_KEV_HOURS` 6, `REFRESH_DEBIAN_HOURS` 12, `REFRESH_MSRC_HOURS` 24, `REFRESH_EPSS_HOURS` 24, `REFRESH_GITHUB_HOURS` 24. `WINGET_MAX_AGE_HOURS` reste 24. Les notes MITRE ne sont pas reprogrammées : seulement une CVE nouvelle ou sans note. Un échec est retenté aux trois passages suivants, puis au délai normal. « Lancer une vérification » continue de remplacer les bulletins comme avant ; le passage automatique, lui, respecte ces délais.
- Un HTTP 429 de GitHub attend le délai annoncé puis réessaie. L'échec conserve le cache. Sans jeton, 60 appels par heure au plus, lus dans `X-RateLimit-Remaining` et `X-RateLimit-Reset`. Les postes les plus nombreux passent d'abord. Winget, MSRC, CERT-FR ou Debian déjà frais pour un logiciel évitent l'appel. L'écran Sources affiche les appels restants.
- Étape 4 : la correspondance, les versions, l'âge des CVE, la bascule des bulletins, l'historique MSRC, Microsoft 365 et Debian étaient déjà conformes. Le référentiel local gagne Windows 10 (fin 2025-10-14), Windows 11 (date future, donc sans effet) et Office 2021 (fin 2026-10-13). Une date se change dans le fichier, sans code. La migration Windows 10 vers Windows 11 reste l'action principale déjà testée.
- Étape 5 : variables CSS, thèmes clair et sombre, barre latérale par sections, recherche globale, fiches en onglets, badges identiques dans l'interface, le PDF et l'Excel. Le score 0-100 et les retards ne sont pas encore calculés : le tableau de bord le dit, et les postes sont classés par priorité. La cloche ouvre une liste vide en attendant les événements.
- Étape 8 : une nouvelle version non vulnérable sort du plan, des fiches, des scripts et des exports. Sans suivi marqué, l'historique dit « Corrigé automatiquement » ; avec un suivi, « Corrigé et confirmé ». L'acteur est « système » et la note porte la date d'inventaire. Seules les CVE disparues sont fermées. Un retour à une version vulnérable rouvre l'action (« réapparue après correction »). Un poste disparu, ou une version inchangée, n'est pas une correction. Un script ou une fiche déjà téléchargé est signalé s'il ne correspond plus au plan.
- Étape 7 : le plan trie d'abord les failles exploitées (KEV), puis la priorité. Le score 0-100 n'est pas calculé ici : il arrive à l'étape 9. « Marquer comme fait » est enregistré « en attente de confirmation » jusqu'à un inventaire plus récent. S'il reste vulnérable, l'alerte est « marquée faite mais toujours vulnérable ». Le script est généré et jamais lancé. Un lien de guide n'est accepté que s'il est vide ou https vers un domaine déjà connu.
- Étape 6 : la file est toujours écrite quand `TACHES_EXTERNE=oui`. Le service systemd le pose, donc le web répond et `glpi-maj-web-taches` exécute. Sans ce réglage, le fil déjà testé continue, pour que les tests n'attendent pas un service. Une vérification qui publie encore son avancement n'est pas coupée à 15 minutes : seules 15 minutes sans battement sont un échec. L'arrêt répond tout de suite ; une lecture déjà partie s'arrête au plus tard au bout du délai de 30 secondes. Les exports à l'écran restent directs. Le tableau de bord relit une synthèse tant que le parc et les suivis n'ont pas changé.
- Le bandeau « DONNÉES D'EXEMPLE » s'affiche tant qu'un des deux jetons GLPI est vide.
- Le parc d'exemple garde les noms déjà utilisés par les tests. Les cas nouveaux (KEV, cumuls, serveurs, Debian, correspondance douteuse, faux positif, risque accepté) sont portés par ces vingt postes. La somme de la répartition vaut 20.
- Revue : les requêtes passent par SQLAlchemy, les pages Jinja échappent le texte, les jetons GLPI ne sont envoyés que dans les en-têtes HTTP. Aucun correctif de comportement n'a été nécessaire.
- Nettoyage : import `include_low` inutilisé dans le moteur, import `compute_check` inutilisé dans un test, et une f-string sans variable. `itsdangerous` n'est importé nulle part : les sessions sont des jetons en base. Il est retiré. Les autres paquets restent, y compris `python-multipart`, exigé par les formulaires. Aucun secret (jeton, clé, mot de passe) dans l'arbre ni dans l'historique. L'exemple de configuration contient déjà l'adresse `195.200.200.16` ; elle est laissée. Le style Python est déjà uniforme ; un reformatage global n'a pas été appliqué.
- Les règles permanentes sont dans `.cursor/rules/projet.mdc`, mentionnées dans le README.
- Le test virtuel a tourné sur Ubuntu 24.04 avec Python 3.12.3 : ni conteneur Debian 12, ni Python 3.11, ni Apache. `install.sh` n'a pas été lancé sur la machine, parce qu'il installe des paquets et un service systemd. Les mêmes étapes (copie, venv, configuration, migration, Uvicorn) ont été rejouées dans `/tmp`. `systemd-analyze verify` signale seulement l'absence de `/opt/glpi-maj-web` sur cette machine.
- Les fusions dans `main` sont des squashes. `git branch --merged origin/main` ne voit donc pas les anciennes branches comme fusionnées. Elles sont conservées, avec leur dernier commit : `feature/glpi-maj-web` `fc02bd1`, `cursor/historique-msrc-9a3e` `d9b67a8`, `cursor/complements-detection-9a3e` `ba38619`, `cursor/detection-cve-windows-9a3e` `9e3dd58`, `cursor/failles-et-design-9a3e` `23ffc32`, `cursor/fiabilite-parc-9a3e` `efca113`. La pull request #9 est fermée sans fusion : son contenu est dans `7c4ef7e`.
