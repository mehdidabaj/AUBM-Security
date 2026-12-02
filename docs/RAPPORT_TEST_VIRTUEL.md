# Rapport du test virtuel

Rejoué le 1er décembre 2026, vers 22:20 GMT, sur la machine de l'agent (Ubuntu 24.04, Python 3.12.3). Python 3.11 n'est pas disponible. `install.sh` n'a pas été lancé : il installerait le service sur un hôte qui n'est pas le serveur. Les étapes utiles (copie du code, environnement virtuel, `config.env`, migration, Uvicorn sur `127.0.0.1`) ont été rejouées dans `/tmp/virtuel-f7`.

Cette machine n'a pas systemd comme processus 1. `systemctl restart` est donc impossible. `check.sh` a été lancé avec un `systemctl` de remplacement, comme le test unitaire, sur la base d'exemple réelle. Apache a été démarré avec `apache2ctl` pour le refus d'accès. `rollback.sh` exige root et systemd : la campagne a rejoué ses décisions (`retour.sh`), la restauration du code et de la base, puis le démarrage de l'ancienne application. `config.env` n'a pas été modifié.

| Test | Résultat | Durée | Détail |
| --- | --- | --- | --- |
| H1 — installation neuve | réussi | 2,7 s | Alembic à la révision `012`. Vingt postes d'exemple. Uvicorn répond sur `127.0.0.1:8765`. Le bandeau « DONNÉES D'EXEMPLE » est affiché. L'administrateur est créé. |
| H2 — migration d'une base existante | réussi | 2,6 s | Code du tag `sauvegarde-avant-phases` (révision `008`). Passage au code actuel par la copie d'`update.sh`. Deuxième passage identique. Révision `012`. Aucune ligne perdue. `config.env` inchangé. |
| H3 — scripts et avance rapide | réussi | 0,1 s | `bash -n` sur les 15 scripts de `deploy/`. `git pull --ff-only` simulé entre deux dépôts locaux. `systemd-analyze verify` retourne 1 uniquement parce que `/opt/glpi-maj-web` n'existe pas. |
| H4 — pages et rôles | réussi | 3,0 s | Admin, technicien et lecture. Tableau de bord, postes, fiche, par logiciel, correspondances, sécurité, me concerne et sources : 200. Paramètres et journal d'audit : 200 pour l'admin, 403 pour les deux autres. Aucun 500. Cinq échecs de connexion, le sixième indique le verrouillage. Cookies `HttpOnly` et `SameSite=Strict`. |
| H5 — vérification du parc d'exemple | réussi | 1,1 s | Critique 9, important 4, faible 1, à vérifier 2, non évalué 1, à jour 3. Somme 20. Arrêt puis relance : même répartition. |
| H6 — sources injoignables ou trop courtes | réussi | 0,1 s | CERT-FR, MSRC, Debian, GitHub, winget et KEV injoignables : la collecte se termine en `partial`, les caches restent, le message « non actualisée » est émis. Deux bulletins CERT-FR au lieu de 100 sont refusés. Les postes à jour restent 3. |
| H7 — Excel et PDF | réussi | 0,6 s | Feuilles « PC – actions à faire », « Plan d'action par PC », « Résumé », « Listes ». Le PDF fait 6 pages. Les deux fichiers contiennent « DONNÉES D'EXEMPLE », « À vérifier », « Non évalué » et le service Comptabilité. Le nom porte la date et l'heure GMT. |
| H8 — sauvegarde et restauration | réussi | 0,0 s | Copie SQLite par la même commande que `backup.sh`. Base modifiée, puis `restore.sh` réel. L'administrateur d'origine revient. La copie `.avant-restauration` garde la base modifiée. |
| H9 — 2 000 postes | réussi | 5,0 s | Vérification complète 3,0 s, incrémentale 1,0 s. Tableau de bord 0,13 s, liste des postes 0,23 s, fiche 0,00 s. Aucun écran au-delà de 2 s. |
| H10 — pytest | réussi | 41,4 s | 148 tests passent. Aucun workflow d'intégration continue : ce statut n'est pas un échec. |
| F — deux passages horaires | réussi | 0,1 s | GLPI est relu deux fois. Les sept sources restent en cache. Cinq heures plus tard, seule CERT-FR est due, pas MSRC. |
| F — dépôt modifié | réussi | 0,1 s | Modifications locales : arrêt, le commit ne bouge pas. `--force-reset` copie `code-local-20261201-2220.tar.gz`, puis le commit distant est déployé. Le contrôle suivant est propre. |
| F — sauvegarde absente ou corrompue | réussi | 0,0 s | Arrêt avec un message clair. Aucun fichier du dépôt n'est modifié. |
| F — migration en échec | réussi | 1,8 s | La migration `013` lève une erreur. Le retour automatique restaure le commit et la base d'avant. L'application répond. `config.env` est intact. |
| F — retour en arrière | réussi | 0,1 s | Sans argument : le commit et la sauvegarde du journal. Avec `sauvegarde-avant-phases` : le code de ce tag et la sauvegarde antérieure. `config.env` est intact. |
| F — accès hors réseau | réussi | 0,2 s | `127.0.0.1` reçoit 200. `192.0.2.50`, hors `ALLOWED_NETWORKS`, reçoit 403. Les en-têtes de sécurité sont présents sur le refus. |
| F — contrôle d'une installation saine | réussi | 0,4 s | `check.sh` se termine par « Aucun ÉCHEC. ». Le parc d'exemple reste une attention, pas un échec. |

## Campagne du 2 décembre 2026, 10:30 heure GMT

Même machine (Ubuntu 24.04, Python 3.12.3). `install.sh` n'a pas été lancé. La base de campagne est passée de zéro à la révision Alembic `020` en 0,14 s. Les quinze scripts de `deploy/` passent `bash -n`.

| Test | Résultat | Durée | Détail |
| --- | --- | --- | --- |
| Pages par rôle | réussi | 1,7 s | Anonyme : 303 vers `/connexion`. Admin, technicien et lecture : accueil, postes, sécurité, indicateurs, exceptions, qualité, changements, retards, crise et sources en 200. Paramètres, audit, politique, organisation et guides : 200 pour l'admin, 403 pour les deux autres. Aucun 500. L'accueil admin : 57 ms, 15 Ko. |
| Double authentification | réussi | inclus | L'administrateur reçoit le formulaire de code (200). Un code faux répond 401 et ne donne pas la session. |
| CSRF | réussi | inclus | Connexion sans cookie : 403. Déconnexion sans jeton : 403. |
| pytest | réussi | 76 s | 186 tests passent, dont le parc de 20 postes et la sauvegarde avec contrôle d'intégrité. Aucun workflow d'intégration continue : ce statut n'est pas un échec. |
| Sauvegarde | réussi | 0,4 s | `backup.sh` sur une base temporaire : intégrité `ok`, copie vers `BACKUP_COPY_DIR`, fichier de plus de 30 jours retiré. Une base illisible s'arrête avec un code non nul. |

Le parc d'exemple n'a pas été allongé. Les vingt postes gardent le résultat déjà attendu (Windows 10 : « Migrer vers Windows 11 26H2 »). Les cas qui changeraient ce classement — politique cochée, risque déjà expiré, retour de version — restent dans les tests, pas dans une vingt-et-unième machine.
