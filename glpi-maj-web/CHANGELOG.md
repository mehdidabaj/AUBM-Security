# Journal des changements

## Non publié

- Guide par rôle, rapport de test virtuel du 2 décembre 2026, et clôture sur `main`.
- Double authentification obligatoire pour l'administrateur, mots de passe de 12 caractères, session inactive au bout de 30 minutes, export du journal d'audit, contrôle d'intégrité des sauvegardes.
- Risque accepté limité à 90 jours, puis la faille revient. Faux positif revu à 180 jours, sans réouverture automatique. Indicateurs journaliers et rapport de direction.
- Qualité de l'inventaire, politique logicielle (exemples désactivés) et fil des changements.
- Centre de notifications (cloche, lectures, ciblage) et mode crise. Courriel SMTP interne désactivé par défaut.
- Score de risque 0-100, délais, criticité et exposition par service ou par poste, assignation et campagnes.
- Une version corrigée constatée dans GLPI sort du plan. L'historique distingue « Corrigé automatiquement » et « Corrigé et confirmé ». Un retour de version rouvre l'action.
- Plan d'action par poste : commande à copier, durée, redémarrage, lien officiel. Guides surchargeables par l'administrateur. Script à relire, jamais exécuté. Fiches PDF. « Marquer comme fait » attend le prochain inventaire.
- Les tâches longues vont dans une file lue par `glpi-maj-web-taches`. Uvicorn a 2 processus. Les pages restent sous les objectifs de `docs/PERFORMANCE.md`, y compris pendant une vérification.
- Interface : barre latérale par sections, recherche, thèmes clair et sombre, fiches en onglets, badges communs à l'écran, au PDF et à l'Excel.
- Le référentiel local des fins de support ajoute Windows 10, Windows 11 (date future) et Office 2021. Une date se modifie dans le fichier.
- `check.sh` ouvre une session GLPI lorsque les jetons sont renseignés. L'envoi d'e-mails désactivé est signalé. `pip-audit` reste une information.
- GitHub Releases reste utilisable sans jeton : 60 appels par heure, ETag, et aucun appel si une autre source couvre déjà le logiciel.
- Le port 8090 autorise par défaut le réseau `195.200.200.0/24` et les plages privées. Une plage publique ou `0.0.0.0/0` est refusée. La politique de contenu n'autorise plus les styles en ligne. HTTPS actif sert HTTP/2.
- Une migration en échec pendant `update.sh` ramène le code et la base à la version précédente.
- Les exports portent la date et l'heure GMT dans leur nom. La fiche d'un poste non évalué indique l'action conseillée. Les heures restent en GMT, sans conversion locale.
- `check.sh` affiche OK, ATTENTION ou ÉCHEC pour le service, la base, les sources et la sauvegarde. Un ÉCHEC donne un code de sortie non nul.
- `rollback.sh` ramène le code et la base au dernier déploiement, ou à un tag, sans modifier `config.env`.
- `update.sh` s'arrête si la sauvegarde du jour est absente ou illisible, si le dépôt est modifié, si l'espace manque ou si une vérification reste en cours. `--force-reset` copie le code local avant de l'écarter.
- Fréquences séparées : parc toutes les `AUTO_CHECK_HOURS` (1), sources selon leur cache (CERT-FR 4 h, KEV 6 h, Debian 12 h, les autres 24 h). Bouton « Actualiser maintenant ».
- Accès Apache limité à `ALLOWED_NETWORKS` (réseaux privés et `127.0.0.1` par défaut). HTTPS facultatif (`HTTPS_ENABLED=non`). En-têtes de sécurité. Documentation OpenAPI désactivée.
- Historique MSRC sur douze mois. Un build plus ancien que l'historique connu est critique.
- Le tableau de bord répartit les postes en critique, important, faible, à vérifier, non évalué et à jour. La somme égale les postes analysés.
- Historique des décisions sur les failles et journal d'audit réservé à l'administrateur.
- Windows Server 2016, 2019, 2022 et 2025 suivent le correctif MSRC. 2008, 2012 et 2012 R2 sont en fin de support.
- Paquets Debian comparés au Security Tracker, cache de 24 heures.
- Microsoft 365 Apps comparé par canal, sinon au build le plus ancien des canaux connus.
- Référentiel local `app/referentiel/fins_de_support.json`.
- Minuteur `glpi-maj-web-verif.timer` : au démarrage du serveur, puis toutes les `AUTO_CHECK_HOURS` heures (défaut 1). Un bandeau indique que la vérification automatique est terminée.
- Attente puis cache en cas de quota GitHub.
- Bandeau « DONNÉES D'EXEMPLE » tant que les jetons GLPI sont vides.
- `deploy/restore.sh` restaure une sauvegarde quotidienne.
- Parc d'exemple de vingt postes couvrant les cas de classement.
- `itsdangerous` retiré : les sessions sont des jetons stockés en base.
- Règles permanentes dans `.cursor/rules/projet.mdc`.
- Test virtuel H1 à H10, rapport dans `docs/RAPPORT_TEST_VIRTUEL.md`.
