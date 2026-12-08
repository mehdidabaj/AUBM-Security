# Suivi des mises à jour du parc GLPI (version simple)

Application interne, en français, installée sur le serveur Debian qui héberge GLPI.

## Ce qu'elle fait

1. Sur demande (bouton **Lancer une vérification**, compte administrateur), elle lit dans GLPI les postes, leur service, leur système, leurs logiciels et leurs versions.
2. Elle lit les bulletins de sécurité **CERT-FR** (avis et alertes) révisés dans les derniers mois (`CERTFR_MOIS`, 6 par défaut).
3. Elle compare les versions installées aux versions vulnérables citées par chaque bulletin.
4. Elle affiche la liste des bulletins avec, pour chacun, les postes touchés.

Elle n'installe rien sur les postes et ne modifie pas GLPI. CERT-FR est la source des bulletins. Les correctifs mensuels **Microsoft (MSRC)** servent à vérifier le niveau de correctif Windows des postes cités par ces bulletins. Le catalogue **CISA KEV** (failles activement exploitées) sert seulement à signaler, parmi ces bulletins, ceux à corriger en priorité (étiquette « Exploitée », onglet « Exploitées »). Si ce catalogue est injoignable, la vérification continue avec la version précédente.

## Écrans

- **Tableau de bord** : postes analysés, touchés, à vérifier, non touchés ; bulletins qui touchent le plus de postes ; lancement et suivi de la vérification.
- **Bulletins** : bulletins CERT-FR (concernant le parc, tous, avis, alertes), recherche par référence, titre, produit ou CVE ; en dépliant un bulletin, les postes touchés et les cas à vérifier ; export Excel.
- **Postes** : liste filtrable par service et par état ; fiche d'un poste avec ses logiciels et les bulletins qui le touchent.
- **Rapports par service** (une ligne par poste et par logiciel : bulletins regroupés, version la plus récente à installer) (tableau de bord et écran Postes) : PDF et Excel avec un résumé par service, puis, service par service, les postes touchés et à vérifier et les bulletins concernés. Depuis l'écran Postes, le filtre de service est appliqué.
- **Paramètres** (administrateur) : comptes (administrateur ou lecture) et test de connexion à GLPI et à CERT-FR.

## Règles de comparaison

- Le nom du logiciel GLPI est normalisé : minuscules, sans accents, sans architecture (x64, x86), sans langue, sans numéro de version. Le nom d'origine est affiché.
- Il est rapproché du produit cité par le bulletin grâce à `app/data/produits.json` (produits courants), à `app/data/alias.json` (vos alias), ou à défaut si les mots du nom sont ceux du produit (l'éditeur pouvant s'y ajouter).
- Plages lues : « antérieures à X », « X.x antérieures à Y », « antérieures ou égales à X », « X et antérieures », « de X à Y », « jusqu'à X », « toutes versions ». Plusieurs « antérieures à » d'un même produit sont traitées comme des branches (exemple : Firefox ESR 115, 128, 140).
- Jamais « non touché » par défaut : une version illisible, une plage non lue ou une branche plus ancienne que celles citées donnent **À vérifier**.
- Windows : quand un bulletin cite la version de Windows d'un poste (« Windows » seul ne suffit pas), le build remonté par GLPI (ex. 26100.4061) est comparé au build corrigé du bulletin mensuel Microsoft (MSRC) du même mois : **touché** si le correctif manque (avec le build et le KB à installer), **non touché** sinon. « À vérifier » seulement si GLPI ne remonte pas la révision du build, si Microsoft ne publie pas de correctif pour ce build (version plus maintenue), ou si les correctifs Microsoft n'ont pas pu être lus.
- Office : pour un bulletin CERT-FR sur Microsoft Office, l'édition installée (Microsoft 365 Apps, Office LTSC 2024…) est reconnue d'après le nom GLPI (les composants comme les outils de vérification linguistique sont ignorés). Le build remonté (ex. 16.0.20527.20100) est comparé au build corrigé publié par Microsoft pour le Patch Tuesday du bulletin (page publique « Microsoft 365 Apps security updates », lue avec les correctifs Windows) : **touché** avec le build à installer, ou **non touché**. Une version qui ne reçoit plus de correctifs est touchée (mettre à jour). Office 2016, 2019 et 2021 / LTSC 2021 ne sont plus supportés : touchés avec la recommandation de migrer. Office installé en MSI : « à vérifier » (Windows Update).
- Page **Actions** : « Actions prioritaires » donne une ligne par mise à jour à déployer (logiciel, version à installer, postes corrigés), failles exploitées d'abord puis le plus de postes ; « Fin de support » regroupe, d'après l'inventaire GLPI, les postes sous Windows 10 / 8.1 / 7 et Office 2010 à 2021 qui ne reçoivent plus de correctifs (à remplacer, avec le nombre par service).
- Windows 10 (fin de support le 14/10/2025) : un poste en retard de correctif est « touché » avec « Windows 11 (migration) » comme action, et le build corrigé n'est indiqué que pour les postes inscrits à l'abonnement ESU.
- Doublons : quand plusieurs bulletins citent le même logiciel d'un poste (Chrome, Firefox, Windows… publiés chaque mois), seul le plus récent est gardé : « touché » avant « à vérifier », puis la version demandée la plus haute, puis CERT-FR avant CCCS / éditeur, puis la date de publication. Les anciens bulletins remplacés n'apparaissent pas comme « corrigés » dans l'historique ; le poste est noté « Bulletin plus récent » avec la nouvelle version à installer.
- Le tableau de bord résume **pourquoi** des postes sont « à vérifier », avec ce qu'il faut faire ; un clic affiche les postes concernés.
- Les entrées pour iOS ou Android sont ignorées. Les lignes propres à une plateforme (« pour Mac », « pour Linux », « pour Windows ») ne s'appliquent qu'aux postes de cette plateforme.
- Paquets Linux de distribution (ex. « 1:2.39.5-0+deb12u3 ») : la version amont est comparée ; comme Debian corrige souvent sans changer de version, un paquet dans la plage vulnérable est « à vérifier » (avec la commande à lancer), pas « touché ».
- Build Windows : l'agent GLPI (1.5 et plus) remonte la révision du correctif dans le champ « service pack » ; elle est combinée au numéro de build (ex. 26300 + 9711 = 26300.9711). Le build corrigé est pris dans le bulletin CERT-FR quand il le cite, sinon dans le bulletin mensuel Microsoft.
- Plusieurs versions d'un même logiciel sur un poste (GLPI garde souvent l'ancienne après une mise à jour) : pour un produit de `produits.json`, seule la version la plus récente est comparée, les autres sont barrées sur la fiche du poste (« Ancienne version ignorée »). Pour un produit qui peut réellement être installé en plusieurs versions, ajoutez `"plusieurs": true` à son entrée dans `produits.json`. Pour un produit inconnu, toutes les versions sont comparées, mais une ancienne version vulnérable à côté d'une version plus récente non vulnérable donne « à vérifier » (reste d'inventaire probable).

## Produits regroupés

Dans `app/data/produits.json`, une entrée peut regrouper plusieurs noms sous un même produit :
`glpi` et `certfr` (noms exacts), `glpi_prefixes` et `certfr_prefixes` (tout nom qui commence par ces mots),
`mots_exclus` (noms à ne pas regrouper malgré le préfixe), `plusieurs` (produit réellement installable en plusieurs versions).

Exemple : Adobe Acrobat et Acrobat Reader forment un seul produit. Depuis 2021, Reader 64 bits s'installe sous le nom
« Adobe Acrobat (64-bit) », avec les mêmes numéros de version qu'Acrobat ; une ancienne entrée « Adobe Acrobat Reader »
restée dans GLPI est donc ignorée au profit de la version la plus récente. Les pistes Continuous (25.x) et Classic
(20.x, 24.x) sont comparées chacune à leur propre version corrigée.

## Alias

`app/data/alias.json` associe un nom GLPI (en minuscules, sans version ni architecture) à une clé de `produits.json` ou au nom du produit dans les bulletins :

```json
{ "mon navigateur maison": "chrome" }
```

Après modification, relancez une vérification.

## Installation et mise à jour

- Première installation : `sudo bash glpi-maj-web/deploy/install.sh` depuis un clone du dépôt.
- Mise à jour : `sudo bash /opt/glpi-maj-web/deploy/update.sh`. Le script sauvegarde la base (copie vérifiée), récupère `main`, installe le code, met la base à jour, redémarre et vérifie que l'application répond.
- Passage depuis une ancienne version : la même commande arrête et retire les anciens services (file de tâches, vérification automatique), met l'ancienne base de côté (`glpi-maj-avant-version-simple-*.db`) et reprend les comptes.
- Retour en arrière : `sudo bash /opt/glpi-maj-web/deploy/retour.sh <commit-ou-tag> [sauvegarde.db]`.
- Mot de passe oublié : `sudo -u glpimaj env GLPI_MAJ_CONFIG=/etc/glpi-maj-web/config.env bash -c 'cd /opt/glpi-maj-web && .venv/bin/python -m app.cli reset-password admin'`.

`/etc/glpi-maj-web/config.env` n'est jamais modifié par les scripts de mise à jour. Les réglages des anciennes versions qui y restent sont ignorés.

## Réglages (config.env)

| Réglage | Défaut | Rôle |
|---|---|---|
| `GLPI_URL` | `http://127.0.0.1/apirest.php` | API GLPI |
| `GLPI_APP_TOKEN`, `GLPI_USER_TOKEN` | vides | Jetons GLPI ; vides = mode démonstration |
| `GLPI_BASE_URL` | vide | Adresse de GLPI pour le lien vers la fiche d'un poste |
| `CERTFR_MOIS` | `6` | Bulletins suivis : révisés dans ce nombre de mois |
| `KEV` | `oui` | Signale les bulletins dont une CVE est activement exploitée (catalogue CISA KEV) |
| `CCCS` | `oui` | Source complémentaire : bulletins d'éditeurs du Centre canadien pour la cybersécurité (flux RSS public, seuls les bulletins nouveaux sont lus). Utilisée seulement pour les logiciels que CERT-FR ne signale pas déjà, et seulement pour les lignes avec une version précise. Un bulletin dont toutes les CVE sont déjà dans un bulletin CERT-FR est marqué « doublon » et masqué ; les bulletins Microsoft ne sont pas gardés (correctifs Windows et Office lus directement) |
| `EDITEURS` | `oui` | Source complémentaire : dernier bulletin publié sur le site officiel de TeamViewer (Trust Center) ; les anciens ne sont pas importés. Utilisée quand CERT-FR ne signale pas déjà TeamViewer, ou quand TeamViewer demande une version plus récente |
| `MSRC` | `oui` | Compare le build Windows et le build Office de chaque poste aux correctifs publiés par Microsoft |
| `DATABASE_URL` | `sqlite:////var/lib/glpi-maj-web/glpi-maj.db` | Base SQLite |
| `SESSION_HOURS` | `8` | Durée d'une session |
| `HTTPS_PROXY` | vide | Proxy sortant pour joindre CERT-FR |

## Technique

Python 3.11, Uvicorn, Jinja2, openpyxl, reportlab, SQLite (bibliothèque standard). Apache publie le port 8090 et relaie vers Uvicorn sur 127.0.0.1:8001. Sauvegarde quotidienne de la base dans `/var/backups/glpi-maj-web/` (30 jours).

Tests : `python3 -m pytest` dans `glpi-maj-web/`.
