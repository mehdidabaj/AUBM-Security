# Avancement des phases

Tag de départ sur `main` : `sauvegarde-avant-phases` (commit `ab5d54a`).

Décision de départ : la pull request #8 était déjà fusionnée dans `feature/glpi-maj-web` (`fc02bd1`), pas dans `main`. GitHub n'accepte pas de nouveaux commits sur une pull request fusionnée. `main` ne contenait pas les pull requests 4 à 8. L'étape A emporte donc cet arbre, puis l'historique MSRC. Le comportement retenu est celui déjà testé sur `feature/glpi-maj-web`.

| Étape | État | Pull request | Commit dans main |
| --- | --- | --- | --- |
| 0 — tag et ce fichier | fait | — | — |
| A — fin de la phase 1 | en cours | à créer vers main | — |
| B — classement et traçabilité | à faire | — | — |
| C — couverture | à faire | — | — |
| D — exploitation et sécurité | à faire | — | — |
| E — parc d'exemple et documentation | à faire | — | — |
| F — nettoyage du code | à faire | — | — |
| G — règles permanentes | à faire | — | — |
| H — test virtuel | à faire | — | — |
| I — branches et clôture | à faire | — | — |

## Décisions

- Un build plus ancien que le plus ancien cumul exigé de sa branche est critique (« retard supérieur à l'historique connu »). Pendant le délai de grâce, le dernier cumul publié n'est pas encore exigé.
- `MSRC_HISTORY_MONTHS` vaut 12. Un échec de l'API MSRC est journalisé et n'interrompt pas la vérification.
- Aucune modification du serveur de production.
