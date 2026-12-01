# Performance

Mesures du 1er décembre 2026 (heure GMT), sur le client de test, sans réseau. Le premier octet n'est pas séparé du reste de la réponse : le temps retenu est celui de la page complète. Le test `tests/test_perf.py` échoue si un chiffre dépasse l'objectif de plus de 20 %.

| Mesure | Objectif | Plafond du test |
| --- | --- | --- |
| Page (aussi retenue comme TTFB) | 300 ms | 360 ms |
| Page pendant une vérification | 1 s | 1,2 s |
| Action htmx (`GET /postes`) | 200 ms | 240 ms |
| Recherche | 300 ms | 360 ms |
| Poids de la page | 500 Ko | 600 Ko |

Relevé p95 sur cette machine, après un échauffement, le 1er décembre 2026 vers 23:20 (heure GMT) :

| Parc | Page | Pendant une vérification | htmx | Recherche | Poids |
| --- | --- | --- | --- | --- | --- |
| 2 000 | 10 ms | 10 ms | 11 ms | 6 ms | 11 Ko |
| 5 000 | 8 ms | 10 ms | 12 ms | 7 ms | 11 Ko |

La navigation de la barre latérale passe par htmx, sans rechargement complet. Le délai htmx est de 10 secondes, puis le message « Réessayer ». Un formulaire n'est pas envoyé deux fois. Les polices sont celles du système.

Les fichiers statiques versionnés (`?v=`) sont mis en cache un an. Apache compresse le HTML, le CSS, le JavaScript et le JSON (`deflate`). Uvicorn tourne avec `WEB_WORKERS` (défaut 2). SQLite est en WAL, avec `busy_timeout` de 30 secondes. La liste des postes, sans filtre, ne charge que la page de 50. La recherche est une requête limitée. Le tableau de bord relit la table `syntheses` tant que le parc ou un suivi n'a pas changé.

Les appels vers l'extérieur ont 5 secondes pour se connecter et 30 secondes pour répondre, trois essais, et au plus 4 lectures de notes en parallèle. Après trois échecs, une source reste coupée pendant son délai normal.

Lighthouse n'a pas été mesuré : Chromium est présent, mais un lancement headless précédent ne se terminait pas. Le seuil visé, s'il est mesuré plus tard, est 90.
