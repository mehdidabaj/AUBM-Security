# Design

L'interface est en Jinja2, htmx et Chart.js, servis par l'application. Aucun CDN, aucun outil Node. Les couleurs sont des variables CSS dans `glpi-maj-web/app/web/static/app.css`. Les mêmes teintes et les mêmes icônes sont reprises par le PDF et l'Excel via `app/presentation.py`.

| Priorité | Icône | Fond | Encre |
| --- | --- | --- | --- |
| Critique | ▲ | `#FECACA` | `#9F1239` |
| Important | ● | `#FED7AA` | `#C2410C` |
| Faible | ○ | `#BFDBFE` | `#1D4ED8` |
| À vérifier | ? | `#FDE68A` | `#92400E` |
| Non évalué | – | `#E2E8F0` | `#334155` |
| À jour | ✓ | `#A7F3D0` | `#047857` |

La barre latérale se replie par sections : Pilotage, Sécurité, et Administration pour le rôle admin. La barre supérieure porte le fil d'Ariane, la recherche (poste, logiciel, CVE), l'état de la vérification, le bouton « Lancer une vérification », la cloche et le menu du compte. Le pied de page indique la version et l'heure GMT.

Le thème suit le réglage du navigateur. Le bouton Thème force le clair ou le sombre et le mémorise dans le navigateur. Les pages restent lisibles sur téléphone, tablette, ordinateur et grand écran. L'impression masque la navigation et montre tous les onglets de la fiche poste.

Les cartes du tableau de bord mènent à la liste filtrée. L'anneau reprend la répartition. Le score de 0 à 100 et les dates limites sont sur la fiche et dans En retard. La cloche compte les notifications non lues. Le bandeau de crise reste visible tant qu'une campagne de crise est ouverte.

Les captures d'écran sont dans `docs/captures/` : page de connexion, tableau de bord, fiche d'un poste et recherche. Les pages ajoutées ensuite (indicateurs, exceptions, code de vérification) reprennent les mêmes cartes et les mêmes couleurs.
