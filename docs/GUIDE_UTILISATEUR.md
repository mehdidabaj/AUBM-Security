# Guide d'utilisation

L'application se consulte sur le réseau interne, port 8090. Elle ne s'ouvre pas depuis Internet. Les heures affichées sont en GMT. Tant que les jetons GLPI sont vides, le bandeau « DONNÉES D'EXEMPLE » est affiché : ce n'est pas le parc réel.

Un poste n'est jamais « à jour » faute d'information. Sans version lisible ou sans logiciel, il est « à vérifier » ou « non évalué ».

## Lecture

Le rôle lecture consulte. Il ne lance pas de vérification et ne change pas une décision.

- Le tableau de bord donne la répartition, les retards et le score.
- La liste des postes, la fiche, la recherche et la page Par logiciel montrent quoi faire.
- Indicateurs, exceptions, qualité d'inventaire et fil des changements sont lisibles.
- Les exports Excel et PDF s'ouvrent depuis Indicateurs. Le rapport de direction est le PDF court.
- La cloche montre les événements du service dont la personne est responsable. Le reste du parc n'est pas listé pour ce rôle.
- Paramètres, politique logicielle, organisation, guides et journal d'audit répondent 403.

## Technicien

Le rôle technicien fait le travail sur les postes. Il ne crée pas de compte et ne règle pas l'application.

- « Lancer une vérification » lit GLPI. « Arrêter » interrompt la lecture. Rien n'est installé sur les postes.
- Sur une fiche, le motif, le responsable et la durée enregistrent un risque accepté (90 jours au plus) ou un faux positif (revue à 180 jours). L'historique de la fiche garde chaque décision, avec le compte et l'heure GMT.
- Un risque accepté échu redevient une faille tout seul. Un faux positif reste écarté.
- « Marquer comme fait » attend le prochain inventaire. Le script proposé se relit : il n'est jamais lancé.
- La double authentification est facultative, depuis Sécurité du compte.

## Administrateur

Le rôle administrateur règle l'application. La double authentification est obligatoire : après le mot de passe, un code à 6 chiffres est demandé. Les codes de secours s'affichent une seule fois.

- Paramètres : sources, nombre de vérifications conservées, points du score, délais, comptes. Le mot de passe d'un compte fait 12 caractères au minimum. Un mot courant est refusé. Cinq échecs verrouillent 15 minutes.
- « Déconnecter toutes les sessions » ferme les sessions de tout le monde, y compris la sienne. Une session inactive depuis 30 minutes est fermée seule.
- Organisation : criticité et exposition d'un service ou d'un poste, et le responsable. Un poste Vital ou accessible depuis l'extérieur a un délai divisé par deux.
- Politique logicielle : les exemples sont décochés. Cocher un logiciel interdit crée une action « Désinstaller ». Une version minimale crée une action même sans faille. La liste autorisée n'est qu'une information.
- Le journal d'audit s'ajoute seulement. Le CSV s'exporte depuis la page. Il ne se modifie pas.
- La crise s'ouvre quand une faille exploitée ou une alerte CERT-FR touche le parc. Elle ne réécrit pas les délais des autres actions : elle ajoute une campagne d'un jour.

## Après une mise à jour du serveur

La mise à jour s'aligne sur `main` et ne réécrit pas une ligne déjà présente de `config.env`. Le contrôle doit se terminer par `Aucun ÉCHEC.` Un échec ramène la version précédente.
