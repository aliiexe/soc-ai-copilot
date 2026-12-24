# Démonstration des règles sur trois scénarios

## Activité bénigne

Le fichier `examples/benign_service_maintenance.jsonl` contient quatre
lignes écrites pour la démonstration. Il représente une installation de
maintenance autorisée par l'équipe, effectuée depuis une session locale.
Ce caractère autorisé fait partie du scénario et ne se déduit pas du nom
du service.

| Ligne | Événement | Rôle dans le scénario |
| --- | --- | --- |
| 1 | Sécurité 4624, session interactive `0x101` | Session de maintenance locale. |
| 2 | Sécurité 4624, session réseau `0x202` | Activité distincte proche dans le temps. |
| 3 | Sécurité 4697, sujet `0x101` | Installation de `ApprovedMaintenance`. |
| 4 | Système 7045 | Seconde trace de cette installation. |

Le rapport doit retenir les lignes 3 et 4. La ligne 2 a un identifiant de
session différent et n'augmente donc pas la priorité. Le résultat attendu
est un dossier `MEDIUM` à valider. Si l'objectif de triage est de remonter
uniquement les activités malveillantes, ce dossier bénin est un exemple
d'alerte à compter comme faux positif au seuil `MEDIUM`.

## Parcours de soutenance

Exécuter les commandes du README pour le rapport Mimikatz, puis pour la
comparaison avec l'activité bénigne. Le premier rapport est dans
`data/reports/`. La comparaison des installations de service se trouve
dans `data/reports/demo/`.

Après la normalisation de la démonstration, `python3 src/triage.py --input
data/processed/demo_events.jsonl --output-dir data/reports/demo`
applique les deux règles et écrit la file de revue commune. Le Markdown
présente le motif de chaque priorité et les preuves retenues. Le JSON
conserve aussi le jeu de données et l'heure de collecte de l'événement
déclencheur.

| Scénario | Priorité attendue | Élément à montrer |
| --- | --- | --- |
| OTRF Mimikatz | `HIGH` | Rapport `INC-001`, droit de lecture sur LSASS et références dans les journaux. |
| OTRF PsExec | `HIGH` | Installation `Updater`, deux traces d'installation et une session réseau liée. |
| Maintenance synthétique | `MEDIUM` | Installation `ApprovedMaintenance`, session réseau proche écartée du rapprochement. |

Avec les deux archives locales, la file ordonne Mimikatz `HIGH`, PsExec
`HIGH` puis la maintenance `MEDIUM`. Ce classement suit la priorité,
puis l'heure de collecte pour les deux alertes `HIGH`. Les rapports
d'investigation détaillés restent disponibles indépendamment.

## Évaluation des règles

Une fenêtre correspond à une minute UTC de collecte sur un hôte dans
une capture. Le [fichier d'annotations](../examples/reviewed_windows.csv)
documente les 26 fenêtres des deux captures OTRF et des trois exemples
synthétiques. La revue a examiné les types d'événements, les signaux
disponibles, le contexte des rapports et les références sources. Les
étiquettes et leur justification restent séparées du tableau de variables.

- `investigate` désigne les deux fenêtres contenant le point de départ
  documenté d'un dossier OTRF.
- `benign` décrit trois activités autorisées par construction : maintenance
  locale, maintenance distante et session de travail ordinaire. La
  maintenance distante a volontairement un identifiant commun aux traces
  de session réseau et d'installation. C'est un faux positif de la règle
  de triage même au seuil `HIGH`.
- `indeterminate` conserve les 21 minutes dont le rôle ou l'autorisation
  reste indéterminé dans les journaux. Par exemple, certaines traces
  PowerShell éclairent l'incident précédent et leur heure de collecte
  laisse incertaine leur attribution à une action distincte.

Exécuter les commandes d'évaluation du README. Le script vérifie
l'appartenance de chaque référence à sa fenêtre. Il retient la priorité la
plus haute par fenêtre. Le seuil `MEDIUM` inclut les alertes `HIGH`.

| Seuil | Fenêtres à examiner détectées | Fenêtres bénignes remontées | Fenêtres à examiner manquées |
| --- | --- | --- | --- |
| `HIGH` | 2 | 1 | 0 |
| `MEDIUM` | 2 | 2 | 0 |

Les résultats portent sur cinq fenêtres qualifiées. Les 21 fenêtres
indéterminées sont exclues des scores. Ce corpus permet de vérifier la
reproductibilité de la méthode. Une évaluation opérationnelle reste à
faire sur davantage de captures indépendantes, dont des activités
bénignes réelles.
