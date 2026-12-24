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

| Scénario | Priorité attendue | Élément à montrer |
| --- | --- | --- |
| OTRF Mimikatz | `HIGH` | Rapport `INC-001`, droit de lecture sur LSASS et références dans les journaux. |
| OTRF PsExec | `HIGH` | Installation `Updater`, deux traces d'installation et une session réseau liée. |
| Maintenance synthétique | `MEDIUM` | Installation `ApprovedMaintenance`, session réseau proche écartée du rapprochement. |

Les deux règles utilisent encore des parcours distincts. Cette démonstration
montre les preuves et les priorités obtenues. Il reste à construire une file
commune et à annoter des fenêtres variées avant de calculer des métriques
pour comparer les règles et les modèles ML.
