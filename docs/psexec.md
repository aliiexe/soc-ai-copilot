# Investigation du jeu OTRF PsExec

## Lecture des journaux

L'audit des fenêtres signale deux événements d'installation de service, dans
la même minute de collecte sur `WORKSTATION6`. La lecture du journal brut
montre que les deux événements portent le nom de service `Updater`. Un
événement d'ouverture de session réseau fournit du contexte supplémentaire.

Les lignes ci-dessous sont des références à l'unique fichier JSON dans
l'archive `empire_psexec_dcerpc_tcp_svcctl.zip`. Les heures sont les valeurs
UTC du collecteur.

| Ligne | Heure de collecte | Journal et événement | Observation |
| --- | --- | --- | --- |
| 1209 | 16:16:58.212 | Sécurité 4624 | Ouverture de session de type 3, identifiant cible `0x2990d17`. |
| 1213 | 16:16:58.214 | Sécurité 4697 | Installation de `Updater`, identifiant de session du sujet `0x2990d17`. |
| 1251 | 16:16:58.233 | Système 7045 | Installation de `Updater` sur le même hôte. |

## De la preuve au rapport

1. La normalisation conserve le nom de service et les champs de session utiles,
   ainsi que l'horodatage du collecteur et la référence archive/fichier/ligne.
2. La règle `R002-SERVICE-INSTALL` examine les événements 4697 du canal
   Sécurité et 7045 du canal Système. Elle fusionne une paire si les deux
   traces ont le même jeu de données, le même hôte et le même nom de service,
   si elles sont à deux secondes au plus d'intervalle et si chacune est le
   seul rapprochement possible de l'autre. Les traces isolées ou ambiguës
   restent visibles.
3. Le 4697 peut être lié à un unique événement 4624 de type 3 de la même
   capture et du même hôte, sur le même identifiant de session, dans une
   marge de deux minutes de collecte. Cette correspondance donne la
   priorité `HIGH`. Une installation seule ou sans correspondance unique
   reste en priorité `MEDIUM`.
4. Le rapport liste les références et conserve un verdict non concluant.
   Pour cette capture, il présente un dossier `Updater`, deux traces
   d'installation et une ouverture de session liée.

## Limites

La priorité signale un dossier à examiner. Une installation distante peut
être autorisée. L'heure du collecteur sert au rapprochement et ne permet
pas de déduire un ordre exact d'exécution. Les preuves retenues établissent
que l'installation a été enregistrée et qu'un identifiant de session est
commun aux deux événements de Sécurité. Elles laissent à vérifier le
démarrage du service, l'autorisation de l'action et l'attribution à un
outil précis.

Le tableau de préparation ML compte les deux événements sources. Le
rapport utilise l'installation comme unité d'investigation, ce qui
explique pourquoi il contient un dossier.
