# Console d’investigation SOC

## Préparer la soutenance

Depuis la racine du dépôt, avec Python 3.10 ou plus récent.

```sh
python3 --version
```

Pour montrer les deux cas OTRF, télécharger une fois les archives
[Mimikatz](https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip)
et [PsExec](https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip).
Garder les ZIP tels quels dans `data/raw/otrf/`. Pour afficher les
techniques candidates, télécharger le
[catalogue Enterprise ATT&CK 19.1](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-19.1.json)
dans `data/raw/mitre/` sous son nom d’origine.
L’interface et l’analyse fonctionnent hors ligne après ces téléchargements.

```sh
python3 src/live_console.py \
  --capture examples/benign_service_maintenance.jsonl \
  --authorized-ref benign_service_maintenance.jsonl:3
```

Ouvrir [127.0.0.1:8765](http://127.0.0.1:8765). Garder le terminal ouvert.
La console lit les captures et traite les lignes au clic sur **Analyser**.
Le rejeu d’archives se fait avec un seul terminal et ne nécessite ni poste
Windows ni collecteur. Si le port est déjà occupé, ajouter `--port 8766` et
ouvrir [127.0.0.1:8766](http://127.0.0.1:8766).

## Montrer le dossier en 45 secondes

1. **Ali** sélectionne **Toutes les captures**, puis **Analyser**. Le journal
   se remplit et les dossiers apparaissent au fur et à mesure. Une fois la
   lecture terminée, on attend **10 378 événements et trois dossiers** avec
   les deux ZIP OTRF et les quatre lignes synthétiques. Les deux captures
   OTRF seules totalisent **10 374 événements**.
2. **Yunus** sélectionne **Updater** puis active **Preuves seules**. Il
   clique sur la session réseau de la **ligne 1209**. La branche s’illumine
   et la référence complète de la trace s’affiche sous l’arbre. Il montre
   aussi les traces d’installation aux lignes **1213** et **1251**.
3. **Yunus** conclut sur ce que l’écran établit. Deux journaux enregistrent
   l’installation. Une session réseau peut être reliée par son identifiant.
   Le catalogue propose **T1543.003**. Le démarrage du service et son
   autorisation restent à vérifier.

S’il reste du temps, ouvrir **Accès à LSASS** et pointer la ligne **2451**,
puis ouvrir **ApprovedMaintenance** pour montrer une alerte **MEDIUM**
sur le cas bénin dont l’autorisation a été renseignée. La technique
candidate n’est proposée que si les preuves et le contexte la soutiennent.

### Solution de secours hors ligne

Avec une copie du dépôt seule, la même commande ajoute la capture
synthétique **benign_service_maintenance.jsonl**. La choisir dans
**Source** et lancer **Analyser**. On attend quatre événements, un dossier
**MEDIUM** et une trace de corroboration de l’installation. Le catalogue
ATT&CK et les archives historiques sont facultatifs pour ce scénario.
Si la console ne peut pas être lancée, les diapositives 8 et 9 montrent
déjà des extraits des résultats.

### Flux direct

Ce mode sert à montrer de nouveaux événements Windows. Démarrer la console
avec `python3 src/live_console.py --live-jsonl data/live/windows.jsonl`.
Sur un poste Windows autorisé à lire les journaux, exécuter le collecteur
dans un deuxième terminal. Les deux processus doivent accéder au même fichier.

```powershell
powershell -NoProfile -File .\scripts\collect-windows.ps1 -Output data/live/windows.jsonl
```

Dans la console, sélectionner **Collecteur en direct** puis **Suivre**. À l’ouverture du suivi, la
console lit les lignes déjà présentes dans ce fichier et attend ensuite
les nouveaux ajouts. Le collecteur Windows, lui, part du dernier
événement de chaque journal et écrit les événements suivants. Il
sélectionne des champs utiles et évite de transférer les commandes ou
le corps des scripts PowerShell. Il indique sur son terminal les canaux
indisponibles avec les droits du compte courant.

Le flux peut aussi être produit par un collecteur existant. La console
attend un objet JSON par ligne, avec au minimum `EventID`, `Channel` et
`Hostname` pour appliquer les règles pertinentes. Une ligne se termine
par un retour à la ligne. Fournir `UtcTime` pour l’heure de l’événement,
`@timestamp` pour l’heure de collecte et les champs Windows nécessaires
aux rapprochements. Si la console s’exécute sur un autre poste, pointer
vers un fichier synchronisé ou partagé par une voie autorisée.

Le suivi distingue un fichier absent, un fichier présent sans nouvelle
ligne, des lignes illisibles et une interruption du flux navigateur.
Les journaux de collecte locaux sont ignorés par Git.

### Captures historiques

Sélectionner une capture OTRF ou toutes les captures proposées. La console ouvre les
archives et exécute les mêmes règles sur leurs lignes. Les heures des
sources restent historiques. L’heure de réception indique quand la
console a traité la ligne. La lecture est cadencée par défaut à environ
800 lignes par seconde pour faciliter l’observation. Utiliser
`--archive-rate 0` pour traiter à la vitesse du poste, ou `--capture` pour
ajouter un fichier ZIP ou JSONL à la liste.

## Lire l’interface

- Le menu **Source** indique les captures et le fichier configuré pour
  le suivi en direct. Les flèches du clavier déplacent le focus dans
  le menu. Échap referme le menu sans changer la source.
- Le **Journal** affiche les traces récentes. La recherche accepte un hôte,
  un ID ou une référence. **Pause** fige le journal pendant que le serveur
  poursuit l’analyse.
- **Dossiers à examiner** utilise les règles LSASS et service. Le dossier
  peut évoluer lorsque des preuves tardives arrivent. Une installation
  isolée peut passer de MEDIUM à HIGH si la session réseau correspondante
  arrive ensuite dans les limites de rapprochement.
- **Arbre d’enquête** part de la trace qui a déclenché la règle. Ses
  branches « Processus », « Service » et « Réseau » apparaissent lorsqu’un
  lien correspondant est établi. La couleur souligne le chemin sélectionné.
  Une arrivée anime le tracé et la preuve correspondante. Les preuves déjà
  visibles restent ouvertes à la consultation, et le mode de réduction des
  animations du système affiche les liens directement.
- Cliquer sur une preuve souligne son chemin et ouvre sa référence,
  son canal et ses horodatages sous l’arbre. Le bouton **Preuves
  seules** la rend accessible dans les journaux même si elle a quitté
  les dernières lignes affichées. La vue peut montrer un extrait des
  traces rapprochées.
- **Réseau** distingue une connexion Sysmon du processus, une session
  réseau liée à l’installation de service, des traces réseau présentes
  sans rapprochement, et l’absence de télémétrie de connexion reçue.
  Un silence dans Sysmon laisse l’état du réseau indéterminé. L’événement
  de connexion dépend de la configuration de Sysmon.
  [Événements Sysmon, Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events).

Pour LSASS, la console rapproche uniquement les traces Sysmon du même
hôte et de la même capture, à partir du GUID du processus source et
dans une fenêtre de deux minutes de part et d’autre de l’accès. Elle
conserve les deux sources d’heure. Les liens d’installation et de
session sont calculés selon les règles déjà documentées dans
[l’investigation PsExec](psexec.md).

## Portée

La console affiche les 150 dernières lignes et conserve jusqu’à 12 000
événements par analyse. La file et les compteurs de dossiers et de
connexions reflètent cette fenêtre conservée. Les dossiers visibles
sont limités aux 32 premiers. Le compteur d’ingestion compte toutes
les lignes valides de la session. Un nouveau lancement réinitialise
la vue. Les fichiers originaux restent à leur emplacement.

L’analyse s’appuie sur les règles du projet et le catalogue local. Le
benchmark ML reste une expérience séparée. Les techniques ATT&CK sont
des candidates et le verdict reste à valider par un analyste.

Le collecteur Windows utilise la lecture locale de journaux avec
[`Get-WinEvent`](https://learn.microsoft.com/powershell/module/microsoft.powershell.diagnostics/get-winevent).
