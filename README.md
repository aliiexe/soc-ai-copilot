# SOC-AI Copilot

Prototype Python qui classe les alertes Windows et rapproche les événements
qui peuvent éclairer un même dossier. La console affiche ces liens au fur et
à mesure. Les rapports renvoient aux lignes de journal d’origine.

**Soutenance en français** — [Présentation HTML](soutenance/Presentation-SOC-AI-Copilot.html) ·
[Rapport expérimental PDF](soutenance/Rapport-SOC-AI-Copilot.pdf) ·
[Rapport Word](soutenance/Rapport-SOC-AI-Copilot.docx)

Télécharger le fichier HTML et l'ouvrir dans un navigateur. Il fonctionne
hors ligne. Utiliser les flèches pour avancer et reculer. La touche
`F` lance le plein écran sans commandes visibles. Les notes et le
sommaire sont accessibles en mode normal.

## Lancer la démonstration

Python 3.10 ou plus récent suffit pour la console. Depuis la racine du
dépôt, cette commande fonctionne avec les seules données synthétiques
fournies dans le projet.

```sh
python3 src/live_console.py --capture examples/benign_service_maintenance.jsonl \
  --authorized-ref benign_service_maintenance.jsonl:3
```

Ouvrir [la console locale](http://127.0.0.1:8765), choisir la source et
cliquer sur **Analyser**. Le terminal doit rester ouvert. Pour montrer
aussi Mimikatz, PsExec et les correspondances MITRE ATT&CK, préparer les
archives et le catalogue avant la soutenance.
[Préparer et dérouler la démonstration](docs/live-console.md).

## Prérequis

Python 3.10 ou plus récent pour le triage, Python 3.12 vérifié pour le ML.
Le triage utilise la bibliothèque standard. Exécuter les commandes à la
racine du projet.

Les journaux OTRF sont des entrées locales. Placer les archives suivantes dans
`data/raw/otrf/` pour reproduire les analyses :

- `empire_mimikatz_logonpasswords.zip`
- `empire_psexec_dcerpc_tcp_svcctl.zip`

Les captures et les résultats générés restent locaux. Le fichier
`.gitignore` les exclut de l'historique Git.

## Reproduire le cas Mimikatz

```sh
python3 src/detect_lsass.py
python3 src/correlate.py
python3 src/enrich_incident.py
python3 src/extract_ps_indicators.py
python3 src/generate_report.py
```

Le rapport `INC-001` apparaît dans `data/reports/` en Markdown et JSON.
La règle signale un droit de lecture mémoire sur LSASS et le rapport conserve
un verdict à valider.

## Reproduire le cas PsExec

```sh
python3 src/normalize_logs.py
python3 src/investigate_services.py
```

Les rapports `service_investigations.md` et `service_investigations.json`
apparaissent dans `data/reports/`. La règle rapproche les installations des
journaux Sécurité et Système et recherche une session réseau associée.
Voir le [dossier d'analyse PsExec](docs/psexec.md) pour les critères et les
références sources.

Tests de corrélation : `python3 -m unittest discover -s tests -v`.

## Comparer avec une activité bénigne

```sh
python3 src/normalize_logs.py --jsonl examples/benign_service_maintenance.jsonl \
  --output data/processed/demo_events.jsonl
python3 src/investigate_services.py --input data/processed/demo_events.jsonl \
  --output-dir data/reports/demo
```

Le fichier synthétique versionné fonctionne seul si les archives OTRF sont
absentes. Si elles sont présentes, la commande ajoute le cas bénin aux
captures locales. Voir [le déroulé de la démonstration](docs/demo.md).

## Classer les alertes dans une file commune

Après la normalisation, exécuter `python3 src/triage.py`. La commande
applique les deux règles au même fichier normalisé et génère
`triage_queue.md` et `triage_queue.json` dans `data/reports/`.
Pour la démonstration sur trois cas :

```sh
python3 src/triage.py --input data/processed/demo_events.jsonl \
  --output-dir data/reports/demo
```

La file indique la priorité, son motif et les références des preuves
retenues par chaque règle. Au même niveau de priorité, l'heure de collecte
de l'événement déclencheur départage les alertes de la plus ancienne à la
plus récente. Les rapports d'investigation détaillés se génèrent avec les
commandes des sections précédentes.

Pour évaluer les seuils, générer le corpus de cinq captures, appliquer le
triage et exécuter le comparateur :

```sh
python3 src/normalize_logs.py \
  --jsonl examples/benign_service_maintenance.jsonl \
  --jsonl examples/benign_remote_maintenance.jsonl \
  --jsonl examples/benign_workstation_session.jsonl \
  --output data/processed/sprint4_events.jsonl
python3 src/triage.py --input data/processed/sprint4_events.jsonl \
  --output-dir data/reports/sprint4
python3 src/evaluate_triage.py
```

Le [protocole de démonstration](docs/demo.md#évaluation-des-règles) explique
la revue, les cas indéterminés et la portée des résultats.

## Préparer les données pour le triage

```sh
python3 src/normalize_logs.py
python3 src/build_features.py
python3 src/audit_features.py
```

La normalisation traite les deux archives. Le tableau produit regroupe les
événements par jeu de données, machine et minute de collecte. Chaque fenêtre
conserve ses références sources dans `window_evidence.jsonl`. Les étiquettes
issues de la revue sont dans `examples/reviewed_windows.csv`. Le comparateur
les joint aux variables et écarte les fenêtres indéterminées.

## Reproduire la comparaison ML

Après avoir généré le corpus de cinq captures et sa file commune :

```sh
python3 src/build_features.py --input data/processed/sprint4_events.jsonl \
  --output-dir data/processed/sprint4
python3.12 -m venv .venv-ml
.venv-ml/bin/python -m pip install -r requirements.txt
.venv-ml/bin/python src/benchmark_ml.py
```

Sur macOS, XGBoost a besoin du runtime OpenMP. Le
[rapport de comparaison](docs/ml.md) décrit le protocole, les résultats et
la commande vérifiée avec la roue macOS utilisée pour cette exécution.

## Rechercher dans MITRE ATT&CK

Le sprint S5 utilise le catalogue officiel Enterprise ATT&CK STIX 2.1,
version 19.1. La recherche s'exécute hors ligne après téléchargement du
catalogue. Elle accepte un identifiant ou des mots-clés. La commande
`enrich` relie une technique candidate aux preuves de la file de triage et
produit un rapport en français.

Voir [installation, commandes et résultats S5](docs/attack.md).

## Sources des supports de soutenance

- Ancien logo de l'[EMSI](https://emsi.ma/), repris d'un support académique antérieur pour la présentation et le rapport.
- Police [Google Sans](https://github.com/google/fonts/tree/main/ofl/googlesans),
  intégrée au HTML avec sa [licence SIL OFL](soutenance/assets/GoogleSans-OFL.txt).
