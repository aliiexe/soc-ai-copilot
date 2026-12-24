# Sprint 5 · Recherche MITRE ATT&CK

La recherche utilise [Enterprise ATT&CK 19.1](https://github.com/mitre-attack/attack-stix-data/blob/master/index.md#enterprise-attack),
une version fixe du catalogue STIX 2.1. STIX est le format structuré du
catalogue. Le bundle complet est une entrée externe conservée localement.
L'exécution, une fois le fichier disponible, se fait hors ligne.

## Reproduire

```sh
mkdir -p data/raw/mitre
curl -fL 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-19.1.json' \
  -o data/raw/mitre/enterprise-attack-19.1.json
python3 src/attack_search.py search T1003.001
python3 src/attack_search.py search "windows service" --platform Windows --limit 3
```

L'empreinte SHA-256 du fichier utilisé est
`bdf1ce86a4e604214c5076d37ae4dcb322678afc528df8492e6fdc1b554f5da3`.
Recréer la file de cinq captures avec les commandes du README, puis lancer :

```sh
python3 src/attack_search.py enrich \
  --authorized-ref benign_service_maintenance.jsonl:3 \
  --authorized-ref benign_remote_maintenance.jsonl:2
python3 -m unittest discover -s tests -v
```

La commande écrit `data/reports/sprint5/attack_enrichment.md` et son
équivalent JSON. Les deux arguments d'autorisation correspondent à des
faits connus par construction dans les scénarios bénins. En situation
réelle, fournir une référence d'autorisation seulement après vérification
par l'analyste. Ce contexte ne modifie ni le classement ni le verdict
déjà présents dans la file.

## Principe

1. Charger les techniques et sous-techniques actives. Écarter les objets
   révoqués et obsolètes. La version testée fournit **697 techniques et
   sous-techniques actives** avant le filtre de plateforme.
2. Chercher par ID exact ou par mots du titre et de la description.
   Pour les mots-clés, le titre exact passe en tête. Le filtre permet de
   limiter la recherche à Windows.
3. Pour la file de triage, choisir la recherche en fonction du type de
   preuve. La technique candidate exige un titre exact dans le catalogue
   et cite les traces qui justifient le rapprochement. Une preuve de
   session réseau seule reste insuffisante pour proposer une technique.
4. Laisser l'analyste vérifier le lien entre la technique et les
   journaux. L'enrichissement reste lexical et déterministe, avec une
   couverture automatique de deux types de signaux.

## Vérification sur les cinq captures

| Capture | Résultat S5 |
| --- | --- |
| Mimikatz | [T1003.001, LSASS Memory](https://attack.mitre.org/techniques/T1003/001/). Candidat appuyé par l'accès de la ligne 2451. Le journal établit le droit de lecture accordé. |
| PsExec | [T1543.003, Windows Service](https://attack.mitre.org/techniques/T1543/003/). Candidat appuyé par les lignes 1213 et 1251. L'installation est enregistrée et le démarrage reste à établir. |
| Maintenance locale | Autorisation explicite. L'alerte MEDIUM reste dans la file et aucune technique n'est proposée. |
| Maintenance distante | Autorisation explicite. L'alerte HIGH reste dans la file et aucune technique n'est proposée. |
| Session de travail | Aucune alerte produite par les deux règles. |

Les tests utilisent aussi un petit catalogue synthétique pour vérifier le
classement, le filtre de plateforme, les objets obsolètes et l'abstention.
Le sprint S6 pourra exploiter les citations structurées dans un brouillon
que l'analyste vérifiera.
