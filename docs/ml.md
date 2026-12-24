# Sprint 4 · Comparaison du triage par règles et par ML

## Protocole

La comparaison utilise les deux captures OTRF et trois petits exemples
bénins synthétiques. Parmi les 26 fenêtres, cinq sont qualifiées. Deux
contiennent le point de départ d'un dossier à examiner et trois décrivent
une activité autorisée dans un scénario synthétique. Les 21 fenêtres
indéterminées sont exclues de l'entraînement et du score.

On retire une capture entière à chaque essai. Le modèle est ajusté sur
les fenêtres qualifiées des quatre captures restantes, puis prédit la
fenêtre qualifiée de la capture retenue. Ce découpage évite de répartir les
minutes d'une même capture entre entraînement et test. Les cinq
prédictions hors entraînement sont regroupées pour calculer les scores.

Les modèles utilisent les 12 compteurs d'activité. Le nom de la capture,
l'hôte, l'heure, les références sources, les étiquettes et la décision
de la règle ne sont pas des variables d'entrée. Les compteurs incluent
cependant des signaux métier exploités par les règles, comme les accès à
LSASS et les installations de service. Les paramètres sont fixés dans
le code, avec une graine de 42 et un seuil ML de 0,5. Aucun ajustement
des paramètres sur les fenêtres de test n'a été effectué.

## Résultats observés

| Méthode | Cas à examiner remontés | Faux positifs | Cas à examiner manqués | Précision | Rappel | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Règles, seuil HIGH | 2 | 1 | 0 | 0,67 | 1,00 | 0,80 |
| Règles, seuil MEDIUM | 2 | 2 | 0 | 0,50 | 1,00 | 0,67 |
| Random Forest | 0 | 0 | 2 | 0,00 | 0,00 | 0,00 |
| XGBoost | 1 | 0 | 1 | 1,00 | 0,50 | 0,67 |

Avec Random Forest, aucune fenêtre ne franchit le seuil. Le comparateur
conventionne alors la précision à zéro. XGBoost remonte la fenêtre
Mimikatz et manque PsExec. Les règles au seuil HIGH remontent les deux
cas et déclenchent aussi sur la maintenance distante autorisée.

Les règles ont le meilleur F1 sur ces cinq cas, dont deux seulement à
détecter. Les scénarios OTRF ont servi à construire les règles, et les
trois activités bénignes sont synthétiques. Ces scores documentent une
comparaison exploratoire. Une estimation opérationnelle exige des
captures inédites avec davantage d'incidents et de trafic bénin réel.

## Reproduction et audit

Suivre le README. Le résultat généré `data/reports/sprint4/ml_benchmark.json`
contient les versions, les paramètres, les captures d'entraînement et de
test, les scores par fenêtre et les métriques. Les entraînements sont
temporaires et servent à l'évaluation.

L'exécution a été vérifiée avec Python 3.12, scikit-learn 1.7.2 et
XGBoost 3.1.3. Sur le Mac Apple Silicon utilisé, le système ne fournissait
pas OpenMP. La roue scikit-learn installée contient `libomp.dylib` dans
`sklearn/.dylibs`. Avec cette roue, la commande suivante permet à XGBoost
d'utiliser le runtime dans le virtualenv :

```sh
DYLD_LIBRARY_PATH="$PWD/.venv-ml/lib/python3.12/site-packages/sklearn/.dylibs" \
  .venv-ml/bin/python src/benchmark_ml.py
```
