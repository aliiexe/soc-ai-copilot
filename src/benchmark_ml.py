"""Compare both ML models with the rules on held-out captures."""

import argparse
import csv
import json
from pathlib import Path

from build_features import FEATURES
from evaluate_triage import annotated_windows, queue_priorities
from triage import PRIORITY_ORDER

ROOT = Path(__file__).resolve().parents[1]
SEED = 42
ML_THRESHOLD = 0.5
RANDOM_FOREST = {"n_estimators": 128, "max_depth": 3, "class_weight": "balanced"}
XGBOOST = {
    "n_estimators": 64, "max_depth": 2, "learning_rate": 0.1,
    "min_child_weight": 0, "base_score": 0.5, "eval_metric": "logloss",
}


def capture_folds(keys, labels):
    for capture in sorted({key[0] for key in keys}):
        train = [index for index, key in enumerate(keys) if key[0] != capture]
        test = [index for index, key in enumerate(keys) if key[0] == capture]
        if {labels[index] for index in train} != {0, 1}:
            raise ValueError(f"Training without {capture} requires both classes.")
        yield capture, train, test


def metrics(labels, predictions):
    tp = sum(actual == predicted == 1 for actual, predicted in zip(labels, predictions))
    tn = sum(actual == predicted == 0 for actual, predicted in zip(labels, predictions))
    fp = sum(predictions) - tp
    fn = sum(labels) - tp
    return {
        "true_positives": tp, "false_positives": fp, "false_negatives": fn, "true_negatives": tn,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0,
    }


def read_features(rows, windows):
    features = {}
    for row in rows:
        key = row["dataset"], row["hostname"], row["window_start"]
        if key in features:
            raise ValueError(f"Duplicate feature window: {key}")
        features[key] = [int(row[field]) for field in FEATURES]
    if features.keys() != windows:
        raise ValueError("Feature windows must match the normalized capture windows.")
    return features


def benchmark(features, reviewed, priorities):
    import sklearn
    import xgboost
    from sklearn.ensemble import RandomForestClassifier
    from xgboost import XGBClassifier

    keys = sorted(key for key, label in reviewed.items() if label != "indeterminate")
    if not keys:
        raise ValueError("The benchmark requires reviewed windows from both classes.")
    labels = [int(reviewed[key] == "investigate") for key in keys]
    folds = list(capture_folds(keys, labels))

    scores = {"random_forest": [0.0] * len(keys), "xgboost": [0.0] * len(keys)}
    for _, train, test in folds:
        train_x = [features[keys[index]] for index in train]
        train_y = [labels[index] for index in train]
        test_x = [features[keys[index]] for index in test]
        models = {
            "random_forest": RandomForestClassifier(**RANDOM_FOREST, random_state=SEED, n_jobs=1),
            "xgboost": XGBClassifier(**XGBOOST, random_state=SEED, n_jobs=1),
        }
        for name, model in models.items():
            model.fit(train_x, train_y)
            for index, probability in zip(test, model.predict_proba(test_x)):
                scores[name][index] = float(probability[1])

    predictions = {
        name: [int(score >= ML_THRESHOLD) for score in probabilities]
        for name, probabilities in scores.items()
    }
    for priority, rank in PRIORITY_ORDER.items():
        predictions[f"rules_{priority.lower()}"] = [
            int(key in priorities and priorities[key] <= rank) for key in keys
        ]

    return {
        "protocol": "leave_one_capture_out",
        "features": FEATURES,
        "seed": SEED,
        "ml_threshold": ML_THRESHOLD,
        "model_parameters": {"random_forest": RANDOM_FOREST, "xgboost": XGBOOST},
        "versions": {"scikit_learn": sklearn.__version__, "xgboost": xgboost.__version__},
        "evaluated_windows": len(keys),
        "folds": [
            {
                "held_out_capture": capture,
                "training_captures": sorted({keys[index][0] for index in train}),
                "training_windows": len(train),
                "test_windows": len(test),
            }
            for capture, train, test in folds
        ],
        "metrics": {name: metrics(labels, result) for name, result in predictions.items()},
        "predictions": [
            {
                "dataset": key[0], "hostname": key[1], "window_start": key[2],
                "label": reviewed[key],
                "model_scores": {name: result[index] for name, result in scores.items()},
                "predictions": {name: result[index] for name, result in predictions.items()},
            }
            for index, key in enumerate(keys)
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / "data/processed/sprint4_events.jsonl")
    parser.add_argument("--features", type=Path, default=ROOT / "data/processed/sprint4/window_features.csv")
    parser.add_argument("--queue", type=Path, default=ROOT / "data/reports/sprint4/triage_queue.json")
    parser.add_argument("--annotations", type=Path, default=ROOT / "examples/reviewed_windows.csv")
    parser.add_argument("--output", type=Path, default=ROOT / "data/reports/sprint4/ml_benchmark.json")
    args = parser.parse_args()

    with args.input.open(encoding="utf-8") as source, args.annotations.open(encoding="utf-8", newline="") as labels:
        windows, reviewed = annotated_windows(
            (json.loads(line) for line in source if line.strip()), csv.DictReader(labels),
        )
    with args.features.open(encoding="utf-8", newline="") as source:
        features = read_features(csv.DictReader(source), windows)
    queue = json.loads(args.queue.read_text(encoding="utf-8"))
    result = benchmark(features, reviewed, queue_priorities(queue, windows))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["metrics"], indent=2))
    print(f"Report: {args.output}")


if __name__ == "__main__":
    main()
