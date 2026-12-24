"""Count rule outcomes on explicitly reviewed collection windows."""

import argparse
import csv
import json
from pathlib import Path

from event_windows import window_key
from triage import PRIORITY_ORDER

ROOT = Path(__file__).resolve().parents[1]


def annotated_windows(events, annotations):
    evidence_windows = {}
    for event in events:
        key = window_key(event)
        if key[2] is not None:
            evidence_windows[event["evidence_ref"]] = key
    windows = set(evidence_windows.values())

    reviewed = {}
    for row in annotations:
        key = row["dataset"], row["hostname"], row["window_start"]
        label = row["label"]
        if (
            key in reviewed or label not in {"investigate", "benign", "indeterminate"}
            or not row["review_note"].strip()
            or evidence_windows.get(row["evidence_ref"]) != key
        ):
            raise ValueError(f"Invalid or duplicate annotation for {key}")
        reviewed[key] = label

    return windows, reviewed


def queue_priorities(queue, windows):
    best_priority = {}
    for alert in queue:
        key = window_key(alert)
        if key not in windows:
            raise ValueError(f"Queue alert has no matching source window: {key}")
        priority = PRIORITY_ORDER[alert["priority"]]
        best_priority[key] = min(priority, best_priority.get(key, priority))
    return best_priority


def evaluate(events, queue, annotations):
    windows, reviewed = annotated_windows(events, annotations)
    best_priority = queue_priorities(queue, windows)
    positive = {key for key, label in reviewed.items() if label == "investigate"}
    negative = {key for key, label in reviewed.items() if label == "benign"}
    determinate = len(positive) + len(negative)
    thresholds = {}
    for threshold, rank in PRIORITY_ORDER.items():
        predictions = {key for key, priority in best_priority.items() if priority <= rank}
        thresholds[threshold] = {
            "true_positives": len(positive & predictions),
            "false_positives": len(negative & predictions),
            "false_negatives": len(positive - predictions),
            "true_negatives": len(negative - predictions),
        }

    return {
        "total_windows": len(windows),
        "reviewed_windows": len(reviewed),
        "evaluated_windows": determinate,
        "indeterminate_windows": len(reviewed) - determinate,
        "unreviewed_windows": len(windows) - len(reviewed),
        "thresholds": thresholds,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / "data/processed/sprint4_events.jsonl")
    parser.add_argument("--queue", type=Path, default=ROOT / "data/reports/sprint4/triage_queue.json")
    parser.add_argument("--annotations", type=Path, default=ROOT / "examples/reviewed_windows.csv")
    args = parser.parse_args()

    queue = json.loads(args.queue.read_text(encoding="utf-8"))
    with args.input.open(encoding="utf-8") as source, args.annotations.open(encoding="utf-8", newline="") as labels:
        result = evaluate(
            (json.loads(line) for line in source if line.strip()),
            queue,
            csv.DictReader(labels),
        )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
