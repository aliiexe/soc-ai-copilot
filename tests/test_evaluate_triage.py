import csv
import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from src.normalize_logs import iter_events

ROOT = Path(__file__).resolve().parents[1]


class TriageEvaluationTests(unittest.TestCase):
    def test_unreviewed_alerts_do_not_count_as_false_positives(self):
        fixture = ROOT / "examples/benign_service_maintenance.jsonl"
        events = list(iter_events(fixture))
        trigger = events[2]
        unknown = {
            **trigger,
            "collector_timestamp": "2026-01-01T09:16:04Z",
            "evidence_ref": f"{fixture.name}:5",
        }
        ambiguous = {
            **unknown, "collector_timestamp": "2026-01-01T09:17:04Z",
            "evidence_ref": f"{fixture.name}:6",
        }
        queue = [
            {**trigger, "priority": "MEDIUM"}, {**unknown, "priority": "HIGH"},
            {**ambiguous, "priority": "HIGH"},
        ]
        with (ROOT / "examples/reviewed_windows.csv").open(encoding="utf-8", newline="") as source:
            benign = next(row for row in csv.DictReader(source) if row["dataset"] == fixture.stem)

        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            log = directory / "events.jsonl"
            log.write_text(
                "".join(json.dumps(event) + "\n" for event in [*events, unknown, ambiguous]),
                encoding="utf-8",
            )
            alerts = directory / "queue.json"
            alerts.write_text(json.dumps(queue), encoding="utf-8")
            labels = directory / "labels.csv"
            with labels.open("w", encoding="utf-8", newline="") as target:
                writer = csv.DictWriter(target, fieldnames=list(benign))
                writer.writeheader()
                writer.writerow(benign)
                writer.writerow({
                    **benign, "window_start": "2026-01-01T09:17:00+00:00",
                    "label": "indeterminate", "evidence_ref": ambiguous["evidence_ref"],
                })
            result = subprocess.run(
                [sys.executable, str(ROOT / "src/evaluate_triage.py"), "--input", str(log),
                 "--queue", str(alerts), "--annotations", str(labels)],
                check=True, capture_output=True, text=True,
            )

        summary = json.loads(result.stdout)
        self.assertEqual(summary["reviewed_windows"], 2)
        self.assertEqual(summary["indeterminate_windows"], 1)
        self.assertEqual(summary["unreviewed_windows"], 1)
        self.assertEqual(summary["thresholds"]["HIGH"]["false_positives"], 0)
        self.assertEqual(summary["thresholds"]["MEDIUM"]["false_positives"], 1)
