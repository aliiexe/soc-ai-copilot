import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from src.normalize_logs import iter_events

ROOT = Path(__file__).resolve().parents[1]


class TriageTests(unittest.TestCase):
    def test_cli_ranks_both_rules_and_keeps_original_references(self):
        fixture = ROOT / "examples/benign_service_maintenance.jsonl"
        service_events = list(iter_events(fixture))
        sysmon = {
            "dataset": "test_sysmon",
            "hostname": "WORKSTATION.example",
            "event_id": "10",
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "target_image": r"C:\Windows\lsass.exe",
            "source_image": r"C:\Windows\powershell.exe",
            "granted_access": "0x1010",
            "timestamp_utc": "2026-01-02T09:15:01Z",
            "collector_timestamp": "2026-01-02T09:15:02Z",
            "evidence_ref": "sysmon.jsonl:1",
        }
        other_channel = {**sysmon, "channel": "Application", "evidence_ref": "sysmon.jsonl:2"}
        no_read = {**sysmon, "granted_access": "0x1000", "evidence_ref": "sysmon.jsonl:3"}
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            events = directory / "normalized.jsonl"
            events.write_text(
                "".join(json.dumps(event) + "\n" for event in [*service_events, sysmon, other_channel, no_read]),
                encoding="utf-8",
            )
            subprocess.run(
                [sys.executable, str(ROOT / "src/triage.py"), "--input", str(events), "--output-dir", str(directory)],
                check=True, capture_output=True, text=True,
            )
            queue = json.loads((directory / "triage_queue.json").read_text())
            report = (directory / "triage_queue.md").read_text()

        first, second = queue
        self.assertEqual((first["rule_id"], first["priority"]), ("R001-LSASS-READ", "HIGH"))
        self.assertEqual((second["rule_id"], second["priority"]), ("R002-SERVICE-INSTALL", "MEDIUM"))
        self.assertEqual(first["evidence"][0]["evidence_ref"], "sysmon.jsonl:1")
        self.assertEqual(first["evidence"][0]["time_source"], "sysmon_utc")
        self.assertEqual(second["evidence"][0]["time_source"], "collector_utc")
        self.assertIn("sysmon.jsonl:1", report)
