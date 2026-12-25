import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from live_analysis import LiveAnalysis
from live_console import Tail, decode_record

SYSMON = "Microsoft-Windows-Sysmon/Operational"
COLLECTION = "2026-01-01T12:00:10Z"


def record(line, event_id, channel=SYSMON, host="example.test", **fields):
    return decode_record(json.dumps({
        "EventID": event_id, "Channel": channel, "Hostname": host, "@timestamp": COLLECTION,
        **fields,
    }), Path("test.jsonl"), None, line)


class LiveConsoleTests(unittest.TestCase):
    def test_partial_line_is_processed_once_and_file_rotation_has_distinct_references(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "windows.jsonl"
            follow = Tail(path)
            self.assertEqual(follow.read(), (None, False))
            path.write_bytes(b'{"EventID": 3')
            self.assertEqual(follow.read(), ([], False))
            with path.open("ab") as stream:
                stream.write(b'}\ninvalid\n')
            records, rotated = follow.read()
            self.assertFalse(rotated)
            self.assertEqual(records[0]["evidence_ref"], "windows.jsonl:1")
            self.assertIsNone(records[1])
            self.assertEqual(follow.read(), ([], False))
            replacement = path.with_suffix(".new")
            replacement.write_bytes(b'{"EventID": 1}\n')
            replacement.replace(path)
            records, rotated = follow.read()
            self.assertTrue(rotated)
            self.assertEqual(records[0]["evidence_ref"], "windows.jsonl [segment 2]:1")

    def test_network_context_is_added_only_for_the_same_host_and_process(self):
        pipeline = LiveAnalysis()
        anchor = record(
            1, 10, SourceImage=r"C:\Windows\powershell.exe", TargetImage=r"C:\Windows\lsass.exe",
            SourceProcessGuid="process-a", GrantedAccess="0x1010", CommandLine="excluded from view",
        )
        pipeline.add([anchor])
        case, = pipeline.view()["cases"]
        self.assertEqual(case["network_status"], "no_telemetry")
        pipeline.add([
            record(2, 3, host="other.test", ProcessGuid="process-a"),
            record(3, 3, ProcessGuid="process-b"),
        ])
        case, = pipeline.view()["cases"]
        self.assertEqual(case["network_status"], "uncorrelated")
        pipeline.add([record(4, 3, ProcessGuid="process-a", DestinationIp="192.0.2.2", DestinationPort=443)])
        snapshot = pipeline.view()
        case, = snapshot["cases"]
        self.assertEqual(case["network_status"], "process_network")
        self.assertEqual(case["network_count"], 1)
        self.assertEqual([proof["evidence_ref"] for proof in case["members"]], ["test.jsonl:1", "test.jsonl:4"])
        self.assertNotIn("excluded from view", json.dumps(snapshot))

    def test_late_matching_logon_revises_priority_and_keeps_the_installation_evidence(self):
        pipeline = LiveAnalysis()
        pipeline.add([record(1, 4697, "Security", ServiceName="Inventory", SubjectLogonId="0x123")])
        initial, = pipeline.view()["cases"]
        self.assertEqual(initial["priority"], "MEDIUM")
        self.assertEqual(initial["attack_status"], "unavailable")
        pipeline.add([
            record(2, 7045, "System", ServiceName="Inventory"),
            record(3, 4624, "Security", LogonType=3, TargetLogonId="0x123"),
        ])
        revised, = pipeline.view()["cases"]
        self.assertEqual(revised["priority"], "HIGH")
        self.assertEqual(revised["network_status"], "network_logon")
        self.assertEqual(revised["anchor_ref"], initial["anchor_ref"])
        self.assertEqual(len(revised["members"]), 3)
