import unittest
from pathlib import Path

from src.investigate_services import investigate
from src.normalize_logs import iter_events


def record(event_id, second, reference, **fields):
    return {
        "dataset": "test",
        "hostname": "WORKSTATION.example",
        "event_id": event_id,
        "channel": "System" if event_id == "7045" else "Security",
        "collector_timestamp": f"2026-01-01T12:00:{second:02}Z",
        "evidence_ref": f"capture.json:{reference}",
        **fields,
    }


class ServiceInvestigationTests(unittest.TestCase):
    def setUp(self):
        self.security = record("4697", 10, 2, service_name="Updater", subject_logon_id="0x123")
        self.system = record("7045", 11, 3, service_name="updater", hostname="workstation.EXAMPLE")
        self.logon = record("4624", 9, 1, logon_type="3", target_logon_id="0x123")

    def test_one_case_with_two_install_records_and_a_related_network_logon(self):
        case, = investigate([self.system, self.security, self.logon])
        self.assertEqual(case["priority"], "HIGH")
        self.assertEqual(case["verdict"], "inconclusive")
        self.assertEqual(case["matched_logon_id"], "0x123")
        self.assertEqual([item["event_id"] for item in case["evidence"]], ["4624", "4697", "7045"])

    def test_logons_on_other_hosts_or_from_other_sessions_are_excluded(self):
        wrong_host = {**self.logon, "hostname": "OTHER.example"}
        wrong_session = {**self.logon, "target_logon_id": "0x456"}
        interactive = {**self.logon, "logon_type": "2"}
        case, = investigate([self.system, self.security, wrong_host, wrong_session, interactive])
        self.assertEqual(case["priority"], "MEDIUM")
        self.assertEqual(len(case["evidence"]), 2)

    def test_ambiguous_installation_pair_is_left_as_separate_records(self):
        repeat = {**self.system, "evidence_ref": "capture.json:4"}
        cases = investigate([self.security, self.system, repeat])
        self.assertEqual([len(case["evidence"]) for case in cases], [1, 1, 1])

    def test_installation_records_outside_time_window_remain_separate(self):
        late = {**self.system, "collector_timestamp": "2026-01-01T12:00:14Z"}
        self.assertEqual(len(investigate([self.security, late])), 2)

    def test_event_id_from_unrelated_channel_is_ignored(self):
        self.assertEqual(investigate([{**self.system, "channel": "Application"}]), [])

    def test_benign_fixture_does_not_promote_an_unrelated_network_logon(self):
        fixture = Path(__file__).resolve().parents[1] / "examples/benign_service_maintenance.jsonl"
        case, = investigate(iter_events(fixture))
        self.assertEqual(case["priority"], "MEDIUM")
        self.assertEqual(
            [item["evidence_ref"] for item in case["evidence"]],
            [f"{fixture.name}:3", f"{fixture.name}:4"],
        )
