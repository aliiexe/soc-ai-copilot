import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def technique(identifier, name, **fields):
    return {
        "type": "attack-pattern",
        "name": name,
        "x_mitre_platforms": ["Windows"],
        "external_references": [{"source_name": "mitre-attack", "external_id": identifier}],
        **fields,
    }


class AttackSearchTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.catalog = self.directory / "catalog.json"
        self.catalog.write_text(json.dumps({
            "type": "bundle",
            "objects": [
                {"type": "x-mitre-collection", "name": "Enterprise ATT&CK", "x_mitre_version": "test"},
                technique("T1003.001", "LSASS Memory"),
                technique("T1543.003", "Windows Service"),
                technique("T1007", "Service Discovery", description="Discovery of a Windows service."),
                technique("T1035", "Service Execution", revoked=True),
                technique("T9998", "Obsolete Technique", x_mitre_deprecated=True),
                technique("T9999", "Windows Service", x_mitre_platforms=["Linux"]),
            ],
        }))

    def run_search(self, *args, check=True):
        return subprocess.run(
            [sys.executable, str(ROOT / "src/attack_search.py"), "--catalog", str(self.catalog), *args],
            check=check, capture_output=True, text=True,
        )

    def test_search_ranks_the_exact_title_and_ignores_other_platforms(self):
        matches = json.loads(self.run_search("search", "Windows Service", "--platform", "windows").stdout)
        self.assertEqual([match["id"] for match in matches], ["T1543.003", "T1007"])
        exact = json.loads(self.run_search("search", "t1003.001").stdout)
        self.assertEqual(exact[0]["id"], "T1003.001")
        for identifier in ("T1035", "T9998", "T0000"):
            self.assertEqual(json.loads(self.run_search("search", identifier).stdout), [])

    def test_enrichment_uses_observed_signal_and_explicit_authorization(self):
        queue = self.directory / "queue.json"
        queue.write_text(json.dumps([
            {
                "priority": "HIGH", "observation": kind, "verdict": "inconclusive",
                "evidence": [{"kind": kind, "evidence_ref": ref}],
            }
            for kind, ref in [
                ("lsass_access", "lsass.jsonl:1"),
                ("service_installation", "service.jsonl:2"),
                ("service_installation", "benign.jsonl:3"),
                ("related_network_logon", "logon.jsonl:4"),
            ]
        ]))
        args = ("enrich", "--queue", str(queue), "--output-dir", str(self.directory))
        self.run_search(*args, "--authorized-ref", "benign.jsonl:3")
        result = json.loads((self.directory / "attack_enrichment.json").read_text())
        lsass, service, benign, network = result["alerts"]
        self.assertEqual(lsass["attack_candidates"][0]["id"], "T1003.001")
        self.assertEqual(service["attack_candidates"][0]["evidence_refs"], ["service.jsonl:2"])
        self.assertEqual(service["attack_candidates"][0]["id"], "T1543.003")
        self.assertEqual([benign["attack_status"], network["attack_status"]], ["authorized_activity", "no_match"])
        self.assertFalse(benign["attack_candidates"] or network["attack_candidates"])
        self.assertTrue(all(alert["verdict"] == "inconclusive" for alert in result["alerts"]))
        self.assertNotEqual(self.run_search(*args, "--authorized-ref", "logon.jsonl:4", check=False).returncode, 0)
