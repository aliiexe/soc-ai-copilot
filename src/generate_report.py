
import json
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
PROCESSED = ROOT / "data/processed"
REPORTS = ROOT / "data/reports"
REPORTS.mkdir(parents=True, exist_ok=True)


def load(name):
    return json.loads(
        (PROCESSED / name).read_text(encoding="utf-8")
    )


def parse_utc(value):
    dt = datetime.fromisoformat(
        str(value).replace("Z", "+00:00")
    )
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


alerts = load("lsass_alerts.json")
incident = load("incident_001_enriched.json")
ps_events = load("ps_indicators.json")

alert = next(
    a for a in alerts
    if a["rule_id"] == "R001-LSASS-READ"
)

if not (int(alert["granted_access"], 16) & 0x10):
    raise ValueError("Alert lacks memory-read permission")

anchor = parse_utc(alert["timestamp"])
evidence = []

# 1. Original LSASS access evidence
evidence.append({
    "time": alert["timestamp"],
    "time_source": "sysmon_utc",
    "type": "lsass_access",
    "description": (
        f"{alert['source']} accessed "
        f"{alert['target']} "
        f"({alert['granted_access']})"
    ),
    "reference": alert["evidence_ref"]
})

# 2. Find the closest related network event
network_events = []

for event in incident["events"]:
    if str(event["event_id"]) != "3":
        continue

    details = event.get("details", {})
    event_time = parse_utc(event["timestamp"])

    if abs((event_time - anchor).total_seconds()) <= 5:
        network_events.append(event)

if network_events:
    closest = min(
        network_events,
        key=lambda e: abs(
            (parse_utc(e["timestamp"]) - anchor).total_seconds()
        )
    )

    details = closest["details"]

    evidence.append({
        "time": closest["timestamp"],
        "time_source": "sysmon_utc",
        "type": "network_connection",
        "description": (
            f"Connection to "
            f"{details.get('DestinationIp', 'unknown')}:"
            f"{details.get('DestinationPort', 'unknown')}"
        ),
        "reference": closest["evidence_ref"]
    })

# 3. Add PowerShell indicators
indicator_counts = Counter()

for event in ps_events:
    indicators = sorted(event["findings"].keys())
    indicator_counts.update(indicators)

    evidence.append({
        "time": event["collector_time"],
        "time_source": "collector_utc",
        "type": "powershell_indicator",
        "description": ", ".join(indicators),
        "reference": event["evidence_ref"]
    })

# 4. Build incident report
report = {
    "incident_id": "INC-001",
    "title": "Suspicious PowerShell access to LSASS",
    "severity": alert["priority"],
    "status": "needs_human_review",
    "verdict": "inconclusive",
    "hostname": alert["hostname"],
    "process_guid": incident["process_guid"],
    "detection_rule": alert["rule_id"],
    "related_sysmon_events": len(incident["events"]),
    "powershell_indicator_counts": dict(indicator_counts),
    "mitre_attack": {
        "technique": "T1003.001",
        "name": "LSASS Memory",
        "mapping_status": "candidate"
    },
    "confirmed_observations": [
        "PowerShell obtained LSASS memory-read access",
        "Related Sysmon events were identified",
        "PowerShell module-logging indicators were found"
    ],
    "unverified_claims": [
        "Successful credential extraction",
        "Successful Mimikatz execution",
        "Network exfiltration of credentials"
    ],
    "evidence": evidence
}

json_path = REPORTS / "incident_001_report.json"

json_path.write_text(
    json.dumps(report, indent=2, ensure_ascii=False),
    encoding="utf-8"
)

# 5. Generate Markdown report
lines = [
    "# Incident INC-001",
    "",
    "## Summary",
    "",
    f"**Title:** {report['title']}",
    f"**Severity:** {report['severity']}",
    f"**Status:** {report['status']}",
    f"**Verdict:** {report['verdict']}",
    f"**Host:** {report['hostname']}",
    "",
    "## MITRE ATT&CK",
    "",
    "Candidate technique: T1003.001 — LSASS Memory.",
    "This mapping is not confirmation of credential theft.",
    "",
    "## Evidence",
    "",
    "| Timestamp | Source | Observation | Reference |",
    "|---|---|---|---|"
]

for item in evidence:
    description = item["description"].replace("|", "\\|")
    lines.append(
        f"| {item['time']} "
        f"| {item['time_source']} "
        f"| {description} "
        f"| {item['reference']} |"
    )

lines.extend([
    "",
    "## Assessment",
    "",
    "PowerShell obtained memory-read access to LSASS.",
    "Related PowerShell activity warrants investigation.",
    "Successful credential extraction is not established.",
    "",
    "## Recommended actions",
    "",
    "- Validate the source process and execution context.",
    "- Review related PowerShell execution records.",
    "- Investigate the observed network connections.",
    "- Have a human analyst validate the final verdict.",
    ""
])

md_path = REPORTS / "incident_001_report.md"
md_path.write_text(
    "\n".join(lines),
    encoding="utf-8"
)

print("=== REPORT GENERATED ===")
print("Incident:", report["incident_id"])
print("Severity:", report["severity"])
print("Evidence records:", len(evidence))
print("Verdict:", report["verdict"])
print("JSON:", json_path)
print("Markdown:", md_path)
