
import json
from pathlib import Path
from zipfile import ZipFile
from collections import Counter
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "data/raw/otrf/empire_mimikatz_logonpasswords.zip"
INCIDENT = ROOT / "data/processed/incident_001.json"
ALERTS = ROOT / "data/processed/lsass_alerts.json"
OUTPUT = ROOT / "data/processed/incident_001_enriched.json"

incident = json.loads(INCIDENT.read_text(encoding="utf-8"))
alerts = json.loads(ALERTS.read_text(encoding="utf-8"))

alert = next(
    a for a in alerts
    if a["evidence_ref"].endswith(":2451")
)

# Original records linked to our PowerShell process
wanted = {
    event["evidence_ref"]: event
    for event in incident["events"]
}

# Preserve the important fields for each Sysmon event
FIELDS = {
    "1": ["Image", "CommandLine", "ParentImage"],
    "3": ["Image", "DestinationIp", "DestinationPort", "Protocol"],
    "7": ["Image", "ImageLoaded", "Signed"],
    "10": ["SourceImage", "TargetImage", "GrantedAccess"],
    "12": ["Image", "EventType", "TargetObject"],
    "17": ["Image", "PipeName"],
    "18": ["Image", "PipeName"],
    "22": ["Image", "QueryName", "QueryResults"]
}

def parse_time(value):
    if not value:
        return datetime.max.replace(tzinfo=timezone.utc)

    dt = datetime.fromisoformat(
        str(value).replace("Z", "+00:00")
    )
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    return dt.astimezone(timezone.utc)


enriched_events = []

with ZipFile(ARCHIVE) as archive:
    for filename in archive.namelist():
        if not filename.endswith((".json", ".jsonl")):
            continue

        with archive.open(filename) as file:
            for line_number, line in enumerate(file, 1):
                reference = f"{filename}:{line_number}"

                if reference not in wanted:
                    continue

                event = json.loads(line)
                event_id = str(event.get("EventID"))

                details = {
                    key: event[key]
                    for key in FIELDS.get(event_id, [])
                    if key in event
                }

                enriched_events.append({
                    "event_id": event_id,
                    "timestamp": event.get("UtcTime")
                        or event.get("@timestamp"),
                    "hostname": event.get("Hostname"),
                    "relation_fields": wanted[reference][
                        "matching_fields"
                    ],
                    "details": details,
                    "evidence_ref": reference
                })

enriched_events.sort(
    key=lambda e: parse_time(e["timestamp"])
)

counts = Counter(e["event_id"] for e in enriched_events)

result = {
    "incident_id": incident["incident_id"],
    "status": "needs_review",
    "process_guid": incident["process_guid"],
    "alert": alert,
    "event_counts": dict(counts),
    "events": enriched_events
}

OUTPUT.write_text(
    json.dumps(result, indent=2),
    encoding="utf-8"
)

print("=== INCIDENT SUMMARY ===")
print("Total correlated events:", len(enriched_events))
print("Event counts:", dict(counts))

# Display the 12 events closest to the LSASS alert
anchor = parse_time(alert["timestamp"])

closest = sorted(
    enriched_events,
    key=lambda e: abs(
        (parse_time(e["timestamp"]) - anchor).total_seconds()
    )
)[:12]

print("\n=== EVENTS CLOSEST TO LSASS ACCESS ===")

for event in sorted(
    closest,
    key=lambda e: parse_time(e["timestamp"])
):
    marker = (
        " <-- LSASS ALERT"
        if event["evidence_ref"] == alert["evidence_ref"]
        else ""
    )

    print(
        f"\n{event['timestamp']}"
        f" | ID {event['event_id']}{marker}"
    )
    print("Details:", event["details"])
    print("Reference:", event["evidence_ref"])

print("\nSaved:", OUTPUT)
