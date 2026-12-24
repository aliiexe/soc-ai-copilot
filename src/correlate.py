
import json
from pathlib import Path
from zipfile import ZipFile
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "data/raw/otrf/empire_mimikatz_logonpasswords.zip"
ALERTS = ROOT / "data/processed/lsass_alerts.json"
OUTPUT = ROOT / "data/processed/incident_001.json"

# Read our previously generated alert
alerts = json.loads(ALERTS.read_text(encoding="utf-8"))
alert = alerts[0]

process_guid = alert["source_process_guid"]

if not process_guid:
    raise ValueError("The alert has no SourceProcessGUID")

# Fields that may link Sysmon events to this process
GUID_FIELDS = {
    "processguid",
    "sourceprocessguid",
    "targetprocessguid",
    "parentprocessguid"
}

def event_time(event):
    # Prefer the original UTC event time
    value = event.get("UtcTime") or event.get("@timestamp")
    if not value:
        return datetime.max.replace(tzinfo=timezone.utc)

    dt = datetime.fromisoformat(
        str(value).replace("Z", "+00:00")
    )
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


timeline = []

with ZipFile(ARCHIVE) as archive:
    for filename in archive.namelist():
        if not filename.endswith((".json", ".jsonl")):
            continue

        with archive.open(filename) as file:
            for line_number, line in enumerate(file, 1):
                if not line.strip():
                    continue

                event = json.loads(line)

                matching_fields = [
                    key for key, value in event.items()
                    if key.lower() in GUID_FIELDS
                    and str(value).lower() == process_guid.lower()
                ]

                if not matching_fields:
                    continue

                timeline.append({
                    "event_id": event.get("EventID"),
                    "timestamp": event.get("UtcTime")
                        or event.get("@timestamp"),
                    "hostname": event.get("Hostname"),
                    "image": event.get("Image")
                        or event.get("SourceImage"),
                    "target": event.get("TargetImage"),
                    "command_line": event.get("CommandLine"),
                    "matching_fields": matching_fields,
                    "evidence_ref": f"{filename}:{line_number}",
                    "_sort_time": event_time(event)
                })

timeline.sort(key=lambda x: x["_sort_time"])

# Remove internal sorting field before saving JSON
for event in timeline:
    del event["_sort_time"]

incident = {
    "incident_id": "INC-001",
    "title": "PowerShell access to LSASS",
    "priority": "HIGH",
    "status": "needs_review",
    "process_guid": process_guid,
    "events": timeline
}

OUTPUT.write_text(
    json.dumps(incident, indent=2),
    encoding="utf-8"
)

print("Incident:", incident["incident_id"])
print("Process GUID:", process_guid)
print("Related events:", len(timeline))

for event in timeline[:15]:
    print(
        event["timestamp"],
        "| Event ID:", event["event_id"],
        "|", event["image"],
        "|", event["evidence_ref"]
    )

print("Saved:", OUTPUT)
