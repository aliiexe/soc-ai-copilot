
import json
from pathlib import Path
from zipfile import ZipFile
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "data/raw/otrf/empire_mimikatz_logonpasswords.zip"
INCIDENT = ROOT / "data/processed/incident_001.json"
ALERTS = ROOT / "data/processed/lsass_alerts.json"

incident = json.loads(INCIDENT.read_text())
alert = json.loads(ALERTS.read_text())[0]

guid = incident["process_guid"].lower()

def parse_time(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
        return dt.replace(tzinfo=dt.tzinfo or timezone.utc)
    except ValueError:
        return None

anchor = parse_time(alert["timestamp"])
records = []

with ZipFile(ARCHIVE) as archive:
    for filename in archive.namelist():
        if not filename.endswith((".json", ".jsonl")):
            continue

        with archive.open(filename) as file:
            for number, line in enumerate(file, 1):
                if line.strip():
                    records.append((
                        f"{filename}:{number}",
                        json.loads(line)
                    ))


# Read fields regardless of capitalization
def get_field(event, field_name):
    return next(
        (
            value for key, value in event.items()
            if key.casefold() == field_name.casefold()
        ),
        None
    )

# Find a creation event for the exact process
creation = next(
    (
        event for _, event in records
        if str(event.get("EventID")) == "1"
        and str(get_field(event, "ProcessGuid") or "").lower() == guid
    ),
    None
)

print("\n=== PROCESS CREATION ===")

if creation:
    print("Matching creation event found!")

    for field in (
        "UtcTime", "Hostname", "ProcessId",
        "Image", "CommandLine", "ParentImage",
        "ParentCommandLine", "User"
    ):
        print(f"{field}: {get_field(creation, field)}")
else:
    print("No matching process creation event.")
    print("The original creation may be absent from this capture.")

# Retrieve the original LSASS event.
# It contains the source process PID.
lsass_event = next(
    (
        event for reference, event in records
        if reference == alert["evidence_ref"]
    ),
    None
)

if lsass_event is None:
    raise SystemExit("Original LSASS event not found")

pid = str(
    get_field(lsass_event, "SourceProcessId") or ""
)

hostname = str(
    get_field(lsass_event, "Hostname") or ""
).lower()

print("\n=== PROCESS IDENTIFIERS ===")
print("Process GUID:", guid)
print("PowerShell PID:", pid)
print("Hostname:", hostname)
