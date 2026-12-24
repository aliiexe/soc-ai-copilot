
import json
import re
from pathlib import Path
from zipfile import ZipFile
from datetime import datetime, timezone
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

ARCHIVE = ROOT / "data/raw/otrf/empire_mimikatz_logonpasswords.zip"
ALERTS = ROOT / "data/processed/lsass_alerts.json"
OUTPUT = ROOT / "data/processed/powershell_evidence.json"

TARGET_PID = 1648
TARGET_HOST = "workstation5.theshire.local"

alert = json.loads(ALERTS.read_text())[0]

def utc(value):
    if not value:
        return None

    try:
        dt = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


anchor = utc(alert["timestamp"])

commands = Counter()
matching = []
nearby = []
first_fields = None

with ZipFile(ARCHIVE) as archive:
    for filename in archive.namelist():
        if not filename.endswith((".json", ".jsonl")):
            continue

        with archive.open(filename) as file:
            for line_number, line in enumerate(file, 1):
                if not line.strip():
                    continue

                event = json.loads(line)

                if str(event.get("EventID")) != "4103":
                    continue

                if str(event.get("ExecutionProcessID")) != str(TARGET_PID):
                    continue

                if str(event.get("Hostname", "")).lower() != TARGET_HOST:
                    continue

                if first_fields is None:
                    first_fields = list(event.keys())

                # Examine the original PowerShell fields
                content = "\n".join(
                    str(event.get(field, ""))
                    for field in ("Payload", "ContextInfo", "Message")
                )

                names = re.findall(
                    r"CommandInvocation\(([^)]+)\)",
                    content,
                    re.IGNORECASE
                )

                if not names:
                    names = re.findall(
                        r"Command Name\s*=\s*([^\r\n]+)",
                        content,
                        re.IGNORECASE
                    )

                # Count each command once per event
                names = list(dict.fromkeys(
                    name.strip() for name in names
                ))

                commands.update(names)

                collector_time = utc(event.get("@timestamp"))

                item = {
                    "event_id": "4103",
                    "pid": TARGET_PID,
                    "raw_event_time": event.get("EventTime"),
                    "collector_timestamp": event.get("@timestamp"),
                    "commands": names,
                    "evidence_ref": f"{filename}:{line_number}"
                }

                matching.append(item)

                # Approximate temporal correlation using
                # the UTC collector timestamp
                if collector_time and anchor:
                    seconds = abs(
                        (collector_time - anchor).total_seconds()
                    )

                    if seconds <= 120:
                        nearby.append(item)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps(nearby, indent=2),
    encoding="utf-8"
)

print("\n=== POWERSHELL ANALYSIS ===")
print("All PID matches:", len(matching))
print("Near LSASS alert (120s):", len(nearby))
print("Available fields:", first_fields)

print("\n=== TOP EXECUTED COMMANDS ===")
for name, count in commands.most_common(15):
    print(f"{count:5} | {name}")

print("\n=== NEARBY EVIDENCE SAMPLES ===")
for item in nearby[:8]:
    print(
        item["evidence_ref"],
        "|", item["commands"]
    )

print("\nSaved:", OUTPUT)
