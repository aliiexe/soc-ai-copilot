
import json
from pathlib import Path
from zipfile import ZipFile
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

ARCHIVE = ROOT / (
    "data/raw/otrf/"
    "empire_mimikatz_logonpasswords.zip"
)

TARGET_PID = "1648"
TARGET_HOST = "workstation5.theshire.local"

counts = Counter()
host_counts = Counter()
matches = []
samples = []

with ZipFile(ARCHIVE) as archive:
    for filename in archive.namelist():
        if not filename.endswith((".json", ".jsonl")):
            continue

        with archive.open(filename) as file:
            for number, line in enumerate(file, 1):
                if not line.strip():
                    continue

                event = json.loads(line)
                event_id = str(event.get("EventID", ""))

                if event_id not in ("800", "4103", "4104"):
                    continue

                counts[event_id] += 1

                hostname = str(
                    event.get("Hostname", "")
                ).lower()

                if hostname != TARGET_HOST:
                    continue

                host_counts[event_id] += 1

                pid_fields = [
                    key
                    for key in ("ExecutionProcessID", "ProcessId")
                    if str(event.get(key, "")) == TARGET_PID
                ]

                item = {
                    "reference": f"{filename}:{number}",
                    "event_id": event_id,
                    "time": event.get("UtcTime")
                        or event.get("EventTime")
                        or event.get("@timestamp"),
                    "execution_pid": event.get("ExecutionProcessID"),
                    "process_id": event.get("ProcessId"),
                    "channel": event.get("Channel"),
                    "pid_fields_matched": pid_fields
                }

                if pid_fields:
                    matches.append(item)
                elif len(samples) < 3:
                    samples.append(item)

print("\n=== POWERSHELL EVENT COUNTS ===")
print("All hosts:", dict(counts))
print("Target host:", dict(host_counts))

print("\n=== PID 1648 CANDIDATES ===")
print("Count:", len(matches))

for event in matches[:10]:
    print(json.dumps(event, indent=2))

if not matches:
    print("\nNo direct PID matches.")
    print("Sample records for inspecting field structure:")

    for event in samples:
        print(json.dumps(event, indent=2))
