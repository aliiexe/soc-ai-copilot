
import json
from pathlib import Path
from zipfile import ZipFile
from collections import Counter

archive = Path(
    "data/raw/otrf/empire_mimikatz_logonpasswords.zip"
)

total_events = 0
event_ids = Counter()

with ZipFile(archive) as zip_file:
    for filename in zip_file.namelist():

        if not filename.endswith((".json", ".jsonl")):
            continue

        print(f"\nReading: {filename}")

        with zip_file.open(filename) as file:
            for line in file:

                if not line.strip():
                    continue

                event = json.loads(line)
                total_events += 1

                # Inspect the first real event
                if total_events == 1:
                    print("\nAvailable fields:")
                    print(list(event.keys()))

                    print("\nFirst event:")
                    print(json.dumps(event, indent=2)[:2500])

                # Summarize event types if available
                event_id = event.get(
                    "EventID",
                    event.get("event_id", "unknown")
                )

                event_ids[str(event_id)] += 1

print("\nTotal events:", total_events)
print("\nMost common event IDs:")

for event_id, count in event_ids.most_common(10):
    print(f"{event_id}: {count}")