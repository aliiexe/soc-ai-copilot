
import csv
import json
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "data/processed/normalized_events.jsonl"
OUTPUT = ROOT / "data/processed/window_features.csv"
EVIDENCE = ROOT / "data/processed/window_evidence.jsonl"

FEATURES = [
    "total_events",
    "process_access",
    "lsass_access",
    "lsass_memory_read",
    "powershell_lsass_read",
    "network_connections",
    "powershell_4103",
    "powershell_800",
    "registry_events",
    "dns_queries",
    "image_loads",
    "service_installs"
]

def empty_features():
    return {name: 0 for name in FEATURES}

def window_start(value):
    if not value:
        return None

    try:
        dt = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
        if dt.tzinfo is None:
            return None

        dt = dt.astimezone(timezone.utc)
        return dt.replace(
            second=0, microsecond=0
        ).isoformat()

    except ValueError:
        return None

windows = defaultdict(empty_features)
references = defaultdict(list)
skipped = 0

with INPUT.open(encoding="utf-8") as file:
    for line in file:
        event = json.loads(line)

        # Use the same clock source for all log types.
        # Collector time is an approximation of event time.
        start = window_start(
            event.get("collector_timestamp")
        )

        if start is None:
            skipped += 1
            continue

        key = (
            event["dataset"],
            event.get("hostname") or "unknown",
            start
        )

        f = windows[key]
        f["total_events"] += 1

        references[key].append(event["evidence_ref"])

        event_id = str(event["event_id"])
        source = str(
            event.get("source_image") or ""
        ).lower().replace("/", "\\")

        target = str(
            event.get("target_image") or ""
        ).lower().replace("/", "\\")

        if event_id == "10":
            f["process_access"] += 1

            if target.endswith("\\lsass.exe"):
                f["lsass_access"] += 1

                try:
                    access = int(
                        str(event.get("granted_access") or "0"),
                        16
                    )
                except ValueError:
                    access = 0

                if access & 0x10:
                    f["lsass_memory_read"] += 1

                    if source.endswith("\\powershell.exe"):
                        f["powershell_lsass_read"] += 1

        if event_id == "3":
            f["network_connections"] += 1

        if event_id == "4103":
            f["powershell_4103"] += 1

        if event_id == "800":
            f["powershell_800"] += 1

        if event_id in ("12", "13", "14"):
            f["registry_events"] += 1

        if event_id == "22":
            f["dns_queries"] += 1

        if event_id == "7":
            f["image_loads"] += 1

        if event_id in ("7045", "4697"):
            f["service_installs"] += 1

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

with OUTPUT.open("w", newline="", encoding="utf-8") as out:
    writer = csv.DictWriter(
        out,
        fieldnames=[
            "dataset", "hostname", "window_start",
            *FEATURES, "label"
        ]
    )
    writer.writeheader()

    for key in sorted(windows):
        dataset, hostname, start = key

        writer.writerow({
            "dataset": dataset,
            "hostname": hostname,
            "window_start": start,
            **windows[key],
            "label": ""
        })

with EVIDENCE.open("w", encoding="utf-8") as out:
    for key in sorted(references):
        dataset, hostname, start = key
        out.write(json.dumps({
            "dataset": dataset,
            "hostname": hostname,
            "window_start": start,
            "evidence_refs": references[key]
        }) + "\n")

print("\n=== FEATURE ENGINEERING ===")
print("Windows created:", len(windows))
print("Events without usable collector time:", skipped)
print("Features per window:", len(FEATURES))
print("Feature CSV:", OUTPUT)
print("Evidence index:", EVIDENCE)
