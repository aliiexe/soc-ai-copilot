
import argparse
import csv
import json
from pathlib import Path
from collections import defaultdict

from event_windows import window_key

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "data/processed/normalized_events.jsonl"
OUTPUT_DIR = ROOT / "data/processed"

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


def main():
    parser = argparse.ArgumentParser(description="Build per-minute feature counts from normalized logs.")
    parser.add_argument("--input", type=Path, default=INPUT)
    parser.add_argument("--output-dir", type=Path, default=OUTPUT_DIR)
    args = parser.parse_args()

    windows = defaultdict(empty_features)
    references = defaultdict(list)
    skipped = 0

    with args.input.open(encoding="utf-8") as file:
        for line in file:
            event = json.loads(line)

            # Use the same clock source for all log types.
            # Collector time is an approximation of event time.
            key = window_key(event)
            if key[2] is None:
                skipped += 1
                continue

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

    args.output_dir.mkdir(parents=True, exist_ok=True)
    feature_path = args.output_dir / "window_features.csv"
    evidence_path = args.output_dir / "window_evidence.jsonl"

    with feature_path.open("w", newline="", encoding="utf-8") as out:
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

    with evidence_path.open("w", encoding="utf-8") as out:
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
    print("Feature CSV:", feature_path)
    print("Evidence index:", evidence_path)


if __name__ == "__main__":
    main()
