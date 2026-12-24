
import csv
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "data/processed/window_features.csv"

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

with INPUT.open(encoding="utf-8", newline="") as file:
    rows = list(csv.DictReader(file))

for row in rows:
    for feature in FEATURES:
        row[feature] = int(row[feature] or 0)

print("\n=== DATASET SUMMARY ===")
print("Total windows:", len(rows))
print("Events represented:", sum(
    row["total_events"] for row in rows
))

for dataset in sorted(set(r["dataset"] for r in rows)):
    subset = [r for r in rows if r["dataset"] == dataset]

    print(f"\nDataset: {dataset}")
    print("Windows:", len(subset))
    print("Hosts:", len(set(r["hostname"] for r in subset)))
    print("Events:", sum(r["total_events"] for r in subset))

print("\n=== FEATURE COVERAGE ===")

for feature in FEATURES[1:]:
    nonzero = sum(r[feature] > 0 for r in rows)
    total = sum(r[feature] for r in rows)

    print(
        f"{feature:25} "
        f"windows={nonzero:2} "
        f"count={total}"
    )

print("\n=== WINDOWS TO INVESTIGATE ===")

for row in rows:
    signals = []

    if row["powershell_lsass_read"]:
        signals.append("POWERSHELL_LSASS_READ")

    if row["lsass_memory_read"]:
        signals.append("LSASS_MEMORY_READ")

    if row["service_installs"]:
        signals.append("SERVICE_INSTALL")

    if not signals:
        continue

    print("\nDataset:", row["dataset"])
    print("Host:", row["hostname"])
    print("Time:", row["window_start"])
    print("Events:", row["total_events"])
    print("Signals:", ", ".join(signals))

print("\n=== LABEL STATUS ===")

labels = Counter(
    row.get("label", "").strip() or "unlabeled"
    for row in rows
)

print(dict(labels))
