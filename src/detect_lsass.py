
import json
from pathlib import Path
from zipfile import ZipFile

ARCHIVE = Path(
    "data/raw/otrf/empire_mimikatz_logonpasswords.zip"
)

OUTPUT = Path("data/processed/lsass_alerts.json")

alerts = []

with ZipFile(ARCHIVE) as archive:
    for filename in archive.namelist():
        if not filename.endswith((".json", ".jsonl")):
            continue

        with archive.open(filename) as file:
            for line_number, line in enumerate(file, 1):
                if not line.strip():
                    continue

                event = json.loads(line)

                # Sysmon Event 10: Process Access
                if str(event.get("EventID")) != "10":
                    continue

                target = str(
                    event.get("TargetImage", "")
                ).lower()

                if not target.endswith("\\lsass.exe"):
                    continue

                # Check the PROCESS_VM_READ permission bit
                try:
                    access = int(
                        str(event.get("GrantedAccess", "0")), 16
                    )
                except ValueError:
                    continue

                if not (access & 0x0010):
                    continue

                source = str(event.get("SourceImage", ""))

                # Initial heuristic, not an ML prediction
                priority = (
                    "HIGH"
                    if source.lower().endswith("\\powershell.exe")
                    else "MEDIUM"
                )

                alerts.append({
                    "rule_id": "R001-LSASS-READ",
                    "priority": priority,
                    "status": "needs_review",
                    "timestamp": event.get("UtcTime"),
                    "hostname": event.get("Hostname"),
                    "source": source,
                    "source_process_guid": event.get(
                        "SourceProcessGUID"
                    ),
                    "target": event.get("TargetImage"),
                    "granted_access": event.get("GrantedAccess"),
                    "record_number": event.get("RecordNumber"),
                    "evidence_ref": f"{filename}:{line_number}",
                    "reason": (
                        "Process granted LSASS memory-read "
                        "access; investigate possible "
                        "credential dumping."
                    )
                })

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps(alerts, indent=2),
    encoding="utf-8"
)

print(f"Detected alerts: {len(alerts)}")

for alert in alerts:
    print(
        alert["priority"],
        alert["source"],
        alert["evidence_ref"]
    )

print(f"Saved to: {OUTPUT}")
