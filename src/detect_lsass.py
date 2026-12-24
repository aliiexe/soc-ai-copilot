
import json
from pathlib import Path
from zipfile import ZipFile

from lsass_rule import RULE_ID, priority_for_access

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

                source = str(event.get("SourceImage", ""))
                priority = priority_for_access(
                    event.get("EventID"), source, event.get("TargetImage"),
                    event.get("GrantedAccess")
                )
                if priority is None:
                    continue

                alerts.append({
                    "rule_id": RULE_ID,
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
