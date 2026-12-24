
import json
import re
from pathlib import Path
from zipfile import ZipFile
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

ARCHIVE = ROOT / (
    "data/raw/otrf/empire_mimikatz_logonpasswords.zip"
)

OUTPUT = ROOT / "data/processed/ps_indicators.json"

TARGET_PID = "1648"
TARGET_HOST = "workstation5.theshire.local"

# Indicators to investigate, not proof of an attack
INDICATORS = {
    "mimikatz": r"\bmimikatz\b",
    "sekurlsa": r"\bsekurlsa\b",
    "logonpasswords": r"\blogonpasswords\b",
    "lsass": r"\blsass(?:\.exe)?\b",
    "memory_check": r"\bTest-MemoryRangeValid\b",
    "agent_job": r"\bReceive-AgentJob\b"
}

matches = []
counts = Counter()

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

                if str(event.get("ExecutionProcessID")) != TARGET_PID:
                    continue

                if str(event.get("Hostname", "")).lower() != TARGET_HOST:
                    continue

                findings = {}

                # Look inside actual PowerShell log fields
                for indicator, pattern in INDICATORS.items():
                    for field in ("Payload", "Message", "ContextInfo"):
                        content = str(event.get(field) or "")

                        match = re.search(
                            pattern, content, re.IGNORECASE
                        )

                        if match:
                            counts[indicator] += 1

                            start = max(0, match.start() - 70)
                            end = min(len(content), match.end() + 100)

                            findings[indicator] = {
                                "field": field,
                                "excerpt": " ".join(
                                    content[start:end].split()
                                )
                            }
                            break

                if findings:
                    matches.append({
                        "evidence_ref": f"{filename}:{line_number}",
                        "event_id": "4103",
                        "pid": TARGET_PID,
                        "raw_event_time": event.get("EventTime"),
                        "collector_time": event.get("@timestamp"),
                        "findings": findings
                    })

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps(matches, indent=2),
    encoding="utf-8"
)

print("\n=== INVESTIGATION RESULTS ===")
print("Events containing indicators:", len(matches))

print("\n=== INDICATOR COUNTS ===")
for name in INDICATORS:
    print(f"{name}: {counts[name]}")

print("\n=== EVIDENCE SAMPLES ===")
for event in matches[:12]:
    print("\nReference:", event["evidence_ref"])
    print("Collector time:", event["collector_time"])

    for name, finding in event["findings"].items():
        print("Indicator:", name)
        print("Field:", finding["field"])
        print("Excerpt:", finding["excerpt"])

print("\nSaved:", OUTPUT)
