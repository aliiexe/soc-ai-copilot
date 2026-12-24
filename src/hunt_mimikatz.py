
import json
from pathlib import Path
from zipfile import ZipFile

archive = Path(
    "data/raw/otrf/empire_mimikatz_logonpasswords.zip"
)

keywords = (
    "mimikatz",
    "sekurlsa",
    "logonpasswords"
)

lsass_hits = []
powershell_hits = []
lsass_total = 0
powershell_total = 0

with ZipFile(archive) as zip_file:
    for filename in zip_file.namelist():
        if not filename.endswith((".json", ".jsonl")):
            continue

        with zip_file.open(filename) as file:
            for line_number, line in enumerate(file, 1):
                if not line.strip():
                    continue

                event = json.loads(line)
                event_id = str(event.get("EventID", ""))

                # Sysmon process access
                if event_id == "10":
                    target = str(
                        event.get("TargetImage", "")
                    ).lower()

                    if target.endswith("lsass.exe"):
                        lsass_total += 1

                        if len(lsass_hits) < 5:
                            lsass_hits.append({
                                "line": line_number,
                                "time": event.get("UtcTime"),
                                "source": event.get("SourceImage"),
                                "target": event.get("TargetImage"),
                                "access": event.get("GrantedAccess")
                            })

                # PowerShell execution records
                if event_id in ("800", "4103", "4104"):
                    message = str(event.get("Message", ""))
                    lower_message = message.lower()

                    matches = [
                        word for word in keywords
                        if word in lower_message
                    ]

                    if matches:
                        powershell_total += 1

                        if len(powershell_hits) < 5:
                            pos = lower_message.find(matches[0])

                            powershell_hits.append({
                                "line": line_number,
                                "event_id": event_id,
                                "keyword": matches[0],
                                "excerpt": message[
                                    max(0, pos - 50):pos + 150
                                ].replace("\n", " ")
                            })

print("\n=== LSASS PROCESS ACCESS ===")
print("Matching events:", lsass_total)

for hit in lsass_hits:
    print(json.dumps(hit, indent=2))

print("\n=== POWERSHELL INDICATORS ===")
print("Matching events:", powershell_total)

for hit in powershell_hits:
    print(json.dumps(hit, indent=2))