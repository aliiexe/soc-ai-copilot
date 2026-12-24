
import json
from pathlib import Path
from zipfile import ZipFile
from collections import Counter
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "data/raw/otrf"
OUTPUT = ROOT / "data/processed/normalized_events.jsonl"


def get_field(event, *names):
    """Read a field regardless of capitalization."""
    fields = {
        key.casefold(): value
        for key, value in event.items()
    }

    for name in names:
        value = fields.get(name.casefold())
        if value is not None:
            return value

    return None


def normalize_utc(value):
    """Normalize explicitly UTC timestamps."""
    if not value:
        return None

    try:
        dt = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        return dt.astimezone(
            timezone.utc
        ).isoformat().replace("+00:00", "Z")

    except ValueError:
        return None


def normalize(event, archive, filename, line):
    normalized = {
        # Data provenance
        "dataset": archive.stem,
        "evidence_ref": (
            f"{archive.name}/{filename}:{line}"
        ),

        # Event identity
        "event_id": str(
            get_field(event, "EventID") or ""
        ),
        "record_number": get_field(
            event, "RecordNumber"
        ),
        "channel": get_field(event, "Channel"),
        "hostname": get_field(event, "Hostname"),

        # Keep event time and collection time separate
        "timestamp_utc": normalize_utc(
            get_field(event, "UtcTime")
        ),
        "collector_timestamp": normalize_utc(
            get_field(event, "@timestamp")
        ),
        "raw_event_time": get_field(
            event, "EventTime"
        ),

        # Process information
        "process_id": get_field(
            event, "ProcessId"
        ),
        "execution_process_id": get_field(
            event, "ExecutionProcessID"
        ),
        "source_process_id": get_field(
            event, "SourceProcessId"
        ),
        "process_guid": get_field(
            event, "ProcessGuid"
        ),
        "source_process_guid": get_field(
            event, "SourceProcessGUID"
        ),
        "target_process_guid": get_field(
            event, "TargetProcessGUID"
        ),

        # Security details
        "image": get_field(event, "Image"),
        "source_image": get_field(
            event, "SourceImage"
        ),
        "target_image": get_field(
            event, "TargetImage"
        ),
        "command_line": get_field(
            event, "CommandLine"
        ),
        "granted_access": get_field(
            event, "GrantedAccess"
        ),

        # No automatic malicious/benign label
        "label": None
    }

    event_id = normalized["event_id"]
    if event_id in {"4697", "7045"}:
        normalized["service_name"] = get_field(event, "ServiceName")
    if event_id == "4697":
        normalized["subject_logon_id"] = get_field(event, "SubjectLogonId")
    if event_id == "4624":
        normalized["target_logon_id"] = get_field(event, "TargetLogonId")
        normalized["logon_type"] = get_field(event, "LogonType")

    return normalized


def main():
    archives = sorted(RAW_DIR.glob("*.zip"))

    if not archives:
        raise SystemExit("No dataset archives found.")

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    totals = Counter()
    event_types = Counter()

    with OUTPUT.open("w", encoding="utf-8") as out:
        for archive in archives:
            with ZipFile(archive) as zipped:
                for filename in zipped.namelist():
                    if not filename.endswith(
                        (".json", ".jsonl")
                    ):
                        continue

                    with zipped.open(filename) as source:
                        for line_no, line in enumerate(
                            source, 1
                        ):
                            if not line.strip():
                                continue

                            event = json.loads(line)

                            if not isinstance(event, dict):
                                continue

                            normalized = normalize(
                                event,
                                archive,
                                filename,
                                line_no
                            )

                            out.write(
                                json.dumps(normalized) + "\n"
                            )

                            totals[archive.stem] += 1
                            event_types[
                                normalized["event_id"]
                            ] += 1

    print("\n=== DATASET NORMALIZATION ===")

    for dataset, count in totals.items():
        print(f"{dataset}: {count} events")

    print("\nTotal events:", sum(totals.values()))
    print("Event types:", len(event_types))

    print("\nTop 10 event IDs:")
    for event_id, count in event_types.most_common(10):
        print(f"{event_id}: {count}")

    print("\nOutput:", OUTPUT)


if __name__ == "__main__":
    main()
