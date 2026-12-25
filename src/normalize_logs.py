
import argparse
import json
from pathlib import Path
from zipfile import ZipFile
from collections import Counter
from datetime import datetime, timezone
from tempfile import TemporaryDirectory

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


def normalize(event, source, member, line):
    reference = f"{source.name}/{member}" if member else source.name
    normalized = {
        # Data provenance
        "dataset": source.stem,
        "evidence_ref": f"{reference}:{line}",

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
    if event_id == "3":
        normalized["destination_ip"] = get_field(event, "DestinationIp")
        normalized["destination_port"] = get_field(event, "DestinationPort")

    return normalized


def iter_events(source):
    if source.suffix != ".zip":
        with source.open("rb") as stream:
            yield from read_lines(stream, source, None)
        return

    with ZipFile(source) as zipped:
        for member in zipped.namelist():
            if member.endswith((".json", ".jsonl")):
                with zipped.open(member) as stream:
                    yield from read_lines(stream, source, member)


def read_lines(stream, source, member):
    for line_no, line in enumerate(stream, 1):
        if line.strip():
            event = json.loads(line)
            if isinstance(event, dict):
                yield normalize(event, source, member, line_no)


def main():
    parser = argparse.ArgumentParser(description="Normalize Windows JSONL logs.")
    parser.add_argument(
        "--jsonl", action="append", type=Path, default=[],
        help="Add a standalone JSONL capture alongside the local OTRF archives.",
    )
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()

    archives = sorted(RAW_DIR.glob("*.zip"))
    sources = [*archives, *args.jsonl]
    if not sources:
        parser.error("No OTRF archives or JSONL captures found.")
    if len({source.stem for source in sources}) != len(sources):
        parser.error("Capture file stems must be unique.")
    for source in sources:
        if not source.is_file():
            parser.error(f"Capture not found: {source}")
        if source.resolve() == args.output.resolve():
            parser.error("Output must be different from the capture files.")

    args.output.parent.mkdir(parents=True, exist_ok=True)

    totals = Counter()
    event_types = Counter()

    with TemporaryDirectory(dir=args.output.parent) as temporary:
        pending = Path(temporary) / args.output.name
        with pending.open("w", encoding="utf-8") as out:
            for source in sources:
                for event in iter_events(source):
                    out.write(json.dumps(event) + "\n")
                    totals[event["dataset"]] += 1
                    event_types[event["event_id"]] += 1
        pending.replace(args.output)

    print("\n=== DATASET NORMALIZATION ===")

    for dataset, count in totals.items():
        print(f"{dataset}: {count} events")

    print("\nTotal events:", sum(totals.values()))
    print("Event types:", len(event_types))

    print("\nTop 10 event IDs:")
    for event_id, count in event_types.most_common(10):
        print(f"{event_id}: {count}")

    print("\nOutput:", args.output)


if __name__ == "__main__":
    main()
