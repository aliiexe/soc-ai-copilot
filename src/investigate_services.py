"""Build a review queue from Windows service-installation records."""

import argparse
import json
from collections import defaultdict
from datetime import datetime
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL_CHANNELS = {"4697": "security", "7045": "system"}
INSTALL_WINDOW_SECONDS = 2
LOGON_WINDOW_SECONDS = 120


def value(event, field):
    return str(event.get(field) or "").strip().casefold()


def collector_time(event):
    timestamp = event.get("collector_timestamp") or ""
    try:
        timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    return timestamp if timestamp.tzinfo is not None else None


def close_in_collection(first, second, seconds):
    first_time, second_time = collector_time(first), collector_time(second)
    return (
        first_time is not None
        and second_time is not None
        and abs((first_time - second_time).total_seconds()) <= seconds
    )


def evidence(event, kind):
    return {
        "kind": kind,
        "event_id": event["event_id"],
        "channel": event["channel"],
        "time": event.get("collector_timestamp"),
        "time_source": "collector_utc",
        "evidence_ref": event["evidence_ref"],
    }


def investigate(events):
    installs = defaultdict(list)
    logons = defaultdict(list)
    for event in events:
        event_id, channel = value(event, "event_id"), value(event, "channel")
        host = (event["dataset"], value(event, "hostname"))
        if INSTALL_CHANNELS.get(event_id) == channel:
            if "service_name" not in event:
                raise ValueError("Run normalize_logs.py to refresh the input schema.")
            installs[(*host, value(event, "service_name"))].append(event)
        elif (event_id, channel, value(event, "logon_type")) == ("4624", "security", "3"):
            logon_id = value(event, "target_logon_id")
            if host[1] and logon_id:
                logons[(*host, logon_id)].append(event)

    investigations = []
    for (dataset, hostname, service), records in sorted(installs.items()):
        records.sort(key=lambda event: event["evidence_ref"])
        candidates = [
            [
                other_idx for other_idx, other in enumerate(records)
                if event["event_id"] != other["event_id"]
                and hostname and service
                and close_in_collection(event, other, INSTALL_WINDOW_SECONDS)
            ]
            for event in records
        ]
        for index, event in enumerate(records):
            group = [event]
            if len(candidates[index]) == 1:
                other = candidates[index][0]
                if candidates[other] == [index]:
                    if other < index:
                        continue
                    group.append(records[other])
            traces = [evidence(record, "service_installation") for record in group]
            security = next((record for record in group if record["event_id"] == "4697"), None)
            session_matches = []
            if security is not None and value(security, "subject_logon_id"):
                key = (dataset, hostname, value(security, "subject_logon_id"))
                session_matches = [
                    logon for logon in logons[key]
                    if close_in_collection(security, logon, LOGON_WINDOW_SECONDS)
                ]

            matched = len(session_matches) == 1
            if matched:
                traces.append(evidence(session_matches[0], "related_network_logon"))

            investigations.append({
                "rule_id": "R002-SERVICE-INSTALL",
                "dataset": dataset,
                "hostname": event.get("hostname"),
                "service_name": event.get("service_name"),
                "priority": "HIGH" if matched else "MEDIUM",
                "status": "needs_human_review",
                "verdict": "inconclusive",
                "matched_logon_id": value(security, "subject_logon_id") if matched else None,
                "evidence": sorted(traces, key=lambda trace: (trace["time"] or "", trace["evidence_ref"])),
            })

    return sorted(investigations, key=lambda case: (case["priority"], case["evidence"][0]["evidence_ref"]))


def markdown_cell(value):
    return escape(" ".join(str(value).split())).replace("|", "&#124;").replace("`", "&#96;")


def render_markdown(cases):
    lines = ["# Installations de service à examiner", ""]
    if not cases:
        lines.append("Aucune installation de service reconnue dans cette entrée.")
    for case in cases:
        host = markdown_cell(case["hostname"] or "Hôte inconnu")
        service = markdown_cell(case["service_name"] or "Service inconnu")
        lines.extend([
            f"## {service} · {host}",
            "",
            f"Priorité **{case['priority']}**. Verdict non concluant, à valider.",
            "",
        ])
        if case["matched_logon_id"]:
            logon_id = markdown_cell(case["matched_logon_id"])
            lines.extend([f"Identifiant de session commun aux événements 4697 et 4624 : `{logon_id}`.", ""])
        lines.extend([
            "| Heure de collecte UTC | Journal | ID | Observation | Référence |",
            "| --- | --- | --- | --- | --- |",
        ])
        for trace in case["evidence"]:
            observation = (
                "Installation de service" if trace["kind"] == "service_installation"
                else "Ouverture de session réseau liée par identifiant de session"
            )
            cells = [
                trace["time"] or "Indisponible", trace["channel"], trace["event_id"],
                observation, trace["evidence_ref"],
            ]
            lines.append("| " + " | ".join(map(markdown_cell, cells)) + " |")
        lines.extend([
            "",
            "Vérifier si l'installation était autorisée et si le service a démarré.",
            "Un rapprochement de session ne suffit pas à identifier l'outil utilisé.",
            "",
        ])
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / "data/processed/normalized_events.jsonl")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "data/reports")
    args = parser.parse_args()

    with args.input.open(encoding="utf-8") as source:
        cases = investigate(json.loads(line) for line in source if line.strip())
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "service_investigations.json").write_text(
        json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (args.output_dir / "service_investigations.md").write_text(render_markdown(cases), encoding="utf-8")
    print(f"Service installations to review: {len(cases)}")


if __name__ == "__main__":
    main()
