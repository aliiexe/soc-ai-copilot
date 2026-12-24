"""Apply both triage rules to a normalized capture and rank the review queue."""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from investigate_services import collector_time, investigate, markdown_cell
from lsass_rule import RULE_ID, priority_for_access

ROOT = Path(__file__).resolve().parents[1]
PRIORITY_ORDER = {"HIGH": 0, "MEDIUM": 1}
SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"


def lsass_alerts(events):
    for event in events:
        if (event.get("channel") or "").casefold() != SYSMON_CHANNEL:
            continue
        priority = priority_for_access(
            event["event_id"], event.get("source_image"),
            event.get("target_image"), event.get("granted_access"),
        )
        if priority is None:
            continue
        timestamp = event.get("timestamp_utc")
        yield {
            "rule_id": RULE_ID,
            "dataset": event["dataset"],
            "hostname": event.get("hostname"),
            "priority": priority,
            "status": "needs_human_review",
            "verdict": "inconclusive",
            "observation": "Accès à LSASS avec droit de lecture mémoire.",
            "priority_reason": (
                "Le processus source est PowerShell." if priority == "HIGH"
                else "Le droit de lecture mémoire justifie une revue."
            ),
            "collector_timestamp": event.get("collector_timestamp"),
            "evidence": [{
                "kind": "lsass_access",
                "event_id": event["event_id"],
                "channel": event["channel"],
                "time": timestamp or event.get("collector_timestamp"),
                "time_source": "sysmon_utc" if timestamp else "collector_utc",
                "evidence_ref": event["evidence_ref"],
            }],
        }


def service_alerts(events):
    for case in investigate(events):
        anchor = next(item for item in case["evidence"] if item["kind"] == "service_installation")
        service = case["service_name"] or "nom indisponible"
        yield {
            **case,
            "observation": f"Installation de service enregistrée ({service}).",
            "priority_reason": (
                "Une session réseau est liée par son identifiant."
                if case["matched_logon_id"] else
                "L'installation seule justifie une revue."
            ),
            "collector_timestamp": anchor["time"],
        }


def queue_order(alert):
    collected_at = collector_time(alert) or datetime.max.replace(tzinfo=timezone.utc)
    return (
        PRIORITY_ORDER[alert["priority"]], collected_at, alert["rule_id"],
        alert["evidence"][0]["evidence_ref"],
    )


def render_markdown(queue):
    lines = ["# File de triage SOC", "", "Chaque alerte reste à valider par un analyste.", ""]
    if not queue:
        lines.append("Aucune alerte produite par les deux règles.")
    for alert in queue:
        host = markdown_cell(alert["hostname"] or "Hôte inconnu")
        lines.extend([
            f"## {alert['priority']} · {host} · {alert['rule_id']}",
            "",
            markdown_cell(alert["observation"]),
            markdown_cell(alert["priority_reason"]),
            "",
            "| Événement | Heure UTC | Source de l'heure | Référence |",
            "| --- | --- | --- | --- |",
        ])
        for item in alert["evidence"]:
            cells = [item["event_id"], item["time"] or "Indisponible", item["time_source"], item["evidence_ref"]]
            lines.append("| " + " | ".join(map(markdown_cell, cells)) + " |")
        lines.append("")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / "data/processed/normalized_events.jsonl")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "data/reports")
    args = parser.parse_args()

    with args.input.open(encoding="utf-8") as source:
        events = [json.loads(line) for line in source if line.strip()]
    queue = sorted([*lsass_alerts(events), *service_alerts(events)], key=queue_order)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "triage_queue.json").write_text(
        json.dumps(queue, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (args.output_dir / "triage_queue.md").write_text(render_markdown(queue), encoding="utf-8")
    print(f"Alerts to review: {len(queue)}")


if __name__ == "__main__":
    main()
