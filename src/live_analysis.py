"""Build the live console view from the same rules as the batch queue."""

from collections import deque
from datetime import datetime, timezone

from attack_search import SIGNALS, enrich_queue
from investigate_services import evidence, value
from triage import SYSMON_CHANNEL, lsass_alerts, queue_order, service_alerts

HISTORY_LIMIT = 12_000
DISPLAY_LIMIT = 150
CASE_LIMIT = 32
CONTEXT_SECONDS = 120


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def timestamp(text):
    try:
        parsed = datetime.fromisoformat((text or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def host_key(event):
    return event["dataset"], value(event, "hostname")


def event_summary(event):
    """Expose selected telemetry fields, without PowerShell content or raw commands."""
    event_id = event["event_id"]
    if value(event, "channel") == SYSMON_CHANNEL and event_id == "3":
        address = event.get("destination_ip")
        port = event.get("destination_port")
        return f"Connexion Sysmon vers {address}:{port}" if address and port else "Connexion réseau Sysmon"
    if event_id == "4624" and value(event, "channel") == "security":
        return "Ouverture de session réseau" if value(event, "logon_type") == "3" else "Ouverture de session"
    if event_id in {"4697", "7045"} and event.get("service_name"):
        return "Installation de service · " + str(event["service_name"])
    if value(event, "channel") == SYSMON_CHANNEL and event_id == "10":
        target = str(event.get("target_image") or "").replace("/", "\\").rsplit("\\", 1)[-1]
        return f"Accès à un processus · {target}" if target else "Accès à un processus"
    image = str(event.get("image") or "").replace("/", "\\").rsplit("\\", 1)[-1]
    if value(event, "channel") == SYSMON_CHANNEL and event_id == "1":
        return f"Création de processus · {image}" if image else "Création de processus"
    return image or event.get("channel") or "Événement Windows"


def public_event(event):
    when = event.get("timestamp_utc") or event.get("collector_timestamp")
    return {
        "evidence_ref": event["evidence_ref"],
        "dataset": event["dataset"],
        "hostname": event.get("hostname"),
        "event_id": event["event_id"],
        "channel": event.get("channel"),
        "time": when,
        "time_source": (
            "Heure de l’événement" if event.get("timestamp_utc") else
            "Heure de collecte" if when else "Horodatage indisponible"
        ),
        "received_at": event["received_at"],
        "summary": event_summary(event),
    }


def process_context(anchor, events):
    guid = value(anchor, "source_process_guid")
    related = []
    if not guid or not host_key(anchor)[1]:
        return related
    for event in events:
        if event is anchor or value(event, "channel") != SYSMON_CHANNEL:
            continue
        is_network = event["event_id"] == "3"
        fields = ("process_guid",) if is_network else ("process_guid", "source_process_guid", "target_process_guid")
        if guid not in (value(event, field) for field in fields):
            continue
        clock = (
            "timestamp_utc" if anchor.get("timestamp_utc") and event.get("timestamp_utc")
            else "collector_timestamp"
        )
        before, after = timestamp(anchor.get(clock)), timestamp(event.get(clock))
        if before is not None and after is not None and abs((before - after).total_seconds()) <= CONTEXT_SECONDS:
            related.append((abs((before - after).total_seconds()), {
                **evidence(event, "related_process_network" if is_network else "related_process"),
                "time": event[clock],
                "time_source": "sysmon_utc" if clock == "timestamp_utc" else "collector_utc",
            }))
    related.sort(key=lambda entry: (entry[0], entry[1]["evidence_ref"]))
    return [trace for _, trace in related]


class LiveAnalysis:
    def __init__(self, catalog=None, authorized_refs=()):
        self.catalog = catalog
        self.authorized_refs = set(authorized_refs)
        self.events = deque(maxlen=HISTORY_LIMIT)
        self.total = 0
        self.errors = 0
        self.last_input = None

    def add(self, events, errors=0):
        now = utcnow()
        for event in events:
            retained = {**event, "received_at": now}
            retained.pop("command_line", None)
            self.events.append(retained)
        self.total += len(events)
        self.errors += errors
        if events:
            self.last_input = now

    def view(self):
        events = list(self.events)
        lookup = {event["evidence_ref"]: event for event in events}
        host_events = {}
        for event in events:
            host_events.setdefault(host_key(event), []).append(event)

        alerts = sorted([*lsass_alerts(events), *service_alerts(events)], key=queue_order)
        cases = []
        for alert in alerts[:CASE_LIMIT]:
            is_lsass = alert["rule_id"] == "R001-LSASS-READ"
            anchor_kind = "lsass_access" if is_lsass else "service_installation"
            anchor_trace = next(item for item in alert["evidence"] if item["kind"] == anchor_kind)
            anchor = lookup[anchor_trace["evidence_ref"]]
            peers = host_events[host_key(anchor)]
            traces = list(alert["evidence"])
            related = process_context(anchor, peers) if is_lsass else []
            networks = [item for item in related if item["kind"] == "related_process_network"]
            context = [item for item in related if item["kind"] == "related_process"]
            traces += networks[:2] + context[:3]
            observed = any(
                event["event_id"] == "3" and value(event, "channel") == SYSMON_CHANNEL
                for event in peers
            )
            if networks:
                network_status = "process_network"
            elif alert.get("matched_logon_id"):
                network_status = "network_logon"
            else:
                network_status = "uncorrelated" if observed else "no_telemetry"

            matching_refs = self.authorized_refs.intersection(
                item["evidence_ref"] for item in alert["evidence"] if item["kind"] in SIGNALS
            )
            enriched = (
                enrich_queue(self.catalog, [alert], matching_refs)[0] if self.catalog
                else {**alert, "attack_status": "unavailable", "attack_candidates": []}
            )
            members = []
            for trace in traces:
                ref = trace["evidence_ref"]
                members.append({
                    **public_event(lookup[ref]),
                    "kind": trace["kind"],
                    "link_time": trace["time"],
                    "link_time_source": (
                        "Sysmon" if trace["time_source"] == "sysmon_utc" else "collecteur"
                    ),
                })
            cases.append({
                **enriched,
                "anchor_ref": anchor["evidence_ref"],
                "members": members,
                "network_status": network_status,
                "network_count": len(networks),
                "related_process_count": len(related),
            })

        return {
            "events": [public_event(event) for event in events[-DISPLAY_LIMIT:]][::-1],
            "cases": cases,
            "counts": {
                "events": self.total, "alerts": len(alerts),
                "network": sum(
                    event["event_id"] == "3" and value(event, "channel") == SYSMON_CHANNEL
                    for event in events
                ),
                "errors": self.errors,
            },
            "retained": len(events),
            "last_input": self.last_input,
        }
