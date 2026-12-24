"""UTC collection windows shared by feature generation and triage evaluation."""

from datetime import datetime, timezone


def window_start(value):
    if not value:
        return None
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if timestamp.tzinfo is None:
        return None
    return timestamp.astimezone(timezone.utc).replace(second=0, microsecond=0).isoformat()


def window_key(event):
    return (
        event["dataset"],
        event.get("hostname") or "unknown",
        window_start(event.get("collector_timestamp")),
    )
