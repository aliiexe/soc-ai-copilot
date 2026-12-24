"""Priority rule for logged read access to LSASS."""

RULE_ID = "R001-LSASS-READ"


def priority_for_access(event_id, source, target, granted_access):
    target = str(target or "").casefold().replace("/", "\\")
    if str(event_id) != "10" or not target.endswith("\\lsass.exe"):
        return None
    try:
        access = int(str(granted_access), 16)
    except ValueError:
        return None
    if not access & 0x10:
        return None

    source = str(source or "").casefold().replace("/", "\\")
    return "HIGH" if source.endswith("\\powershell.exe") else "MEDIUM"
