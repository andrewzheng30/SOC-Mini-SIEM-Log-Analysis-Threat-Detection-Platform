from datetime import datetime, timezone

def parse_iso(ts: str) -> datetime:
    # expects like 2025-12-16T10:00:01Z
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return datetime.fromisoformat(ts).astimezone(timezone.utc)
