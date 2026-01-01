import csv
from typing import List
from normalize.schema import Event


def ingest_windows_csv(path: str) -> List[Event]:
    """
    Reads a Windows authentication CSV file and converts each valid row into a normalized Event object.
    """
    events: List[Event] = []  # Container for parsed Event objects

    # Open the CSV file safely with UTF-8 encoding
    with open(path, "r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)  # Read CSV rows as dictionaries

        for row in reader:
            outcome = row.get("outcome", "").strip().lower()  # Normalize login outcome

            # Skip rows that are not authentication successes or failures
            if outcome not in ("success", "failure"):
                continue

            # Convert the CSV row into a standardized Event object
            events.append(Event(
                timestamp=row["timestamp"].strip(),                # Time of the event
                host=row.get("host", "unknown").strip(),           # Host machine name
                user=row.get("user", "unknown").strip(),           # Account used
                src_ip=row.get("src_ip", "unknown").strip(),       # Source IP address
                event_type="auth",                                 # Event category
                action="login",                                    # Action type
                outcome=outcome,                                   # success or failure
                platform="windows",                                # Log source platform
                raw=row                                            # Original raw log row
            ))

    return events  # Return list of normalized Event objects
