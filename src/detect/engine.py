from typing import List, Dict, Any
from normalize.schema import Event
from detect.rules import brute_force_windowed, password_spray_windowed, success_after_failure


# Runs all detection rules and aggregates their alerts into a single list.
def run_detections(events: List[Event], cfg: dict) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []

    window_minutes = cfg["time_window_minutes"]
    thresholds = cfg["thresholds"]

    alerts += brute_force_windowed(events, thresholds["brute_force_failures"], window_minutes)
    alerts += password_spray_windowed(events, thresholds["password_spray_users"], window_minutes)
    alerts += success_after_failure(events, thresholds["success_after_failure_minutes"])

    return alerts
