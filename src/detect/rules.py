from typing import Dict, Any, List, Tuple
from collections import defaultdict
from datetime import timedelta

from normalize.schema import Event
from normalize.timeparse import parse_iso


def _group_by_ip(events: List[Event]) -> dict:
    """
    Groups authentication events by their source IP address.
    """
    by_ip = defaultdict(list)  # Create a mapping of IP → list of events

    for e in events:
        if e.event_type == "auth":  # Only analyze authentication events
            by_ip[e.src_ip].append(e)

    for ip in by_ip:
        # Sort events for each IP chronologically so time windows work correctly
        by_ip[ip].sort(
            key=lambda x: parse_iso(x.timestamp)
            if x.timestamp != "unknown"
            else parse_iso("1970-01-01T00:00:00Z")
        )

    return by_ip


def _best_failure_window(fails_sorted: List[Event], window_minutes: int) -> List[Event]:
    """
    Finds the largest contiguous set of failures that occurred within the given time window.
    """
    # If timestamps are missing, treat all failures as one group
    if any(e.timestamp == "unknown" for e in fails_sorted):
        return fails_sorted

    window = timedelta(minutes=window_minutes)  # Time window size
    left = 0
    times = [parse_iso(e.timestamp) for e in fails_sorted]  # Convert timestamps to datetime
    best_l, best_r = 0, 0

    for right in range(len(fails_sorted)):
        # Shrink the window from the left if it exceeds the allowed time span
        while times[right] - times[left] > window:
            left += 1

        # Track the window with the most failures
        if (right - left) > (best_r - best_l):
            best_l, best_r = left, right

    return fails_sorted[best_l:best_r + 1]


def _severity_from_count(count: int, high: int) -> str:
    """
    Determines alert severity (LOW, MEDIUM, HIGH) based on how many events occurred.
    """
    medium = max(4, high - 3)  # Medium severity threshold
    low = max(2, high - 6)     # Low severity threshold

    if count >= high:
        return "HIGH"
    if count >= medium:
        return "MEDIUM"
    if count >= low:
        return "LOW"
    return "NONE"


def brute_force_windowed(events: List[Event], high_failures: int, window_minutes: int) -> List[Dict[str, Any]]:
    """
    Detects brute-force login attempts by identifying many failures from a single IP within a time window.
    """
    alerts = []
    by_ip = _group_by_ip(events)  # Group events by source IP

    for ip, ip_events in by_ip.items():
        fails = [e for e in ip_events if e.outcome == "failure"]  # Only failed logins
        if not fails:
            continue

        best_window = _best_failure_window(fails, window_minutes)  # Find densest failure window
        count = len(best_window)
        sev = _severity_from_count(count, high_failures)  # Determine severity

        if sev == "NONE":
            continue

        users = sorted({e.user for e in best_window if e.user})
        t_start = best_window[0].timestamp
        t_end = best_window[-1].timestamp

        alerts.append({
            "title": "Brute Force Authentication Suspected",
            "severity": sev,
            "src_ip": ip,
            "count": count,
            "time_window_minutes": window_minutes,
            "window_start": t_start,
            "window_end": t_end,
            "users": users,
            "recommended_action": [
                "Block or rate-limit the source IP at perimeter controls.",
                "Search for a successful login from the same IP in the same window.",
                "Review targeted accounts for lockouts/reset if needed."
            ],
            "nist_800_53": ["SI-4", "AU-6", "IR-4"]
        })

    return alerts


def password_spray_windowed(events: List[Event], high_users: int, window_minutes: int) -> List[Dict[str, Any]]:
    """
    Detects password spraying by finding failures targeting many different users from the same IP.
    """
    alerts = []
    by_ip = _group_by_ip(events)

    for ip, ip_events in by_ip.items():
        fails = [e for e in ip_events if e.outcome == "failure" and e.user not in ("", "unknown")]
        if not fails:
            continue

        # If timestamps are missing, analyze all failures together
        if any(e.timestamp == "unknown" for e in fails):
            users = sorted({e.user for e in fails})
            count_users = len(users)
            sev = _severity_from_count(count_users, high_users)

            if sev == "NONE":
                continue

            alerts.append({
                "title": "Password Spraying Suspected",
                "severity": sev,
                "src_ip": ip,
                "unique_users_targeted": count_users,
                "time_window_minutes": window_minutes,
                "window_start": "unknown",
                "window_end": "unknown",
                "users": users,
                "recommended_action": [
                    "Enable/verify MFA for targeted accounts.",
                    "Enforce lockout / smart lockout policies.",
                    "Hunt for the same IP in other log sources (VPN, firewall)."
                ],
                "nist_800_53": ["IA-2", "SI-4", "AU-6", "IR-4"]
            })
            continue

        fails_sorted = sorted(fails, key=lambda e: parse_iso(e.timestamp))
        window = timedelta(minutes=window_minutes)
        left = 0
        times = [parse_iso(e.timestamp) for e in fails_sorted]

        best_users = set()
        best_slice = (0, 0)

        for right in range(len(fails_sorted)):
            while times[right] - times[left] > window:
                left += 1

            users_in_window = {e.user for e in fails_sorted[left:right+1]}
            if len(users_in_window) > len(best_users):
                best_users = users_in_window
                best_slice = (left, right)

        count_users = len(best_users)
        sev = _severity_from_count(count_users, high_users)

        if sev == "NONE":
            continue

        l, r = best_slice
        window_events = fails_sorted[l:r+1]

        alerts.append({
            "title": "Password Spraying Suspected",
            "severity": sev,
            "src_ip": ip,
            "unique_users_targeted": count_users,
            "time_window_minutes": window_minutes,
            "window_start": window_events[0].timestamp,
            "window_end": window_events[-1].timestamp,
            "users": sorted(best_users),
            "recommended_action": [
                "Enable/verify MFA for targeted accounts.",
                "Enforce lockout / smart lockout policies.",
                "Hunt for the same IP in other log sources (VPN, firewall)."
            ],
            "nist_800_53": ["IA-2", "SI-4", "AU-6", "IR-4"]
        })

    return alerts


def success_after_failure(events: List[Event], lookback_minutes: int) -> List[Dict[str, Any]]:
    """
    Detects possible credential compromise when repeated failures are followed by a successful login.
    """
    alerts = []

    # Skip correlation if timestamps are missing
    if any(e.timestamp == "unknown" for e in events):
        return alerts

    by_pair = defaultdict(list)

    for e in events:
        if e.event_type == "auth" and e.user not in ("", "unknown"):
            by_pair[(e.src_ip, e.user)].append(e)

    for (ip, user), evs in by_pair.items():
        evs.sort(key=lambda e: parse_iso(e.timestamp))

        for i in range(1, len(evs)):
            if evs[i].outcome != "success":
                continue

            success_time = parse_iso(evs[i].timestamp)
            cutoff = success_time - timedelta(minutes=lookback_minutes)

            failures = [
                e for e in evs[:i]
                if e.outcome == "failure" and parse_iso(e.timestamp) >= cutoff
            ]

            if len(failures) >= 3:
                alerts.append({
                    "title": "Successful Login After Multiple Failures",
                    "severity": "HIGH",
                    "src_ip": ip,
                    "user": user,
                    "failures_before_success": len(failures),
                    "lookback_minutes": lookback_minutes,
                    "success_time": evs[i].timestamp,
                    "recommended_action": [
                        "Treat as possible credential compromise; verify user activity.",
                        "Reset password / enforce MFA if not enabled.",
                        "Review host and account activity for lateral movement."
                    ],
                    "nist_800_53": ["AC-2", "SI-4", "AU-6", "IR-4"]
                })
                break

    return alerts
