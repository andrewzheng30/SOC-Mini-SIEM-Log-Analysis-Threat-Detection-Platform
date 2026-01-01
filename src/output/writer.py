import csv, json, os
from typing import List, Dict, Any


def _ensure_dir(path: str):
    """
    Ensures that the output directory for a file path exists before writing.
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)  # Create directory if missing


def write_alerts_json(alerts: List[Dict[str, Any]], path: str):
    """
    Writes alert data to a JSON file for programmatic use or API consumption.
    """
    _ensure_dir(path)  # Ensure output directory exists

    with open(path, "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2)  # Write formatted JSON


def write_alerts_csv(alerts: List[Dict[str, Any]], path: str):
    """
    Writes alert data to a CSV file for analyst review or spreadsheet analysis.
    """
    _ensure_dir(path)

    fields = ["title", "severity", "src_ip", "count", "unique_users_targeted", "nist_800_53"]

    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()  # Write CSV header row

        for a in alerts:
            row = {k: a.get(k, "") for k in fields}  # Extract relevant fields
            row["nist_800_53"] = ",".join(a.get("nist_800_53", []))  # Flatten list into string
            w.writerow(row)


def write_report_txt(alerts: List[Dict[str, Any]], path: str):
    """
    Writes a human-readable SOC-style incident report in plain text format.
    """
    _ensure_dir(path)

    lines = []
    lines.append("SOC Mini-SIEM Report\n")
    lines.append("====================\n\n")
    lines.append(f"Total alerts: {len(alerts)}\n\n")

    for i, a in enumerate(alerts, 1):
        lines.append(f"{i}. {a['title']} | Severity: {a['severity']} | Source IP: {a.get('src_ip','')}\n")

        for step in a.get("recommended_action", []):
            lines.append(f"   - {step}\n")

        lines.append(f"   - NIST 800-53: {', '.join(a.get('nist_800_53', []))}\n\n")

    with open(path, "w", encoding="utf-8") as f:
        f.writelines(lines)  # Write full report to file
