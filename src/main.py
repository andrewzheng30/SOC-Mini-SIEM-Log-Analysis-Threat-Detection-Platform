import yaml
from ingest.windows import ingest_windows_csv
from detect.engine import run_detections
from output.writer import write_alerts_json, write_alerts_csv, write_report_txt


def load_config(path="config.yaml"):
    """
    Loads detection and output configuration from a YAML file.
    """
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)  # Parse YAML into Python dict


def main():
    """
    Main execution pipeline: load config, ingest logs, run detections, and write outputs.
    """
    cfg = load_config()              # Load configuration settings
    out_cfg = cfg["output"]          # Extract output file paths

    events = ingest_windows_csv("data/windows_auth.csv")  # Read and normalize log events
    alerts = run_detections(events, cfg)                  # Run detection rules

    write_alerts_json(alerts, out_cfg["alerts_json"])     # Save JSON output
    write_alerts_csv(alerts, out_cfg["alerts_csv"])       # Save CSV output
    write_report_txt(alerts, out_cfg["report_txt"])       # Save TXT report

    # Print summary for the user
    print(f"Events ingested: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")
    print("Outputs:")
    for k, v in out_cfg.items():
        print(f" - {k}: {v}")


if __name__ == "__main__":
    main()  # Run pipeline when executed directly

