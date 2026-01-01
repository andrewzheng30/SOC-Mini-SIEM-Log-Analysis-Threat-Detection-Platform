import os
import json
import yaml
from flask import Flask, request, render_template_string

from ingest.windows import ingest_windows_csv
from detect.engine import run_detections

APP = Flask(__name__)  # Create the Flask web application instance
UPLOAD_DIR = "uploads"  # Folder where uploaded CSV files will be stored
os.makedirs(UPLOAD_DIR, exist_ok=True)  # Create uploads/ if it doesn't exist
os.makedirs("out", exist_ok=True)  # Create out/ if it doesn't exist (stores alerts.json)

TEMPLATE = r"""
<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>SOC Mini-SIEM</title>
  <style>
    :root{
      --bg:#0b1020;
      --panel:#121a33;
      --panel2:#0f1630;
      --text:#e9ecf7;
      --muted:#aab2d5;
      --line:rgba(255,255,255,0.10);
      --chip:rgba(255,255,255,0.06);
      --shadow: 0 14px 40px rgba(0,0,0,0.35);
      --radius:16px;
      --good:#2dd4bf;
      --warn:#fbbf24;
      --bad:#fb7185;
      --accent:#60a5fa;
    }
    *{ box-sizing:border-box; }
    body{
      margin:0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial, "Apple Color Emoji","Segoe UI Emoji";
      background: radial-gradient(1200px 600px at 20% -10%, rgba(96,165,250,0.25), transparent 60%),
                  radial-gradient(1000px 500px at 80% 0%, rgba(45,212,191,0.18), transparent 60%),
                  var(--bg);
      color:var(--text);
    }
    a{ color:var(--accent); text-decoration:none; }
    a:hover{ text-decoration:underline; }

    .wrap{ max-width:1100px; margin:0 auto; padding:24px; }

    .topbar{
      display:flex; justify-content:space-between; align-items:center; gap:16px;
      padding:18px 20px;
      border:1px solid var(--line);
      background: rgba(18,26,51,0.75);
      backdrop-filter: blur(10px);
      border-radius: var(--radius);
      box-shadow: var(--shadow);
    }
    .brand{ display:flex; align-items:center; gap:12px; }
    .logo{
      width:40px; height:40px; border-radius:12px;
      background: linear-gradient(135deg, rgba(96,165,250,0.95), rgba(45,212,191,0.85));
      box-shadow: 0 10px 24px rgba(96,165,250,0.20);
    }
    .brand h1{ font-size:16px; margin:0; letter-spacing:0.2px; }
    .brand p{ margin:2px 0 0; color:var(--muted); font-size:12px; }

    .upload{
      display:flex; gap:10px; align-items:center; flex-wrap:wrap;
      justify-content:flex-end;
    }
    .file{
      padding:10px 12px;
      border-radius:12px;
      border:1px solid var(--line);
      background: rgba(255,255,255,0.04);
      color:var(--muted);
    }
    .btn{
      padding:10px 14px;
      border-radius:12px;
      border:1px solid var(--line);
      background: linear-gradient(135deg, rgba(96,165,250,0.95), rgba(45,212,191,0.85));
      color:#07101f;
      font-weight:800;
      cursor:pointer;
    }
    .btn:hover{ filter: brightness(1.03); }
    .btn:active{ transform: translateY(1px); }

    .grid{
      display:grid;
      grid-template-columns: 1.2fr 0.8fr;
      gap:16px;
      margin-top:16px;
    }
    @media (max-width: 900px){
      .grid{ grid-template-columns: 1fr; }
    }

    .panel{
      border:1px solid var(--line);
      background: rgba(18,26,51,0.70);
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      overflow:hidden;
    }
    .panel .hd{
      padding:14px 16px;
      border-bottom:1px solid var(--line);
      display:flex; justify-content:space-between; align-items:center; gap:12px;
      background: rgba(15,22,48,0.55);
    }
    .title{
      display:flex; align-items:center; gap:10px;
      font-weight:800;
      letter-spacing:0.2px;
    }
    .pill{
      font-size:12px; padding:4px 10px;
      border-radius:999px;
      background: var(--chip);
      border: 1px solid var(--line);
      color: var(--muted);
    }

    .kpis{
      display:grid;
      grid-template-columns: repeat(3, 1fr);
      gap:12px;
      padding:14px 16px;
    }
    .kpi{
      padding:14px;
      border-radius:14px;
      border:1px solid var(--line);
      background: rgba(255,255,255,0.03);
    }
    .kpi .lbl{ font-size:12px; color:var(--muted); margin-bottom:6px; }
    .kpi .val{ font-size:22px; font-weight:900; letter-spacing:0.2px; }

    .filters{
      padding:12px 16px;
      display:flex;
      gap:10px;
      flex-wrap:wrap;
      align-items:center;
      border-top:1px solid var(--line);
    }
    .input, .select{
      padding:10px 12px;
      border-radius:12px;
      border:1px solid var(--line);
      background: rgba(255,255,255,0.04);
      color: var(--text);
      outline:none;
    }
    .input::placeholder{ color: rgba(170,178,213,0.8); }
    .select{ cursor:pointer; }

    .tableWrap{ padding: 0 0 10px; }
    table{ width:100%; border-collapse: collapse; }
    th, td{
      padding:12px 16px;
      border-bottom:1px solid var(--line);
      font-size:13px;
      vertical-align: top;
    }
    th{ color:var(--muted); text-align:left; font-weight:700; background: rgba(15,22,48,0.35); }
    tr:hover td{ background: rgba(255,255,255,0.03); }

    .sevChip{
      font-weight:900;
      font-size:12px;
      padding:4px 10px;
      border-radius:999px;
      display:inline-block;
      border:1px solid var(--line);
      background: var(--chip);
    }
    .HIGH{ color: var(--bad); }
    .MEDIUM{ color: var(--warn); }
    .LOW{ color: var(--good); }

    .mono{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      font-size:12px;
      color: rgba(233,236,247,0.95);
      background: rgba(255,255,255,0.05);
      border:1px solid var(--line);
      padding:3px 8px;
      border-radius:10px;
      display:inline-block;
    }

    .right{
      padding:14px 16px;
    }
    .hint{
      color: var(--muted);
      font-size:13px;
      line-height:1.45;
    }
    .box{
      margin-top:12px;
      padding:14px;
      border-radius:14px;
      border:1px solid var(--line);
      background: rgba(255,255,255,0.03);
    }
    .box h3{ margin:0 0 8px; font-size:13px; }
    .small{ font-size:12px; color: var(--muted); }
    .steps{ margin:10px 0 0 18px; color: var(--text); }
    .steps li{ margin:6px 0; }

    details{
      margin-top:10px;
      border-top:1px dashed rgba(255,255,255,0.12);
      padding-top:10px;
    }
    summary{ cursor:pointer; color: var(--accent); font-weight:700; }
    .kv{ display:grid; grid-template-columns: 140px 1fr; gap:8px 10px; margin-top:10px; }
    .kv div{ font-size:13px; }
    .kv .k{ color:var(--muted); }
    .footer{
      margin-top:18px;
      color: rgba(170,178,213,0.85);
      font-size:12px;
      text-align:center;
    }
  </style>
</head>
<body>
  <div class="wrap">

    <div class="topbar">
      <div class="brand">
        <div class="logo"></div>
        <div>
          <h1>SOC Mini-SIEM</h1>
          <p>Time-window detections + correlation • NIST 800-53 mapped alerts</p>
        </div>
      </div>

      <!-- Upload form: sends CSV to /upload route -->
      <form class="upload" action="/upload" method="post" enctype="multipart/form-data">
        <input class="file" type="file" name="file" accept=".csv" required />
        <button class="btn" type="submit">Upload & Analyze</button>
      </form>
    </div>

    <div class="grid">

      <div class="panel">
        <div class="hd">
          <div class="title">
            Alerts
            {% if alerts is not none %}
              <span class="pill">{{ alerts|length }} total</span>
            {% else %}
              <span class="pill">no file analyzed yet</span>
            {% endif %}
          </div>

          <!-- Shows current time window from config.yaml -->
          <div class="pill">
            Window: {{ cfg.get("time_window_minutes","?") }} min
          </div>
        </div>

        {% if alerts is not none %}
          <div class="kpis">
            <div class="kpi">
              <div class="lbl">Total Alerts</div>
              <div class="val">{{ stats.total }}</div>
            </div>
            <div class="kpi">
              <div class="lbl">HIGH Severity</div>
              <div class="val">{{ stats.high }}</div>
            </div>
            <div class="kpi">
              <div class="lbl">Unique Source IPs</div>
              <div class="val">{{ stats.unique_ips }}</div>
            </div>
          </div>

          <!-- Filter form: GET /view?sev=HIGH&q=... -->
          <form class="filters" method="get" action="/view">
            <select class="select" name="sev">
              <option value="">All severities</option>
              <option value="HIGH" {% if sev=="HIGH" %}selected{% endif %}>HIGH</option>
              <option value="MEDIUM" {% if sev=="MEDIUM" %}selected{% endif %}>MEDIUM</option>
              <option value="LOW" {% if sev=="LOW" %}selected{% endif %}>LOW</option>
            </select>
            <input class="input" type="text" name="q" placeholder="Search title, IP, user..." value="{{ q or '' }}"/>
            <button class="btn" type="submit">Filter</button>
            <a class="pill" href="/view">Clear</a>
          </form>

          <div class="tableWrap">
            <table>
              <thead>
                <tr>
                  <th style="width:120px;">Severity</th>
                  <th>Alert</th>
                  <th style="width:160px;">Source</th>
                  <th style="width:190px;">Context</th>
                </tr>
              </thead>
              <tbody>
                {% if alerts|length == 0 %}
                  <tr><td colspan="4" class="muted">No alerts matched your filter.</td></tr>
                {% endif %}

                <!-- Loop over each alert dict and render it -->
                {% for a in alerts %}
                  <tr>
                    <td><span class="sevChip {{a.get('severity','LOW')}}">{{a.get('severity','LOW')}}</span></td>
                    <td>
                      <strong>{{ a.get("title","Alert") }}</strong>
                      <div class="small">NIST: {{ (a.get("nist_800_53", [])|join(", ")) }}</div>

                      <!-- Expandable details panel for each alert -->
                      <details>
                        <summary>Show details</summary>
                        <div class="kv">
                          <div class="k">Source IP</div><div><span class="mono">{{a.get("src_ip","")}}</span></div>
                          {% if a.get("user") %}
                            <div class="k">User</div><div><span class="mono">{{a.get("user")}}</span></div>
                          {% endif %}
                          {% if a.get("count") %}
                            <div class="k">Count (window)</div><div>{{a.get("count")}} in {{a.get("time_window_minutes", cfg.get("time_window_minutes"))}}m</div>
                          {% endif %}
                          {% if a.get("unique_users_targeted") %}
                            <div class="k">Unique users</div><div>{{a.get("unique_users_targeted")}}</div>
                          {% endif %}
                          {% if a.get("window_start") %}
                            <div class="k">Window</div><div><span class="mono">{{a.get("window_start")}}</span> → <span class="mono">{{a.get("window_end")}}</span></div>
                          {% endif %}
                          {% if a.get("success_time") %}
                            <div class="k">Success time</div><div><span class="mono">{{a.get("success_time")}}</span></div>
                          {% endif %}
                        </div>

                        <div style="margin-top:10px; font-weight:800;">Recommended actions</div>
                        <ul class="steps">
                          {% for step in a.get("recommended_action", []) %}
                            <li>{{step}}</li>
                          {% endfor %}
                        </ul>
                      </details>
                    </td>
                    <td>
                      {% if a.get("src_ip") %}<div class="mono">{{a.get("src_ip")}}</div>{% endif %}
                      {% if a.get("user") %}<div class="small">user: {{a.get("user")}}</div>{% endif %}
                    </td>
                    <td>
                      {% if a.get("users") %}<div class="small">targets: {{a.get("users")}}</div>{% endif %}
                      {% if a.get("window_start") %}<div class="small">window: {{a.get("window_start")}}</div>{% endif %}
                    </td>
                  </tr>
                {% endfor %}
              </tbody>
            </table>
          </div>
        {% else %}
          <!-- Landing content when no file is uploaded yet -->
          <div class="right">
            <div class="hint">
              Upload a <span class="mono">windows_auth.csv</span> to generate alerts.<br/>
              Your detections include brute force, password spraying, and success-after-fail correlation.
            </div>

            <div class="box">
              <h3>What to upload</h3>
              <div class="small">A CSV with columns:</div>
              <div class="small" style="margin-top:6px;">
                <span class="mono">timestamp</span> <span class="mono">host</span> <span class="mono">user</span> <span class="mono">src_ip</span> <span class="mono">outcome</span> <span class="mono">event_id</span>
              </div>
            </div>

            <div class="box">
              <h3>Example SOC outcome</h3>
              <ol class="steps">
                <li>Detect abnormal auth patterns (time-windowed)</li>
                <li>Correlate failures → success</li>
                <li>Output NIST-mapped alert + response steps</li>
              </ol>
            </div>
          </div>
        {% endif %}

      </div>

      <div class="panel">
        <div class="hd">
          <div class="title">Analyst Notes <span class="pill">defense-style</span></div>
          <div class="pill">Output: <span class="mono">out/alerts.json</span></div>
        </div>
        <div class="right">
          <div class="hint">
            This dashboard is a viewer for your detection engine. In production SOCs, this is what a SIEM does:
            ingest logs → detect → correlate → alert → document.
          </div>

          <div class="box">
            <h3>Suggested triage flow</h3>
            <ol class="steps">
              <li>Validate: is the source IP internal or external?</li>
              <li>Scope: which users/hosts are involved?</li>
              <li>Contain: block IP, enforce MFA, reset creds if needed</li>
              <li>Hunt: search for same IP across VPN/firewall/cloud logs</li>
            </ol>
          </div>

          <div class="box">
            <h3>Export</h3>
            <div class="small">
              After upload, open <span class="mono">out/alerts.json</span> to integrate with other tools,
              or screenshot this page for portfolio evidence.
            </div>
          </div>
        </div>
      </div>

    </div>

    <div class="footer">SOC Mini-SIEM • Local demo dashboard • Defensive use only</div>
  </div>
</body>
</html>
"""

def load_config(path="config.yaml"):
    # Load detection thresholds + output config from YAML
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)

def load_latest_alerts():
    # Load the latest generated alerts from out/alerts.json (if it exists)
    try:
        with open("out/alerts.json", "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None  # No alerts yet (first run)

def save_alerts(alerts):
    # Save alerts so they persist across page refreshes
    with open("out/alerts.json", "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2)

def apply_filters(alerts, sev="", q=""):
    # Apply severity filter (HIGH/MEDIUM/LOW) and search query filter
    if alerts is None:
        return None
    out = alerts
    if sev:
        out = [a for a in out if a.get("severity") == sev]
    if q:
        qq = q.lower()
        def hit(a):
            # Match query against common fields (title, src_ip, user, users list)
            fields = ["title", "src_ip", "user"]
            if any(qq in str(a.get(k, "")).lower() for k in fields):
                return True
            if "users" in a and qq in str(a["users"]).lower():
                return True
            return False
        out = [a for a in out if hit(a)]
    return out

def compute_stats(alerts):
    # Compute dashboard KPIs: total alerts, high severity count, unique source IPs
    if not alerts:
        return {"total": 0, "high": 0, "unique_ips": 0}
    total = len(alerts)
    high = sum(1 for a in alerts if a.get("severity") == "HIGH")
    ips = {a.get("src_ip") for a in alerts if a.get("src_ip")}
    return {"total": total, "high": high, "unique_ips": len(ips)}

@APP.get("/")
def home():
    # Home route: shows the dashboard before any file has been analyzed
    cfg = load_config()
    return render_template_string(TEMPLATE, alerts=None, sev="", q="", cfg=cfg, stats={"total":0,"high":0,"unique_ips":0})

@APP.get("/view")
def view():
    # View route: loads last alerts and applies filters from query parameters
    cfg = load_config()
    alerts = load_latest_alerts()
    sev = request.args.get("sev", "").strip()  # e.g. HIGH/MEDIUM/LOW
    q = request.args.get("q", "").strip()      # free-text search
    filtered = apply_filters(alerts, sev, q) if alerts is not None else None
    stats = compute_stats(filtered or [])
    return render_template_string(TEMPLATE, alerts=filtered, sev=sev, q=q, cfg=cfg, stats=stats)

@APP.post("/upload")
def upload():
    # Upload route: accepts a CSV, runs detections, saves alerts, then renders results
    cfg = load_config()
    f = request.files.get("file")  # Uploaded file from the HTML form
    if not f:
        return render_template_string(TEMPLATE, alerts=None, sev="", q="", cfg=cfg, stats={"total":0,"high":0,"unique_ips":0})

    save_path = os.path.join(UPLOAD_DIR, "windows_auth.csv")  # Save uploaded CSV here
    f.save(save_path)

    events = ingest_windows_csv(save_path)  # Convert CSV rows into normalized Event objects
    alerts = run_detections(events, cfg)    # Run SIEM detection rules on the events
    save_alerts(alerts)                     # Save results so /view can load them

    stats = compute_stats(alerts)
    return render_template_string(TEMPLATE, alerts=alerts, sev="", q="", cfg=cfg, stats=stats)

if __name__ == "__main__":
    # Start the local Flask server on http://127.0.0.1:5000
    APP.run(host="127.0.0.1", port=5000, debug=True)
