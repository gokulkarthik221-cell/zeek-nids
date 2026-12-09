import json
import sys
from collections import defaultdict

# Log file can be given as argument, default = scan logs
LOG_FILE = sys.argv[1] if len(sys.argv) > 1 else "/project/logs/scan/conn.log"
ALERT_FILE = "/project/logs/alerts_portscan.json"

THRESHOLD = 20  # distinct ports tried = scan
FAILED_STATES = {"REJ", "S0", "RSTO", "RSTOS0", "RSTR"}

ports_tried = defaultdict(set)  # (src, dst) -> set of ports
first_seen = {}
last_seen = {}

with open(LOG_FILE, "r") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)

        # Only failed TCP connections
        if r["proto"] != "tcp" or r.get("conn_state") not in FAILED_STATES:
            continue

        key = (r["id.orig_h"], r["id.resp_h"])
        ports_tried[key].add(r["id.resp_p"])
        first_seen[key] = min(first_seen.get(key, r["ts"]), r["ts"])
        last_seen[key] = max(last_seen.get(key, r["ts"]), r["ts"])

alerts = []
for (src, dst), ports in ports_tried.items():
    if len(ports) >= THRESHOLD:
        alerts.append({
            "alert_type": "Port Scan",
            "severity": "high",
            "src_ip": src,
            "dst_ip": dst,
            "ports_scanned": len(ports),
            "duration_sec": round(last_seen[(src, dst)] - first_seen[(src, dst)], 2),
            "mitre_id": "T1046",
            "mitre_name": "Network Service Discovery",
            "mitre_tactic": "Discovery",
        })

with open(ALERT_FILE, "w") as f:
    json.dump(alerts, f, indent=2)

print(f"Checked: {LOG_FILE}")
print(f"Alerts found: {len(alerts)}")
for a in alerts:
    print(f"  [{a['severity'].upper()}] {a['alert_type']}: {a['src_ip']} -> {a['dst_ip']} | "
          f"{a['ports_scanned']} ports in {a['duration_sec']}s | {a['mitre_id']} {a['mitre_name']}")
