import json
import re
import sys

LOG_FILE = sys.argv[1] if len(sys.argv) > 1 else "/project/logs/cve/http.log"
RULES_FILE = "/project/rules/cve_rules.json"
ALERT_FILE = "/project/logs/alerts_cve.json"
FIELDS = ["uri", "user_agent", "referrer", "host"]  # http.log fields to check

# Load CVE table and compile regex patterns
with open(RULES_FILE, "r") as f:
    rules = json.load(f)
for rule in rules:
    rule["regex"] = re.compile(rule["pattern"], re.IGNORECASE)

alerts = []
total = 0

with open(LOG_FILE, "r") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        total += 1

        for rule in rules:
            for field in FIELDS:
                value = r.get(field, "")
                if value and rule["regex"].search(value):
                    alerts.append({
                        "alert_type": "CVE Exploit Attempt",
                        "cve_id": rule["cve_id"],
                        "cve_name": rule["name"],
                        "severity": rule["severity"],
                        "cvss": rule["cvss"],
                        "src_ip": r["id.orig_h"],
                        "dst_ip": r["id.resp_h"],
                        "dst_port": r["id.resp_p"],
                        "uid": r["uid"],
                        "matched_field": field,
                        "matched_value": value,
                        "mitre": rule["mitre"],
                    })
                    break  # one match per rule is enough

with open(ALERT_FILE, "w") as f:
    json.dump(alerts, f, indent=2)

print(f"Checked: {LOG_FILE} ({total} HTTP requests)")
print(f"Alerts found: {len(alerts)}")
for a in alerts:
    mitre_ids = ", ".join(m["id"] for m in a["mitre"])
    print(f"  [{a['severity'].upper()}] {a['cve_id']} ({a['cve_name'].split(' - ')[0]}) | "
          f"{a['src_ip']} -> {a['dst_ip']}:{a['dst_port']} | CVSS {a['cvss']} | MITRE: {mitre_ids}")
