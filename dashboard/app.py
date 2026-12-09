from datetime import datetime, timedelta, timezone

import chromadb
from flask import Flask, render_template

DB_PATH = "/project/chroma_data"
IST = timezone(timedelta(hours=5, minutes=30))

app = Flask(__name__)
client = chromadb.PersistentClient(path=DB_PATH)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
ABNORMAL_STATES = {"REJ", "S0", "RSTO", "RSTR", "RSTOS0", "SH", "SHR"}

# Annunciator panel: one window per detection.
# match = (metadata key, value) that links an alert to this window.
# armed = False means the detection is not built yet.
TILES = [
    {"id": "portscan", "name": "Port scan", "tech": "T1046", "zone": "IT",
     "armed": True, "match": ("alert_type", "Port Scan")},
    {"id": "log4shell", "name": "Log4Shell", "tech": "CVE-2021-44228", "zone": "IT",
     "armed": True, "match": ("cve_id", "CVE-2021-44228")},
    {"id": "shellshock", "name": "Shellshock", "tech": "CVE-2014-6271", "zone": "IT",
     "armed": True, "match": ("cve_id", "CVE-2014-6271")},
    {"id": "icmpflood", "name": "ICMP flood", "tech": "T1498", "zone": "IT",
     "armed": False, "match": None},
    {"id": "arpspoof", "name": "ARP spoofing", "tech": "T1557.002", "zone": "IT",
     "armed": False, "match": None},
    {"id": "modbuswrite", "name": "Modbus write", "tech": "T0855", "zone": "OT",
     "armed": False, "match": None},
]


def build_tiles(alerts):
    tiles = []
    for t in TILES:
        hits = []
        if t["armed"]:
            key, value = t["match"]
            hits = [a for a in alerts if a.get(key) == value]

        if not t["armed"]:
            state = "off"
        elif not hits:
            state = "normal"
        else:
            worst = min(hits, key=lambda a: SEVERITY_ORDER.get(a["severity"], 9))
            state = worst["severity"]

        tiles.append({**t, "count": len(hits), "state": state})
    return tiles


@app.route("/")
def index():
    raw_alerts = client.get_or_create_collection("alerts").get()
    raw_logs = client.get_or_create_collection("zeek_logs").get()

    alerts = []
    for doc, meta in zip(raw_alerts["documents"], raw_alerts["metadatas"]):
        row = dict(meta)
        row["doc"] = doc
        alerts.append(row)
    alerts.sort(key=lambda a: SEVERITY_ORDER.get(a["severity"], 9))

    logs = []
    for meta in raw_logs["metadatas"]:
        row = dict(meta)
        row["time"] = datetime.fromtimestamp(row["ts"], IST).strftime("%d %b %H:%M:%S")
        row["abnormal"] = row.get("conn_state") in ABNORMAL_STATES
        logs.append(row)
    logs.sort(key=lambda r: r["ts"], reverse=True)

    tiles = build_tiles(alerts)
    status = {
        "alarms": len(alerts),
        "level": alerts[0]["severity"] if alerts else "normal",
        "armed": sum(1 for t in tiles if t["armed"]),
        "tiles": len(tiles),
        "connections": len(logs),
        "refreshed": datetime.now(IST).strftime("%H:%M:%S"),
    }
    return render_template("index.html", tiles=tiles, alerts=alerts, logs=logs, status=status)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
