import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import chromadb
from flask import Flask, render_template, request
from werkzeug.utils import secure_filename

sys.path.insert(0, "/project")
from analyze_pcap import analyze  # noqa: E402

DB_PATH = "/project/chroma_data"
UPLOAD_DIR = "/project/pcaps/uploads"
IST = timezone(timedelta(hours=5, minutes=30))

MAX_UPLOAD_MB = 50
ALLOWED_EXT = {".pcap", ".pcapng"}
# First 4 bytes of real capture files (pcap little/big endian, nanosecond pcap, pcapng)
PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1",
              b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"}

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024
client = chromadb.PersistentClient(path=DB_PATH)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
ABNORMAL_STATES = {"REJ", "S0", "RSTO", "RSTR", "RSTOS0", "SH", "SHR"}
PROTOCOL_LOGS = {"conn.log": "Connections", "dns.log": "DNS", "http.log": "HTTP",
                 "ssl.log": "TLS", "files.log": "Files", "modbus.log": "Modbus (OT)",
                 "dnp3.log": "DNP3 (OT)", "weird.log": "Weird traffic"}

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


def check_upload(file):
    """Return an error message, or None if the file looks like a real capture."""
    if not file or file.filename == "":
        return "Choose a PCAP file first."
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in ALLOWED_EXT:
        return "Only .pcap and .pcapng files can be analysed."
    magic = file.stream.read(4)
    file.stream.seek(0)
    if magic not in PCAP_MAGIC:
        return "This file is not a real packet capture. Its header does not match PCAP or PCAPNG."
    return None


def describe(alert):
    if "mitre" in alert:
        mitre = ", ".join(m["id"] for m in alert["mitre"])
    else:
        mitre = alert.get("mitre_id", "")
    return {"severity": alert["severity"], "name": alert.get("cve_id") or alert["alert_type"],
            "type": alert["alert_type"], "src_ip": alert["src_ip"], "dst_ip": alert["dst_ip"],
            "mitre": mitre}


@app.route("/analyze", methods=["GET", "POST"])
def analyze_page():
    if request.method == "GET":
        return render_template("analyze.html")

    file = request.files.get("pcap")
    error = check_upload(file)
    if error:
        return render_template("analyze.html", error=error), 400

    os.makedirs(UPLOAD_DIR, exist_ok=True)
    stamp = datetime.now(IST).strftime("%Y%m%d_%H%M%S")
    path = os.path.join(UPLOAD_DIR, f"{stamp}_{secure_filename(file.filename)}")
    file.save(path)

    try:
        result = analyze(path)
    except subprocess.TimeoutExpired:
        return render_template("analyze.html", error="Analysis took longer than 2 minutes and was stopped. Try a smaller capture."), 500
    except subprocess.CalledProcessError:
        return render_template("analyze.html", error="Zeek could not read this capture. It may be damaged or cut short."), 500

    result["alerts"] = [describe(a) for a in result["alerts"]]
    result["protocols"] = [PROTOCOL_LOGS[name] for name in result["logs"] if name in PROTOCOL_LOGS]
    result["display_name"] = file.filename
    return render_template("analyze.html", result=result)


@app.errorhandler(413)
def too_large(_):
    return render_template("analyze.html", error=f"File is larger than {MAX_UPLOAD_MB} MB."), 413


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
