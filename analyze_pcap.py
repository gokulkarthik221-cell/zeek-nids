"""Analyse one PCAP file: Zeek -> detections -> ChromaDB -> verdict."""
import json
import os
import subprocess
import sys
from datetime import datetime

PROJECT = "/project"
PY = sys.executable
ZEEK = "/opt/zeek/bin/zeek"
UPLOAD_LOGS = f"{PROJECT}/logs/uploads"
ZEEK_TIMEOUT = 120  # seconds, stop if a PCAP takes too long


def run_zeek(pcap_path, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    subprocess.run(
        [ZEEK, "-C", "-r", pcap_path, "LogAscii::use_json=T"],
        cwd=out_dir, check=True, timeout=ZEEK_TIMEOUT, capture_output=True,
    )


def run_detector(script, log_path, alert_file):
    if not os.path.exists(log_path):
        return []
    subprocess.run([PY, f"{PROJECT}/detection/{script}", log_path],
                   check=True, capture_output=True)
    with open(alert_file, "r") as f:
        return json.load(f)


def count_lines(path):
    if not os.path.exists(path):
        return 0
    with open(path, "r") as f:
        return sum(1 for line in f if line.strip())


def analyze(pcap_path):
    pcap_path = os.path.abspath(pcap_path)
    name = os.path.splitext(os.path.basename(pcap_path))[0]
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + name
    out_dir = f"{UPLOAD_LOGS}/{run_id}"

    run_zeek(pcap_path, out_dir)

    alerts = []
    alerts += run_detector("detect_portscan.py", f"{out_dir}/conn.log",
                           f"{PROJECT}/logs/alerts_portscan.json")
    alerts += run_detector("detect_cve.py", f"{out_dir}/http.log",
                           f"{PROJECT}/logs/alerts_cve.json")
    subprocess.run([PY, f"{PROJECT}/detection/store_alerts.py"],
                   check=True, capture_output=True)

    return {
        "run_id": run_id,
        "pcap": os.path.basename(pcap_path),
        "connections": count_lines(f"{out_dir}/conn.log"),
        "logs": sorted(f for f in os.listdir(out_dir) if f.endswith(".log")),
        "alerts": alerts,
        "verdict": "ABNORMAL" if alerts else "NORMAL",
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python analyze_pcap.py <file.pcap>")
        sys.exit(1)

    r = analyze(sys.argv[1])
    print(f"\nPCAP        : {r['pcap']}")
    print(f"Connections : {r['connections']}")
    print(f"Zeek logs   : {', '.join(r['logs'])}")
    print(f"Verdict     : {r['verdict']}")
    for a in r["alerts"]:
        name = a.get("cve_id") or a["alert_type"]
        mitre = a.get("mitre_id") or ", ".join(m["id"] for m in a.get("mitre", []))
        print(f"  [{a['severity'].upper()}] {name} | {a['src_ip']} -> {a['dst_ip']} | MITRE {mitre}")
