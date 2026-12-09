import glob
import subprocess
import sys

PY = sys.executable          # current venv Python
PROJECT = "/project"
LOG_ROOT = f"{PROJECT}/logs"


def run(script, *args):
    print(f"\n=== {script} {' '.join(args)} ===")
    subprocess.run([PY, f"{PROJECT}/{script}", *args], check=True)


# 1. Parse normal traffic -> ChromaDB 'zeek_logs'
run("parser/zeek_parser.py")
run("parser/store_chroma.py")

# 2. Port scan detection on every conn.log -> ChromaDB 'alerts'
for log in sorted(glob.glob(f"{LOG_ROOT}/**/conn.log", recursive=True)):
    run("detection/detect_portscan.py", log)
    run("detection/store_alerts.py")

# 3. CVE detection on every http.log -> ChromaDB 'alerts'
for log in sorted(glob.glob(f"{LOG_ROOT}/**/http.log", recursive=True)):
    run("detection/detect_cve.py", log)
    run("detection/store_alerts.py")

print("\n✅ Pipeline complete")
