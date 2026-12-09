import json

LOG_FILE = "/project/logs/conn.log"

count = 0

with open(LOG_FILE, "r") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue

        record = json.loads(line)
        count += 1

        src = record["id.orig_h"]
        dst = record["id.resp_h"]
        dst_port = record["id.resp_p"]
        proto = record["proto"]
        service = record.get("service", "-")
        state = record.get("conn_state", "-")

        print(f"{src} -> {dst}:{dst_port}  {proto}/{service}  state={state}")

print(f"\nTotal connections: {count}")
