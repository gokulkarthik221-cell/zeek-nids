import json

LOG_FILE = "/project/logs/conn.log"
OUTPUT_FILE = "/project/logs/conn_parsed.json"


def make_document(record):
    """Human-readable sentence (ChromaDB 'documents')."""
    return (
        f"{record['proto'].upper()} connection from "
        f"{record['id.orig_h']}:{record['id.orig_p']} to "
        f"{record['id.resp_h']}:{record['id.resp_p']}, "
        f"service {record.get('service', 'unknown')}, "
        f"state {record.get('conn_state', '-')}"
    )


def make_metadata(record):
    """Structured fields for fast filtering (ChromaDB 'metadata')."""
    return {
        "log_type": "conn",
        "ts": record["ts"],
        "uid": record["uid"],
        "src_ip": record["id.orig_h"],
        "src_port": record["id.orig_p"],
        "dst_ip": record["id.resp_h"],
        "dst_port": record["id.resp_p"],
        "proto": record["proto"],
        "service": record.get("service", "unknown"),
        "conn_state": record.get("conn_state", "-"),
    }


ids = []
documents = []
metadatas = []

with open(LOG_FILE, "r") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        record = json.loads(line)

        ids.append(f"conn_{len(ids) + 1:06d}")
        documents.append(make_document(record))
        metadatas.append(make_metadata(record))

output = {"ids": ids, "documents": documents, "metadatas": metadatas}

with open(OUTPUT_FILE, "w") as f:
    json.dump(output, f, indent=2)

print(f"Parsed {len(ids)} records -> {OUTPUT_FILE}")
print("\nSample record:")
print("ID:      ", ids[0])
print("Document:", documents[0])
print("Metadata:", metadatas[0])
