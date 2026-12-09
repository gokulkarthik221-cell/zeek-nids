import json
import os
import chromadb

DB_PATH = "/project/chroma_data"
ALERT_FILES = {
    "portscan": "/project/logs/alerts_portscan.json",
    "cve": "/project/logs/alerts_cve.json",
}

ids, documents, metadatas = [], [], []

for source, path in ALERT_FILES.items():
    if not os.path.exists(path):
        print(f"Skip (not found): {path}")
        continue
    with open(path, "r") as f:
        alerts = json.load(f)

    for a in alerts:
        if source == "portscan":
            mitre_ids = a["mitre_id"]
            mitre_names = a["mitre_name"]
            alert_id = f"portscan_{a['src_ip']}_{a['dst_ip']}"
            doc = (f"Port scan from {a['src_ip']} to {a['dst_ip']}: "
                   f"{a['ports_scanned']} ports in {a['duration_sec']}s. "
                   f"MITRE {mitre_ids} {mitre_names}")
            meta = {"alert_type": a["alert_type"], "severity": a["severity"],
                    "src_ip": a["src_ip"], "dst_ip": a["dst_ip"],
                    "mitre_ids": mitre_ids, "mitre_names": mitre_names}
        else:
            mitre_ids = ", ".join(m["id"] for m in a["mitre"])
            mitre_names = ", ".join(m["name"] for m in a["mitre"])
            alert_id = f"cve_{a['uid']}_{a['cve_id']}"
            doc = (f"{a['cve_name']} ({a['cve_id']}) exploit attempt from {a['src_ip']} "
                   f"to {a['dst_ip']}:{a['dst_port']} in {a['matched_field']}. MITRE {mitre_ids}")
            meta = {"alert_type": a["alert_type"], "severity": a["severity"],
                    "src_ip": a["src_ip"], "dst_ip": a["dst_ip"],
                    "cve_id": a["cve_id"], "cvss": a["cvss"],
                    "mitre_ids": mitre_ids, "mitre_names": mitre_names}

        ids.append(alert_id)
        documents.append(doc)
        metadatas.append(meta)

client = chromadb.PersistentClient(path=DB_PATH)
collection = client.get_or_create_collection(name="alerts")
if ids:
    collection.upsert(ids=ids, documents=documents, metadatas=metadatas)

print(f"\nAlerts in ChromaDB: {collection.count()}")

print("\nSearch by meaning: 'remote code execution'")
res = collection.query(query_texts=["remote code execution"], n_results=2)
for doc in res["documents"][0]:
    print("  ->", doc)

print("\nFilter: severity = critical")
crit = collection.get(where={"severity": "critical"})
print(f"  {len(crit['ids'])} critical alerts")
