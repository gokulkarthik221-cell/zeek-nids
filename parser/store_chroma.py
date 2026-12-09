import json
import chromadb

PARSED_FILE = "/project/logs/conn_parsed.json"
DB_PATH = "/project/chroma_data"

# Load parsed JSON
with open(PARSED_FILE, "r") as f:
    data = json.load(f)

# Connect to ChromaDB (saved on disk)
client = chromadb.PersistentClient(path=DB_PATH)
collection = client.get_or_create_collection(name="zeek_logs")

# Store records (upsert = add new, update existing)
collection.upsert(
    ids=data["ids"],
    documents=data["documents"],
    metadatas=data["metadatas"],
)

print(f"Stored {collection.count()} records in ChromaDB")

# 1. Meaning-based search (uses embeddings)
print("\nSearch by meaning: 'web browsing traffic'")
results = collection.query(query_texts=["web browsing traffic"], n_results=1)
print("  ->", results["documents"][0][0])

# 2. Exact filter on metadata
print("\nFilter by metadata: proto = icmp")
icmp = collection.get(where={"proto": "icmp"})
for doc in icmp["documents"]:
    print("  ->", doc)
