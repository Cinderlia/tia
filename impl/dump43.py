import json
import sqlite3

db = sqlite3.connect("/tmp/phoenix-cve43.db")
row = db.execute("select notes from case_file where id=?", ("case-a32fdc37cf98",)).fetchone()
n = json.loads(row[0])
for slice_id in ("site-bf8f0b235d", "site-54fd484a55", "site-d98ca9e78b"):
    r = db.execute("select slice_json, role, score from slice where id=?", (slice_id,)).fetchone()
    print("==", slice_id, r[1] if r else None, r[2] if r else None)
    if r:
        s = json.loads(r[0])
        print("  sink:", s.get("sinkFile"), s.get("sinkLine"), "params:", s.get("params"))
print()
print("== constraint_evidence head")
print(str(n.get("constraint_evidence"))[:3000])
