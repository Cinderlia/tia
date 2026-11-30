import json
import sqlite3

db = sqlite3.connect("/tmp/phoenix-cve45.db")
row = db.execute("select notes from case_file where id=?", ("case-bb8695639fa8",)).fetchone()
n = json.loads(row[0])
step = (n.get("constraint_steps") or [{}])[0]
for key in ("request", "response", "probe", "entry_page", "error", "status", "account"):
    print(key, ":", json.dumps(step.get(key), ensure_ascii=False)[:900])
print()
print("constraint_evidence:", json.dumps(n.get("constraint_evidence"), ensure_ascii=False)[:1200])
