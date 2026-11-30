import json
import sqlite3

db = sqlite3.connect("/tmp/phoenix-cve44.db")
row = db.execute("select notes from case_file where id=?", ("case-c701be25b834",)).fetchone()
n = json.loads(row[0])
print("keys:", sorted(n))
print("payload_write_sql:", json.dumps(n.get("payload_write_sql"), ensure_ascii=False)[:1200])
print("i0_5_read_probe:", json.dumps(n.get("i0_5_read_probe"), ensure_ascii=False)[:600])
print("read_sql:", str(n.get("read_sql"))[:200])
print("constraint_evidence:", str(n.get("constraint_evidence"))[:1500])
step = (n.get("constraint_steps") or [{}])[0]
print("step keys:", sorted(step))
print("step probe:", json.dumps(step.get("probe"), ensure_ascii=False)[:700])
print("step request:", json.dumps(step.get("request"), ensure_ascii=False)[:400])
print("permission:", json.dumps(step.get("permission"), ensure_ascii=False)[:400])
