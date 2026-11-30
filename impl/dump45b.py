import json
import sqlite3

db = sqlite3.connect("/tmp/phoenix-cve45.db")
n = json.loads(
    db.execute("select notes from case_file where id=?", ("case-bb8695639fa8",)).fetchone()[0]
)
slice_text = json.dumps(n.get("read_slice") or {}, ensure_ascii=False)
print("read_slice chars:", len(slice_text))
print("read_slice keys:", list((n.get("read_slice") or {}).keys()))
print("read_sql chars:", len(str(n.get("read_sql") or "")))
print("read_rows:", len(n.get("read_rows") or []))
probe = (n.get("i6_probe") or {}).get("queries") or []
print("i6_probe queries:", len(probe))
print("i6_probe total chars:", len(json.dumps(probe, ensure_ascii=False)))
print("payload_write_sql chars:", len(json.dumps(n.get("payload_write_sql"), ensure_ascii=False)))
print("i0_5_read_probe chars:", len(json.dumps(n.get("i0_5_read_probe"), ensure_ascii=False)))
print("i0_5_previous:", len(json.dumps(n.get("i0_5_previous"), ensure_ascii=False)))
print("i0_5_request_params:", json.dumps(n.get("i0_5_request_params"), ensure_ascii=False)[:300])
print("grep_history entries:", len(n.get("grep_history") or []))
