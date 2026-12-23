import sqlite3
import json

conn = sqlite3.connect('data/app.db')
c = conn.cursor()
c.execute("SELECT step_metadata FROM generation_steps WHERE generation_run_id = '5922df6c-0079-4b2c-8ff2-6a50662e67b3' AND step_order = 4")
row = c.fetchone()
meta = json.loads(row[0])
for idx, it in enumerate(meta.get("items", [])[:5]):
    print(f"=== ITEM {idx} ===")
    print(json.dumps(it, indent=2))
