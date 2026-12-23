import sqlite3
import json

conn = sqlite3.connect('data/app.db')
c = conn.cursor()
c.execute("SELECT step_order, stage_name, step_metadata FROM generation_steps WHERE generation_run_id = '5922df6c-0079-4b2c-8ff2-6a50662e67b3'")
for r in c.fetchall():
    order, stage, meta_str = r
    if not meta_str:
        continue
    meta = json.loads(meta_str)
    s = str(meta)
    if '6cda' in s or 'revision' in s.lower():
        print(f"Step {order} [{stage}]: found revision keyword!")
        for k, v in meta.items():
            if 'revision' in k.lower() or 'provenance' in k.lower() or '6cda' in str(v):
                print(f"  {k} = {v}")
