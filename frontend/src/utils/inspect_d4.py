import sqlite3
import json

conn = sqlite3.connect('data/app.db')
c = conn.cursor()

run_id = 'e68641cb-f540-406e-b1ee-4acb631b3754'
print(f"=== RUN D4: {run_id} ===")
c.execute("SELECT id, ticket_id, mode, status, started_at, completed_at FROM generation_runs WHERE id = ?", (run_id,))
print("Run:", c.fetchone())

c.execute("SELECT step_order, stage_name, status, execution_mode, duration_ms, step_metadata, created_at FROM generation_steps WHERE generation_run_id = ? ORDER BY step_order", (run_id,))
steps = c.fetchall()
print(f"Total steps: {len(steps)}")
for s in steps:
    order, stage, status, emode, dur, meta_raw, created = s
    meta = json.loads(meta_raw) if meta_raw else {}
    print(f"Step {order} [{stage}]: status={status}, dur={dur}ms, mode={emode}")
    if order in (7, 8, 9):
        print(f"   meta: {meta}")
