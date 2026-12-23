import sqlite3
import json

conn = sqlite3.connect('data/app.db')
c = conn.cursor()

c.execute("SELECT generation_run_id, attack_techniques, log_source, spec_hash FROM detection_specifications")
rows = c.fetchall()
print(f"Total rows in detection_specifications: {len(rows)}")
for r in rows:
    print(r)
