import sqlite3
import json
import glob
import os

conn = sqlite3.connect('data/app.db')
c = conn.cursor()

print("--- SECURITY TICKETS ---")
c.execute("SELECT id, ticket_id, title FROM security_tickets")
for r in c.fetchall():
    print(r)

print("\n--- ALL GENERATION RUNS ---")
c.execute("SELECT id, ticket_id, mode, status, started_at FROM generation_runs")
all_runs = c.fetchall()
print(f"Total runs: {len(all_runs)}")
for r in all_runs:
    print(r)

print("\n--- SEARCHING FOR e686 ---")
c.execute("SELECT * FROM generation_runs WHERE id LIKE '%e686%'")
print("Matches for e686 in runs:", c.fetchall())

print("\n--- SEARCHING FOR 0.027888 OR 1.0279 IN REPO ---")
for root, dirs, files in os.walk('.'):
    if any(p in root for p in ['.git', 'node_modules', '.venv', 'dist']):
        continue
    for f in files:
        if f.endswith(('.py', '.ts', '.vue', '.json', '.md')):
            path = os.path.join(root, f)
            try:
                with open(path, 'r', encoding='utf-8', errors='ignore') as fp:
                    content = fp.read()
                    if '0.027888' in content:
                        print(f"Found 0.027888 in {path}")
                    if '1.0279' in content:
                        print(f"Found 1.0279 in {path}")
            except Exception as e:
                pass
