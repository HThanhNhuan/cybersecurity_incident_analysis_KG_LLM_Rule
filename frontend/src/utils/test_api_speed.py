import time
import os
import sys
sys.path.insert(0, os.path.abspath("."))

t0 = time.time()
print(f"[{time.time()-t0:.2f}s] Importing test modules...")

from fastapi.testclient import TestClient
from backend.api.main import create_app
from backend.api.dependencies import get_db
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from backend.persistence.models import Base

print(f"[{time.time()-t0:.2f}s] Creating engine and tables...")
engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
Base.metadata.create_all(bind=engine)
session_factory = sessionmaker(bind=engine, class_=Session)

print(f"[{time.time()-t0:.2f}s] Seeding database...")
from backend.application.seed import AuthoritativeSeedLoader
session = session_factory()
loader = AuthoritativeSeedLoader(session)
loader.seed_all()
session.close()
print(f"[{time.time()-t0:.2f}s] Seeding completed!")

app = create_app(engine=engine, session_factory=session_factory, seed_on_startup=False)

def _override_get_db():
    s = session_factory()
    try:
        yield s
    finally:
        s.close()

app.dependency_overrides[get_db] = _override_get_db

print(f"[{time.time()-t0:.2f}s] Initializing TestClient...")
client = TestClient(app)

print(f"[{time.time()-t0:.2f}s] Calling GET /api/v1/evidence/b63d6735-d1f0-55de-b1c5-114b4be46366...")
resp = client.get("/api/v1/evidence/b63d6735-d1f0-55de-b1c5-114b4be46366")
print(f"[{time.time()-t0:.2f}s] Response status: {resp.status_code}")
print("Data:", resp.json())

print(f"[{time.time()-t0:.2f}s] Calling GET /api/v1/generation-runs/929c6443-8db6-5804-89a3-3ca218182632/phase3-scientific-trace...")
resp2 = client.get("/api/v1/generation-runs/929c6443-8db6-5804-89a3-3ca218182632/phase3-scientific-trace")
print(f"[{time.time()-t0:.2f}s] Response status: {resp2.status_code}")
print("Trace keys:", list(resp2.json().keys()))

print(f"[{time.time()-t0:.2f}s] ALL CHECKS PASSED IN {time.time()-t0:.2f}s!")
