import sys, os
sys.path.insert(0, os.path.abspath("."))

import shutil
import sqlite3
import json
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.persistence.database import Base
from backend.persistence.repositories import (
    GenerationRunRepository,
    SecurityTicketRepository,
    SigmaRuleRepository,
)
from backend.application.services import GenerationWorkflowService
from backend.application.integration.controlled_demo_llm_provider import ControlledDemoLLMProvider

os.makedirs("scratch", exist_ok=True)
isolated_db_path = "scratch/prospective_test.db"
if os.path.exists(isolated_db_path):
    os.remove(isolated_db_path)

# Copy schema and seeds or init fresh
engine = create_engine(f"sqlite:///{isolated_db_path}")
Base.metadata.create_all(bind=engine)
SessionLocal = sessionmaker(bind=engine)
session = SessionLocal()

# Seed an authoritative ticket
from backend.application.seed import AuthoritativeSeedLoader
loader = AuthoritativeSeedLoader(session)
loader.seed_all()
session.commit()

# Run a prospective generation run with ControlledDemoLLMProvider
ticket_repo = SecurityTicketRepository(session)
gen_repo = GenerationRunRepository(session)
rule_repo = SigmaRuleRepository(session)

ticket = ticket_repo.get_by_ticket_id("TICKET-LLM-001")
print(f"Loaded ticket: {ticket.ticket_id} ({ticket.id})")

workflow = GenerationWorkflowService(
    session=session,
    llm_provider=ControlledDemoLLMProvider(),
)

run_dto, rule_dto = workflow.run_generation(
    ticket_id=ticket.id,
    mode="LIVE_GENERATION",
    logical_rule_id="LR-PROSPECTIVE-TEST"
)

session.commit()

print(f"\nRun Completed: ID={run_dto.id}, Status={run_dto.status}")

# Check step 8 in the isolated database
c = session.connection().connection.cursor()
c.execute("SELECT step_order, stage_name, status, step_metadata FROM generation_steps WHERE generation_run_id = ? AND step_order = 8", (run_dto.id,))
row = c.fetchone()
step_meta = json.loads(row[3]) if row and row[3] else {}
print("\n--- PROSPECTIVE STEP 8 METADATA ---")
print(f"draft_generated: {step_meta.get('draft_generated')}")
print(f"draft_title: {step_meta.get('draft_title')}")
print(f"draft_sha256: {step_meta.get('draft_sha256')}")
print(f"prompt_capture_status: {step_meta.get('prompt_capture_status')}")
print(f"system_prompt_char_count: {step_meta.get('system_prompt_char_count')}")
print(f"user_prompt_char_count: {step_meta.get('user_prompt_char_count')}")
print(f"validation_status: {step_meta.get('validation_status')}")
print(f"verified_spec_id: {step_meta.get('verified_spec_id')}")
print(f"draft object present?: {'draft' in step_meta}")
if 'draft' in step_meta:
    print("Draft keys:", list(step_meta['draft'].keys()))
    print("Draft objective:", step_meta['draft'].get('detection_objective'))
    print("Draft condition count:", len(step_meta['draft'].get('selection_conditions', [])))

session.close()
