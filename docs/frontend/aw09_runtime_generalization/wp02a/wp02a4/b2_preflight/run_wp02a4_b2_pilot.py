"""AW09-WP02A.4-B2 Single-Process Executable Pilot Runner.

Supports:
  --preflight-only   Run sanitized configuration, capabilities, and protected-manifest checks (0 external calls).
  --execute-live     Execute the bounded <=10-dispatch GroqCloud pilot (requires explicit reviewer authorization
                     and GROQ_API_KEY supplied in process environment).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[6]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DEFAULT_STAGING_DIR = Path(r"C:\Temp\wp02a4_b2_pilot")
MANIFEST_PATH = Path(__file__).resolve().parent / "wp02a4_b2_pilot_manifest.json"
PROTECTED_MANIFEST_PATH = Path(__file__).resolve().parent / "wp02a4_b2_preflight_protected_before.json"
B1_R1_RUNNER = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/isolated_test_runner.py"

SECRET_SCAN_RE = re.compile(r"(?:gsk_[0-9A-Za-z_\-]{10,}|AIza[0-9A-Za-z_\-]{10,}|sk-[A-Za-z0-9_\-]{10,})")


def _apply_locked_env(staging_db: Path, staging_outputs: Path) -> Dict[str, str]:
    locked = {
        "LLM_PROVIDER": "groq",
        "LLM_EXECUTION_POLICY": "external_strict",
        "GROQ_LIVE_ENABLED": "true",
        "GROQ_MODEL": "openai/gpt-oss-20b",
        "GROQ_BASE_URL": "https://api.groq.com/openai/v1",
        "GROQ_STRUCTURED_OUTPUT_MODE": "json_object",
        "GROQ_STRUCTURED_OUTPUT_STRICT": "false",
        "GROQ_TIMEOUT_SECONDS": "45",
        "GEMINI_LIVE_ENABLED": "false",
        "OPENAI_LIVE_ENABLED": "false",
        "CONTROLLED_LLM_ENABLED": "false",
        "APP_DATABASE_URL": f"sqlite:///{staging_db.as_posix()}",
        "APP_PILOT_OUTPUT_DIR": str(staging_outputs),
    }
    for k, v in locked.items():
        os.environ[k] = v
    return locked


def _verify_protected_manifest() -> Dict[str, Any]:
    spec = importlib.util.spec_from_file_location("b1_r1_runner", B1_R1_RUNNER)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod.verify_manifest(PROTECTED_MANIFEST_PATH)


def _scan_secrets(text: str) -> List[str]:
    return SECRET_SCAN_RE.findall(text or "")


def _prepare_staging(staging_dir: Path) -> tuple[Path, Path]:
    staging_dir.mkdir(parents=True, exist_ok=True)
    staging_db = staging_dir / "pilot_app.db"
    staging_outputs = staging_dir / "outputs"
    staging_outputs.mkdir(parents=True, exist_ok=True)
    src_db = REPO_ROOT / "data/app.db"
    if src_db.exists():
        shutil.copy2(src_db, staging_db)
    return staging_db, staging_outputs


def run_preflight_only(staging_dir: Path, out_path: Path) -> int:
    staging_db, staging_outputs = _prepare_staging(staging_dir)
    locked = _apply_locked_env(staging_db, staging_outputs)

    # Supply synthetic key ONLY in memory for offline readiness probe if real key absent
    had_real_key = bool(os.getenv("GROQ_API_KEY", "").strip())
    if not had_real_key:
        os.environ["GROQ_API_KEY"] = "gsk_synthetic_preflight_only_000000"

    from backend.api.routes.system import get_capabilities
    from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory

    readiness = LLMRuntimeFactory.probe_readiness_detail()
    caps = get_capabilities().model_dump(mode="json")
    manifest_res = _verify_protected_manifest()

    if not had_real_key:
        os.environ.pop("GROQ_API_KEY", None)

    sanitized_cfg = {k: v for k, v in locked.items() if "KEY" not in k}
    sanitized_cfg["GROQ_API_KEY_PRESENT_IN_PROCESS_ENV"] = had_real_key
    result = {
        "mode": "preflight_only",
        "external_llm_calls_executed": 0,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "staging_db": str(staging_db),
        "staging_outputs": str(staging_outputs),
        "locked_config_sanitized": sanitized_cfg,
        "readiness_detail": readiness,
        "capabilities_live_generation": caps["live_generation"],
        "protected_manifest_ok": manifest_res["ok"],
        "protected_matched": f"{manifest_res['matched']}/{manifest_res['total']}",
    }
    serialized = json.dumps(result, indent=2)
    assert not _scan_secrets(serialized), "Secret pattern detected in preflight output!"
    out_path.write_text(serialized, encoding="utf-8")
    print(serialized)
    return 0 if manifest_res["ok"] and readiness["readiness_state"] == "configured_unverified" else 1


def execute_live_pilot(staging_dir: Path, out_path: Path) -> int:
    api_key = os.getenv("GROQ_API_KEY", "").strip()
    if not api_key:
        print("ABORT: GROQ_API_KEY must be supplied in process environment for authorized live pilot.")
        return 2

    pre_manifest = _verify_protected_manifest()
    if not pre_manifest["ok"]:
        print("ABORT: Protected manifest failed pre-pilot verification.")
        return 2

    staging_db, staging_outputs = _prepare_staging(staging_dir)
    _apply_locked_env(staging_db, staging_outputs)

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    from backend.detection_spec.groq_provider import (
        GroqAuthenticationError,
        GroqBudgetExceededError,
        GroqPermissionDeniedError,
        GroqProvider,
        GroqQuotaError,
        PilotExecutionContext,
        SharedPilotBudgetGuard,
    )
    from backend.persistence.database import Base
    from backend.persistence.models import SecurityTicketRecord

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    engine = create_engine(f"sqlite:///{staging_db.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine)
    db = SessionLocal()

    ResearchRuntimeFactory.reset_cache()
    runtime = ResearchRuntimeFactory.get_research_runtime(REPO_ROOT)

    pilot_ctx = PilotExecutionContext(
        pilot_id="aw09_wp02a4_b2_pilot",
        budget_guard=SharedPilotBudgetGuard(max_dispatches=10, max_primary=6, max_repair=2, max_retry=2),
    )
    provider = GroqProvider(
        model="openai/gpt-oss-20b",
        api_key=api_key,
        live_enabled=True,
        base_url="https://api.groq.com/openai/v1",
        structured_output_mode="json_object",
        strict_json_schema=False,
        timeout=45.0,
        pilot_context=pilot_ctx,
        pilot_mode=True,
    )

    fresh_tickets = {
        "PILOT-B2-P02-FILE": r"File created on disk: C:\Users\Public\payload.dll dropped by rundll32.exe during host execution.",
        "PILOT-B2-P03-REG": r"Registry key modified at HKLM\Software\Microsoft\Windows\CurrentVersion\Run with persistence payload.",
        "PILOT-B2-P04-DNS": "DNS query lookup resolved update-check.example.net via nslookup from workstation.",
        "PILOT-B2-N01-NEG": "Routine system maintenance check completed; no suspicious indicators observed.",
    }

    outcomes: List[Dict[str, Any]] = []
    aborted_reason: str | None = None

    for case in manifest["pilot_cases"]:
        slot = case["slot"]
        case_ref = case["case_ref"]
        if aborted_reason:
            outcomes.append({"slot": slot, "status": "SKIPPED_AFTER_ABORT", "reason": aborted_reason})
            continue

        if case_ref in fresh_tickets:
            raw_text = fresh_tickets[case_ref]
            tk = db.query(SecurityTicketRecord).filter_by(ticket_id=case_ref).first()
            if tk is None:
                tk = SecurityTicketRecord(
                    id=f"tk-{case_ref.lower()}",
                    ticket_id=case_ref,
                    title=f"Pilot {slot} ({case['category']})",
                    severity="high",
                    status="INGESTED",
                    raw_content=raw_text,
                    raw_hash=hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
                    observables=[],
                    quality_gate_result={},
                )
                db.add(tk)
                db.commit()
            target_ticket_id = tk.id
        else:
            tk = db.query(SecurityTicketRecord).filter_by(ticket_id="TICKET-CASE-01").first()
            target_ticket_id = tk.id if tk is not None else case_ref

        svc = GenerationWorkflowService(
            session=db,
            retriever=runtime.retriever,
            graph_service=None if case["kg_mode"] == "FLAT_RETRIEVAL" else runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=provider,
            enable_single_turn_llm_repair=bool(case["enable_single_turn_llm_repair"]),
        )
        try:
            dto, rule_dto = svc.run_generation(
                target_ticket_id,
                mode="LIVE_GENERATION",
                logical_rule_id=f"LR-PILOT-B2-{slot}",
            )
            outcomes.append(
                {
                    "slot": slot,
                    "status": dto.status,
                    "error_code": dto.error_code,
                    "rule_persisted": rule_dto is not None,
                    "budget_used": pilot_ctx.budget_guard.breakdown,
                }
            )
        except (GroqAuthenticationError, GroqPermissionDeniedError, GroqQuotaError, GroqBudgetExceededError) as stop_exc:
            aborted_reason = f"{stop_exc.error_code}: {provider._sanitize(stop_exc)}"
            outcomes.append({"slot": slot, "status": "ABORTED", "reason": aborted_reason})

        post_step_manifest = _verify_protected_manifest()
        if not post_step_manifest["ok"]:
            aborted_reason = "PROTECTED_ARTIFACT_MODIFIED"

    post_manifest = _verify_protected_manifest()
    summary = {
        "mode": "live_pilot",
        "pilot_id": pilot_ctx.pilot_id,
        "aborted_reason": aborted_reason,
        "budget_breakdown": pilot_ctx.budget_guard.breakdown,
        "outcomes": outcomes,
        "protected_manifest_ok": post_manifest["ok"],
    }
    serialized = json.dumps(summary, indent=2)
    assert not _scan_secrets(serialized), "Secret pattern detected in pilot output!"
    out_path.write_text(serialized, encoding="utf-8")
    print(serialized)
    db.close()
    engine.dispose()
    return 0 if post_manifest["ok"] and not aborted_reason else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="AW09-WP02A.4-B2 Executable Pilot Runner")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--preflight-only", action="store_true")
    group.add_argument("--execute-live", action="store_true")
    parser.add_argument("--staging-dir", type=Path, default=DEFAULT_STAGING_DIR)
    parser.add_argument("--out", type=Path, default=DEFAULT_STAGING_DIR / "pilot_result.json")
    args = parser.parse_args()

    if args.preflight_only:
        return run_preflight_only(args.staging_dir, args.out)
    return execute_live_pilot(args.staging_dir, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
