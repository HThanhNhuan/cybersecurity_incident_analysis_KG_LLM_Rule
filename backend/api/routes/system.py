"""System routes for health checks and capabilities inspection."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.api.dependencies import get_db
from backend.api.errors import DatabaseUnavailableException
from backend.api.schemas.system import CapabilitiesResponse, HealthResponse
from backend.application.seed.authoritative_seed_loader import (
    AUTHORITATIVE_CASES,
    RESEARCH_CHECKPOINT,
)

router = APIRouter(tags=["System"])

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent


def _resolve_app_checkpoint() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(REPO_ROOT),
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        sha = out.decode("utf-8").strip()
        if sha:
            return sha
    except Exception:
        pass
    return os.getenv("SIGMAGEN_APP_CHECKPOINT", "UNKNOWN")


APP_CHECKPOINT = _resolve_app_checkpoint()


@router.get("/health", response_model=HealthResponse)
def get_health(db: Session = Depends(get_db)) -> HealthResponse:
    """Verify system health, database reachability, and research checkpoints."""
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        raise DatabaseUnavailableException() from exc

    # Check disk artifacts for frozen demo cases
    frozen_available = True
    for case_cfg in AUTHORITATIVE_CASES:
        case_id = case_cfg["case_id"]
        rule_path = REPO_ROOT / "outputs" / "rule_generation" / "examples" / case_id / "sigma_rule.yml"
        if not rule_path.exists():
            frozen_available = False
            break

    return HealthResponse(
        status="HEALTHY",
        application="Grounded CTI Detection Engineering Demonstrator",
        api_version="v1",
        research_checkpoint=RESEARCH_CHECKPOINT,
        app_checkpoint=APP_CHECKPOINT,
        database="CONNECTED",
        frozen_demo_available=frozen_available,
    )


@router.get("/capabilities", response_model=CapabilitiesResponse)
def get_capabilities() -> CapabilitiesResponse:
    """Inspect runtime adapter capabilities and scientific evaluation boundaries."""
    from backend.application.integration import LLMRuntimeFactory, ResearchRuntimeFactory
    from backend.application.webhooks import validate_webhook_url

    retrieval_status = ResearchRuntimeFactory.probe_retrieval_status()
    kg_status = ResearchRuntimeFactory.probe_graph_status()
    grounding_status = ResearchRuntimeFactory.probe_grounding_status()
    llm_detail = LLMRuntimeFactory.probe_readiness_detail()
    llm_status = str(llm_detail["status"])

    webhook_enabled = os.getenv("WEBHOOK_ENABLED", "false").lower() in ("true", "1", "yes")
    webhook_url = os.getenv("WEBHOOK_TARGET_URL", "").strip()
    webhook_secret = os.getenv("WEBHOOK_SECRET", "").strip()
    if not webhook_enabled:
        webhook_status = "DISABLED"
    elif not webhook_url or not webhook_secret:
        webhook_status = "NOT_CONFIGURED"
    else:
        # Validate target URL against NORMAL-mode local validation / SSRF policy
        is_valid_url, _ = validate_webhook_url(webhook_url, allow_localhost=False)
        if not is_valid_url:
            webhook_status = "NOT_CONFIGURED"
        else:
            webhook_status = "AVAILABLE"

    research_ready = (
        retrieval_status == "AVAILABLE"
        and kg_status == "AVAILABLE"
        and grounding_status == "AVAILABLE"
    )

    if research_ready and llm_status == "AVAILABLE_CONTROLLED":
        live_gen_status = "CONTROLLED_ONLY"
        readiness_state = "controlled_only"
        live_gen_desc = (
            "Live generation is restricted to the controlled deterministic demonstrator provider; "
            "external LLM execution is not active."
        )
    elif research_ready and llm_status == "AVAILABLE":
        live_gen_status = "AVAILABLE"
        readiness_state = "configured_unverified"
        live_gen_desc = (
            "Complete live generation pipeline has locally configured external LLM credentials "
            "(unverified without live execution) and active research runtime."
        )
    else:
        live_gen_status = "LIMITED"
        readiness_state = (
            str(llm_detail.get("readiness_state") or "limited")
            if research_ready
            else "research_runtime_limited"
        )
        live_gen_desc = (
            "Live generation is limited by unconfigured runtime components, policy conflict, "
            "or disabled LLM drafting."
        )

    return CapabilitiesResponse(
        frozen_demo={
            "status": "AVAILABLE",
            "description": "Historical research cases (01, 02, 03) can be projected and evaluated with zero external dependencies.",
        },
        live_generation={
            "status": live_gen_status,
            "readiness_state": readiness_state,
            "execution_policy": llm_detail.get("execution_policy", "auto"),
            "configured_provider": llm_detail.get("selected_provider"),
            "configured_model": llm_detail.get("configured_model"),
            "config_error_code": llm_detail.get("config_error_code"),
            "fallback_policy": "NO_SILENT_CROSS_VENDOR_FALLBACK",
            "external_execution_verified": False,
            "verification_note": (
                "Capabilities inspection performs zero external LLM requests and distinguishes "
                "local configuration readiness from verified external execution."
            ),
            "description": live_gen_desc,
        },
        replay={
            "status": "AVAILABLE",
            "description": "Telemetry replay execution engine is operational against local telemetry fixtures.",
        },
        controlled_evaluation={
            "status": "AVAILABLE",
            "scope": "authoritative frozen cases only",
            "description": "Scientific rule evaluation baseline against ground truth is operational for authoritative benchmark cases.",
        },
        components={
            "retrieval": retrieval_status,
            "knowledge_graph": kg_status,
            "grounding_adapter": grounding_status,
            "llm_drafting": llm_status,
            "webhooks": webhook_status,
        },
    )

