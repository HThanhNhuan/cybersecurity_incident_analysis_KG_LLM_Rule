"""Integration test fixtures for APP-3.6A research runtime integration."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Any, Dict, Generator, List, Optional
import pytest
from sqlalchemy.orm import Session

from backend.application.integration import ResearchRuntimeFactory
from backend.detection_spec.llm_provider import FakeLLMProvider
from backend.persistence.database import get_engine, get_session_factory, init_db


@pytest.fixture(scope="session", autouse=True)
def init_research_runtime_session():
    """Ensure clean ResearchRuntimeFactory state before and after test session."""
    ResearchRuntimeFactory.reset_cache()
    yield
    ResearchRuntimeFactory.reset_cache()


@pytest.fixture
def test_db_session(tmp_path: Path) -> Generator[Session, None, None]:
    """Provide an isolated file-backed SQLite database session for integration tests."""
    db_file = tmp_path / "test_live_integration.db"
    engine = get_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = get_session_factory(engine)
    session = factory()
    try:
        yield session
    finally:
        session.close()


class ControlledTestLLMProvider:
    """Controlled deterministic LLM provider for live pipeline integration tests.

    Extracts grounded values (evidence IDs, required telemetry fields, selection criteria,
    and MITRE ATT&CK techniques) strictly from the supplied generation context.
    Fails explicitly if required values cannot be grounded from context.
    """

    def __init__(self, model_identifier: Optional[str] = None) -> None:
        self.call_count = 0
        self.history: List[Dict[str, Any]] = []
        self.model = model_identifier  # Defaults to None unless explicitly configured

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Generate a valid, fully grounded detection specification draft."""
        self.call_count += 1
        self.history.append({
            "system_prompt": system_prompt,
            "user_prompt": user_prompt,
            "response_schema": response_schema,
        })

        # 1. Parse generation context JSON from <UNTRUSTED_SECURITY_DATA> block
        ctx_match = re.search(
            r"<UNTRUSTED_SECURITY_DATA>\s*(\{.*?\})\s*</UNTRUSTED_SECURITY_DATA>",
            user_prompt,
            re.DOTALL,
        )
        ctx_data: Dict[str, Any] = {}
        if ctx_match:
            try:
                ctx_data = json.loads(ctx_match.group(1))
            except Exception:
                ctx_data = {}

        # 2. Extract grounded evidence ID (strict referential validity, NO fallback)
        evidence_items = ctx_data.get("evidence_items", [])
        if evidence_items and isinstance(evidence_items, list) and isinstance(evidence_items[0], dict) and evidence_items[0].get("evidence_id"):
            eid = evidence_items[0]["evidence_id"]
        else:
            match = re.search(r'"evidence_id":\s*"([^"]+)"', user_prompt)
            if not match:
                raise ValueError("No grounded evidence ID found in context prompt.")
            eid = match.group(1)

        # 3. Extract grounded MITRE ATT&CK techniques from context
        attack_techniques = []
        grounded_attacks = ctx_data.get("grounded_attacks", [])
        for atk in grounded_attacks:
            if isinstance(atk, dict) and atk.get("attack_id"):
                attack_techniques.append({
                    "attack_id": atk["attack_id"],
                    "technique_name": atk.get("technique_name", "Authoritative Grounded Technique"),
                    "evidence_ids": [eid],
                })

        if not attack_techniques:
            for tech_match in re.finditer(r'"attack_id":\s*"(T\d{4}(?:\.\d{3})?)"', user_prompt):
                t_id = tech_match.group(1)
                if not any(a["attack_id"] == t_id for a in attack_techniques):
                    attack_techniques.append({
                        "attack_id": t_id,
                        "technique_name": "Authoritative Grounded Technique",
                        "evidence_ids": [eid],
                    })

        # 4. Resolve log source from context (fail explicitly if missing or empty)
        det_ctx = ctx_data.get("detection_context", {})
        req_log_sources = det_ctx.get("required_log_sources", [])
        if not req_log_sources:
            raise ValueError(
                "Missing or empty 'required_log_sources' in detection_context; cannot ground log source."
            )
        log_cat = req_log_sources[0]
        platforms = det_ctx.get("platforms", [])
        log_prod = platforms[0] if platforms else "windows"

        # 5. Ground telemetry selection values dynamically from ticket narrative/observables
        ticket_dict = ctx_data.get("ticket", {})
        ticket_text = f"{ticket_dict.get('title', '')} {ticket_dict.get('description', '')}".strip()
        if not ticket_text:
            ticket_text = user_prompt

        # Image extraction
        img_match = re.search(r'\bimage=["\']?([a-zA-Z0-9_\-\.]+\.exe)["\']?', ticket_text, re.IGNORECASE)
        if not img_match:
            img_match = re.search(r'\b([a-zA-Z0-9_\-\.]+\.exe)\b', ticket_text, re.IGNORECASE)
        if not img_match:
            raise ValueError("Required selection field 'Image' cannot be grounded from context.")
        img_val = img_match.group(1).lower()

        # CommandLine extraction
        cmd_match = re.search(r'\bcommand_line=["\']([^"\']+)["\']', ticket_text, re.IGNORECASE)
        if not cmd_match:
            cmd_match = re.search(r'\bcommand_line=([^\r\n,]+)', ticket_text, re.IGNORECASE)
        if not cmd_match:
            raise ValueError("Required selection field 'CommandLine' cannot be grounded from context.")
        raw_cmd = cmd_match.group(1).strip()

        # Derive command line condition value directly from grounded command string
        # Generic deterministic policy: select the first grounded command-line argument/flag
        tokens = raw_cmd.split()
        flags = [t for t in tokens if t.startswith(("-", "/"))]
        if flags:
            cmd_val = flags[0]
        else:
            tokens_no_exe = [t for t in tokens if not t.lower().endswith(".exe")]
            if tokens_no_exe:
                cmd_val = tokens_no_exe[0]
            else:
                raise ValueError("No command line argument or flag found to ground 'CommandLine' condition.")

        title = f"Grounded Detection Rule for {img_val}"

        return {
            "title": title,
            "detection_objective": f"Detects behavioral execution of {img_val} matching grounded evidence.",
            "attack_techniques": attack_techniques,
            "log_source": {
                "category": log_cat,
                "product": log_prod,
                "source_evidence_ids": [eid],
            },
            "required_fields": ["Image", "CommandLine"],
            "selection_conditions": [
                {
                    "selection_id": "sel_image",
                    "field": "Image",
                    "operator": "endswith",
                    "value": img_val,
                    "evidence_ids": [eid],
                    "rationale": f"Matches {img_val} process image.",
                },
                {
                    "selection_id": "sel_cmd",
                    "field": "CommandLine",
                    "operator": "contains",
                    "value": cmd_val,
                    "evidence_ids": [eid],
                    "rationale": f"Matches {cmd_val} argument.",
                },
            ],
            "filters": [],
            "condition": "sel_image and sel_cmd",
            "rationale": f"Grounded directly in evidence {eid}.",
            "evidence_ids": [eid],
            "limitations": ["Requires process creation telemetry."],
        }


DeterministicControlledTestLLMProvider = ControlledTestLLMProvider


@pytest.fixture
def controlled_test_llm_provider() -> ControlledTestLLMProvider:
    """Fixture providing a ControlledTestLLMProvider."""
    return ControlledTestLLMProvider()
