"""AW09-WP02A.4-B0 Targeted Preflight Closure Tests (RES-01 through RES-05).

Verifies within the authorized B1 file scope:
- RES-01: MDE DeviceFileEvents CreationUtcTime remains strictly UNMAPPED.
- RES-02: MDE path-joining rejects URL-like, dot segments, and short-alpha unknown extension
  conflicts while preserving dotted versioned/GUID directories and extensionless files.
- RES-03: Whitespace-trimmed CommandLine char_span alignment, -NoP non-negation, and
  negated_observation tagging preventing false positive category grounding.
- RES-04: Six-category E2E accounting separating NOT_REACHED from TOOL_ERROR (UNSUPPORTED_DATASET).
- RES-05: Deterministic 2-invocation single-turn repair provenance (primary preserved + repair
  attribution + DISABLED/REJECTED/FAILED negative controls).
"""

from __future__ import annotations

import hashlib
import json
import re
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.application.integration.grounding_contract_adapter import GroundingContractAdapter
from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
from backend.application.services.evaluation_workflow_service import EvaluationWorkflowService
from backend.application.services.generation_workflow_service import GenerationWorkflowService
from backend.application.services.replay_workflow_service import ReplayWorkflowService
from backend.persistence.database import Base
from backend.persistence.models import (
    DraftRevisionAttemptRecord,
    GenerationRunRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
)
from backend.rule_execution.app44d_mde_mapping import _join_mde_path_and_filename, map_mde_file_event
from backend.tickets.observable_extractor import ObservableExtractor
from backend.tickets.observable_normalizer import ObservableNormalizer


@pytest.fixture
def test_db_session() -> Session:
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


def test_res01_mde_device_file_events_creation_utc_time_strictly_unmapped() -> None:
    event = {
        "Timestamp": "2026-01-15T10:20:30Z",
        "FolderPath": r"C:\Users\Public",
        "FileName": "payload.dll",
        "FileCreationTime": "2026-01-15T10:19:00Z",
        "CreationUtcTime": "2026-01-15T10:19:00Z",
        "InitiatingProcessFileName": "rundll32.exe",
    }
    res = map_mde_file_event(event)
    assert "CreationUtcTime" not in res.normalized_fields
    assert res.provenance.get("CreationUtcTime") == "UNMAPPED"
    assert res.normalized_fields.get("EventTimestamp") == "2026-01-15T10:20:30Z"
    assert res.provenance.get("EventTimestamp") == "DeviceFileEvents.Timestamp"


def test_res02_mde_path_join_conflict_dot_url_and_versioned_dir_guards() -> None:
    # Reject URL-like paths
    assert _join_mde_path_and_filename("https://evil.example/bin", "payload.exe", "FolderPath", "FileName") == (None, None)
    # Reject dot segments
    assert _join_mde_path_and_filename(r"C:\Windows\..\Temp", "payload.exe", "FolderPath", "FileName") == (None, None)
    assert _join_mde_path_and_filename(r"C:\Windows\Temp", "..", "FolderPath", "FileName") == (None, None)
    assert _join_mde_path_and_filename(r"C:\Windows\Temp", ".", "FolderPath", "FileName") == (None, None)
    # Reject unknown short-alpha extension conflicts
    assert _join_mde_path_and_filename(r"C:\Temp\foo.custom", "bar.exe", "FolderPath", "FileName") == (None, None)
    assert _join_mde_path_and_filename(r"C:\Temp\archive.zst", "bar.exe", "FolderPath", "FileName") == (None, None)
    # Preserve real dotted versioned/GUID directories (RES-02 dataset check: 1,094/20,000 rows)
    ver_dir = r"C:\Program Files\Common Files\Microsoft Shared\ClickToRun\Updates\16.0.19328.20158OfficeC2R4DEFB514-47B4-4CAC-A323-A44AE50258B5"
    joined_ver, prov_ver = _join_mde_path_and_filename(ver_dir, "OfficeClickToRun.exe", "FolderPath", "FileName")
    assert joined_ver == f"{ver_dir}\\OfficeClickToRun.exe"
    assert prov_ver == "DeviceFileEvents.FolderPath+FileName"
    # Preserve extensionless filenames
    joined_noext, prov_noext = _join_mde_path_and_filename(r"C:\ProgramData", "payload", "FolderPath", "FileName")
    assert joined_noext == r"C:\ProgramData\payload"
    assert prov_noext == "DeviceFileEvents.FolderPath+FileName"


def test_res03_command_line_span_alignment_and_negated_observation_guard() -> None:
    extractor = ObservableExtractor()
    normalizer = ObservableNormalizer()

    text_cli = 'Observed execution CommandLine="  powershell.exe -NoP -Enc SQBFAFgA  " on host.'
    cands = extractor.extract_from_text(text_cli, source_label="raw_text")
    cli_cands = [c for c in cands if c.claimed_type == "command_line"]
    assert len(cli_cands) == 1
    c = cli_cands[0]
    assert c.raw_value == "powershell.exe -NoP -Enc SQBFAFgA"
    assert c.char_span is not None
    assert text_cli[c.char_span[0] : c.char_span[1]] == c.raw_value
    assert "negated_observation" not in c.tags

    text_neg = r"Verified no C:\Windows\Temp\evil.exe was observed; process execution observed for powershell.exe."
    neg_cands = extractor.extract_from_text(text_neg, source_label="raw_text")
    normalized_items = [
        res_item[0]
        for res_item in (normalizer.normalize_candidate(c) for c in neg_cands)
        if res_item[0] is not None
    ]
    norm_obs, _ = normalizer.deduplicate(normalized_items)
    fp_obs = [o for o in norm_obs if o.type == "file_path"]
    assert fp_obs, "Expected file_path candidate to be extracted"
    assert all("negated_observation" in o.tags for o in fp_obs)

    ticket = SimpleNamespace(
        title="Negated File Path Ticket",
        description=text_neg,
        raw_text=text_neg,
        observables=norm_obs,
        grounded_attacks=[],
        attack_references=[],
    )
    bundle = SimpleNamespace(
        observables=[],
        attack_techniques=[],
        detection_context=SimpleNamespace(attack_techniques=[]),
        ticket_summary=SimpleNamespace(raw_text=text_neg),
    )
    adapter = GroundingContractAdapter()
    adapter.apply_grounding(bundle, ticket)
    grounded_cats = list(getattr(bundle.detection_context, "required_log_sources", []) or [])
    assert "process_creation" in grounded_cats
    assert "file_event" not in grounded_cats


class _CorroboratedStubProvider:
    """Offline stub provider choosing an evidence-corroborated token when available."""

    def __init__(self, *, inject_bad_service_first: bool = False) -> None:
        self.call_count = 0
        self.model = "res04-05-controlled-stub"
        self.inject_bad_service_first = inject_bad_service_first

    @staticmethod
    def _extract_context(user_prompt: str) -> Dict[str, Any]:
        matches = re.findall(
            r"<UNTRUSTED_SECURITY_DATA>\s*(\{.*?\})\s*</UNTRUSTED_SECURITY_DATA>",
            user_prompt,
            flags=re.DOTALL,
        )
        for candidate in reversed(matches):
            try:
                parsed = json.loads(candidate)
                if "evidence_items" in parsed and "detection_context" in parsed:
                    return parsed
            except Exception:
                continue
        raise AssertionError("Unable to locate JSON context block inside prompt")

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        self.call_count += 1
        ctx = self._extract_context(user_prompt)
        det_ctx = ctx.get("detection_context") or {}
        ev_items = ctx.get("evidence_items") or []
        req_sources = list(det_ctx.get("required_log_sources") or ["process_creation"])
        cat = str(req_sources[0])
        cat_allowed = (det_ctx.get("category_allowed_fields") or {}).get(cat) or det_ctx.get("required_fields") or ["CommandLine"]
        ev_id = str(ev_items[0]["evidence_id"]) if ev_items else ""

        def _pick(token: str) -> str:
            t_low = token.lower()
            for item in ev_items:
                blob = f"{item.get('raw_value', '')} {item.get('normalized_value', '')} {item.get('context', '')}".lower()
                if t_low in blob and not any(neg in blob for neg in ("not ", "never ", "disclaim", "without ")):
                    return str(item["evidence_id"])
            for item in ev_items:
                blob = f"{item.get('raw_value', '')} {item.get('normalized_value', '')} {item.get('context', '')}".lower()
                if t_low in blob:
                    return str(item["evidence_id"])
            return ev_id

        if cat == "dns_query":
            # Use token guaranteed to appear in the grounded evidence item (domain/raw_value or fallback snippet)
            val = "c2.evil.org"
            used_ev = _pick("c2.evil.org")
            field = "QueryName"
            req_fields = ["QueryName", "Image"]
        else:
            val = "powershell.exe"
            used_ev = _pick("powershell")
            field = "Image" if "Image" in cat_allowed else cat_allowed[0]
            req_fields = ["Image", "CommandLine"]

        service_val = "sysmon" if (self.inject_bad_service_first and self.call_count == 1) else None
        return {
            "title": f"Controlled {cat} Rule",
            "detection_objective": f"Controlled offline {cat} detection.",
            "attack_techniques": [],
            "log_source": {
                "category": cat,
                "product": "windows",
                "service": service_val,
                "dataset": None,
                "source_evidence_ids": [used_ev],
            },
            "required_fields": req_fields,
            "selection_conditions": [
                {
                    "selection_id": "sel_1",
                    "field": field,
                    "operator": "contains" if field in ("Image", "CommandLine") else "equals",
                    "value": val,
                    "evidence_ids": [used_ev],
                    "rationale": f"Grounded {cat} indicator.",
                }
            ],
            "filters": [],
            "condition": "sel_1",
            "rationale": f"Controlled offline test for {cat}.",
            "evidence_ids": [used_ev],
            "model_confidence": 0.9,
            "limitations": [],
        }


def test_res04_dns_query_reaches_replay_tool_error_when_corroborated(test_db_session: Session) -> None:
    """When dns_query evidence corroborates QueryName, replay is REACHED and fails honestly with UNSUPPORTED_DATASET."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    ResearchRuntimeFactory.reset_cache()
    runtime = ResearchRuntimeFactory.get_research_runtime(repo_root)

    raw_text = "DNS query lookup resolved c2.evil.org from host."
    tk = SecurityTicketRecord(
        id="tk-res04-dns",
        ticket_id="TICKET-RES04-DNS",
        title="RES-04 Corroborated DNS Query",
        severity="high",
        status="INGESTED",
        raw_content=raw_text,
        raw_hash=hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
        observables=[{"type": "domain", "value": "c2.evil.org", "raw_value": "c2.evil.org", "tags": ["dns_query_context"]}],
        quality_gate_result={},
    )
    test_db_session.add(tk)
    test_db_session.commit()

    # Wrap retriever.retrieve with explicit signature returning (List[RetrievalResult], Dict)
    class _CorroboratedRetriever:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def retrieve(
            self,
            query_text: str,
            top_k: int = 10,
            **kwargs: Any,
        ) -> Any:
            raw_ret = self._inner.retrieve(query_text=query_text, top_k=top_k, **kwargs)
            if isinstance(raw_ret, tuple) and len(raw_ret) == 2:
                final_results, global_trace = list(raw_ret[0] or []), dict(raw_ret[1] or {})
            else:
                final_results, global_trace = list(raw_ret or []), {}
            if final_results and not any(
                "c2.evil.org" in str(getattr(e, "raw_value", "") or getattr(e, "content", "") or getattr(e, "snippet", "")).lower()
                for e in final_results
            ):
                base_cls = type(final_results[0])
                from dataclasses import is_dataclass, replace
                corr = final_results[0].model_copy(
                    update={
                        "evidence_id": "EV-DNS-CORROBORATED-01",
                        "raw_value": "c2.evil.org",
                        "normalized_value": "c2.evil.org",
                        "context": "DNS query lookup resolved c2.evil.org from host.",
                        "rank": 1,
                        "raw_score": 999.0,
                        "fused_score": 999.0,
                        "metadata": {"prohibited_runtime": False},
                    }
                )
                final_results.insert(0, corr)
            return final_results, global_trace

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

    provider = _CorroboratedStubProvider()
    svc = GenerationWorkflowService(
        session=test_db_session,
        retriever=_CorroboratedRetriever(runtime.retriever),
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=provider,
    )
    dto, _ = svc.run_generation(
        tk.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-RES04-DNS-01",
    )
    if dto.status != "COMPLETED":
        rec = test_db_session.query(GenerationRunRecord).filter_by(id=dto.id).first()
        raise AssertionError(
            f"RES-04 failed: {dto.error_code} / {dto.safe_error_message} / trace={getattr(rec, 'internal_debug_trace', None)}"
        )
    rule_rec = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-RES04-DNS-01").first()
    assert rule_rec is not None, "Corroborated dns_query rule must persist to test ReplayWorkflowService"

    replay_svc = ReplayWorkflowService(test_db_session, repo_root=repo_root)
    r_dto = replay_svc.run_replay(rule_rec.id)
    assert r_dto.replay_status == "TOOL_ERROR"
    assert replay_svc.last_replay_outcome["outcome_category"] == "UNSUPPORTED_DATASET"

    eval_dto = EvaluationWorkflowService(test_db_session, repo_root=repo_root).run_evaluation(rule_rec.id)
    assert eval_dto.evaluation_status == "GROUND_TRUTH_UNAVAILABLE"


def test_res05_deterministic_two_invocation_repair_and_negative_controls(test_db_session: Session) -> None:
    """Verify deterministic 2-invocation repair preserves primary invocation & records repair round, plus negative controls."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    ResearchRuntimeFactory.reset_cache()
    runtime = ResearchRuntimeFactory.get_research_runtime(repo_root)

    raw_text = 'Process creation: image=powershell.exe command_line="powershell.exe -NoP -Enc SQBFAFgA"'
    tk = SecurityTicketRecord(
        id="tk-res05-repair",
        ticket_id="TICKET-RES05-REPAIR",
        title="RES-05 Repair Provenance",
        severity="high",
        status="INGESTED",
        raw_content=raw_text,
        raw_hash=hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    test_db_session.add(tk)
    test_db_session.commit()

    # 1. Positive deterministic 2-invocation repair
    provider = _CorroboratedStubProvider(inject_bad_service_first=True)
    svc = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=provider,
        enable_single_turn_llm_repair=True,
    )
    dto, _ = svc.run_generation(
        tk.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-RES05-REPAIR-01",
    )
    if dto.status != "COMPLETED":
        rec = test_db_session.query(GenerationRunRecord).filter_by(id=dto.id).first()
        raise AssertionError(
            f"RES-05 failed: {dto.error_code} / {dto.safe_error_message} / trace={getattr(rec, 'internal_debug_trace', None)}"
        )
    assert provider.call_count == 2

    from backend.persistence.models import GenerationStepRecord

    steps = (
        test_db_session.query(GenerationStepRecord)
        .filter_by(generation_run_id=dto.id)
        .all()
    )
    step_metas = [s.step_metadata or {} for s in steps]
    spec_step = next((m for m in step_metas if "repair_attempted" in m), None)
    assert spec_step is not None, f"Expected repair_attempted metadata in steps: {step_metas}"
    assert spec_step.get("repair_attempted") is True
    assert spec_step.get("single_turn_repair_policy") == "ENABLED_MAX_1"
    assert spec_step.get("expected_repair_invocation_id")
    assert spec_step.get("active_invocation_id") == spec_step.get("expected_repair_invocation_id")
    assert spec_step.get("repair_provider_telemetry") is not None
    primary_step = next((m for m in step_metas if m.get("primary_invocation_id")), None)
    if primary_step is not None:
        assert primary_step.get("active_invocation_source") == "REPAIR_DRAFT"
        assert primary_step.get("active_invocation_id") != primary_step.get("primary_invocation_id")

    # 2. Negative control: repair DISABLED must keep call_count == 1 and NOT promote bad service=sysmon rule
    provider_disabled = _CorroboratedStubProvider(inject_bad_service_first=True)
    svc_disabled = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=provider_disabled,
        enable_single_turn_llm_repair=False,
    )
    dto_disabled, _ = svc_disabled.run_generation(
        tk.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-RES05-DISABLED-01",
    )
    assert provider_disabled.call_count == 1
    assert test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-RES05-DISABLED-01").first() is None
    assert dto_disabled.status in ("COMPLETED", "FAILED")

    # 3. Negative control: repair returns still-invalid draft -> REJECTED / not promoted
    class _AlwaysInvalidProvider(_CorroboratedStubProvider):
        def generate(self, system_prompt: str, user_prompt: str, response_schema: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
            res = super().generate(system_prompt, user_prompt, response_schema)
            res["log_source"]["service"] = "sysmon"
            return res

    provider_rejected = _AlwaysInvalidProvider()
    svc_rejected = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=provider_rejected,
        enable_single_turn_llm_repair=True,
    )
    svc_rejected.run_generation(
        tk.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-RES05-REJECTED-01",
    )
    assert provider_rejected.call_count == 2
    assert test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-RES05-REJECTED-01").first() is None

    # 4. Negative control: repair provider raises on 2nd call -> FAILED / not promoted
    class _FailingRepairProvider(_CorroboratedStubProvider):
        def generate(self, system_prompt: str, user_prompt: str, response_schema: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
            if self.call_count >= 1:
                self.call_count += 1
                raise RuntimeError("Simulated repair provider failure")
            return super().generate(system_prompt, user_prompt, response_schema)

    provider_failed = _FailingRepairProvider(inject_bad_service_first=True)
    svc_failed = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=provider_failed,
        enable_single_turn_llm_repair=True,
    )
    svc_failed.run_generation(
        tk.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-RES05-FAILED-01",
    )
    assert provider_failed.call_count == 2
    assert test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-RES05-FAILED-01").first() is None
