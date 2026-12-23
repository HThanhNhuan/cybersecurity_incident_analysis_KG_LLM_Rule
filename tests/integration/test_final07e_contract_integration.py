"""FINAL07E Section 5 — Real-Model Application Contract & Authorization Boundary Integration Tests."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

from backend.application.e2_methodology import providers as pmod
from backend.application.e2_methodology.e2_adapter import adapt_application_to_e2_inputs
from backend.application.e2_methodology.e2_pipeline import run_retained_e2_pipeline
from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
from backend.tickets.ticket_ingestion_service import TicketIngestionService
from backend.tickets.ticket_models import RawSecurityTicketInput, TicketSeverity


def _ingest_and_enrich(ticket_id: str, title: str, raw_text: str):
    raw_in = RawSecurityTicketInput(
        source="analyst_manual",
        page_title=title,
        raw_text=raw_text,
        severity=TicketSeverity.HIGH,
    )
    norm = TicketIngestionService().ingest(raw_in)
    enr = TicketEnrichmentService().enrich(norm)
    tkt_ns = SimpleNamespace(ticket_id=ticket_id, title=title, raw_content=raw_text)
    bundle = SimpleNamespace(supporting_evidence=[], fusion_metadata={})
    return tkt_ns, norm, enr, bundle


def test_real_enrichment_to_adapter_pre01_receives_observable_and_abstains():
    tkt, norm, enr, bundle = _ingest_and_enrich(
        "TKT-PRE01",
        "Schtasks Persistence Creation Variants",
        "Observed schtasks.exe /Create configuring scheduled task persistence.",
    )
    assert len(norm.observables) == 1
    assert len(enr.observables) == 1

    adapted = adapt_application_to_e2_inputs(ticket=tkt, enriched_ticket=enr, bundle=bundle)
    diag = adapted["adapter_diagnostics"]
    assert diag["observable_source"] == "DIRECT_ENRICHED_TICKET"
    assert diag["collection_present"] is True
    assert diag["collection_empty"] is False
    assert diag["collection_conflict"] is False
    assert diag["st1_extracted_count"] == 1
    assert diag["observables_received_count"] == 1
    assert diag["authorized_observed_count"] == 1
    assert adapted["observed_records"][0]["source_kind"] == "NARRATIVE_OBSERVABLE"

    with tempfile.TemporaryDirectory() as tmpdir:
        out = run_retained_e2_pipeline(
            run_id="final07e-pre01-real-contract",
            ticket_dict=adapted["ticket_dict"],
            observed_records=adapted["observed_records"],
            reference_records=adapted["reference_records"],
            provider_mode=None,
            artifacts_root=Path(tmpdir),
            adapter_diagnostics=diag,
        )
        assert out.terminal_status == "ABSTAINED"
        assert out.provider_executed is False
        assert out.abstention_origin == "PREFLIGHT_FEASIBILITY"
        req_bytes = (Path(tmpdir) / "final07e-pre01-real-contract" / "requirements.json").read_bytes()
        manifest = json.loads((Path(tmpdir) / "final07e-pre01-real-contract" / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["artifacts"]["requirements"]["sha256"] == hashlib.sha256(req_bytes).hexdigest()
        assert manifest["stage7_diagnostics"]["adapter_diagnostics"]["observables_received_count"] == 1


def test_direct_vs_nested_precedence_and_conflict_detection():
    raw = "Observed schtasks.exe /Create configuring scheduled task persistence."
    tkt = SimpleNamespace(ticket_id="TKT-PREC", title="Precedence", raw_content=raw)
    direct_obs = [{"observable_id": "DIR-1", "type": "executable_name", "raw_value": "schtasks.exe", "role": "INDICATOR", "char_span": [9, 21]}]
    nested_obs = [{"observable_id": "NST-1", "type": "executable_name", "raw_value": "cmd.exe", "role": "INDICATOR"}]
    enr_both = SimpleNamespace(observables=direct_obs, ticket=SimpleNamespace(observables=nested_obs))
    res = adapt_application_to_e2_inputs(ticket=tkt, enriched_ticket=enr_both, bundle=SimpleNamespace(supporting_evidence=[], fusion_metadata={}))
    diag = res["adapter_diagnostics"]
    assert diag["observable_source"] == "DIRECT_ENRICHED_TICKET"
    assert diag["collection_conflict"] is True
    assert diag["direct_collection_count"] == 1
    assert diag["nested_collection_count"] == 1
    assert diag["observables_received_count"] == 1
    assert res["observed_records"][0]["source_observation_ref"] == "DIR-1"


def test_explicit_empty_vs_missing_collection_distinction():
    tkt = SimpleNamespace(ticket_id="TKT-EMP", title="Empty", raw_content="Generic note.")
    bundle = SimpleNamespace(supporting_evidence=[], fusion_metadata={})

    res_empty = adapt_application_to_e2_inputs(ticket=tkt, enriched_ticket=SimpleNamespace(observables=[]), bundle=bundle)
    assert res_empty["adapter_diagnostics"]["observable_source"] == "DIRECT_ENRICHED_TICKET"
    assert res_empty["adapter_diagnostics"]["collection_present"] is True
    assert res_empty["adapter_diagnostics"]["collection_empty"] is True
    assert res_empty["adapter_diagnostics"]["observables_received_count"] == 0

    res_missing = adapt_application_to_e2_inputs(ticket=tkt, enriched_ticket=SimpleNamespace(), bundle=bundle)
    assert res_missing["adapter_diagnostics"]["observable_source"] == "MISSING_COLLECTION"
    assert res_missing["adapter_diagnostics"]["collection_present"] is False
    assert res_missing["adapter_diagnostics"]["collection_empty"] is True
    assert res_missing["adapter_diagnostics"]["observables_received_count"] == 0


def test_narrative_only_observations_cannot_trigger_provider_dispatch(monkeypatch):
    # Even if preflight were FEASIBLE, NARRATIVE_ONLY_OBSERVATION_GATE blocks provider dispatch
    called = []

    def _fail_if_called(*args, **kwargs):
        called.append(True)
        raise AssertionError("Provider dispatch must NOT be called for narrative-only observations")

    monkeypatch.setattr(pmod.OllamaE2SelectionProvider, "select", _fail_if_called)

    raw = "Observed powershell.exe -WindowStyle Hidden."
    tkt, _, enr, _ = _ingest_and_enrich("TKT-NAR-GATE", "PowerShell Hidden Window Execution", raw)
    refs = [
        {
            "evidence_id": "R1",
            "summary": "Detects powershell.exe -WindowStyle Hidden process creation.",
            "retrieval_origin": "FLAT",
        },
        {
            "evidence_id": "R2",
            "summary": "Adversaries abuse powershell.exe with -WindowStyle flag.",
            "retrieval_origin": "FLAT",
        },
    ]
    adapted = adapt_application_to_e2_inputs(
        ticket=tkt,
        enriched_ticket=enr,
        bundle=SimpleNamespace(supporting_evidence=refs, fusion_metadata={}),
    )
    with tempfile.TemporaryDirectory() as tmpdir:
        out = run_retained_e2_pipeline(
            run_id="final07e-narrative-gate",
            ticket_dict=adapted["ticket_dict"],
            observed_records=adapted["observed_records"],
            reference_records=adapted["reference_records"],
            provider_mode="ollama",
            artifacts_root=Path(tmpdir),
            adapter_diagnostics=adapted["adapter_diagnostics"],
        )
        assert out.terminal_status == "ABSTAINED"
        assert out.provider_executed is False
        assert called == []


def test_structured_pos01_real_model_remains_feasible_without_llm_dispatch():
    raw = (
        "Platform: windows\n"
        "Logsource: process_creation\n"
        "Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n"
        "CommandLine: powershell.exe -WindowStyle Hidden"
    )
    tkt, _, enr, _ = _ingest_and_enrich("TKT-POS01-CHK", "PowerShell Hidden Window Execution", raw)
    adapted = adapt_application_to_e2_inputs(
        ticket=tkt,
        enriched_ticket=enr,
        bundle=SimpleNamespace(supporting_evidence=[], fusion_metadata={}),
    )
    assert adapted["observed_records"][0]["source_kind"] == "STRUCTURED_TELEMETRY"
    assert adapted["field_level_trace"]["platform_grounding"] == "EXPLICIT"
    assert adapted["field_level_trace"]["logsource_grounding"] == "EXPLICIT"


def test_real_ingestion_enrichment_adapter_negative_and_control_fixtures():
    cases = [
        ("No schtasks.exe execution was observed.", False),
        ("The analyst observed a filename in documentation: schtasks.exe.", False),
        ("The analyst detected a reference to schtasks.exe in a report.", False),
        ("cmd.exe was executed, but schtasks.exe was not.", False),
        ("No evidence that schtasks.exe was executed.", False),
        ("Observed cmd.exe. schtasks.exe is a reference.", False),
        ("Observed schtasks.exe /Create configuring scheduled task persistence.", True),
    ]
    for i, (raw, expect_schtasks_authorized) in enumerate(cases, 1):
        tkt, _, enr, bundle = _ingest_and_enrich(f"TKT-REAL-{i}", f"Case {i}", raw)
        adapted = adapt_application_to_e2_inputs(ticket=tkt, enriched_ticket=enr, bundle=bundle)
        auth_images = {rec["normalized_fields"].get("Image") for rec in adapted["observed_records"]}
        assert ("schtasks.exe" in auth_images) is expect_schtasks_authorized, f"Mismatch for case {i}: {raw} -> {auth_images}"
