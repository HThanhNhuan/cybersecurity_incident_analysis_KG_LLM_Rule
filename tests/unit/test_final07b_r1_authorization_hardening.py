"""FINAL07B-R1 Checkpoint B-R1-C & B-R1-F — Observation Authorization Hardening & Diagnostic Contract Tests."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from backend.api.main import app
from backend.application.e2_methodology.artifact_resolver import load_e2_investigation_bundle
from backend.application.e2_methodology.e2_adapter import adapt_application_to_e2_inputs
from backend.application.e2_methodology.e2_pipeline import run_retained_e2_pipeline
from backend.tickets.observable_extractor import ObservableExtractor


def _run_adapter(
    raw_content: str,
    *,
    ob_val: str = "schtasks.exe",
    ob_type: str = "executable_name",
    role: str = "INDICATOR",
    tags: list[str] | None = None,
    char_span: list[int] | None = None,
    observables: list[dict] | None = None,
):
    if observables is None:
        if char_span is None and ob_val in raw_content:
            idx = raw_content.lower().find(ob_val.lower())
            char_span = [idx, idx + len(ob_val)]
        observables = [
            {
                "observable_id": "OBS-1",
                "type": ob_type,
                "raw_value": ob_val,
                "normalized_value": ob_val,
                "role": role,
                "tags": tags if tags is not None else ["strict_file_extension"],
                "char_span": char_span,
            }
        ]
    t = SimpleNamespace(ticket_id="TKT-R1", title="Test", raw_content=raw_content)
    e = SimpleNamespace(ticket=SimpleNamespace(observables=observables))
    b = SimpleNamespace(supporting_evidence=[], fusion_metadata={})
    return adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)


def test_reproduced_defect_1_negated_without_tag():
    res = _run_adapter("No schtasks.exe execution was observed.")
    assert res["observed_records"] == []
    assert res["ticket_dict"]["platform"] == "unknown"
    assert res["ticket_dict"]["logsource_category"] == "unknown"
    assert res["adapter_diagnostics"]["observable_decisions"][0]["authorization_decision"] == "NON_AUTHORIZED"


def test_reproduced_defect_2_detected_reference_in_report():
    res = _run_adapter("The analyst detected a reference to schtasks.exe in a report.")
    assert res["observed_records"] == []
    assert res["adapter_diagnostics"]["observable_decisions"][0]["authorization_reason"] == "REFERENCE_OR_DOCUMENTATION_CONTEXT"


def test_reproduced_defect_3_other_executable_executed_target_negated():
    res = _run_adapter("cmd.exe was executed, but schtasks.exe was not.")
    assert res["observed_records"] == []
    assert res["adapter_diagnostics"]["observable_decisions"][0]["authorization_reason"] == "TARGET_NEGATED_IN_CLAUSE"


def test_reproduced_defect_4_no_evidence_that_executed():
    res = _run_adapter("No evidence that schtasks.exe was executed.")
    assert res["observed_records"] == []
    assert res["adapter_diagnostics"]["observable_decisions"][0]["authorization_reason"] == "MISSING_EVIDENCE_CONTEXT"


def test_reproduced_defect_5_observed_filename_in_documentation():
    res = _run_adapter("The analyst observed a filename in documentation: schtasks.exe.")
    assert res["observed_records"] == []
    assert res["adapter_diagnostics"]["observable_decisions"][0]["authorization_reason"] == "REFERENCE_OR_DOCUMENTATION_CONTEXT"


def test_control_1_reference_after_other_observed():
    res = _run_adapter("Observed cmd.exe. schtasks.exe is a reference.")
    assert res["observed_records"] == []
    assert res["adapter_diagnostics"]["observable_decisions"][0]["authorization_reason"] == "REFERENCE_OR_DOCUMENTATION_CONTEXT"


def test_control_2_explicit_observed_execution_preserves_verbatim_without_cmdline():
    res = _run_adapter("Observed schtasks.exe /Create configuring scheduled task persistence.")
    assert len(res["observed_records"]) == 1
    rec = res["observed_records"][0]
    assert rec["normalized_fields"] == {"Image": "schtasks.exe"}
    assert "CommandLine" not in rec["normalized_fields"]
    assert rec["source_kind"] == "NARRATIVE_OBSERVABLE"
    assert rec["span_verified"] is True
    assert res["field_level_trace"]["platform_grounding"] == "INFERRED_FROM_NARRATIVE_EXTENSION_UNCONFIRMED"


def test_invalid_or_mismatched_source_span_rejected():
    raw = "Observed schtasks.exe /Create configuring scheduled task persistence."
    # Span points to wrong substring ("Observed")
    res = _run_adapter(raw, char_span=[0, 8])
    assert res["observed_records"] == []
    assert res["adapter_diagnostics"]["observable_decisions"][0]["authorization_reason"] == "INVALID_OR_MISMATCHED_SOURCE_SPAN"


def test_absent_observable_never_falls_back_to_full_report():
    raw = "Observed cmd.exe executing a batch script."
    res = _run_adapter(raw, ob_val="schtasks.exe", char_span=None, observables=[
        {"observable_id": "OBS-ABSENT", "type": "executable_name", "raw_value": "schtasks.exe", "role": "INDICATOR", "tags": []}
    ])
    assert res["observed_records"] == []
    assert res["adapter_diagnostics"]["observable_decisions"][0]["authorization_reason"] == "TARGET_MENTION_NOT_FOUND_IN_TEXT"


def test_multiple_occurrences_without_span_marked_ambiguous():
    raw = "Observed schtasks.exe running. Later, schtasks.exe was mentioned in documentation."
    res = _run_adapter(raw, observables=[
        {"observable_id": "OBS-MULTI", "type": "executable_name", "raw_value": "schtasks.exe", "role": "INDICATOR", "tags": []}
    ])
    assert res["observed_records"] == []
    assert res["adapter_diagnostics"]["observable_decisions"][0]["authorization_reason"] == "AMBIGUOUS_MULTIPLE_OCCURRENCES_WITHOUT_SPAN"


def test_execution_verb_bound_to_other_executable_in_same_clause():
    raw = "cmd.exe was executed while certutil.exe sat in a static note."
    idx = raw.find("certutil.exe")
    res = _run_adapter(raw, ob_val="certutil.exe", char_span=[idx, idx + len("certutil.exe")])
    assert res["observed_records"] == []


def test_structured_telemetry_precedence_and_provenance_distinction():
    raw = (
        "Platform: windows\n"
        "Logsource: process_creation\n"
        "Image: C:\\Windows\\System32\\cmd.exe\n"
        "Observed powershell.exe in secondary note."
    )
    idx = raw.find("powershell.exe")
    res = _run_adapter(raw, ob_val="powershell.exe", char_span=[idx, idx + len("powershell.exe")], role="ACTOR")
    assert len(res["observed_records"]) == 1
    assert res["observed_records"][0]["source_kind"] == "STRUCTURED_TELEMETRY"
    assert res["observed_records"][0]["normalized_fields"]["Image"] == "C:\\Windows\\System32\\cmd.exe"
    assert res["field_level_trace"]["platform_grounding"] == "EXPLICIT"
    assert len(res["adapter_diagnostics"]["field_conflicts"]) == 1


def test_actual_st1_extractor_output_on_representative_fixtures():
    ext = ObservableExtractor()
    c_neg = ext.extract_from_text("No schtasks.exe execution was observed.", "raw_text")
    assert len(c_neg) == 1
    assert "negated_observation" in c_neg[0].tags

    c_doc = ext.extract_from_text("The analyst observed a filename in documentation: schtasks.exe.", "raw_text")
    assert len(c_doc) == 1
    assert "negated_observation" not in c_doc[0].tags
    res = _run_adapter(
        "The analyst observed a filename in documentation: schtasks.exe.",
        observables=[{
            "observable_id": "OBS-EXT-DOC",
            "type": c_doc[0].claimed_type,
            "raw_value": c_doc[0].raw_value,
            "role": "INDICATOR",
            "tags": list(c_doc[0].tags),
            "char_span": list(c_doc[0].char_span),
        }],
    )
    assert res["observed_records"] == []


def test_b_r1_f_requirements_sha256_and_api_stage7_diagnostics_contract():
    raw = "Observed schtasks.exe /Create configuring scheduled task persistence."
    adapted = _run_adapter(raw)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        out = run_retained_e2_pipeline(
            run_id="r1-diag-contract-check",
            ticket_dict=adapted["ticket_dict"],
            observed_records=adapted["observed_records"],
            reference_records=adapted["reference_records"],
            provider_mode=None,
            artifacts_root=tmp,
            adapter_diagnostics=adapted["adapter_diagnostics"],
        )
        req_bytes = (tmp / "r1-diag-contract-check" / "requirements.json").read_bytes()
        req_sha = hashlib.sha256(req_bytes).hexdigest()
        manifest = json.loads((tmp / "r1-diag-contract-check" / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["artifacts"]["requirements"]["sha256"] == req_sha
        assert out.stage7_diagnostics["adapter_diagnostics"]["authorized_observed_count"] == 1

        bundle = load_e2_investigation_bundle(run_id="r1-diag-contract-check", artifacts_root=tmp)
        assert bundle is not None
        assert bundle["stage7_diagnostics"]["observed_records_count"] == 1
        assert bundle["stage7_diagnostics"]["adapter_diagnostics"]["platform_grounding"] == "INFERRED_FROM_NARRATIVE_EXTENSION_UNCONFIRMED"

    # Also verify live FastAPI route handler passes stage7_diagnostics through without filtering
    from backend.api.routes.generation import get_e2_investigation
    from unittest.mock import MagicMock
    import backend.api.routes.generation as gen_route

    fake_run = SimpleNamespace(
        id="r1-diag-contract-check",
        status="ABSTAINED",
        current_stage="CONTEXT_BUILT",
        generation_architecture="task03j_e2_brgdg_v1",
    )
    fake_repo = MagicMock()
    fake_repo.get_by_id.return_value = fake_run
    fake_repo.get_steps.return_value = []
    fake_db = MagicMock()
    fake_db.query.return_value.filter.return_value.first.return_value = None

    with tempfile.TemporaryDirectory() as tmpdir2:
        tmp2 = Path(tmpdir2)
        run_retained_e2_pipeline(
            run_id="r1-diag-contract-check",
            ticket_dict=adapted["ticket_dict"],
            observed_records=adapted["observed_records"],
            reference_records=adapted["reference_records"],
            provider_mode=None,
            artifacts_root=tmp2,
            adapter_diagnostics=adapted["adapter_diagnostics"],
        )
        from backend.application.e2_methodology import e2_pipeline as e2_pipe_mod
        orig_root = e2_pipe_mod.DEFAULT_ARTIFACTS_ROOT
        e2_pipe_mod.DEFAULT_ARTIFACTS_ROOT = tmp2
        try:
            resp_dict = get_e2_investigation(
                generation_run_id="r1-diag-contract-check",
                db=fake_db,
                gen_repo=fake_repo,
            )
        finally:
            e2_pipe_mod.DEFAULT_ARTIFACTS_ROOT = orig_root
        assert resp_dict["artifact_bundle_available"] is True
        assert resp_dict["stage7_diagnostics"]["observed_records_count"] == 1
        assert resp_dict["stage7_diagnostics"]["adapter_diagnostics"]["authorized_observed_count"] == 1
