"""Critical Offline Integration Tests: ST-1 V2 -> ST-2 V2 -> GSEL V2 -> C0 V2 -> Sigma -> pySigma -> Replay."""

from __future__ import annotations

import json
from pathlib import Path

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.gsel_v2 import ALLOWED_LOGSOURCE_FIELDS, _extract_reference_tokens, build_gsel_v2_behavioral_bundle, count_unique_normalized_predicates, materialize_gsel_v2_candidates
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _check_operator_entailment, verify_gsel_v2_spec_with_c0_v2
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.shared_retrieval_v2 import SharedDetectionRetrieverV2
from backend.tickets.enrichment.st2_v2 import St2V2EnrichmentOutput
from backend.tickets.st1_v2 import extract_command_lines_v2, ingest_st1_v2

ROOT = Path(__file__).resolve().parents[2]


def _pub05_gsel_fixture():
    cdir = ROOT / "datasets/sigmagen_sied_v1/cases/pub_05_splunk_schtasks"
    t = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
    gen = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    st1 = ingest_st1_v2(ticket_id=t["case_id"], title=t["title"], description=t["description"], structured_events=gen)
    obs = [{"evidence_id": f"obs-{o.event_uid.lower()}", "normalized_fields": o.normalized_fields} for o in st1.structured_observations]
    refs = [{"evidence_id": "an-schtasks", "record_kind": "analytic", "canonical_text": "Adversaries abuse schtasks.exe with /Create to persist scheduled tasks."}]
    bundle = build_gsel_v2_behavioral_bundle(logsource_category="process_creation", detection_objective=t["description"], observed_records=obs, reference_records=refs)
    return t, bundle


def test_st1_v2_escaped_quote_repair():
    raw = 'Sysmon process_creation observed CommandLine = "netsh  advfirewall firewall add rule name=\\"atomic testing\\" action=allow"'
    cmds = extract_command_lines_v2(raw)
    assert len(cmds) == 1
    assert 'name="atomic testing" action=allow' in cmds[0]


def test_st1_v2_multi_command_text_handling():
    raw = (
        'Event 1 CommandLine = "cmd.exe /c \\"whoami\\"";\n'
        'Event 2 CommandLine = "schtasks.exe /Create /TN \\"MyTask\\" /TR calc.exe"'
    )
    out = ingest_st1_v2(ticket_id="multi-cmd", title="Multi", description="Multi command test", raw_text=raw)
    cmd_vals = [o["normalized_value"] for o in out.text_observables if o["type"] == "command_line"]
    assert len(out.repaired_command_lines) == 2
    assert len(set(cmd_vals)) == len(cmd_vals)
    assert any("schtasks.exe" in v for v in cmd_vals)


def test_shared_retrieval_v2_hybrid_rrf_and_uncalibrated_kg_score(tmp_path):
    cat_p = tmp_path / "cat.json"
    edges_p = tmp_path / "edges.jsonl"
    cat_p.write_text(json.dumps({
        "catalog_version": "shared_detection_catalog_v2",
        "total_records": 2,
        "counts_by_kind": {"analytic": 1, "detection_strategy": 1},
        "records": [
            {"evidence_id": "analytic:AN0258", "record_kind": "analytic", "source": "kg_v2_runtime", "canonical_text": "Detects schtasks.exe scheduled task creation", "provenance": {}},
            {"evidence_id": "strategy:DET0441", "record_kind": "detection_strategy", "source": "kg_v2_runtime", "canonical_text": "Suspicious scheduled task creation", "provenance": {}},
        ],
    }), encoding="utf-8")
    edges_p.write_text(json.dumps({"source_id": "strategy:DET0441", "relation_type": "HAS_ANALYTIC", "target_id": "analytic:AN0258"}) + "\n", encoding="utf-8")
    ret = SharedDetectionRetrieverV2(cat_p, edges_p)
    flat = ret.retrieve_flat_m2_hybrid("schtasks.exe scheduled task", top_k=1)
    assert len(flat) == 1
    assert flat[0]["retrieval_origin"] == "FLAT_SHARED_BM25_DENSE_RRF"
    assert "bm25_rank" in flat[0] and "dense_rank" in flat[0]

    _, kg_disc, _ = ret.retrieve_with_kg_m3("schtasks.exe scheduled task", St2V2EnrichmentOutput(ticket_id="t1"), top_k=1, use_hybrid_rrf=True)
    for item in kg_disc:
        assert item["score"] is None
        assert item["score_interpretation"] == "UNCALIBRATED_GRAPH_HOP_ONLY"


def test_operator_specific_entailment():
    assert _check_operator_entailment("endswith", r"\schtasks.exe", r"C:\Windows\System32\schtasks.exe") is True
    assert _check_operator_entailment("endswith", r"C:\Windows", r"C:\Windows\System32\schtasks.exe") is False
    assert _check_operator_entailment("equals", "schtasks.exe", r"C:\Windows\System32\schtasks.exe") is False
    assert _check_operator_entailment("startswith", r"C:\Windows", r"C:\Windows\System32\schtasks.exe") is True
    assert _check_operator_entailment("contains", "/Create", "schtasks.exe /Create /TN MyTask") is True


def test_integrated_gsel_v2_c0_v2_sigma_positive_and_negative_gates():
    t, bundle = _pub05_gsel_fixture()
    cids = [h.candidate_id for h in bundle.behavioral_hypotheses]
    assert len(cids) >= 2
    assert all(h.support_strength == "LITERAL_REFERENCE_SUPPORT" for h in bundle.behavioral_hypotheses)

    # 1. Positive end-to-end invoking actual DetectionSpecValidator (never manually assigning VERIFIED)
    mat = materialize_gsel_v2_candidates(
        ticket_id=t["case_id"],
        evidence_bundle_id="fix-pub05",
        title="Fixture Behavioral Schtasks",
        detection_objective=t["description"],
        logsource_category="process_creation",
        selected_candidate_ids=cids,
        condition=" and ".join(cids),
        gsel_bundle=bundle,
    )
    assert mat["status"] == "MATERIALIZED"
    assert mat["spec_dict"]["validated_confidence"] == 0.0
    c0_res = verify_gsel_v2_spec_with_c0_v2(ticket=t, spec_dict=mat["spec_dict"], gsel_bundle=bundle)
    assert c0_res["c0_accepted"] is True
    assert c0_res["incident_applicable"] is True
    assert c0_res["objective_compatibility_status"] == "GROUNDED_LEXICAL_OVERLAP"

    spec_obj = DetectionSpecification.model_validate(mat["spec_dict"])
    ctx = DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id=t["case_id"], title=t["title"], description=t["description"], source="alert_replay"),
        evidence_bundle_summary={"evidence_bundle_id": "fix-pub05"},
        evidence_items=[
            ContextEvidenceItem(evidence_id="obs-pub05_gen_01", evidence_role="observation", evidence_type="observation", source="structured_telemetry", normalized_value="schtasks.exe /Create"),
            ContextEvidenceItem(evidence_id="an-schtasks", evidence_role="reference_knowledge", evidence_type="analytic", source="kg_v2_runtime", normalized_value="schtasks.exe /Create"),
        ],
        detection_context={
            "required_log_sources": ["process_creation"],
            "platforms": ["windows"],
            "required_fields": sorted(ALLOWED_LOGSOURCE_FIELDS["process_creation"]),
            "category_allowed_fields": {"process_creation": sorted(ALLOWED_LOGSOURCE_FIELDS["process_creation"])},
        },
    )
    val_status, val_msgs, val_conf, _ = DetectionSpecValidator().validate_detailed(spec_obj, ctx)
    assert val_status == ValidationStatus.VERIFIED, val_msgs
    spec_obj.validation_status = val_status
    spec_obj.validated_confidence = val_conf
    comp = DeterministicSigmaCompiler().compile(spec_obj, ctx)
    assert comp.status == SigmaCompilationStatus.COMPILED
    ps = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
    assert len(ps.errors) == 0

    # 2. Over-broad condition: Image alone without CommandLine violates executable verification requirement
    img_only = [h.candidate_id for h in bundle.behavioral_hypotheses if h.field == "Image"]
    mat_ob = materialize_gsel_v2_candidates(
        ticket_id=t["case_id"],
        evidence_bundle_id="fix-ob",
        title="Overbroad",
        detection_objective=t["description"],
        logsource_category="process_creation",
        selected_candidate_ids=img_only,
        condition=img_only[0],
        gsel_bundle=bundle,
    )
    c0_ob = verify_gsel_v2_spec_with_c0_v2(ticket=t, spec_dict=mat_ob["spec_dict"], gsel_bundle=bundle)
    assert c0_ob["c0_accepted"] is False
    assert c0_ob["c0_violations"][0]["code"] == "EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED"

    # 3. Provenance tampering
    tam_spec = json.loads(json.dumps(mat["spec_dict"]))
    tam_spec["selection_conditions"][0]["value"] = r"\powershell.exe"
    c0_tam = verify_gsel_v2_spec_with_c0_v2(ticket=t, spec_dict=tam_spec, gsel_bundle=bundle)
    assert c0_tam["c0_accepted"] is False
    assert c0_tam["c0_violations"][0]["code"] == "CANDIDATE_TAMPERING_DETECTED"

    # 4. Incompatible logsource
    ls_spec = json.loads(json.dumps(mat["spec_dict"]))
    ls_spec["log_source"]["category"] = "dns_query"
    c0_ls = verify_gsel_v2_spec_with_c0_v2(ticket=t, spec_dict=ls_spec, gsel_bundle=bundle)
    assert c0_ls["c0_accepted"] is False
    assert c0_ls["c0_violations"][0]["code"] == "LOGSOURCE_INCOMPATIBILITY"

    # 5. Non-overlapping short objective marks PENDING_REVIEW and CANNOT be accepted by C0 V2
    amb_spec = json.loads(json.dumps(mat["spec_dict"]))
    amb_spec["detection_objective"] = "short"
    c0_amb = verify_gsel_v2_spec_with_c0_v2(ticket=t, spec_dict=amb_spec, gsel_bundle=bundle)
    assert c0_amb["branch_support"] is True
    assert c0_amb["objective_compatibility_status"] == "PENDING_REVIEW"
    assert c0_amb["human_confirmation_required"] is True
    assert c0_amb["incident_applicable"] is False
    assert c0_amb["c0_accepted"] is False
    assert any(v["code"] == "OBJECTIVE_COMPATIBILITY_PENDING_REVIEW" for v in c0_amb["c0_violations"])

    contra_spec = json.loads(json.dumps(mat["spec_dict"]))
    contra_spec["detection_objective"] = "Detect DNS query resolution over UDP"
    c0_contra = verify_gsel_v2_spec_with_c0_v2(ticket=t, spec_dict=contra_spec, gsel_bundle=bundle)
    assert c0_contra["branch_support"] is True
    assert c0_contra["incident_applicable"] is False
    assert c0_contra["c0_accepted"] is False
    assert c0_contra["objective_compatibility_status"] == "INCOMPATIBLE"

    # 6. Insufficient-evidence control
    b_empty = build_gsel_v2_behavioral_bundle(logsource_category="unknown", detection_objective="Vague slow PC", observed_records=[], reference_records=[])
    mat_empty = materialize_gsel_v2_candidates(ticket_id="syn_08", evidence_bundle_id="b0", title="Empty", detection_objective="Vague", logsource_category="unknown", selected_candidate_ids=[], condition="", gsel_bundle=b_empty)
    assert mat_empty["status"] == "REJECTED_EMPTY_SELECTION"


def test_gsel_v2_token_hygiene_excludes_stix_uuids_and_urls():
    txt = (
        "See [schtasks](https://attack.mitre.org/software/S0111) and "
        "https://example.com/path/evil.exe plus x-mitre-data-component--f42df6f0-6395-4f0c-9376-525a031f00c3. "
        "Adversaries run schtasks.exe /Create for persistence."
    )
    toks = _extract_reference_tokens(txt)
    assert "/Create" in toks
    assert "schtasks.exe" in toks
    assert "evil.exe" not in toks
    assert not any("f42df6f0" in t or "S0111" in t or "software" in t for t in toks)


def test_c0_v2_rejects_pending_review_semantic_candidate():
    t = {"case_id": "c1", "title": "Schtasks", "description": "Observed schtasks.exe /Create persistence."}
    obs = [{"evidence_id": "obs-1", "normalized_fields": {"Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Create /TN T1"}}]
    # Substantive reference mentions schtasks.exe but NOT /Create -> emits PENDING_REVIEW candidate for /Create
    refs = [{"evidence_id": "an-1", "record_kind": "analytic", "canonical_text": "Detects suspicious usage of schtasks.exe for scheduled task persistence on Windows hosts."}]
    bundle = build_gsel_v2_behavioral_bundle(logsource_category="process_creation", detection_objective=t["description"], observed_records=obs, reference_records=refs)
    pending = [h for h in bundle.unverified_semantic_hypotheses if h.verification_status == "PENDING_REVIEW"]
    assert len(pending) == 1
    assert pending[0].support_strength == "UNVERIFIED_BEHAVIORAL_HYPOTHESIS"
    # Even if forced into behavioral_hypotheses, C0 V2 must reject PENDING_REVIEW
    bundle.behavioral_hypotheses.append(pending[0])
    eligible_img = [h for h in bundle.behavioral_hypotheses if h.field == "Image"]
    cids = [eligible_img[0].candidate_id, pending[0].candidate_id]
    mat = materialize_gsel_v2_candidates(
        ticket_id="c1", evidence_bundle_id="b1", title="Test", detection_objective=t["description"],
        logsource_category="process_creation", selected_candidate_ids=cids, condition=" and ".join(cids), gsel_bundle=bundle,
    )
    c0 = verify_gsel_v2_spec_with_c0_v2(ticket=t, spec_dict=mat["spec_dict"], gsel_bundle=bundle)
    assert c0["c0_accepted"] is False
    assert c0["c0_violations"][0]["code"] == "PENDING_REVIEW_CANDIDATE_CANNOT_BE_ACCEPTED"
