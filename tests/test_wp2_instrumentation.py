"""Test suite for AW-06 WP2 Prospective Scientific Instrumentation."""

import hashlib
import json
from pathlib import Path
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import (
    AttackTechniqueReference,
    DetectionFilter,
    DetectionLogSource,
    DetectionSelection,
    DetectionSpecification,
    SelectionOperator,
    ValidationStatus,
)
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.application.services.phase4_evidence_service import Phase4EvidenceService
from backend.persistence.models import (
    Base,
    GenerationRunRecord,
    GenerationStepRecord,
    DetectionSpecificationRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
    ValidationRunRecord,
)


@pytest.fixture
def mock_context() -> DetectionGenerationContext:
    ev1 = ContextEvidenceItem(
        evidence_id="EV-TEST-001",
        evidence_type="indicator",
        source="report",
        raw_value="powershell.exe",
        normalized_value="powershell.exe",
        context="powershell process execution",
        final_score=0.95,
    )
    ev2 = ContextEvidenceItem(
        evidence_id="EV-TEST-002",
        evidence_type="procedure",
        source="report",
        raw_value="powershell -enc",
        normalized_value="powershell -enc",
        context="powershell command line execution",
        final_score=0.90,
    )
    ev3 = ContextEvidenceItem(
        evidence_id="EV-TEST-003",
        evidence_type="analytic",
        source="mitre_attack",
        raw_value="T1059.001",
        normalized_value="T1059.001",
        context="PowerShell T1059.001 technique metadata",
        final_score=1.0,
    )
    return DetectionGenerationContext(
        ticket=ContextTicketSummary(
            ticket_id="TICKET-PROSPECTIVE-01",
            title="Prospective Test Ticket",
            description="PowerShell execution detected",
            source="cti",
        ),
        evidence_bundle_summary={"bundle_id": "BUNDLE-PROSPECTIVE-01"},
        evidence_items=[ev1, ev2, ev3],
        grounded_attacks=[{"attack_id": "T1059.001", "name": "PowerShell"}],
        detection_context={
            "required_log_sources": ["process_creation", "windows"],
            "required_fields": ["Image", "CommandLine", "ProcessId"],
            "platforms": ["windows"],
        },
    )


@pytest.fixture
def valid_spec() -> DetectionSpecification:
    return DetectionSpecification(
        title="Prospective Instrumentation Test Specification",
        detection_objective="Detect suspicious powershell execution",
        rationale="Detects encoded powershell commands in process creation logs.",
        ticket_id="TICKET-PROSPECTIVE-01",
        evidence_bundle_id="BUNDLE-PROSPECTIVE-01",
        log_source=DetectionLogSource(
            category="process_creation",
            product="windows",
        ),
        required_fields=["Image", "CommandLine"],
        attack_techniques=[
            AttackTechniqueReference(
                attack_id="T1059.001",
                technique_name="PowerShell",
                parent_technique_id="T1059",
                evidence_ids=["EV-TEST-003"],
            )
        ],
        selection_conditions=[
            DetectionSelection(
                selection_id="sel_img",
                field="Image",
                operator=SelectionOperator.ENDSWITH,
                value="powershell.exe",
                evidence_ids=["EV-TEST-001"],
            ),
            DetectionSelection(
                selection_id="sel_cmd",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="-enc",
                evidence_ids=["EV-TEST-002"],
            ),
        ],
        filters=[],
        condition="sel_img and sel_cmd",
        evidence_ids=["EV-TEST-001", "EV-TEST-002", "EV-TEST-003"],
        limitations=["May miss non-encoded PowerShell executions."],
        validation_status=ValidationStatus.VERIFIED,
    )


def test_validator_prospective_telemetry(mock_context, valid_spec):
    validator = DetectionSpecValidator()
    val_status, messages, val_conf, field_decisions = validator.validate_detailed(valid_spec, mock_context)

    assert val_status == ValidationStatus.VERIFIED
    assert val_conf >= 0.70

    telemetry = getattr(validator, "last_validation_telemetry", {})
    assert "criterion_traces" in telemetry
    assert "confidence_trace" in telemetry

    crit_traces = telemetry["criterion_traces"]
    assert len(crit_traces) == 10
    constraint_ids = [c["constraint_id"] for c in crit_traces]
    assert "C1_ANTI_LEAKAGE" in constraint_ids
    assert "C10_EVIDENCE_CONTENT_CLAIM_SUPPORT" in constraint_ids

    for c in crit_traces:
        assert c["status"] in ("PASS", "FAIL", "NOT_APPLICABLE", "NOT_EXECUTED", "ERROR")
        assert "reason" in c
        assert "evaluated_component_ids" in c
        assert "evaluated_evidence_ids" in c

    conf_trace = telemetry["confidence_trace"]
    assert conf_trace["formula_branch"] == "VERIFIED"
    assert conf_trace["formula_version"] == "v1.2.0-deterministic"
    assert conf_trace["sel_score"] == 1.0
    assert conf_trace["tech_score"] == 1.0
    assert conf_trace["log_score"] == 1.0
    assert conf_trace["ev_score"] == 1.0
    assert conf_trace["raw_score"] == 1.0
    assert conf_trace["clamped_score"] == 1.0


def test_compiler_prospective_manifest(mock_context, valid_spec):
    compiler = DeterministicSigmaCompiler()
    res = compiler.compile(valid_spec, context=mock_context)

    assert res.yaml_rule is not None
    assert res.manifest is not None

    manifest = res.manifest
    assert manifest.compiler_version == "v1.0.0-deterministic"
    assert manifest.spec_sha256 is not None
    assert manifest.yaml_sha256 is not None
    assert manifest.condition_mapping == {
        "spec_condition": "sel_img and sel_cmd",
        "sigma_condition": "sel_img and sel_cmd",
    }

    # Verify granular predicate mapping additions
    assert len(manifest.predicate_mappings) >= 2
    for pm in manifest.predicate_mappings:
        assert pm.spec_field is not None
        assert pm.sigma_field is not None
        assert pm.spec_operator is not None
        assert pm.spec_value is not None
        assert pm.sigma_value is not None


def test_isolated_db_prospective_lifecycle_and_api(tmp_path, mock_context, valid_spec):
    db_file = tmp_path / "test_prospective.db"
    engine = create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()

    # 1. Run validator
    validator = DetectionSpecValidator()
    val_status, messages, val_conf, field_decisions = validator.validate_detailed(valid_spec, mock_context)
    telemetry = getattr(validator, "last_validation_telemetry", {})

    # 2. Run compiler
    compiler = DeterministicSigmaCompiler()
    comp_res = compiler.compile(valid_spec, context=mock_context)

    # 3. Insert prospective run and steps
    run_id = "test-run-prospective-001"
    ticket_rec = SecurityTicketRecord(
        id=valid_spec.ticket_id,
        ticket_id=valid_spec.ticket_id,
        title=valid_spec.title,
        severity="high",
        status="PROCESSED",
        raw_content="PowerShell execution detected",
        raw_hash=hashlib.sha256(b"PowerShell execution detected").hexdigest(),
    )
    session.add(ticket_rec)

    run_rec = GenerationRunRecord(
        id=run_id,
        ticket_id=valid_spec.ticket_id,
        status="COMPLETED",
        current_stage="RULE_READY",
        mode="INTERACTIVE",
    )
    session.add(run_rec)

    spec_rec = DetectionSpecificationRecord(
        id="test-spec-prospective-001",
        generation_run_id=run_id,
        title=valid_spec.title,
        validation_status="VERIFIED",
        validated_confidence=val_conf,
        attack_techniques=[at.model_dump() for at in valid_spec.attack_techniques],
        log_source=valid_spec.log_source.model_dump(),
        selection_conditions=[sc.model_dump() for sc in valid_spec.selection_conditions],
        filters=[],
        condition=valid_spec.condition,
        spec_hash=comp_res.spec_hash,
    )
    session.add(spec_rec)

    rule_hash = hashlib.sha256(comp_res.yaml_rule.encode("utf-8")).hexdigest()
    rule_rec = SigmaRuleRecord(
        id="test-rule-prospective-001",
        logical_rule_id="LR-PROSPECTIVE-01",
        version=1,
        generation_run_id=run_id,
        detection_specification_id=spec_rec.id,
        title=valid_spec.title,
        level="high",
        sigma_yaml=comp_res.yaml_rule,
        manifest=comp_res.manifest.model_dump(),
        artifact_sha256=rule_hash,
        status="ACTIVE",
    )
    session.add(rule_rec)

    # Stage 9 step with prospective telemetry
    step9 = GenerationStepRecord(
        id="step-9-prospective",
        generation_run_id=run_id,
        stage_name="SPEC_VERIFIED",
        step_order=9,
        status="SUCCESS",
        execution_mode="EXECUTED",
        duration_ms=45,
        step_metadata={
            "validation_status": "VERIFIED",
            "validated_confidence": val_conf,
            "validation_issue_count": 0,
            "public_validation_reasons": [],
            "field_decisions": field_decisions,
            "criterion_traces": telemetry.get("criterion_traces"),
            "confidence_trace": telemetry.get("confidence_trace"),
            "failure_category": None,
            "sigma_compilation_blocked": False,
        },
    )
    session.add(step9)

    # Stage 11 step with prospective toolchain trace
    step11 = GenerationStepRecord(
        id="step-11-prospective",
        generation_run_id=run_id,
        stage_name="RULE_VALIDATED",
        step_order=11,
        status="SUCCESS",
        execution_mode="EXECUTED",
        duration_ms=120,
        step_metadata={
            "conformance_status": "CONFORMANCE_VERIFIED",
            "parser_status": "PASS",
            "schema_status": "PASS",
            "error_count": 0,
            "warning_count": 0,
            "toolchain_versions": {
                "pysigma": "0.11.18",
                "jsonschema": "4.23.0",
                "pysigma_backend_splunk": "0.4.0",
            },
            "timing_breakdown_ms": {
                "total_validation_ms": 120.0,
                "yaml_parse_ms": 15.0,
                "schema_validate_ms": 40.0,
                "pysigma_parse_ms": 65.0,
            },
        },
    )
    session.add(step11)

    val_run = ValidationRunRecord(
        id="test-val-run-prospective",
        rule_id=rule_rec.id,
        conformance_status="CONFORMANCE_VERIFIED",
        pysigma_valid=True,
        schema_valid=True,
        issues=[],
    )
    session.add(val_run)

    # Stage 12 step with prospective lifecycle
    step12 = GenerationStepRecord(
        id="step-12-prospective",
        generation_run_id=run_id,
        stage_name="RULE_READY",
        step_order=12,
        status="SUCCESS",
        execution_mode="EXECUTED",
        duration_ms=None,
        step_metadata={
            "rule_id": rule_rec.id,
            "logical_rule_id": "LR-PROSPECTIVE-01",
            "version": 1,
            "generation_run_id": run_id,
            "rule_yaml_sha256": rule_hash,
            "rule_file_sha256": rule_hash,
            "storage_backend": "DATABASE_INLINE_AND_FILESYSTEM",
            "lifecycle_state": "RULE_READY",
        },
    )
    session.add(step12)
    session.commit()

    # Query Phase4EvidenceService for the prospective run
    svc = Phase4EvidenceService()

    # Stage 9 diagnostics check
    diag = svc.get_stage9_diagnostics(run_id, session)
    assert diag["criterion_telemetry_availability"] == "PROSPECTIVELY_RECORDED"
    assert diag["evidence_classification"] == "PROSPECTIVELY_INSTRUMENTED"
    assert diag["criterion_traces"] is not None
    assert len(diag["criterion_traces"]) == 10
    assert diag["confidence_trace"] is not None
    assert diag["confidence_trace"]["formula_version"] == "v1.2.0-deterministic"

    # Transformation trace check
    trans = svc.get_transformation_trace(run_id, session)
    assert trans["compiler_version"] == "v1.0.0-deterministic"
    assert trans["condition_mapping"] is not None

    # Conformance evidence check
    conf = svc.get_conformance_evidence(run_id, session)
    assert conf["toolchain_versions"] is not None
    assert conf["toolchain_versions"]["pysigma"] == "0.11.18"
    assert conf["timing_breakdown_ms"] is not None
    assert conf["timing_breakdown_ms"]["total_validation_ms"] == 120.0

    # Artifact integrity check
    integ = svc.get_artifact_integrity(rule_rec.id, session)
    assert integ["storage_backend"] == "DATABASE_INLINE_AND_FILESYSTEM"
    assert integ["lifecycle_state"] == "RULE_READY"
    assert integ["overall_integrity_status"] == "VERIFIED_MATCH"
    assert integ["inline_yaml_integrity"]["hash_match"] is True

    session.close()
