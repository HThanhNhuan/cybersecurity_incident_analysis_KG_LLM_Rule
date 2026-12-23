# API Schema Catalog

This document is the canonical source of truth for all 25 public Pydantic request and response schemas in the APP-3 REST API.

All domain contracts reference these models. Models must not be redefined across multiple files.

---

## 1. System Models

```python
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    """System health check and frozen checkpoint verification."""
    status: str = Field(..., description="System status: HEALTHY")
    application: str = Field(..., description="Application name")
    api_version: str = Field(..., description="API version: v1")
    research_checkpoint: str = Field(..., description="Frozen research checkpoint git SHA (f38dd00)")
    app_checkpoint: str = Field(..., description="Frozen persistence checkpoint git SHA (2ff3ad7)")
    database: str = Field(..., description="SQLite connection status: CONNECTED")
    frozen_demo_available: bool = Field(..., description="True if authoritative cases exist on disk")


class CapabilitiesResponse(BaseModel):
    """Runtime component and adapter capability inspection."""
    frozen_demo: Dict[str, Any] = Field(..., description="Frozen demo availability status (status: AVAILABLE)")
    live_generation: Dict[str, Any] = Field(..., description="Live generation capability description (status: LIMITED)")
    replay: Dict[str, Any] = Field(..., description="Telemetry replay execution capability (status: AVAILABLE)")
    controlled_evaluation: Dict[str, Any] = Field(
        ...,
        description="Scientific evaluation capability (status: AVAILABLE, scope: authoritative frozen cases only)"
    )
    components: Dict[str, str] = Field(
        ...,
        description="Status of individual adapters (retrieval, knowledge_graph, grounding_adapter, llm_drafting). Allowed values: AVAILABLE, LIMITED, NOT_CONFIGURED, DISABLED"
    )
```

---

## 2. Ticket Models

```python
class TicketCreateRequest(BaseModel):
    """Input payload to ingest a new security ticket."""
    model_config = ConfigDict(extra="forbid")

    ticket_id: str = Field(..., min_length=1, max_length=64, description="Unique business ticket ID (e.g. TICKET-CUSTOM-001)")
    title: str = Field(..., min_length=1, max_length=255, description="Threat report or incident title")
    severity: str = Field(..., description="Severity level: CRITICAL, HIGH, MEDIUM, LOW, INFO")
    raw_content: str = Field(..., min_length=1, description="Raw CTI report text or analyst observation")


class TicketResponse(BaseModel):
    """Persisted security ticket representation."""
    id: str = Field(..., description="Internal primary key UUID")
    ticket_id: str = Field(..., description="Unique business ticket ID")
    title: str = Field(..., description="Ticket title")
    severity: str = Field(..., description="Severity level")
    status: str = Field(..., description="Ingestion status: INGESTED, ENRICHED")
    raw_content: str = Field(..., description="Raw report text")
    raw_hash: str = Field(..., description="SHA-256 digest of raw_content")
    observables: List[Dict[str, Any]] = Field(default_factory=list, description="Extracted ST-1 observables")
    quality_gate_result: Dict[str, Any] = Field(default_factory=dict, description="ST-1 quality gate evaluation")
    created_at: datetime = Field(..., description="Ingestion UTC timestamp")
    updated_at: datetime = Field(..., description="Last update UTC timestamp")


class TicketListResponse(BaseModel):
    """Paginated collection of security tickets."""
    items: List[TicketResponse] = Field(..., description="Page of ticket records")
    total: int = Field(..., description="Total matching tickets in database")
    limit: int = Field(..., description="Applied pagination limit")
    offset: int = Field(..., description="Applied pagination offset")
```

---

## 3. Authoritative Case Models

```python
class AuthoritativeCaseSummary(BaseModel):
    """Summary of an authoritative frozen research case."""
    case_id: str = Field(..., description="Case identifier: case_01_powershell_encoded, case_02_scheduled_task, case_03_c2_network_connection")
    ticket_id: str = Field(..., description="Authoritative ticket business ID (e.g. TICKET-LLM-001)")
    title: str = Field(..., description="Case title")
    severity: str = Field(..., description="Severity level")
    logical_rule_id: str = Field(..., description="Associated logical rule group ID (e.g. LR-WIN-PS-001)")
    research_checkpoint: str = Field(..., description="Frozen research checkpoint git SHA (f38dd00)")
    generation_run_id: Optional[str] = Field(None, description="Persisted generation run UUID if seeded or opened")
    rule_id: Optional[str] = Field(None, description="Persisted compiled Sigma rule UUID if seeded or opened")
    generation_architecture: Optional[str] = Field(None, description="Generation architecture (e.g. FROZEN_DEMO)")
    replay_status: Optional[str] = Field(None, description="Replay status if executed (e.g. PASS, NO_MATCH, TOOL_ERROR)")
    evaluation_status: Optional[str] = Field(None, description="Evaluation status if executed (e.g. EVALUATED, PARTIALLY_EVALUATED, GROUND_TRUTH_UNAVAILABLE)")
    cti_sources: Optional[List[str]] = Field(None, description="Factually sourced CTI references if available")


class AuthoritativeCaseDetail(BaseModel):
    """Full metadata and projected state of an authoritative frozen case."""
    case_id: str
    ticket_id: str
    logical_rule_id: str
    title: str
    severity: str
    threat_behavior: str
    cti_sources: List[str]
    research_checkpoint: str
    generation_architecture: str
    generation_run_id: Optional[str] = None
    rule_id: Optional[str] = None
    replay_status: Optional[str] = None
    evaluation_status: Optional[str] = None
    known_scientific_limitations: List[str] = Field(default_factory=list)


class OpenFrozenCaseResponse(BaseModel):
    """Response returned upon idempotent frozen case projection."""
    case_id: str = Field(..., description="Projected case ID")
    generation_run: "GenerationRunResponse" = Field(..., description="Projected generation run")
    rule: Optional["RuleSummaryResponse"] = Field(None, description="Projected Sigma rule summary")
```

---

## 4. Generation Models

```python
class GenerationCreateRequest(BaseModel):
    """Input payload to trigger a live generation run."""
    model_config = ConfigDict(extra="forbid")

    logical_rule_id: Optional[str] = Field(None, max_length=64, description="Optional logical rule group ID")


class GenerationStepResponse(BaseModel):
    """Granular audit record of a single generation stage."""
    id: str = Field(..., description="Step UUID")
    generation_run_id: str = Field(..., description="Parent generation run UUID")
    stage_name: str = Field(..., description="Stage name (e.g. CREATED, TICKET_INGESTED, RULE_READY)")
    step_order: int = Field(..., ge=1, le=12, description="Stage order 1-12")
    status: str = Field(..., description="Stage status: SUCCESS, FAILED, SKIPPED, NOT_AVAILABLE")
    execution_mode: str = Field(..., description="Mode: EXECUTED, IMPORTED_FROZEN, NOT_AVAILABLE, SKIPPED")
    duration_ms: Optional[int] = Field(None, description="Measured wall-clock ms; null for lifecycle markers")
    source_artifact_path: Optional[str] = Field(None, description="Relative POSIX path to source artifact")
    source_artifact_sha256: Optional[str] = Field(None, description="SHA-256 digest of source artifact")
    step_metadata: Optional[Dict[str, Any]] = Field(None, description="Structured stage metadata")
    created_at: datetime = Field(..., description="Execution UTC timestamp")


class EvidenceSnapshotResponse(BaseModel):
    """Summary of fused evidence and graph provenance."""
    id: str = Field(..., description="Snapshot UUID")
    generation_run_id: str = Field(..., description="Parent generation run UUID")
    bundle_id: Optional[str] = Field(None, description="Evidence bundle identifier")
    summary_json: Dict[str, Any] = Field(default_factory=dict, description="Summary counts and KG modes")
    created_at: datetime = Field(..., description="Creation UTC timestamp")


class DetectionSpecificationResponse(BaseModel):
    """Authoritative intermediate detection specification."""
    id: str = Field(..., description="Specification UUID")
    generation_run_id: str = Field(..., description="Parent generation run UUID")
    title: str = Field(..., description="Specification title")
    validation_status: str = Field(..., description="Validation status: VERIFIED")
    validated_confidence: float = Field(..., description="Validated confidence score 0.0-1.0")
    attack_techniques: List[Dict[str, Any]] = Field(default_factory=list, description="MITRE attack mappings")
    log_source: Dict[str, Any] = Field(..., description="Grounded logsource definition")
    selection_conditions: List[Dict[str, Any]] = Field(..., description="Detection selection predicates")
    filters: List[Dict[str, Any]] = Field(default_factory=list, description="Exclusion filters")
    condition: str = Field(..., description="Boolean condition string")
    spec_hash: str = Field(..., description="SHA-256 digest of specification")
    generated_at: datetime = Field(..., description="Generation UTC timestamp")


class GenerationRunResponse(BaseModel):
    """Detailed generation run response."""
    id: str = Field(..., description="Generation run UUID")
    ticket_id: str = Field(..., description="Source security ticket UUID")
    mode: str = Field(..., description="FROZEN_DEMO or LIVE_GENERATION")
    status: str = Field(..., description="RUNNING, COMPLETED, FAILED")
    current_stage: str = Field(..., description="Final or current stage name")
    research_checkpoint: str = Field(..., description="Git commit SHA (f38dd00)")
    authoritative_case_id: Optional[str] = Field(None, description="Case ID if seeded")
    generation_architecture: Optional[str] = Field(None, description="FROZEN_DEMO, KG_ASSISTED, FLAT_RETRIEVAL_NO_KG")
    error_code: Optional[str] = Field(None, description="Error code if run failed")
    safe_error_message: Optional[str] = Field(None, description="Sanitized user-facing error message")
    started_at: datetime = Field(..., description="Start UTC timestamp")
    completed_at: Optional[datetime] = Field(None, description="Completion UTC timestamp")
    steps: List[GenerationStepResponse] = Field(default_factory=list, description="Stage execution steps")
    evidence_snapshot: Optional[EvidenceSnapshotResponse] = Field(None, description="Evidence snapshot")
    detection_specification: Optional[DetectionSpecificationResponse] = Field(None, description="Authoritative spec")
```

---

## 5. Rule Models

```python
class RuleSummaryResponse(BaseModel):
    """Concise representation of a compiled Sigma rule."""
    id: str = Field(..., description="Rule UUID")
    logical_rule_id: str = Field(..., description="Logical rule group ID (e.g. LR-WIN-PS-001)")
    version: int = Field(..., ge=1, description="Rule version number")
    title: str = Field(..., description="Rule title")
    level: str = Field(..., description="Severity level: critical, high, medium, low")
    status: str = Field(..., description="Rule status: ACTIVE, INVALID")
    artifact_sha256: str = Field(..., description="SHA-256 digest of compiled Sigma YAML")
    authoritative_case_id: Optional[str] = Field(None, description="Authoritative case ID if seeded")
    created_at: datetime = Field(..., description="Creation UTC timestamp")


class RuleListResponse(BaseModel):
    """Paginated collection of Sigma rules."""
    items: List[RuleSummaryResponse] = Field(..., description="Page of rule summaries")
    total: int = Field(..., description="Total matching rules in database")
    limit: int = Field(..., description="Applied pagination limit")
    offset: int = Field(..., description="Applied pagination offset")


class ValidationRunResponse(BaseModel):
    """External Sigma conformance validation record (RULE-2)."""
    id: str = Field(..., description="Validation run UUID")
    rule_id: str = Field(..., description="Associated rule UUID")
    conformance_status: str = Field(..., description="CONFORMANCE_VERIFIED, CONFORMANCE_FAILED")
    pysigma_valid: bool = Field(..., description="True if pySigma AST parser passed")
    schema_valid: bool = Field(..., description="True if official Sigma JSON Schema passed")
    issues: List[Dict[str, Any]] = Field(default_factory=list, description="Validation warnings and errors")
    evaluated_at: datetime = Field(..., description="Evaluation UTC timestamp")


class TranslationRunResponse(BaseModel):
    """Backend query translation record (RULE-3)."""
    id: str = Field(..., description="Translation run UUID")
    rule_id: str = Field(..., description="Associated rule UUID")
    target_backend: str = Field(..., description="Target SIEM backend (e.g. splunk)")
    pipeline: Optional[str] = Field(None, description="Processing pipeline (e.g. sysmon)")
    conversion_status: str = Field(..., description="SUCCESS, FAILED")
    query_text: Optional[str] = Field(None, description="Generated target query")
    field_compatibility: Optional[Dict[str, Any]] = Field(None, description="Field mapping compatibility")
    pipeline_field_compatibility: Optional[Dict[str, Any]] = Field(None, description="Pipeline compatibility")
    error_message: Optional[str] = Field(None, description="Error message if translation failed")
    translated_at: datetime = Field(..., description="Translation UTC timestamp")


class RuleDetailResponse(RuleSummaryResponse):
    """Complete detail of a Sigma rule including YAML text and history."""
    generation_run_id: Optional[str] = Field(None, description="Parent generation run UUID")
    detection_specification_id: Optional[str] = Field(None, description="Parent detection spec UUID")
    sigma_yaml: str = Field(..., description="Complete compiled Sigma rule YAML text")
    manifest: Dict[str, Any] = Field(default_factory=dict, description="Compilation manifest")
    artifact_path: Optional[str] = Field(None, description="Relative POSIX artifact path")
    validations: List[ValidationRunResponse] = Field(default_factory=list, description="Validation history")
    translations: List[TranslationRunResponse] = Field(default_factory=list, description="Translation history")
```

---

## 6. Replay & Evaluation Models

```python
class ReplayRunResponse(BaseModel):
    """Telemetry replay execution outcome (RULE-4)."""
    id: str = Field(..., description="Replay run UUID")
    rule_id: str = Field(..., description="Evaluated rule UUID")
    replay_status: str = Field(..., description="PASS, NO_MATCH, TOOL_ERROR")
    telemetry_source: str = Field(..., description="Telemetry source name")
    events_evaluated: int = Field(..., ge=0, description="Count of executable events evaluated")
    match_count: int = Field(..., ge=0, description="Count of matched events")
    execution_error_count: int = Field(..., ge=0, description="Count of execution errors")
    raw_matches: List[Dict[str, Any]] = Field(default_factory=list, description="Raw alert triggers (alert_classification = UNKNOWN)")
    executed_at: datetime = Field(..., description="Replay UTC timestamp")


class EvaluationCreateRequest(BaseModel):
    """Optional request hint to trigger evaluation against ground truth."""
    model_config = ConfigDict(extra="forbid")

    case_id: Optional[str] = Field(None, description="Optional case identifier hint (cannot override APP-2 eligibility checks)")


class EvaluationRunResponse(BaseModel):
    """Scientific evaluation outcome against ground truth (RULE-5)."""
    id: str = Field(..., description="Evaluation run UUID")
    rule_id: str = Field(..., description="Evaluated rule UUID")
    evaluation_status: str = Field(..., description="EVALUATED, PARTIALLY_EVALUATED, GROUND_TRUTH_UNAVAILABLE")
    ground_truth_status: str = Field(..., description="AVAILABLE, GROUND_TRUTH_UNAVAILABLE")
    benchmark_type: str = Field(..., description="CONTROLLED_PROCEDURE_DERIVED, NONE")
    leakage_status: str = Field(..., description="CLEAN, UNRESOLVED, LEAKAGE_CONFIRMED")
    tp: Optional[int] = Field(None, description="True Positive count (null if ground truth unavailable)")
    fp: Optional[int] = Field(None, description="False Positive count (null if ground truth unavailable)")
    tn: Optional[int] = Field(None, description="True Negative count (null if ground truth unavailable)")
    fn: Optional[int] = Field(None, description="False Negative count (null if ground truth unavailable)")
    precision: Optional[float] = Field(None, description="Precision metric 0.0-1.0 (null if ground truth unavailable)")
    recall: Optional[float] = Field(None, description="Recall metric 0.0-1.0 (null if ground truth unavailable)")
    f1_score: Optional[float] = Field(None, description="F1-score 0.0-1.0 (null if ground truth unavailable)")
    false_positive_rate: Optional[float] = Field(None, description="False Positive Rate 0.0-1.0 (null if ground truth unavailable)")
    evidence_card_json: Optional[Dict[str, Any]] = Field(None, description="Scientific evidence card if available")
    evaluated_at: datetime = Field(..., description="Evaluation UTC timestamp")
```

---

## 7. Provenance & Dashboard Models

```python
class RuleProvenanceResponse(BaseModel):
    """End-to-end scientific lineage from source ticket to evaluation."""
    rule: RuleSummaryResponse = Field(..., description="Target rule summary")
    lineage: Dict[str, Any] = Field(..., description="Structured lineage graph detailing ticket, generation run, steps, spec, validations, translations, replays, and evaluations")


class DashboardSummaryResponse(BaseModel):
    """Aggregated demonstrator counts and frozen research benchmark summary."""
    application: Dict[str, int] = Field(
        ...,
        description="Live application counts: ticket_count, generation_run_count, completed_generation_count, failed_generation_count, rule_count, active_rule_count, frozen_case_count"
    )
    controlled_benchmark: Dict[str, Any] = Field(
        ...,
        description="Frozen research metrics (RULE-5): scope, macro_precision, macro_recall, macro_f1, macro_fpr, leakage_status, verdict, note"
    )
    sigma_conformance: Dict[str, Any] = Field(
        ...,
        description="Frozen conformance metrics (RULE-2): scope, pysigma_parse_rate, json_schema_valid_rate, overall_status"
    )
```

---

## 8. Error Models

```python
class ErrorDetail(BaseModel):
    """Structured error information."""
    code: str = Field(..., description="Canonical error code enumeration")
    message: str = Field(..., description="Sanitized, human-readable message")
    stage: Optional[str] = Field(None, description="Workflow stage where failure occurred")


class ErrorResponse(BaseModel):
    """Standardized error envelope for all 4xx/5xx responses."""
    error: ErrorDetail = Field(..., description="Error detail object")
    generation_run_id: Optional[str] = Field(None, description="Associated generation run UUID if execution began")
```

