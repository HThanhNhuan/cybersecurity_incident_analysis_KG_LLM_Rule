"""Comprehensive Unit and Integration Test Suite for Phase RULE-1: Deterministic Sigma Compiler."""

from copy import deepcopy
from typing import Dict
import pytest

from backend.detection_spec.context_models import (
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
from backend.rule_generation import (
    DeterministicSigmaCompiler,
    SigmaCompilationIssue,
    SigmaCompilationManifest,
    SigmaCompilationResult,
    SigmaCompilationStatus,
    SigmaDetection,
    SigmaLevel,
    SigmaLogSource,
    SigmaPredicateProvenance,
    SigmaRule,
    SigmaRuleValidator,
    SigmaStatus,
    compute_sigma_rule_hash,
    deserialize_sigma_rule,
    serialize_sigma_rule,
)


# =====================================================================
# FIXTURES
# =====================================================================

@pytest.fixture
def base_valid_spec() -> DetectionSpecification:
    """Deterministic valid DetectionSpecification fixture."""
    return DetectionSpecification(
        spec_version="1.0",
        ticket_id="TICKET-LLM-001",
        evidence_bundle_id="BUNDLE-LLM-001",
        title="PowerShell Encoded Command Execution (T1059.001)",
        detection_objective="Detect execution of Windows PowerShell interpreter with encoded command parameter.",
        attack_techniques=[
            AttackTechniqueReference(
                attack_id="T1059.001",
                technique_name="PowerShell",
                subtechnique=True,
                parent_technique_id="T1059",
                evidence_ids=["ev_ps_001"],
                revoked=False,
                deprecated=False,
            )
        ],
        log_source=DetectionLogSource(
            category="process_creation",
            product="windows",
            service="sysmon",
            dataset=None,
            source_evidence_ids=["ev_ps_001"],
        ),
        required_fields=["Image", "CommandLine"],
        selection_conditions=[
            DetectionSelection(
                selection_id="sel_image",
                field="Image",
                operator=SelectionOperator.ENDSWITH,
                value="powershell.exe",
                evidence_ids=["ev_ps_001"],
                rationale="Matches execution of PowerShell binary.",
            ),
            DetectionSelection(
                selection_id="sel_cmd",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="-enc",
                evidence_ids=["ev_ps_001"],
                rationale="Matches encoded command line flag.",
            ),
        ],
        filters=[],
        condition="sel_image and sel_cmd",
        rationale="Evidence ev_ps_001 grounds PowerShell T1059.001 with encoded arguments.",
        evidence_ids=["ev_ps_001"],
        confidence=0.95,
        model_confidence=0.90,
        validated_confidence=0.95,
        limitations=["Attackers may use unencoded commands or alternate hosts like powershell_ise.exe."],
        validation_status=ValidationStatus.VERIFIED,
        validation_messages=[],
        generated_at="2026-10-15T08:00:00Z",
    )


@pytest.fixture
def compiler() -> DeterministicSigmaCompiler:
    """Instance of DeterministicSigmaCompiler."""
    return DeterministicSigmaCompiler()


# =====================================================================
# 1. CORE COMPILATION & DETERMINISM TESTS
# =====================================================================

def test_compile_minimal_valid_spec(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Minimal valid specification compiles into a complete, valid SigmaRule and manifest."""
    res = compiler.compile(base_valid_spec)

    assert res.status == SigmaCompilationStatus.COMPILED
    assert len(res.issues) == 0
    assert res.rule is not None
    assert res.yaml_rule is not None
    assert res.manifest is not None
    assert res.rule_hash is not None

    rule = res.rule
    assert rule.title == "PowerShell Encoded Command Execution (T1059.001)"
    assert rule.status == SigmaStatus.EXPERIMENTAL
    assert rule.logsource.category == "process_creation"
    assert rule.logsource.product == "windows"
    assert rule.logsource.service == "sysmon"
    assert rule.detection.condition == "sel_image and sel_cmd"
    assert "sel_image" in rule.detection.selections
    assert "sel_cmd" in rule.detection.selections
    assert rule.detection.selections["sel_image"] == {"Image|endswith": "powershell.exe"}
    assert rule.detection.selections["sel_cmd"] == {"CommandLine|contains": "-enc"}

    # Verified semantic reconciliation: no level inferred, no falsepositives from limitations
    assert rule.level is None
    assert rule.falsepositives is None
    assert res.manifest.limitations == base_valid_spec.limitations


def test_compile_is_deterministic(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Repeated compilation of identical specification yields byte-for-byte identical output."""
    res1 = compiler.compile(base_valid_spec)
    res2 = compiler.compile(base_valid_spec)

    assert res1.status == res2.status == SigmaCompilationStatus.COMPILED
    assert res1.rule.id == res2.rule.id
    assert res1.yaml_rule == res2.yaml_rule
    assert res1.rule_hash == res2.rule_hash
    assert res1.manifest.spec_hash == res2.manifest.spec_hash
    assert res1.manifest.model_dump() == res2.manifest.model_dump()


def test_yaml_round_trip(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Generated YAML must serialize and deserialize without loss or corruption."""
    res = compiler.compile(base_valid_spec)
    assert res.status == SigmaCompilationStatus.COMPILED

    parsed = deserialize_sigma_rule(res.yaml_rule)
    assert isinstance(parsed, dict)
    assert parsed["title"] == base_valid_spec.title
    assert parsed["id"] == res.rule.id
    assert parsed["status"] == "experimental"
    assert parsed["detection"]["condition"] == "sel_image and sel_cmd"

    # Re-serialization produces identical normalized string
    reserialized = serialize_sigma_rule(parsed)
    assert reserialized == res.yaml_rule


# =====================================================================
# 2. OPERATOR & FIELD MODIFIER TESTS
# =====================================================================

def test_supported_equals_operator(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Operator 'equals' compiles with no modifier (plain field name)."""
    spec = deepcopy(base_valid_spec)
    spec.selection_conditions = [
        DetectionSelection(
            selection_id="sel_proc",
            field="Image",
            operator=SelectionOperator.EQUALS,
            value="powershell.exe",
            evidence_ids=["ev_ps_001"],
        )
    ]
    spec.condition = "sel_proc"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.detection.selections["sel_proc"] == {"Image": "powershell.exe"}


def test_supported_contains_operator(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Operator 'contains' compiles to '|contains' modifier."""
    spec = deepcopy(base_valid_spec)
    spec.selection_conditions = [
        DetectionSelection(
            selection_id="sel_cmd",
            field="CommandLine",
            operator=SelectionOperator.CONTAINS,
            value="DownloadString",
            evidence_ids=["ev_ps_001"],
        )
    ]
    spec.condition = "sel_cmd"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.detection.selections["sel_cmd"] == {"CommandLine|contains": "DownloadString"}


def test_supported_startswith_operator(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Operator 'startswith' compiles to '|startswith' modifier."""
    spec = deepcopy(base_valid_spec)
    spec.selection_conditions = [
        DetectionSelection(
            selection_id="sel_path",
            field="Image",
            operator=SelectionOperator.STARTSWITH,
            value="C:\\Windows\\System32\\",
            evidence_ids=["ev_ps_001"],
        )
    ]
    spec.condition = "sel_path"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.detection.selections["sel_path"] == {"Image|startswith": "C:\\Windows\\System32\\"}


def test_supported_endswith_operator(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Operator 'endswith' compiles to '|endswith' modifier."""
    spec = deepcopy(base_valid_spec)
    spec.selection_conditions = [
        DetectionSelection(
            selection_id="sel_ext",
            field="TargetFilename",
            operator=SelectionOperator.ENDSWITH,
            value=".ps1",
            evidence_ids=["ev_ps_001"],
        )
    ]
    spec.condition = "sel_ext"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.detection.selections["sel_ext"] == {"TargetFilename|endswith": ".ps1"}


def test_supported_regex_operator(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Operator 'regex' compiles to '|re' modifier."""
    spec = deepcopy(base_valid_spec)
    spec.selection_conditions = [
        DetectionSelection(
            selection_id="sel_re",
            field="CommandLine",
            operator=SelectionOperator.REGEX,
            value=r".*powershell.*-e(nc|ncodedcommand).*",
            evidence_ids=["ev_ps_001"],
        )
    ]
    spec.condition = "sel_re"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.detection.selections["sel_re"] == {"CommandLine|re": r".*powershell.*-e(nc|ncodedcommand).*"}


def test_supported_in_operator(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Operator 'in' compiles to a list under the field name (Sigma OR semantics)."""
    spec = deepcopy(base_valid_spec)
    spec.selection_conditions = [
        DetectionSelection(
            selection_id="sel_images",
            field="Image",
            operator=SelectionOperator.IN,
            value=["powershell.exe", "pwsh.exe"],
            evidence_ids=["ev_ps_001"],
        )
    ]
    spec.condition = "sel_images"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.detection.selections["sel_images"] == {"Image": ["powershell.exe", "pwsh.exe"]}


# =====================================================================
# 3. CONDITION SYNTAX & REFERENTIAL PRESERVATION TESTS
# =====================================================================

def test_multiple_predicates_and_filters(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Compiles multiple selections and filters into distinct detection blocks."""
    spec = deepcopy(base_valid_spec)
    spec.filters = [
        DetectionFilter(
            filter_id="flt_admin",
            field="User",
            operator=SelectionOperator.EQUALS,
            value="SYSTEM",
            reason="Exclude legitimate system service invocation.",
            evidence_ids=["ev_ps_001"],
        )
    ]
    spec.condition = "sel_image and sel_cmd and not flt_admin"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert "flt_admin" in res.rule.detection.selections
    assert res.rule.detection.selections["flt_admin"] == {"User": "SYSTEM"}
    assert res.rule.detection.condition == "sel_image and sel_cmd and not flt_admin"


def test_and_condition_preserved(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """AND condition expression is preserved verbatim."""
    spec = deepcopy(base_valid_spec)
    spec.condition = "sel_image and sel_cmd"
    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.detection.condition == "sel_image and sel_cmd"


def test_or_condition_preserved(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """OR condition expression is preserved verbatim."""
    spec = deepcopy(base_valid_spec)
    spec.condition = "sel_image or sel_cmd"
    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.detection.condition == "sel_image or sel_cmd"


def test_nested_condition_if_supported(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Nested parentheses grouping is preserved verbatim."""
    spec = deepcopy(base_valid_spec)
    spec.selection_conditions.append(
        DetectionSelection(
            selection_id="sel_net",
            field="DestinationIp",
            operator=SelectionOperator.EQUALS,
            value="198.51.100.25",
            evidence_ids=["ev_ps_001"],
        )
    )
    spec.condition = "(sel_image and sel_cmd) or sel_net"
    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.detection.condition == "(sel_image and sel_cmd) or sel_net"


def test_stable_selection_order(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Detection selections are serialized in deterministic alphabetical order by selection ID."""
    spec = deepcopy(base_valid_spec)
    spec.selection_conditions = [
        DetectionSelection(selection_id="z_selection", field="ZField", operator=SelectionOperator.EQUALS, value="z", evidence_ids=["ev_ps_001"]),
        DetectionSelection(selection_id="a_selection", field="AField", operator=SelectionOperator.EQUALS, value="a", evidence_ids=["ev_ps_001"]),
    ]
    spec.condition = "z_selection and a_selection"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED

    detection_keys = list(res.rule.detection.to_dict().keys())
    assert detection_keys == ["a_selection", "z_selection", "condition"]


def test_condition_empty_parentheses_fails_closed(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Condition with empty parentheses '()' fails closed."""
    spec = deepcopy(base_valid_spec)
    spec.condition = "sel_image and ()"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.INVALID_SPECIFICATION
    assert any(iss.code == "MALFORMED_CONDITION" for iss in res.issues)


def test_condition_consecutive_binary_operators_fails_closed(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Condition with consecutive binary operators fails closed."""
    spec = deepcopy(base_valid_spec)
    spec.condition = "sel_image and or sel_cmd"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.INVALID_SPECIFICATION
    assert any(iss.code == "MALFORMED_CONDITION" for iss in res.issues)


def test_condition_leading_binary_operator_fails_closed(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Condition starting with a binary operator fails closed."""
    spec = deepcopy(base_valid_spec)
    spec.condition = "and sel_image"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.INVALID_SPECIFICATION
    assert any(iss.code == "MALFORMED_CONDITION" for iss in res.issues)


def test_condition_trailing_binary_operator_fails_closed(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Condition ending with a binary operator fails closed."""
    spec = deepcopy(base_valid_spec)
    spec.condition = "sel_image and"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.INVALID_SPECIFICATION
    assert any(iss.code == "MALFORMED_CONDITION" for iss in res.issues)


def test_condition_dangling_not_fails_closed(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Condition with dangling 'not' fails closed."""
    spec = deepcopy(base_valid_spec)
    spec.condition = "sel_image and not"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.INVALID_SPECIFICATION
    assert any(iss.code == "MALFORMED_CONDITION" for iss in res.issues)


# =====================================================================
# 4. TAXONOMY, ATT&CK, & METADATA MAPPING TESTS
# =====================================================================

def test_attack_technique_tag_mapping(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """ATT&CK techniques map deterministically to lowercase 'attack.tXXXX' tags."""
    res = compiler.compile(base_valid_spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert "attack.t1059.001" in res.rule.tags
    assert "attack.t1059" in res.rule.tags


def test_references_mapping(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """References generate standard MITRE ATT&CK URLs."""
    res = compiler.compile(base_valid_spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert "https://attack.mitre.org/techniques/T1059/001/" in res.rule.references


def test_logsource_mapping(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Logsource fields map cleanly to SigmaLogSource."""
    res = compiler.compile(base_valid_spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.logsource.category == "process_creation"
    assert res.rule.logsource.product == "windows"
    assert res.rule.logsource.service == "sysmon"


# =====================================================================
# 5. SEMANTIC RECONCILIATION TESTS (SEVERITY, FALSEPOSITIVES, DATES, LIFECYCLE)
# =====================================================================

def test_confidence_does_not_determine_severity(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Validated confidence (e.g. 0.95) must NOT be inferred as Sigma rule severity."""
    spec = deepcopy(base_valid_spec)
    spec.validated_confidence = 0.99
    res = compiler.compile(spec)

    assert res.status == SigmaCompilationStatus.COMPILED
    # When no authoritative severity is present, level is omitted (None)
    assert res.rule.level is None
    assert "level" not in res.rule.to_dict()


def test_level_mapped_from_ticket_severity(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Authoritative ticket severity from context maps deterministically to Sigma level."""
    context = DetectionGenerationContext(
        ticket=ContextTicketSummary(
            ticket_id="TICKET-LLM-001",
            title="Suspicious Activity",
            description="High severity threat",
            severity="high",
            source="test",
        )
    )
    res = compiler.compile(base_valid_spec, context=context)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.level == SigmaLevel.HIGH
    assert res.rule.to_dict()["level"] == "high"


def test_options_level_override_ignored_without_ticket_severity(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Arbitrary options['level'] must NOT inject semantic severity when ticket severity is absent."""
    res = compiler.compile(base_valid_spec, options={"level": "critical"})
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.level is None
    assert "level" not in res.rule.to_dict()


def test_options_level_override_cannot_override_ticket_severity(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Arbitrary options['level'] cannot override authoritative context ticket severity."""
    context = DetectionGenerationContext(
        ticket=ContextTicketSummary(
            ticket_id="TICKET-LLM-001",
            title="Low Activity",
            description="Low severity threat",
            severity="low",
            source="test",
        )
    )
    res = compiler.compile(base_valid_spec, context=context, options={"level": "critical"})
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.level == SigmaLevel.LOW
    assert res.rule.to_dict()["level"] == "low"


def test_limitations_not_emitted_as_falsepositives(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Limitations describing detection blind spots are NOT emitted as benign falsepositives."""
    spec = deepcopy(base_valid_spec)
    spec.limitations = ["Attackers may invoke unencoded commands or alternate hosts."]

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.falsepositives is None
    assert "falsepositives" not in res.rule.to_dict()
    # Limitations are safely preserved in manifest provenance
    assert res.manifest.limitations == spec.limitations


def test_options_falsepositives_override_ignored(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Arbitrary options['falsepositives'] cannot inject ungrounded benign text into an authoritative rule."""
    res = compiler.compile(
        base_valid_spec,
        options={"falsepositives": ["Legitimate security scanning", "Developer testing script"]}
    )
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.falsepositives is None
    assert "falsepositives" not in res.rule.to_dict()


def test_missing_generated_at_omits_date(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Missing generated_at does not fabricate a hard-coded fallback date; date is omitted."""
    spec = deepcopy(base_valid_spec)
    spec.generated_at = None

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.date is None
    assert "date" not in res.rule.to_dict()


def test_needs_revision_fails_closed_by_default(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """NEEDS_REVISION specification fails closed by default to enforce lifecycle contract."""
    spec = deepcopy(base_valid_spec)
    spec.validation_status = ValidationStatus.NEEDS_REVISION
    spec.validation_messages = ["Citation mismatch."]

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.INVALID_SPECIFICATION
    assert any(iss.code == "INVALID_SPECIFICATION" for iss in res.issues)
    assert any("Only VERIFIED specifications are accepted" in iss.message for iss in res.issues)


def test_needs_revision_allowed_as_diagnostic_preview(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """NEEDS_REVISION can be compiled only when explicit diagnostic_preview option is set."""
    spec = deepcopy(base_valid_spec)
    spec.validation_status = ValidationStatus.NEEDS_REVISION
    spec.validation_messages = ["Citation mismatch."]

    res = compiler.compile(spec, options={"diagnostic_preview": True})
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule.status == SigmaStatus.TEST
    assert res.manifest.diagnostic_preview is True
    assert any(iss.code == "DIAGNOSTIC_PREVIEW_NOTICE" for iss in res.issues)


# =====================================================================
# 6. FAIL-CLOSED BEHAVIOR TESTS
# =====================================================================

def test_unsupported_operator_fails_closed(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Unsupported operator (e.g. 'exists') fails closed with status UNSUPPORTED."""
    spec = deepcopy(base_valid_spec)
    spec.selection_conditions = [
        DetectionSelection(
            selection_id="sel_ex",
            field="CommandLine",
            operator=SelectionOperator.EXISTS,
            value=True,
            evidence_ids=["ev_ps_001"],
        )
    ]
    spec.condition = "sel_ex"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.UNSUPPORTED
    assert any(iss.code == "UNSUPPORTED_OPERATOR" for iss in res.issues)


def test_unsupported_condition_fails_closed(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Condition referencing undeclared selection ID fails closed with INVALID_SPECIFICATION."""
    spec = deepcopy(base_valid_spec)
    spec.condition = "sel_image and sel_cmd and sel_nonexistent"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.INVALID_SPECIFICATION
    assert any(iss.code == "UNKNOWN_CONDITION_IDENTIFIER" for iss in res.issues)


def test_missing_required_field_fails_closed(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Missing mandatory fields (e.g. empty title) fails closed."""
    spec = deepcopy(base_valid_spec)
    spec.title = "   "

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.INVALID_SPECIFICATION
    assert any(iss.code == "MISSING_MANDATORY_FIELD" for iss in res.issues)


def test_invalid_attack_id_fails_closed_if_applicable(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Invalid ATT&CK technique format fails closed."""
    spec = deepcopy(base_valid_spec)
    tech = AttackTechniqueReference.model_construct(
        attack_id="INVALID_ATTACK_FORMAT",
        technique_name="Test",
        subtechnique=False,
        evidence_ids=["ev_ps_001"],
    )
    spec.attack_techniques = [tech]

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.INVALID_SPECIFICATION
    assert any(iss.code == "INVALID_ATTACK_ID" for iss in res.issues)


def test_ungrounded_value_fails_closed(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Selection with empty evidence_ids fails closed with status UNGROUNDED."""
    spec = deepcopy(base_valid_spec)
    spec.selection_conditions[0].evidence_ids = []

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.UNGROUNDED
    assert any(iss.code == "UNGROUNDED_PREDICATE" for iss in res.issues)


def test_no_predicate_silently_dropped(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Selection defined in spec but omitted from condition fails closed (no silent predicate drop)."""
    spec = deepcopy(base_valid_spec)
    spec.condition = "sel_image"

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.UNSUPPORTED
    assert any(iss.code == "DROPPED_PREDICATE" for iss in res.issues)


def test_rejected_spec_fails_closed(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Rejected DetectionSpecification fails closed immediately."""
    spec = deepcopy(base_valid_spec)
    spec.validation_status = ValidationStatus.REJECTED
    spec.validation_messages = ["Grounding violation."]

    res = compiler.compile(spec)
    assert res.status == SigmaCompilationStatus.INVALID_SPECIFICATION
    assert any(iss.code == "INVALID_SPECIFICATION" for iss in res.issues)


# =====================================================================
# 7. PROVENANCE MANIFEST & INVARIANT TESTS
# =====================================================================

def test_provenance_manifest_complete(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Manifest records complete traceability for each predicate back to spec and evidence."""
    res = compiler.compile(base_valid_spec)
    assert res.status == SigmaCompilationStatus.COMPILED

    manifest = res.manifest
    assert manifest.rule_id == res.rule.id
    assert manifest.ticket_id == base_valid_spec.ticket_id
    assert manifest.evidence_bundle_id == base_valid_spec.evidence_bundle_id
    assert manifest.spec_hash is not None
    assert len(manifest.predicate_mappings) == 2

    mapping_image = next(m for m in manifest.predicate_mappings if m.sigma_selection_id == "sel_image")
    assert mapping_image.field == "Image"
    assert mapping_image.modifier == "endswith"
    assert mapping_image.value == "powershell.exe"
    assert mapping_image.evidence_ids == ["ev_ps_001"]


def test_no_semantic_value_invented(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Validator verifies that invented values not present in specification trigger invariant failure."""
    res = compiler.compile(base_valid_spec)
    assert res.status == SigmaCompilationStatus.COMPILED

    manifest_corrupted = deepcopy(res.manifest)
    manifest_corrupted.predicate_mappings[0].value = "INVENTED_MALICIOUS_BINARY.exe"

    validator = SigmaRuleValidator()
    ok, msgs = validator.validate_semantic_invariants(base_valid_spec, res.rule, manifest_corrupted)
    assert not ok
    assert any("Invented value detected" in msg for msg in msgs)


# =====================================================================
# 8. REGRESSION COMPATIBILITY
# =====================================================================

def test_existing_llm_pipeline_regression(compiler: DeterministicSigmaCompiler, base_valid_spec: DetectionSpecification):
    """Compiler seamlessly integrates with validated DetectionSpecification from LLM-1 pipeline."""
    res = compiler.compile(base_valid_spec)
    assert res.status == SigmaCompilationStatus.COMPILED
    assert res.rule is not None
    assert res.yaml_rule.startswith("title: ")
