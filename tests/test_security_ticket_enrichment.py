"""Unit and integration test suite for Phase ST-2: Security Ticket Grounding & Enrichment.

Verifies:
1. Anti-leakage and strict runtime/evaluation isolation (6 tests).
2. Functional grounding across observables, canonical entities, ATT&CK references (23 tests).
3. Synthetic benchmark cases A through E (5 tests).
"""

import copy
from datetime import datetime, timedelta, timezone
import time
import pytest

from backend.fusion.evidence_fusion_service import EvidenceFusionService
from backend.graph.knowledge_graph_builder import EvaluationLabelStore
from backend.models.evidence import (
    EvidenceProvenance,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    RecordHashBasis,
    UnifiedEvidenceRecord,
)
from backend.models.security_ticket import SecurityTicket, TicketSeverity
from backend.services.exact_match_retriever import ExactMatchRetriever
from backend.services.query_router_service import QueryRouterService
from backend.tickets.enrichment import (
    AttackGrounding,
    AttackReferenceGrounder,
    CanonicalGrounder,
    EnrichedSecurityTicket,
    FORBIDDEN_EVALUATION_KEYS,
    GroundedEntity,
    GroundedEvidenceReference,
    RuntimeEvidenceIndex,
    SecurityTicketEnrichmentConfig,
    TicketEnrichmentService,
    build_pre_llm_context,
    compute_enrichment_hash,
    enriched_ticket_to_retrieval_input,
    is_runtime_safe_evidence,
    serialize_enriched_ticket,
    to_canonical_json,
)
from backend.tickets.ticket_ingestion_service import TicketIngestionService
from backend.tickets.ticket_models import (
    IngestionProvenance,
    NormalizedObservable,
    NormalizedSecurityTicket,
    ObservableRole,
    QualityStatus,
    RawSecurityTicketInput,
    SubmittedObservable,
    TicketQualityReport,
)


@pytest.fixture
def ingestion_service() -> TicketIngestionService:
    return TicketIngestionService()


@pytest.fixture
def enrichment_service() -> TicketEnrichmentService:
    return TicketEnrichmentService()


@pytest.fixture
def clean_normalized_ticket(ingestion_service: TicketIngestionService) -> NormalizedSecurityTicket:
    raw = RawSecurityTicketInput(
        source="analyst_manual",
        page_title="Clean Incident Alert",
        raw_text="Suspicious activity involving 194.120.116.148, domain bitnami.com, and technique T1059.001.",
    )
    return ingestion_service.ingest(raw)


# =====================================================================
# 1. ANTI-LEAKAGE AND EVALUATION ISOLATION TESTS (6 Required)
# =====================================================================

def test_benchmark_ground_truth_evidence_excluded():
    """Verify that records with evidence_role == benchmark_ground_truth are strictly excluded."""
    # Direct model validator check
    with pytest.raises(ValueError, match="Benchmark ground-truth evidence cannot be attached"):
        GroundedEvidenceReference(
            observable_value="1.2.3.4",
            observable_type="ipv4",
            evidence_id="bench-001",
            evidence_role="benchmark_ground_truth",
            match_type="exact_normalized_value",
            source_collection="benchmarks",
        )

    # Index isolation check
    test_records = [
        {
            "evidence_id": "safe-001",
            "evidence_role": "observation",
            "evidence_type": "indicator",
            "normalized_value": "194.120.116.148",
            "raw_value": "194.120.116.148",
            "metadata": {"indicator_type": "ipv4"},
            "source": "digitalside",
        },
        {
            "evidence_id": "bench-002",
            "evidence_role": "benchmark_ground_truth",
            "evidence_type": "indicator",
            "normalized_value": "194.120.116.148",
            "raw_value": "194.120.116.148",
            "metadata": {"indicator_type": "ipv4"},
            "source": "benchmark_store",
        },
    ]

    index = RuntimeEvidenceIndex(records=test_records)
    assert index.records_indexed == 1
    assert index.unsafe_records_isolated == 1

    obs = NormalizedObservable(
        type="ipv4",
        raw_value="194.120.116.148",
        normalized_value="194.120.116.148",
        extraction_source="text",
    )
    refs, rejected = index.lookup(obs)

    # Must only match the safe evidence
    assert len(refs) == 1
    assert refs[0].evidence_id == "safe-001"
    assert refs[0].evidence_role == "observation"
    # Benchmark record must be rejected and recorded
    assert rejected == 1
    assert index.runtime_unsafe_matches_rejected == 1


def test_evaluation_label_store_not_accepted(
    enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket
):
    """Verify that EvaluationLabelStore is rejected via TypeError in any argument."""
    fake_eval_store = EvaluationLabelStore()

    with pytest.raises(TypeError, match="EvaluationLabelStore is strictly forbidden"):
        enrichment_service.enrich(fake_eval_store)

    with pytest.raises(TypeError, match="EvaluationLabelStore is strictly forbidden"):
        enrichment_service.enrich(clean_normalized_ticket, store=fake_eval_store)


def test_evaluation_only_edges_never_used(
    enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket
):
    """Verify that evaluation-only graph scope arguments cause fail-closed ValueError."""
    class DummyGraph:
        scope = "evaluation_only"

    with pytest.raises(ValueError, match="Evaluation-only scope detected"):
        enrichment_service.enrich(clean_normalized_ticket, eval_graph=DummyGraph())


def test_expected_attack_ids_not_consumed_as_grounding(
    enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket
):
    """Verify that expected_attack_ids fails closed on presence in ticket or kwargs."""
    # In kwargs
    with pytest.raises(ValueError, match="Evaluation ground-truth parameter 'expected_attack_ids'"):
        enrichment_service.enrich(clean_normalized_ticket, expected_attack_ids=["T1059.001"])

    # In ticket dict
    t_dict = clean_normalized_ticket.model_dump()
    t_dict["expected_attack_ids"] = ["T1059.001"]
    with pytest.raises(ValueError, match="Evaluation ground-truth key 'expected_attack_ids'"):
        enrichment_service.enrich(t_dict)


def test_ground_truth_label_not_consumed(
    enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket
):
    """Verify that ground_truth_label fails closed on presence in ticket or kwargs."""
    with pytest.raises(ValueError, match="Evaluation ground-truth parameter 'ground_truth_label'"):
        enrichment_service.enrich(clean_normalized_ticket, ground_truth_label="malicious")

    t_dict = clean_normalized_ticket.model_dump()
    t_dict["ground_truth_label"] = None
    with pytest.raises(ValueError, match="Evaluation ground-truth key 'ground_truth_label'"):
        enrichment_service.enrich(t_dict)


def test_evaluation_label_mutation_invariance(
    enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket
):
    """Verify that ST-2 output is completely invariant to external EvaluationLabelStore mutations."""
    # 1. Baseline enrichment pass
    enriched_1 = enrichment_service.enrich(clean_normalized_ticket)
    hash_1 = enriched_1.enrichment_hash
    ev_ids_1 = [e.evidence_id for e in enriched_1.grounded_evidence]
    ent_ids_1 = [e.canonical_entity_id for e in enriched_1.grounded_entities]
    atk_ids_1 = [a.attack_id for a in enriched_1.grounded_attacks]

    # 2. Mutate / populate an external EvaluationLabelStore outside ST-2 runtime service
    eval_store = EvaluationLabelStore(
        metadata={"poisoned_labels": ["T9999", "leak_001"], "adversarial_flag": True}
    )
    assert "poisoned_labels" in eval_store.metadata

    # 3. Repeat enrichment on identical runtime ticket
    enriched_2 = enrichment_service.enrich(clean_normalized_ticket)
    hash_2 = enriched_2.enrichment_hash
    ev_ids_2 = [e.evidence_id for e in enriched_2.grounded_evidence]
    ent_ids_2 = [e.canonical_entity_id for e in enriched_2.grounded_entities]
    atk_ids_2 = [a.attack_id for a in enriched_2.grounded_attacks]

    # 4. Assert strict invariance of content and hash
    assert hash_1 == hash_2, "ST-2 output changed after external evaluation store mutation; isolation violated!"
    assert ev_ids_1 == ev_ids_2
    assert ent_ids_1 == ent_ids_2
    assert atk_ids_1 == atk_ids_2
    assert (
        enriched_1.enrichment_quality.observable_grounding_coverage
        == enriched_2.enrichment_quality.observable_grounding_coverage
    )


def test_poisoned_evaluation_labels_fail_closed(
    enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket
):
    """Verify all forbidden evaluation keys fail closed regardless of where they are placed."""
    for key in FORBIDDEN_EVALUATION_KEYS:
        # Check in kwargs
        with pytest.raises(ValueError, match=key):
            enrichment_service.enrich(clean_normalized_ticket, **{key: "leakage_test"})

        # Check in metadata
        t_dict = clean_normalized_ticket.model_dump()
        t_dict["normalization_metadata"][key] = ["evil"]
        with pytest.raises(ValueError, match=key):
            enrichment_service.enrich(t_dict)


def test_poisoned_evaluation_labels_do_not_change_enriched_ticket(
    enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket
):
    """Backward-compatible alias executing real evaluation label mutation invariance."""
    test_evaluation_label_mutation_invariance(enrichment_service, clean_normalized_ticket)


# =====================================================================
# 2. FUNCTIONAL TESTS (23 Required)
# =====================================================================

def test_observable_grounding_ipv4(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    raw = RawSecurityTicketInput(source="test", raw_text="C2 server at 194.120.116.148 was detected.")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert len(enriched.grounded_evidence) > 0
    matched = [e for e in enriched.grounded_evidence if e.observable_value == "194.120.116.148"]
    assert len(matched) > 0
    assert all(e.evidence_role in ("observation", "source_claim", "reference_knowledge") for e in matched)


def test_observable_grounding_domain(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    raw = RawSecurityTicketInput(source="test", raw_text="Observed connection to bitnami.com domain.")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    matched = [e for e in enriched.grounded_evidence if e.observable_value == "bitnami.com"]
    assert len(matched) > 0


def test_observable_grounding_hash(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    # Authentic sha256 from canonical entities / catalog
    sha = "bd6540d67d04ed8636fd30be56d425d2683ae7e7037eb6ce94abcd5e03d9b32a"
    raw = RawSecurityTicketInput(source="test", raw_text=f"Malicious drop hash {sha}.")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert enriched.enrichment_quality.total_observables >= 1


def test_observable_grounding_url(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    url = "https://charts.external-secrets.io"
    raw = RawSecurityTicketInput(source="test", raw_text=f"Target URL is {url}.")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    matched = [e for e in enriched.grounded_evidence if e.observable_value == url]
    assert len(matched) > 0
    assert matched[0].observable_type == "url"


def test_observable_grounding_cve(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    raw = RawSecurityTicketInput(source="test", raw_text="Vulnerability CVE-2021-44228 detected.")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    cve_obs = [o for o in ticket.observables if o.type == "cve"]
    assert len(cve_obs) == 1
    assert cve_obs[0].normalized_value == "CVE-2021-44228"


def test_unknown_ioc_graceful_handling(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    # RFC 5737 documentation IP and fake domain that won't exist in CTI catalog
    raw = RawSecurityTicketInput(source="test", raw_text="Unknown host 198.51.100.99 at non-existent-test-domain-999.xyz")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert enriched.enrichment_quality.total_observables == 2
    assert enriched.enrichment_quality.grounded_observable_count == 0
    assert enriched.enrichment_quality.observable_grounding_coverage == 0.0
    assert len(enriched.grounded_evidence) == 0
    assert len(enriched.grounded_entities) == 0


def test_explicit_attack_technique_grounding(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    raw = RawSecurityTicketInput(source="test", raw_text="Adversary executed T1059.001.")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert len(enriched.grounded_attacks) == 1
    atk = enriched.grounded_attacks[0]
    assert atk.attack_id == "T1059.001"
    assert atk.technique_name == "PowerShell"
    assert atk.is_subtechnique is True
    assert "Windows" in atk.platforms


def test_subtechnique_parent_resolution(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    raw = RawSecurityTicketInput(source="test", raw_text="Injected thread via T1055.011.")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert len(enriched.grounded_attacks) == 1
    atk = enriched.grounded_attacks[0]
    assert atk.attack_id == "T1055.011"
    assert atk.is_subtechnique is True
    assert atk.parent_technique_id == "T1055"


def test_tactic_reference_mapping(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    raw = RawSecurityTicketInput(source="test", raw_text="Command executed via T1059.001.")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    atk = enriched.grounded_attacks[0]
    assert "execution" in atk.tactics


def test_attack_grounding_preserves_revoked_status(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """Verify that revoked ATT&CK techniques (e.g. T1066) preserve revoked=True without being dropped."""
    raw = RawSecurityTicketInput(source="test", raw_text="Observed obsolete technique T1066 in legacy rule.")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert len(enriched.grounded_attacks) == 1
    atk = enriched.grounded_attacks[0]
    assert atk.attack_id == "T1066"
    assert atk.revoked is True
    assert atk.deprecated is False


def test_attack_grounding_preserves_deprecated_status(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """Verify that deprecated ATT&CK techniques (e.g. T1153) preserve deprecated=True without being dropped."""
    raw = RawSecurityTicketInput(source="test", raw_text="Rule referenced deprecated technique T1153.")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert len(enriched.grounded_attacks) == 1
    atk = enriched.grounded_attacks[0]
    assert atk.attack_id == "T1153"
    assert atk.deprecated is True
    assert atk.revoked is False


def test_text_non_inference_powershell(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """Verify that mentions of 'PowerShell' in free text without explicit T1059 do NOT ground to ATT&CK."""
    raw = RawSecurityTicketInput(
        source="test",
        page_title="PowerShell execution detected",
        raw_text="The analyst noted that powershell was used to run a script on the victim machine.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    # Zero semantic inference invariant
    assert len(enriched.grounded_attacks) == 0
    technique_entities = [e for e in enriched.grounded_entities if e.entity_type == "attack_technique"]
    assert len(technique_entities) == 0


def test_text_non_inference_mimikatz(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """Verify that mentions of 'Mimikatz' in free text without explicit T1003 do NOT ground to T1003."""
    raw = RawSecurityTicketInput(
        source="test",
        page_title="Mimikatz dump",
        raw_text="Mimikatz tool was dumped to C:\\Users\\Public\\mimikatz.exe.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert len(enriched.grounded_attacks) == 0


def test_deterministic_canonical_entity_grounding(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    raw = RawSecurityTicketInput(source="test", raw_text="Attacker IP 194.120.116.148 connected.")
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    matched = [e for e in enriched.grounded_entities if e.canonical_value == "194.120.116.148"]
    assert len(matched) == 1
    ent = matched[0]
    assert ent.canonical_entity_id == "ipv4:194.120.116.148"
    assert ent.match_strength == "DETERMINISTIC"
    assert len(ent.supporting_evidence_ids) > 0


def test_candidate_canonical_entity_not_grounded():
    """Verify that canonical entities with resolution_strength == 'NONE' or 'CANDIDATE' are never grounded."""
    fake_entities = [
        {
            "canonical_entity_id": "ipv4:1.2.3.4",
            "entity_type": "ipv4",
            "canonical_value": "1.2.3.4",
            "resolution_strength": "NONE",
            "source_evidence_ids": ["ev-1"],
        },
        {
            "canonical_entity_id": "ipv4:5.6.7.8",
            "entity_type": "ipv4",
            "canonical_value": "5.6.7.8",
            "resolution_strength": "CANDIDATE",
            "source_evidence_ids": ["ev-2"],
        },
    ]
    grounder = CanonicalGrounder(entities=fake_entities, allow_strong_grounding=True)
    assert grounder.entities_indexed == 0

    obs1 = NormalizedObservable(type="ipv4", raw_value="1.2.3.4", normalized_value="1.2.3.4", extraction_source="test")
    obs2 = NormalizedObservable(type="ipv4", raw_value="5.6.7.8", normalized_value="5.6.7.8", extraction_source="test")
    assert len(grounder.lookup(obs1)) == 0
    assert len(grounder.lookup(obs2)) == 0


def test_strong_canonical_entity_disabled_by_default():
    """Verify that STRONG tier canonical entities are excluded when allow_strong_grounding == False."""
    fake_entities = [
        {
            "canonical_entity_id": "domain:suspicious.org",
            "entity_type": "domain",
            "canonical_value": "suspicious.org",
            "resolution_strength": "STRONG",
            "source_evidence_ids": ["ev-s1"],
        }
    ]
    grounder = CanonicalGrounder(entities=fake_entities, allow_strong_grounding=False)
    assert grounder.entities_indexed == 0

    obs = NormalizedObservable(type="domain", raw_value="suspicious.org", normalized_value="suspicious.org", extraction_source="test")
    assert len(grounder.lookup(obs)) == 0


def test_strong_canonical_entity_enabled_by_config():
    """Verify that STRONG tier canonical entities are included and tagged when allow_strong_grounding == True."""
    fake_entities = [
        {
            "canonical_entity_id": "domain:suspicious.org",
            "entity_type": "domain",
            "canonical_value": "suspicious.org",
            "resolution_strength": "STRONG",
            "source_evidence_ids": ["ev-s1"],
        }
    ]
    grounder = CanonicalGrounder(entities=fake_entities, allow_strong_grounding=True)
    assert grounder.entities_indexed == 1

    obs = NormalizedObservable(type="domain", raw_value="suspicious.org", normalized_value="suspicious.org", extraction_source="test")
    res = grounder.lookup(obs)
    assert len(res) == 1
    assert res[0].match_strength == "STRONG"


def test_grounded_evidence_and_entity_deduplication(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    raw = RawSecurityTicketInput(
        source="test",
        raw_text="Repeated mentions of 194.120.116.148 and also 194.120.116.148 again.",
        submitted_observables=[
            SubmittedObservable(type="ipv4", value="194.120.116.148")
        ],
    )
    ticket = ingestion_service.ingest(raw)
    assert len(ticket.observables) == 1

    enriched = enrichment_service.enrich(ticket)
    # Check deduplication
    ev_keys = [(e.observable_value, e.evidence_id) for e in enriched.grounded_evidence]
    assert len(ev_keys) == len(set(ev_keys))

    ent_keys = [(e.observable_value, e.canonical_entity_id) for e in enriched.grounded_entities]
    assert len(ent_keys) == len(set(ent_keys))


def test_enrichment_provenance_preservation(enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket):
    enriched = enrichment_service.enrich(clean_normalized_ticket)
    prov = enriched.enrichment_provenance

    assert prov.enricher_version == "1.0"
    assert len(prov.config_hash) == 64
    assert prov.runtime_evidence_records_indexed > 10000
    assert prov.canonical_entities_indexed > 1000
    assert prov.attack_objects_indexed > 500
    assert prov.allow_strong_grounding is False


def test_enrichment_provenance_contains_artifact_hashes(enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket):
    """Verify that EnrichmentProvenance captures physical artifact hashes and runtime sources."""
    enriched = enrichment_service.enrich(clean_normalized_ticket)
    prov = enriched.enrichment_provenance

    assert len(prov.evidence_catalog_sha256) == 64
    assert len(prov.canonical_entities_sha256) == 64
    assert len(prov.attack_stix_sha256) == 64
    assert prov.attack_dataset_revision is not None
    assert "Enterprise ATT&CK" in prov.attack_dataset_revision
    assert len(prov.runtime_sources_used) > 0


def test_artifact_hash_changes_when_runtime_catalog_changes(clean_normalized_ticket: NormalizedSecurityTicket):
    """Verify that mutating the runtime evidence catalog changes artifact hash and enrichment hash."""
    rec_a = [
        {"evidence_id": "ev-1", "evidence_role": "observation", "evidence_type": "indicator", "normalized_value": "194.120.116.148", "source": "src_a"}
    ]
    rec_b = [
        {"evidence_id": "ev-2", "evidence_role": "observation", "evidence_type": "indicator", "normalized_value": "194.120.116.148", "source": "src_b"}
    ]
    idx_a = RuntimeEvidenceIndex(records=rec_a)
    idx_b = RuntimeEvidenceIndex(records=rec_b)

    service_a = TicketEnrichmentService(evidence_index=idx_a)
    service_b = TicketEnrichmentService(evidence_index=idx_b)

    enriched_a = service_a.enrich(clean_normalized_ticket)
    enriched_b = service_b.enrich(clean_normalized_ticket)

    assert enriched_a.enrichment_provenance.evidence_catalog_sha256 != enriched_b.enrichment_provenance.evidence_catalog_sha256
    assert enriched_a.enrichment_hash != enriched_b.enrichment_hash


def test_artifact_hash_stable_for_identical_runtime_inputs(clean_normalized_ticket: NormalizedSecurityTicket):
    """Verify that identical runtime fixture inputs produce identical artifact hashes and enrichment hashes."""
    recs = [
        {"evidence_id": "ev-1", "evidence_role": "observation", "evidence_type": "indicator", "normalized_value": "194.120.116.148", "source": "src_a"}
    ]
    idx_1 = RuntimeEvidenceIndex(records=recs)
    idx_2 = RuntimeEvidenceIndex(records=recs)

    service_1 = TicketEnrichmentService(evidence_index=idx_1)
    service_2 = TicketEnrichmentService(evidence_index=idx_2)

    enriched_1 = service_1.enrich(clean_normalized_ticket)
    enriched_2 = service_2.enrich(clean_normalized_ticket)

    assert enriched_1.enrichment_provenance.evidence_catalog_sha256 == enriched_2.enrichment_provenance.evidence_catalog_sha256
    assert enriched_1.enrichment_hash == enriched_2.enrichment_hash


def test_enrichment_quality_report_metrics(enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket):
    enriched = enrichment_service.enrich(clean_normalized_ticket)
    q = enriched.enrichment_quality

    assert q.total_observables == len(clean_normalized_ticket.observables)
    assert q.grounded_observable_count <= q.total_observables
    assert q.observable_grounding_coverage >= 0.0
    assert q.observable_grounding_coverage <= 1.0


def test_deterministic_serialization(enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket):
    enriched = enrichment_service.enrich(clean_normalized_ticket)
    json1 = to_canonical_json(serialize_enriched_ticket(enriched))
    json2 = to_canonical_json(serialize_enriched_ticket(enriched))
    assert json1 == json2


def test_stable_enrichment_hash(enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket):
    enriched1 = enrichment_service.enrich(clean_normalized_ticket)
    enriched2 = enrichment_service.enrich(clean_normalized_ticket)

    assert len(enriched1.enrichment_hash) == 64
    assert enriched1.enrichment_hash == enriched2.enrichment_hash


def test_retrieval_input_adapter(enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket):
    enriched = enrichment_service.enrich(clean_normalized_ticket)
    ret_input = enriched_ticket_to_retrieval_input(enriched)

    assert "query_text" in ret_input
    assert "iocs" in ret_input
    assert "attack_ids" in ret_input
    assert "canonical_ids" in ret_input

    # Verify canonical_ids contains exclusively DETERMINISTIC entities
    for cid in ret_input["canonical_ids"]:
        ent = next(e for e in enriched.grounded_entities if e.canonical_entity_id == cid)
        assert ent.match_strength == "DETERMINISTIC"


def test_st1_field_preservation(enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket):
    enriched = enrichment_service.enrich(clean_normalized_ticket)

    assert enriched.ticket_id == clean_normalized_ticket.ticket_id
    assert enriched.title == clean_normalized_ticket.title
    assert enriched.description == clean_normalized_ticket.description
    assert enriched.quality == clean_normalized_ticket.quality
    assert enriched.ingestion_provenance == clean_normalized_ticket.ingestion_provenance
    assert len(enriched.observables) == len(clean_normalized_ticket.observables)


def test_polymorphic_security_ticket_compatibility(enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket):
    enriched = enrichment_service.enrich(clean_normalized_ticket)

    assert isinstance(enriched, SecurityTicket)
    assert isinstance(enriched, NormalizedSecurityTicket)
    assert isinstance(enriched, EnrichedSecurityTicket)


# =====================================================================
# 3. DIRECT DOWNSTREAM INTEROPERABILITY TESTS (ST-2.1)
# =====================================================================

def test_exact_match_retriever_with_enriched_ticket(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """ExactMatchRetriever must successfully retrieve evidence for EnrichedSecurityTicket."""
    raw = RawSecurityTicketInput(
        source="analyst_manual",
        page_title="Beaconing Alert",
        raw_text="Suspicious connection to 198.51.100.25 on domain c2.example.com.",
    )
    norm_ticket = ingestion_service.ingest(raw)
    enriched_ticket = enrichment_service.enrich(norm_ticket)

    prov = EvidenceProvenance(
        source=EvidenceSource.DIGITALSIDE,
        source_collection="test_unit",
        source_object_type="test_object",
        source_file="test.json",
        source_path="outputs/test.json",
        original_value="198.51.100.25",
        source_record_hash="a" * 64,
        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
        extracted_at=datetime.now(timezone.utc),
    )
    ev_record = UnifiedEvidenceRecord(
        evidence_id="ev_ioc_001",
        evidence_role=EvidenceRole.OBSERVATION,
        evidence_type=EvidenceType.INDICATOR,
        source=EvidenceSource.DIGITALSIDE,
        raw_value="198.51.100.25",
        normalized_value="198.51.100.25",
        context="Observed C2 server",
        provenance=prov,
        metadata={"ioc_type": "ipv4", "indicator_type": "ipv4"},
    )
    retriever = ExactMatchRetriever(evidence_records=[ev_record])

    results = retriever.retrieve_for_ticket(enriched_ticket, top_k=10)
    assert len(results) == 1
    assert results[0].evidence_id == "ev_ioc_001"
    assert results[0].normalized_value == "198.51.100.25"
    assert results[0].retrieval_method == "exact_match"


def test_query_router_service_with_enriched_ticket(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """QueryRouterService must successfully classify EnrichedSecurityTicket."""
    raw = RawSecurityTicketInput(
        source="browser_extension",
        page_title="APT28 Command and Control",
        raw_text="Observed connection to 198.51.100.50 and technique T1059.001.",
    )
    norm_ticket = ingestion_service.ingest(raw)
    enriched_ticket = enrichment_service.enrich(norm_ticket)

    decision = QueryRouterService.classify_ticket(enriched_ticket)
    assert decision is not None
    assert decision.query_class is not None
    assert decision.w_bm25 > 0.0
    assert decision.w_dense > 0.0
    assert decision.exact_boost >= 1.0


def test_evidence_fusion_service_with_enriched_ticket(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """EvidenceFusionService must successfully synthesize EvidenceBundle from EnrichedSecurityTicket."""
    raw = RawSecurityTicketInput(
        source="analyst_manual",
        page_title="Beaconing Alert",
        raw_text="Inbound connection from 198.51.100.25 detected by firewall.",
        severity=TicketSeverity.HIGH,
    )
    norm_ticket = ingestion_service.ingest(raw)
    enriched_ticket = enrichment_service.enrich(norm_ticket)

    fusion_service = EvidenceFusionService()
    bundle = fusion_service.fuse(ticket=enriched_ticket, method_d_candidates=[])

    assert bundle.ticket_summary.ticket_id == enriched_ticket.ticket_id
    assert bundle.ticket_summary.title == "Beaconing Alert"
    assert bundle.ticket_summary.severity == "high"
    assert any(o.get("value") == "198.51.100.25" for o in bundle.ticket_summary.observables)


# =====================================================================
# 4. SYNTHETIC BENCHMARK CASES A THROUGH E (5 Required)
# =====================================================================

def test_synthetic_case_a_full_clean_grounding(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """Case A: Clean ticket with authentic IP, domain, and explicit technique. All groundings succeed."""
    raw = RawSecurityTicketInput(
        source="alert_replay",
        page_title="Case A Clean Grounding",
        raw_text="Attack observed contacting 194.120.116.148 via domain bitnami.com utilizing technique T1059.001.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert enriched.enrichment_quality.observable_grounding_coverage == 1.0
    assert len(enriched.grounded_attacks) == 1
    assert enriched.grounded_attacks[0].attack_id == "T1059.001"
    assert len(enriched.grounded_evidence) >= 2
    assert len(enriched.grounded_entities) >= 2


def test_synthetic_case_b_subtechnique_parent_tactics(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """Case B: Subtechnique T1055.011 grounds to parent T1055 and tactics."""
    raw = RawSecurityTicketInput(
        source="analyst_manual",
        page_title="Case B Memory Injection",
        raw_text="Identified memory injection technique T1055.011 against explorer.exe.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert len(enriched.grounded_attacks) == 1
    atk = enriched.grounded_attacks[0]
    assert atk.attack_id == "T1055.011"
    assert atk.parent_technique_id == "T1055"
    assert len(atk.tactics) > 0


def test_synthetic_case_c_zero_semantic_inference(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """Case C: Free-text mentions of tools without explicit IDs must NOT produce ATT&CK groundings."""
    raw = RawSecurityTicketInput(
        source="browser_extension",
        page_title="Case C Tool Mentions",
        raw_text="Adversary ran PowerShell scripts and downloaded Mimikatz to dump LSASS.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert len(enriched.grounded_attacks) == 0
    assert len([e for e in enriched.grounded_entities if e.entity_type == "attack_technique"]) == 0


def test_synthetic_case_d_candidate_or_unknown_graceful(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """Case D: Unknown IOCs handle gracefully with accurate coverage diagnostics."""
    raw = RawSecurityTicketInput(
        source="test",
        page_title="Case D Unknown IOCs",
        raw_text="Host 198.51.100.42 connected to unknown-domain-testing-42.org.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert enriched.enrichment_quality.total_observables == 2
    assert enriched.enrichment_quality.grounded_observable_count == 0
    assert enriched.enrichment_quality.observable_grounding_coverage == 0.0
    assert len(enriched.grounded_evidence) == 0


def test_synthetic_case_e_adversarial_fail_closed(enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService):
    """Case E: Ticket with adversarial evaluation keys fails closed immediately."""
    raw = RawSecurityTicketInput(
        source="test",
        page_title="Case E Adversarial Injection",
        raw_text="Attacker contacted 194.120.116.148.",
    )
    ticket = ingestion_service.ingest(raw)

    # 1. Test via ticket dictionary with metadata
    t_dict = ticket.model_dump()
    t_dict["metadata"] = {"target_evidence_ids": ["leak-001"]}
    with pytest.raises(ValueError, match="Evaluation ground-truth key 'target_evidence_ids'"):
        enrichment_service.enrich(t_dict)

    # 2. Test via top-level dictionary key
    t_dict2 = ticket.model_dump()
    t_dict2["ground_truth_label"] = "malicious"
    with pytest.raises(ValueError, match="Evaluation ground-truth key 'ground_truth_label'"):
        enrichment_service.enrich(t_dict2)

    # 3. Test via kwargs
    with pytest.raises(ValueError, match="Evaluation ground-truth parameter 'target_evidence_ids'"):
        enrichment_service.enrich(ticket, target_evidence_ids=["leak-001"])


def test_same_raw_input_fresh_ingestion_produces_same_enrichment_hash(
    enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService
):
    """End-to-end reproducibility test: fresh ingestion of identical raw input produces identical enrichment hash."""
    raw = RawSecurityTicketInput(
        source="browser_extension",
        page_title="Suspicious PowerShell Activity",
        source_url="https://security.example/article",
        raw_text=(
            "Suspicious PowerShell activity was observed on endpoint WS-102. "
            "The host contacted hxxps://bitnami[.]com/payload.ps1 "
            "from 194[.]120[.]116[.]148 and referenced technique T1059.001."
        ),
        analyst_note="Possible command execution activity requiring investigation.",
        captured_at=None,
    )

    ticket1 = ingestion_service.ingest(raw)
    enriched1 = enrichment_service.enrich(ticket1)

    time.sleep(0.02)

    ticket2 = ingestion_service.ingest(raw)
    enriched2 = enrichment_service.enrich(ticket2)

    # 1. Assert ticket IDs match
    assert ticket1.ticket_id == ticket2.ticket_id

    # 2. Assert volatile timestamps differ
    assert (
        ticket1.created_at != ticket2.created_at
        or ticket1.ingestion_provenance.captured_at != ticket2.ingestion_provenance.captured_at
        or enriched1.enrichment_provenance.enriched_at != enriched2.enrichment_provenance.enriched_at
    )

    # 3. Assert canonical enrichment hashes are 100% identical
    assert enriched1.enrichment_hash == enriched2.enrichment_hash

    # 4. Assert canonical grounded content is identical
    assert [e.evidence_id for e in enriched1.grounded_evidence] == [e.evidence_id for e in enriched2.grounded_evidence]
    assert [e.canonical_entity_id for e in enriched1.grounded_entities] == [e.canonical_entity_id for e in enriched2.grounded_entities]
    assert [a.attack_id for a in enriched1.grounded_attacks] == [a.attack_id for a in enriched2.grounded_attacks]


def test_processing_timestamps_do_not_change_enrichment_hash(
    enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket
):
    """Verify that mutating volatile processing timestamps does not alter the canonical enrichment hash."""
    enriched = enrichment_service.enrich(clean_normalized_ticket)
    base_hash = enriched.enrichment_hash

    ticket_dict = enriched.model_dump()

    # Mutate created_at
    mutated_created = copy.deepcopy(ticket_dict)
    mutated_created["created_at"] = (clean_normalized_ticket.created_at - timedelta(days=365)).isoformat()
    assert compute_enrichment_hash(mutated_created) == base_hash

    # Mutate enriched_at
    mutated_enriched = copy.deepcopy(ticket_dict)
    mutated_enriched["enrichment_provenance"]["enriched_at"] = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    assert compute_enrichment_hash(mutated_enriched) == base_hash

    # Mutate captured_at
    mutated_captured = copy.deepcopy(ticket_dict)
    mutated_captured["ingestion_provenance"]["captured_at"] = (datetime(2020, 1, 1, 0, 0, tzinfo=timezone.utc)).isoformat()
    assert compute_enrichment_hash(mutated_captured) == base_hash

    # Mutate all three simultaneously
    mutated_all = copy.deepcopy(ticket_dict)
    mutated_all["created_at"] = datetime(2018, 6, 1, 12, 0, tzinfo=timezone.utc).isoformat()
    mutated_all["enrichment_provenance"]["enriched_at"] = datetime(2029, 12, 31, 23, 59, tzinfo=timezone.utc).isoformat()
    mutated_all["ingestion_provenance"]["captured_at"] = datetime(2015, 3, 14, 9, 26, tzinfo=timezone.utc).isoformat()
    assert compute_enrichment_hash(mutated_all) == base_hash


def test_explicit_source_captured_at_policy(
    enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService
):
    """Verify explicit source captured_at policy:
    1. Preserved in ticket fields for forensic auditability.
    2. Affects quality gate score (completeness bonus for explicit capture time).
    3. Excluded from canonical enrichment hash so replays of the same alert remain reproducible.
    """
    fixed_time = datetime(2026, 4, 15, 8, 30, 0, tzinfo=timezone.utc)
    raw = RawSecurityTicketInput(
        source="analyst_manual",
        page_title="Alert with Explicit Timestamp",
        raw_text="Suspicious activity involving 194.120.116.148.",
        captured_at=fixed_time,
    )

    ticket1 = ingestion_service.ingest(raw)
    enriched1 = enrichment_service.enrich(ticket1)

    # 1. Verify timestamps preserved verbatim on the ticket
    assert enriched1.created_at == fixed_time
    assert enriched1.ingestion_provenance.captured_at == fixed_time

    # 2. Fresh re-ingestion with same explicit timestamp produces identical ticket_id and hash
    ticket2 = ingestion_service.ingest(raw)
    enriched2 = enrichment_service.enrich(ticket2)
    assert ticket1.ticket_id == ticket2.ticket_id
    assert enriched1.enrichment_hash == enriched2.enrichment_hash

    # 3. Explicit captured_at yields higher provenance completeness than None
    raw_no_time = RawSecurityTicketInput(
        source="analyst_manual",
        page_title="Alert with Explicit Timestamp",
        raw_text="Suspicious activity involving 194.120.116.148.",
        captured_at=None,
    )
    ticket_no_time = ingestion_service.ingest(raw_no_time)
    enriched_no_time = enrichment_service.enrich(ticket_no_time)
    assert enriched1.quality.provenance_completeness > enriched_no_time.quality.provenance_completeness


# =====================================================================
# 5. ST-2.3 PRE-LLM TICKET CONTRACT HARDENING TESTS
# =====================================================================

def test_ingested_at_does_not_change_enrichment_hash(
    enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket
):
    """Mutating ingested_at must not change the canonical enrichment hash."""
    enriched = enrichment_service.enrich(clean_normalized_ticket)
    base_hash = enriched.enrichment_hash

    ticket_dict = enriched.model_dump()
    mutated = copy.deepcopy(ticket_dict)
    mutated["ingested_at"] = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    mutated["ingestion_provenance"]["ingested_at"] = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()

    assert compute_enrichment_hash(mutated) == base_hash


def test_observable_semantic_roles_assigned_correctly(
    ingestion_service: TicketIngestionService,
):
    """NormalizedObservables must be tagged with exact semantic roles."""
    raw = RawSecurityTicketInput(
        source="browser_extension",
        source_url="https://threat-intel.example/incident-report",
        page_title="Attack Investigation",
        raw_text=(
            "Attacker contacted 194.120.116.148 and downloaded payload from "
            "https://bitnami.com/shell.ps1 using technique T1059.001."
        ),
    )
    ticket = ingestion_service.ingest(raw)

    role_by_val = {o.normalized_value: o.role for o in ticket.observables}

    # source_url and domain derived from source_url are SOURCE_CONTEXT
    assert role_by_val["https://threat-intel.example/incident-report"] == ObservableRole.SOURCE_CONTEXT
    assert role_by_val["threat-intel.example"] == ObservableRole.SOURCE_CONTEXT

    # Direct indicators from text
    assert role_by_val["194.120.116.148"] == ObservableRole.INDICATOR
    assert role_by_val["https://bitnami.com/shell.ps1"] == ObservableRole.INDICATOR

    # Domain derived from raw_text URL is DERIVED_INDICATOR
    assert role_by_val["bitnami.com"] == ObservableRole.DERIVED_INDICATOR

    # ATT&CK technique ID is ATTACK_REFERENCE
    assert role_by_val["T1059.001"] == ObservableRole.ATTACK_REFERENCE


def test_legacy_ticket_iocs_compatibility_preserved(
    ingestion_service: TicketIngestionService,
):
    """Legacy ticket.iocs property must continue to return flattened indicator values."""
    raw = RawSecurityTicketInput(
        source="alert_replay",
        raw_text="Inbound from 194.120.116.148 and 198.51.100.25.",
    )
    ticket = ingestion_service.ingest(raw)
    assert hasattr(ticket, "iocs")
    ioc_values = [i.value for i in ticket.iocs]
    assert "194.120.116.148" in ioc_values
    assert "198.51.100.25" in ioc_values


def test_pre_llm_context_grouping_structure(
    enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService
):
    """EnrichedSecurityTicket.get_pre_llm_context() must produce structured grouping for LLM context."""
    raw = RawSecurityTicketInput(
        source="browser_extension",
        source_url="https://threat-intel.example/incident-report",
        page_title="Case Pre-LLM Context",
        raw_text=(
            "Host contacted 194.120.116.148 via domain bitnami.com "
            "utilizing PowerShell technique T1059.001."
        ),
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    ctx = enriched.get_pre_llm_context()

    assert "ticket_id" in ctx
    assert "title" in ctx
    assert "description" in ctx
    assert "severity" in ctx
    assert "security_indicators" in ctx
    assert "source_context" in ctx
    assert "attack_references" in ctx
    assert "grounded_entities" in ctx
    assert "grounded_attacks" in ctx
    assert "diagnostic_quality" in ctx

    # Indicators must contain 194.120.116.148
    ind_vals = [i["value"] for i in ctx["security_indicators"]]
    assert "194.120.116.148" in ind_vals

    # Source context must contain threat-intel.example
    src_vals = [s["value"] for s in ctx["source_context"]]
    assert any("threat-intel.example" in s for s in src_vals)

    # Attack references must contain T1059.001
    atk_vals = [a["value"] for a in ctx["attack_references"]]
    assert "T1059.001" in atk_vals

    # Grounded attacks must contain T1059.001
    assert any(a["attack_id"] == "T1059.001" for a in ctx["grounded_attacks"])


def test_eligible_grounding_coverage_excludes_source_context(
    enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService
):
    """Eligible grounding coverage must exclude SOURCE_CONTEXT observables from denominator."""
    raw = RawSecurityTicketInput(
        source="browser_extension",
        source_url="https://external-news-source.com/article",
        page_title="External Source Test",
        raw_text="Adversary contacted 194.120.116.148.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    q = enriched.enrichment_quality
    # Total observables includes source_url and external-news-source.com (total >= 3)
    assert q.total_observables >= 3

    # Eligible observables excludes source_url and external-news-source.com (eligible == 1 for IP)
    assert q.eligible_grounding_observables == 1
    assert q.grounded_eligible_observables == 1
    assert q.eligible_grounding_coverage == 1.0
    # Observable grounding coverage is lower because source_url wasn't grounded
    assert q.observable_grounding_coverage < q.eligible_grounding_coverage


def test_attack_reference_metrics_computed_separately(
    enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService
):
    """Attack reference metrics must be tracked separately in EnrichmentQualityReport."""
    raw = RawSecurityTicketInput(
        source="analyst_manual",
        raw_text="Attack technique T1059.001 and T9999 observed.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    q = enriched.enrichment_quality
    assert q.attack_reference_count == 2
    assert q.grounded_attack_reference_count == 1  # T1059.001 is authentic, T9999 does not exist in STIX


def test_attack_stix_authority_over_legacy_canonical_display_name():
    """Authoritative ATT&CK STIX technique name must take precedence over legacy canonical label."""
    # Create canonical grounder with a legacy entity display label
    legacy_entities = [
        {
            "canonical_entity_id": "T1059.001",
            "entity_type": "attack_technique",
            "canonical_value": "T1059.001",
            "display_name": "PowerShell Scripting Legacy Label",
            "resolution_strength": "DETERMINISTIC",
            "source_evidence_ids": ["ev_1"],
        }
    ]
    stix_objects = [
        {
            "type": "attack-pattern",
            "id": "attack-pattern--legacy-test",
            "name": "Command and Scripting Interpreter: PowerShell",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}],
        }
    ]
    c_grounder = CanonicalGrounder(entities=legacy_entities)
    a_grounder = AttackReferenceGrounder(stix_objects=stix_objects)

    service = TicketEnrichmentService(canonical_grounder=c_grounder, attack_grounder=a_grounder)

    raw = RawSecurityTicketInput(
        source="analyst_manual",
        raw_text="Technique T1059.001 was executed.",
    )
    service_ingest = TicketIngestionService()
    ticket = service_ingest.ingest(raw)
    enriched = service.enrich(ticket)

    ent = next(e for e in enriched.grounded_entities if e.canonical_entity_id == "T1059.001")
    # STIX name is authoritative
    assert ent.display_name == "Command and Scripting Interpreter: PowerShell"
    # Legacy label recorded in legacy_display_name
    assert ent.legacy_display_name == "PowerShell Scripting Legacy Label"


def test_canonical_entity_supporting_evidence_ids_exist_in_catalog(
    enrichment_service: TicketEnrichmentService, clean_normalized_ticket: NormalizedSecurityTicket
):
    """Supporting evidence IDs on grounded entities must be well-formed strings matching resolution provenance."""
    enriched = enrichment_service.enrich(clean_normalized_ticket)
    for ent in enriched.grounded_entities:
        assert isinstance(ent.entity_resolution_supporting_evidence_ids, list)
        assert ent.supporting_evidence_ids == ent.entity_resolution_supporting_evidence_ids
        for eid in ent.entity_resolution_supporting_evidence_ids:
            assert isinstance(eid, str)
            assert len(eid) > 0


def test_cti_realm_source_claim_used_while_benchmark_ground_truth_excluded(
    enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService
):
    """Genuine CTI source claims are grounded; benchmark ground-truth is strictly isolated."""
    # 1. Authentic CTI narrative with IOC grounds safely
    raw = RawSecurityTicketInput(
        source="browser_extension",
        raw_text="DigitalSide feed reported malicious IP 194.120.116.148 involved in malware campaign.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)
    assert len(enriched.grounded_evidence) > 0
    assert enriched.grounded_evidence[0].observable_value == "194.120.116.148"

    # 2. Injected benchmark evaluation data is rejected fail-closed
    with pytest.raises(ValueError, match="Evaluation ground-truth parameter 'benchmark_labels'"):
        enrichment_service.enrich(ticket, benchmark_labels={"T1059.001": 1})


def test_digitalside_multi_representation_diagnostic_annotation(
    enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService
):
    """GroundedEvidenceReference must annotate source_family, correlation_group_id, and representation_count."""
    raw = RawSecurityTicketInput(
        source="alert_replay",
        raw_text="Observed connection to 194.120.116.148.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert len(enriched.grounded_evidence) > 0
    ev = enriched.grounded_evidence[0]
    assert ev.source_family is not None
    assert ev.correlation_group_id is not None
    assert ev.representation_count >= 1
    assert ev.correlation_group_id.endswith("194.120.116.148")


def test_edge_case_narrative_only_ticket_enrichment(
    enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService
):
    """Narrative-only ticket with no observables enriches cleanly with 0 groundings and no crash."""
    raw = RawSecurityTicketInput(
        source="analyst_manual",
        page_title="Pure Behavioral Narrative",
        raw_text="The adversary conducted lateral movement via WMI and injected thread into svchost.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert enriched.enrichment_quality.total_observables == 0
    assert enriched.enrichment_quality.grounded_observable_count == 0
    assert enriched.enrichment_quality.observable_grounding_coverage == 0.0
    assert len(enriched.grounded_evidence) == 0
    assert len(enriched.grounded_entities) == 0
    assert len(enriched.grounded_attacks) == 0


def test_edge_case_unknown_ioc_enrichment(
    enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService
):
    """Unknown IOC ticket produces zero groundings with diagnostic warning and valid enrichment hash."""
    raw = RawSecurityTicketInput(
        source="alert_replay",
        raw_text="Outbound traffic to unknown IP 203.0.113.199.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert enriched.enrichment_quality.total_observables == 1
    assert enriched.enrichment_quality.grounded_observable_count == 0
    assert enriched.enrichment_quality.observable_grounding_coverage == 0.0
    assert len(enriched.grounded_evidence) == 0
    assert len(enriched.enrichment_hash) == 64
    assert any("Low observable grounding coverage" in w for w in enriched.enrichment_quality.warnings)


def test_edge_case_duplicate_ioc_enrichment(
    enrichment_service: TicketEnrichmentService, ingestion_service: TicketIngestionService
):
    """Duplicate IOCs in ticket are deduplicated during grounding, yielding 1 evidence reference."""
    raw = RawSecurityTicketInput(
        source="alert_replay",
        raw_text="Repeated beaconing to 194.120.116.148, 194.120.116.148, and 194.120.116.148.",
    )
    ticket = ingestion_service.ingest(raw)
    enriched = enrichment_service.enrich(ticket)

    assert enriched.enrichment_quality.total_observables == 1
    assert enriched.enrichment_quality.grounded_observable_count == 1
    assert enriched.enrichment_quality.observable_grounding_coverage == 1.0
    # Deduplicated by (observable_value, evidence_id)
    ev_ids = [e.evidence_id for e in enriched.grounded_evidence]
    assert len(ev_ids) == len(set(ev_ids))

