"""AW09-WP02A.5-A5.2 — Grounded Behavioral Entity Linking & KG V2 Seed Traversal Tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend.application.integration.runtime_graph_loader import RuntimeGraphLoader
from backend.graph.knowledge_graph_builder import EvaluationLabelStore
from backend.tickets.enrichment.behavioral_entity_linker import (
    BehavioralEntityLinker,
    CandidateChannel,
    CandidateOutcome,
    run_behavioral_linking_and_v2_traversal,
)
from backend.tickets.ticket_models import IngestionProvenance, NormalizedSecurityTicket, QualityStatus, TicketQualityReport

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_ticket(tid: str, title: str, content: str, *, norm_meta: dict | None = None) -> NormalizedSecurityTicket:
    import hashlib

    return NormalizedSecurityTicket(
        ticket_id=tid,
        title=title,
        description=content,
        raw_text=content,
        severity="medium",
        observables=[],
        mitre_mapping=[],
        quality=TicketQualityReport(
            status=QualityStatus.PASS,
            quality_score=0.9,
            completeness_score=0.9,
            observable_validity_score=1.0,
            content_signal_score=0.8,
            provenance_completeness=1.0,
            quality_gate_passed=True,
        ),
        ingestion_provenance=IngestionProvenance(
            ingestion_source="dev_diagnostic_fixture",
            raw_content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        ),
        normalization_metadata=norm_meta or {},
    )


def test_01_b0_v2_alias_and_metadata_integrity():
    RuntimeGraphLoader.reset_cache()
    g2 = RuntimeGraphLoader.load_v2_runtime_graph(repo_root=REPO_ROOT)
    generic_terms = {"windows", "linux", "macos", "network devices", "cloud", "saas", "iaas", "containers"}
    for n in g2.nodes.values():
        if getattr(n, "entity_type", None) in ("attack_technique", "attack_tactic"):
            for a in (n.aliases or []):
                assert a.strip().lower() not in generic_terms
        if n.node_type.value == "canonical_entity":
            s = json.dumps({"meta": n.metadata, "aliases": n.aliases}).lower()
            assert "benchmark_ground_truth" not in s


def test_02_explicit_valid_attack_id_links_and_traverses_v2():
    t = _make_ticket("DEV-EXPLICIT-01", "Suspicious PowerShell Script", "Observed execution matching T1059.001.")
    res = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT)
    assert res["stage_lineage_flags"]["behavioral_link_accepted"] is True
    assert res["stage_lineage_flags"]["kg_seed_generated"] is True
    assert res["stage_lineage_flags"]["graph_path_traversed"] is True
    assert "entity:attack_technique:T1059.001" in res["actual_graph_seed_ids"]
    assert any(l["candidate_generation_channel"] == CandidateChannel.EXPLICIT_ATTACK_ID.value for l in res["accepted_links"])
    # Must never claim downstream fusion/LLM stages occurred
    assert res["stage_lineage_flags"]["evidence_selected_by_fusion"] is False
    assert res["stage_lineage_flags"]["evidence_serialized_to_llm"] is False


def test_03_natural_language_behavioral_description_without_attack_id_traverses_v2():
    t = _make_ticket(
        "DEV-NL-01",
        "Registry Run Key Persistence",
        "Adversary modified Windows Registry RunOnce startup keys to maintain persistence across system reboots.",
    )
    res = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT)
    assert res["stage_lineage_flags"]["behavioral_link_accepted"] is True
    assert res["stage_lineage_flags"]["kg_seed_generated"] is True
    assert res["stage_lineage_flags"]["graph_path_traversed"] is True
    assert any(l["candidate_generation_channel"] == CandidateChannel.CONTEXT_AWARE_BEHAVIORAL.value for l in res["accepted_links"])
    assert len(res["traversed_edges"]) > 0
    # Score semantics explicitly documented as heuristic, not probability
    assert res["accepted_links"][0]["score_semantics"] == "DETERMINISTIC_HEURISTIC_RELEVANCE_NOT_PROBABILITY"


def test_04_generic_platform_only_input_abstains():
    t = _make_ticket("DEV-GENERIC-01", "Windows Host Network", "Windows server network connection traffic activity observed.")
    res = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT)
    assert res["accepted_links"] == []
    assert res["actual_graph_seed_ids"] == []
    assert any(r["acceptance_decision"] == CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value for r in res["rejected_links"])


def test_05_negated_behavior_abstains():
    t = _make_ticket(
        "DEV-NEG-01",
        "False Positive Alert",
        "User did not execute PowerShell T1059.001; no evidence of malicious activity, ruled out as benign.",
    )
    res = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT)
    assert res["accepted_links"] == []
    assert res["actual_graph_seed_ids"] == []
    assert any(r["acceptance_decision"] == CandidateOutcome.NEGATED_OR_HYPOTHETICAL.value for r in res["rejected_links"])


def test_06_hypothetical_or_instructional_behavior_abstains():
    t = _make_ticket(
        "DEV-HYP-01",
        "Tabletop Exercise Scenario",
        "For example, if an attacker were to use T1059.001 during a simulation, how would we detect it?",
    )
    res = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT)
    assert res["accepted_links"] == []
    assert res["actual_graph_seed_ids"] == []
    assert any(r["acceptance_decision"] == CandidateOutcome.NEGATED_OR_HYPOTHETICAL.value for r in res["rejected_links"])


def test_07_benign_or_insufficient_description_abstains():
    t = _make_ticket("DEV-BENIGN-01", "Laptop Keyboard Issue", "Employee requested replacement keyboard for office laptop.")
    res = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT)
    assert res["accepted_links"] == []
    assert res["actual_graph_seed_ids"] == []
    assert all(
        r["acceptance_decision"] in (CandidateOutcome.NO_CANDIDATE.value, CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value)
        for r in res["rejected_links"]
    )


def test_08_invalid_or_inactive_attack_id_rejected():
    t = _make_ticket("DEV-INVALID-01", "Unknown Technique", "Alert references nonexistent T9999 and inactive identity.")
    res = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT)
    assert res["accepted_links"] == []
    assert any(r["acceptance_decision"] == CandidateOutcome.INACTIVE_OR_INVALID_IDENTITY.value for r in res["rejected_links"])


def test_09_ambiguous_candidates_not_promoted_to_seeds():
    # Force narrow ambiguity margin to verify ambiguity abstention
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT, accept_threshold=0.10, ambiguity_margin=0.99)
    t = _make_ticket(
        "DEV-AMBIG-01",
        "Suspicious Script and Archive",
        "Adversary executed malicious script interpreter and compressed staged archive files.",
    )
    res = linker.link_ticket(t)
    assert res["accepted_links"] == []
    assert res["accepted_seed_node_ids"] == []
    assert any(r["acceptance_decision"] == CandidateOutcome.AMBIGUOUS_CANDIDATE.value for r in res["rejected_links"])


def test_10_legitimate_non_stix_canonical_entity_links():
    t = _make_ticket("DEV-NONSTIX-01", "Credential Dumping Tool", "Detected Mimikatz execution in memory.")
    res = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT)
    assert any(l["canonical_graph_node_id"] == "entity:tool:S0002" for l in res["accepted_links"])


def test_11_prohibited_benchmark_input_rejected():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    with pytest.raises(TypeError):
        linker.link_ticket(EvaluationLabelStore())  # type: ignore[arg-type]

    bad_t = _make_ticket("DEV-LEAK-01", "Leak", "Leak", norm_meta={"expected_attack_ids": ["T1059"]})
    with pytest.raises(ValueError, match="Prohibited evaluation key"):
        linker.link_ticket(bad_t)


def test_12_f01_dotted_identifiers_whitespace_newlines_and_exact_offsets():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    title = "  Alert: powershell.exe on 192.0.2.10  "
    desc = "\n  Host contacted evil.example.com and ran powershell.exe matching T1059.001 v1.2.3.\n"
    t = _make_ticket("DEV-F01-01", title, desc)
    res = linker.link_ticket(t)
    spans = res["extracted_observations"]
    assert len(spans) >= 2
    for sp in spans:
        src = title if sp["source_field"] == "title" else desc
        assert src[sp["start"]:sp["end"]] == sp["text"]
        assert sp["text"] == sp["text"].strip()
    assert any("powershell.exe" in sp["text"] and "192.0.2.10" in sp["text"] for sp in spans if sp["source_field"] == "title")
    assert any("evil.example.com" in sp["text"] and "T1059.001" in sp["text"] for sp in spans if sp["source_field"] == "description")


def test_13_f02_entity_mention_vs_observed_execution_and_generic_tool():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    t_inv = _make_ticket(
        "DEV-F02-INV",
        "Software Inventory",
        "Mimikatz is installed in the standard IT admin package and PowerShell is installed on workstations.",
    )
    res_inv = linker.link_ticket(t_inv)
    assert res_inv["accepted_links"] == []
    assert any(
        c["acceptance_decision"] == CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value
        for c in res_inv["all_candidates"]
    )

    t_exec = _make_ticket(
        "DEV-F02-EXEC",
        "Tool Execution",
        "Detected Mimikatz execution in memory.",
    )
    res_exec = linker.link_ticket(t_exec)
    accepted_s0002 = [l for l in res_exec["accepted_links"] if l["canonical_graph_node_id"] == "entity:tool:S0002"]
    assert accepted_s0002
    assert accepted_s0002[0]["source_provenance"]["provenance_tier"] == "OBSERVED_ENTITY_IDENTITY"


def test_14_f03_authoritative_stix_provenance_on_all_attack_candidates():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    t = _make_ticket(
        "DEV-F03-01",
        "PowerShell Execution",
        "Adversary executed powershell.exe -EncodedCommand to run T1059.001.",
    )
    res = linker.link_ticket(t)
    attack_cands = [
        c for c in res["all_candidates"]
        if str(c.get("canonical_graph_node_id", "")).startswith("entity:attack_")
    ]
    assert attack_cands
    for c in attack_cands:
        prov = c["source_provenance"]
        assert "canonical_identity_provenance" in prov
        auth = prov.get("authoritative_stix_provenance")
        assert auth and auth.get("source_record_id", "").startswith("attack-pattern--")
        assert auth.get("source_file") == "enterprise-attack.json"
        assert len(auth.get("source_record_hash", "")) == 64


def test_15_f04_platform_incompatibility_and_unknown_telemetry():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    t_linux = _make_ticket(
        "DEV-F04-LINUX",
        "Linux Registry Alert",
        "On Ubuntu Linux host, process checked Registry RunOnce startup keys.",
    )
    res_linux = linker.link_ticket(t_linux)
    t1547_cands = [c for c in res_linux["all_candidates"] if c["canonical_graph_node_id"] == "entity:attack_technique:T1547.001"]
    assert t1547_cands
    assert t1547_cands[0]["contextual_acceptance"]["platform_compatibility"] is False
    assert t1547_cands[0]["acceptance_decision"] != CandidateOutcome.ACCEPTED_GROUNDED_LINK.value

    t_unknown = _make_ticket(
        "DEV-F04-UNK",
        "Persistence",
        "Adversary modified Windows Registry RunOnce startup keys to maintain persistence.",
    )
    res_unknown = linker.link_ticket(t_unknown)
    t1547_unk = [c for c in res_unknown["all_candidates"] if c["canonical_graph_node_id"] == "entity:attack_technique:T1547.001"]
    assert t1547_unk
    assert t1547_unk[0]["contextual_acceptance"]["telemetry_compatibility"] in ("UNKNOWN", True)


def test_16_f05_cross_span_contradiction_and_negated_distinct_positive():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    t_contra = _make_ticket(
        "DEV-F05-CONTRA",
        "PowerShell Execution",
        "Detected powershell.exe execution. Correction: no PowerShell execution occurred; false positive.",
    )
    res_contra = linker.link_ticket(t_contra)
    assert "entity:attack_technique:T1059.001" in res_contra["conflicted_abstained_node_ids"]
    assert not any(l["canonical_graph_node_id"] == "entity:attack_technique:T1059.001" for l in res_contra["accepted_links"])

    t_mixed = _make_ticket(
        "DEV-F05-MIXED",
        "Persistence Alert",
        "No PowerShell execution occurred. Adversary modified Windows Registry RunOnce startup keys to maintain persistence.",
    )
    res_mixed = linker.link_ticket(t_mixed)
    accepted_ids = {l["canonical_graph_node_id"] for l in res_mixed["accepted_links"]}
    assert "entity:attack_technique:T1059.001" not in accepted_ids
    assert "entity:attack_technique:T1547.001" in accepted_ids


def test_17_f05_ioc_grounding_and_mismatched_enriched_ticket_id():
    from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService

    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    svc = TicketEnrichmentService()
    t1 = _make_ticket("DEV-F05-T1", "Registry Alert", "Modified Windows Registry RunOnce keys.")
    t2 = _make_ticket("DEV-F05-T2", "Other Alert", "Other content.")
    enriched_t2 = svc.enrich(t2)

    with pytest.raises(ValueError, match="ENRICHED_TICKET_ID_MISMATCH"):
        linker.link_ticket(t1, enriched_ticket=enriched_t2)

    from backend.tickets.ticket_models import NormalizedObservable

    t_ioc = _make_ticket("DEV-F05-IOC", "Alert", "Benign narrative without IOC.")
    t_ioc.observables.append(
        NormalizedObservable(
            type="ipv4",
            raw_value="198.51.100.42",
            normalized_value="198.51.100.42",
            extraction_source="submitted",
        )
    )
    res_ioc = run_behavioral_linking_and_v2_traversal(t_ioc, repo_root=REPO_ROOT, linker=linker, enrichment_service=svc)
    assert any(c["acceptance_reason"] == "IOC_NOT_GROUNDED_IN_TICKET_SPANS" for c in res_ioc["rejected_links"])


def test_18_f05_nested_prohibited_evaluation_key_rejected():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    bad_nested = _make_ticket(
        "DEV-F05-NESTED",
        "Alert",
        "Alert text",
        norm_meta={"outer": {"inner": [{"expected_attack_ids": ["T1059"]}]}},
    )
    with pytest.raises(ValueError, match="Prohibited evaluation key"):
        linker.link_ticket(bad_nested)


def test_19_f06_resolved_vs_missing_seeds_and_verified_evidence_paths():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    t = _make_ticket(
        "DEV-F06-01",
        "Registry Run Key Persistence",
        "Adversary modified Windows Registry RunOnce startup keys to maintain persistence across system reboots.",
    )
    res = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT, linker=linker)
    sr = res["seed_resolution"]
    assert "entity:attack_technique:T1547.001" in sr["requested_behavioral_seeds"]
    assert "entity:attack_technique:T1547.001" in sr["resolved_behavioral_seeds"]
    assert sr["actual_traversal_start_nodes"]
    assert res["behavioral_seed_evidence_paths"]
    first_path = res["behavioral_seed_evidence_paths"][0]
    assert first_path["originating_seed_id"] == "entity:attack_technique:T1547.001"
    assert first_path["hop_count"] >= 1
    assert first_path["edge_ids"]
    assert first_path["relation_types"]
    assert first_path["graph_scopes"]


def test_20_f06_empty_or_abstained_traversal_reason():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    t = _make_ticket(
        "DEV-F06-ABSTAIN",
        "Unusual Activity",
        "Something strange happened on a server yesterday.",
    )
    res = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT, linker=linker)
    assert res["seed_resolution"]["actual_traversal_start_nodes"] == []
    assert res["empty_or_failed_traversal_reason"] is not None
    assert res["behavioral_seed_evidence_paths"] == []


def test_21_r2_f01_numeric_sentence_boundary_and_raw_text_field_label():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    desc = "Observed T1059.001. Correction: no execution occurred."
    t = _make_ticket("DEV-R2-F01-NUM", "", desc)
    res = linker.link_ticket(t)
    spans = res["extracted_observations"]
    assert len(spans) == 2
    assert spans[0]["source_field"] == "description"
    assert desc[spans[0]["start"]:spans[0]["end"]] == "Observed T1059.001"
    assert spans[1]["source_field"] == "description"
    assert desc[spans[1]["start"]:spans[1]["end"]] == "Correction: no execution occurred"
    assert res["accepted_links"] == []

    t_contra = _make_ticket(
        "DEV-R2-F01-CONTRA", "",
        "Observed execution of T1059.001. Correction: no T1059.001 execution occurred.",
    )
    res_contra = linker.link_ticket(t_contra)
    assert len(res_contra["extracted_observations"]) == 2
    assert "entity:attack_technique:T1059.001" in res_contra["conflicted_abstained_node_ids"]
    assert res_contra["accepted_links"] == []

    # Raw-text fallback must be labeled source_field == "raw_text", not "description"
    from types import SimpleNamespace
    t_raw = SimpleNamespace(
        ticket_id="DEV-R2-F01-RAW",
        title="",
        description=None,
        raw_text="Adversary executed powershell.exe.",
        observables=[],
        normalization_metadata={},
    )
    res_raw = linker.link_ticket(t_raw)  # type: ignore[arg-type]
    assert len(res_raw["extracted_observations"]) == 1
    sp = res_raw["extracted_observations"][0]
    assert sp["source_field"] == "raw_text"
    assert t_raw.raw_text[sp["start"]:sp["end"]] == sp["text"]
    assert res_raw["source_text_fingerprints"]["body_source_field"] == "raw_text"


def test_22_r2_f02_analyst_search_documentation_and_reference_only_rejected():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    t_search = _make_ticket(
        "DEV-R2-F02-SEARCH",
        "Analyst Activity",
        "The analyst executed a search for PowerShell documentation.",
    )
    res_search = linker.link_ticket(t_search)
    assert res_search["accepted_links"] == []
    assert any(
        c["acceptance_decision"] == CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value
        for c in res_search["all_candidates"]
    )

    # Explicit ATT&CK reference without observed execution is preserved as reference, not promoted
    t_ref = _make_ticket(
        "DEV-R2-F02-REF",
        "Documentation",
        "Reference: T1059.001 in MITRE ATT&CK documentation.",
    )
    res_ref = linker.link_ticket(t_ref)
    assert res_ref["accepted_links"] == []
    ref_cands = [c for c in res_ref["all_candidates"] if c["authoritative_external_id"] == "T1059.001"]
    assert ref_cands
    assert ref_cands[0]["source_provenance"]["provenance_tier"] == "EXPLICIT_ATTACK_REFERENCE"
    assert ref_cands[0]["acceptance_decision"] == CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value

    # Telemetry must be UNKNOWN unless explicit ticket telemetry metadata is provided
    t_nl = _make_ticket(
        "DEV-R2-F02-TEL",
        "Registry Run Key Persistence",
        "Adversary modified Windows Registry RunOnce startup keys to maintain persistence across system reboots.",
    )
    res_nl = linker.link_ticket(t_nl)
    assert res_nl["accepted_links"]
    assert res_nl["accepted_links"][0]["contextual_acceptance"]["telemetry_compatibility"] == "UNKNOWN"

    # Explicit telemetry_compatibility=False must reject
    t_tel_bad = _make_ticket(
        "DEV-R2-F02-TELBAD",
        "Registry Run Key Persistence",
        "Adversary modified Windows Registry RunOnce startup keys to maintain persistence across system reboots.",
        norm_meta={"telemetry_compatibility": False},
    )
    res_tel_bad = linker.link_ticket(t_tel_bad)
    assert res_tel_bad["accepted_links"] == []


def test_23_r2_f03_observable_seed_bypass_closed_with_matching_graph_evidence():
    from backend.graph.expansion.graph_expansion_service import GraphExpansionService
    from backend.graph.graph_schema import (
        CanonicalEntityNode,
        EdgeConfidenceTier,
        EdgeProvenance,
        EvidenceNode,
        GraphScope,
        KGEdge,
        NodeType,
        RelationType,
    )
    from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph
    from backend.tickets.enrichment.runtime_evidence_index import RuntimeEvidenceIndex
    from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
    from backend.tickets.ticket_models import NormalizedObservable, ObservableRole

    ev_node = EvidenceNode(
        node_id="evidence:ev-ioc-1",
        evidence_id="ev-ioc-1",
        name="Sigma Match for 198.51.100.99",
        source="test",
        node_type=NodeType.EVIDENCE,
        evidence_role="runtime_detection",
        evidence_type="detection",
        raw_value="alert ip 198.51.100.99",
        normalized_value="198.51.100.99",
    )
    ent_node = CanonicalEntityNode(
        node_id="entity:tool:S9999",
        canonical_entity_id="tool:S9999",
        entity_type="tool",
        canonical_value="TestTool",
        display_name="TestTool",
        name="TestTool",
        aliases=[],
        source="test",
        resolution_strength="exact",
        node_type=NodeType.CANONICAL_ENTITY,
    )
    e1 = KGEdge(
        edge_id="edge-ioc-1",
        source_id="evidence:ev-ioc-1",
        target_id="entity:tool:S9999",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        graph_scope=GraphScope.OPERATIONAL,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        provenance=EdgeProvenance(
            source_file="test.json",
            source_path="tests/test.json",
            source_collection="test",
            loader_module="test_suite",
        ),
    )
    g = RuntimeKnowledgeGraph(
        nodes={ev_node.node_id: ev_node, ent_node.node_id: ent_node},
        edges={e1.edge_id: e1},
        outgoing={ev_node.node_id: [e1]},
        incoming={ent_node.node_id: [e1]},
    )

    ev_index = RuntimeEvidenceIndex(records=[{
        "evidence_id": "ev-ioc-1",
        "source": "sigma_rule",
        "evidence_role": "observation",
        "evidence_type": "detection",
        "raw_value": "198.51.100.99",
        "normalized_value": "198.51.100.99",
        "metadata": {"indicator_type": "ipv4"},
    }])
    svc = TicketEnrichmentService(evidence_index=ev_index)
    gs = GraphExpansionService(g)
    linker = BehavioralEntityLinker(runtime_graph=g, repo_root=REPO_ROOT)

    # 1. Ungrounded observable (not in text) -> enriched returns ev-ioc-1, but gate blocks it!
    t_ungrounded = _make_ticket("DEV-R2-F03-UNGR", "Alert", "Benign host log without IP.")
    t_ungrounded.observables.append(NormalizedObservable(
        type="ipv4", raw_value="198.51.100.99", normalized_value="198.51.100.99", extraction_source="submitted",
    ))
    assert len(svc.enrich(t_ungrounded).grounded_evidence) == 1
    res_ungr = run_behavioral_linking_and_v2_traversal(
        t_ungrounded, repo_root=REPO_ROOT, linker=linker, enrichment_service=svc, graph_service=gs,
    )
    assert "evidence:ev-ioc-1" in res_ungr["seed_resolution"]["requested_observable_seeds"]
    assert res_ungr["seed_resolution"]["eligible_observable_seeds"] == []
    assert res_ungr["seed_resolution"]["actual_traversal_start_nodes"] == []
    assert res_ungr["rejected_links"][0]["observation_span"]["start"] is None

    # 2. SOURCE_CONTEXT role -> blocked even if IP appears in text
    t_src = _make_ticket("DEV-R2-F03-SRC", "Alert", "Source context host 198.51.100.99.")
    t_src.observables.append(NormalizedObservable(
        type="ipv4", raw_value="198.51.100.99", normalized_value="198.51.100.99",
        extraction_source="submitted", role=ObservableRole.SOURCE_CONTEXT,
    ))
    res_src = run_behavioral_linking_and_v2_traversal(
        t_src, repo_root=REPO_ROOT, linker=linker, enrichment_service=svc, graph_service=gs,
    )
    assert res_src["seed_resolution"]["eligible_observable_seeds"] == []
    assert res_src["seed_resolution"]["actual_traversal_start_nodes"] == []

    # 3. Conflicting repeated occurrences -> blocked even though ev-ioc-1 is in graph
    t_conf = _make_ticket("DEV-R2-F03-CONF", "Alert", "Host connected to 198.51.100.99. Correction: no connection to 198.51.100.99 occurred.")
    t_conf.observables.append(NormalizedObservable(
        type="ipv4", raw_value="198.51.100.99", normalized_value="198.51.100.99", extraction_source="submitted",
    ))
    res_conf = run_behavioral_linking_and_v2_traversal(
        t_conf, repo_root=REPO_ROOT, linker=linker, enrichment_service=svc, graph_service=gs,
    )
    assert res_conf["seed_resolution"]["eligible_observable_seeds"] == []
    assert res_conf["observable_decisions"]["198.51.100.99"]["decision"] == CandidateOutcome.CONFLICTING_OBSERVATION_ABSTAINED.value

    # 4. Type-appropriate boundary matching: 10.0.0.1 must NOT match 10.0.0.10
    t_bound = _make_ticket("DEV-R2-F03-BOUND", "Alert", "Host connected to 10.0.0.10.")
    t_bound.observables.append(NormalizedObservable(
        type="ipv4", raw_value="10.0.0.1", normalized_value="10.0.0.1", extraction_source="submitted",
    ))
    res_bound = linker.link_ticket(t_bound)
    assert res_bound["observable_decisions"]["10.0.0.1"]["eligible_as_seed"] is False

    # 5. Valid observed INDICATOR in positive span -> admitted and enters actual traversal!
    t_ok = _make_ticket("DEV-R2-F03-OK", "Alert", "Host connected to 198.51.100.99 over port 443.")
    t_ok.observables.append(NormalizedObservable(
        type="ipv4", raw_value="198.51.100.99", normalized_value="198.51.100.99", extraction_source="submitted",
    ))
    res_ok = run_behavioral_linking_and_v2_traversal(
        t_ok, repo_root=REPO_ROOT, linker=linker, enrichment_service=svc, graph_service=gs,
    )
    assert "evidence:ev-ioc-1" in res_ok["seed_resolution"]["eligible_observable_seeds"]
    assert "evidence:ev-ioc-1" in res_ok["seed_resolution"]["actual_traversal_start_nodes"]


def test_24_r2_f03_enriched_ticket_prohibited_key_fails_closed():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    t = _make_ticket("DEV-R2-F03-LEAK", "Alert", "Observed powershell.exe execution.")
    fake_enriched = {"ticket_id": "DEV-R2-F03-LEAK", "nested": {"expected_attack_ids": ["T1059"]}}
    with pytest.raises(ValueError, match="Prohibited evaluation key"):
        linker.link_ticket(t, enriched_ticket=fake_enriched)


def test_25_r2_f04_actual_traversal_reconciliation_all_records_verified():
    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    for tid, title, desc in [
        ("DEV-EXPLICIT-01", "Suspicious PowerShell Script", "Observed execution matching T1059.001."),
        ("DEV-NL-01", "Registry Run Key Persistence", "Adversary modified Windows Registry RunOnce startup keys to maintain persistence across system reboots."),
    ]:
        t = _make_ticket(tid, title, desc)
        res = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT, linker=linker)
        start_set = set(res["seed_resolution"]["actual_traversal_start_nodes"])
        disc_set = set(res["discovered_evidence_ids"])
        edge_map = {e["edge_id"]: e for e in res["traversed_edges"]}
        actual_paths = res["actual_evidence_paths"]
        assert actual_paths
        assert res["incomplete_or_unverified_evidence_lineage"] == []
        # Verify EVERY record, not only the first
        for p in actual_paths:
            assert p["originating_seed_id"] in start_set
            assert p["evidence_id"] in disc_set
            assert p["lineage_status"] == "VERIFIED_ACTUAL_PATH"
            assert p["contribution_eligible"] is True
            assert p["hop_count"] == len(p["edge_ids"])
            assert len(p["node_ids"]) == len(p["edge_ids"]) + 1
            assert p["node_ids"][0] == p["originating_seed_id"]
            assert p["node_ids"][-1] == p["evidence_node_id"]
            for idx, eid in enumerate(p["edge_ids"]):
                assert eid in edge_map
                edge = edge_map[eid]
                assert edge["graph_scope"] != "evaluation_only"
                u, v = p["node_ids"][idx], p["node_ids"][idx + 1]
                if p["traversal_directions"][idx] == "FORWARD":
                    assert edge["source_id"] == u and edge["target_id"] == v
                else:
                    assert edge["target_id"] == u and edge["source_id"] == v


def test_26_r2_f04_missing_seeds_multiple_seeds_observable_only_and_excluded_reachable():
    from backend.graph.expansion.graph_expansion_service import GraphExpansionService
    from backend.graph.expansion.traversal_policy import TraversalPolicy
    from backend.graph.graph_schema import (
        CanonicalEntityNode,
        EdgeConfidenceTier,
        EdgeProvenance,
        EvidenceNode,
        GraphScope,
        KGEdge,
        NodeType,
        RelationType,
    )
    from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph
    from backend.tickets.enrichment.behavioral_entity_linker import _reconcile_actual_evidence_paths
    from backend.tickets.enrichment.runtime_evidence_index import RuntimeEvidenceIndex
    from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
    from backend.tickets.ticket_models import NormalizedObservable

    beh_node = CanonicalEntityNode(
        node_id="entity:tool:S0002",
        canonical_entity_id="tool:S0002",
        entity_type="tool",
        canonical_value="Mimikatz",
        display_name="Mimikatz",
        name="Mimikatz",
        aliases=[],
        source="test",
        resolution_strength="exact",
        node_type=NodeType.CANONICAL_ENTITY,
    )
    ev_valid = EvidenceNode(
        node_id="evidence:ev-valid", evidence_id="ev-valid", name="Valid Ev", source="test",
        node_type=NodeType.EVIDENCE, evidence_role="runtime_detection", evidence_type="detection",
        raw_value="ok", normalized_value="ok",
    )
    ev_excluded = EvidenceNode(
        node_id="evidence:ev-excluded", evidence_id="ev-excluded", name="Tier-Excluded Ev", source="test",
        node_type=NodeType.EVIDENCE, evidence_role="runtime_detection", evidence_type="detection",
        raw_value="strong_only", normalized_value="strong_only",
    )
    ev_obs = EvidenceNode(
        node_id="evidence:ev-obs", evidence_id="ev-obs", name="Obs Ev", source="test",
        node_type=NodeType.EVIDENCE, evidence_role="runtime_detection", evidence_type="detection",
        raw_value="198.51.100.77", normalized_value="198.51.100.77",
    )
    prov = EdgeProvenance(
        source_file="test.json",
        source_path="tests/test.json",
        source_collection="test",
        loader_module="test_suite",
    )
    e_valid = KGEdge(
        edge_id="e-valid", source_id="entity:tool:S0002", target_id="evidence:ev-valid",
        relation_type=RelationType.EVIDENCE_REFERS_TO, graph_scope=GraphScope.OPERATIONAL,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC, provenance=prov,
    )
    e_excluded = KGEdge(
        edge_id="e-excluded", source_id="entity:tool:S0002", target_id="evidence:ev-excluded",
        relation_type=RelationType.EVIDENCE_REFERS_TO, graph_scope=GraphScope.OPERATIONAL,
        confidence_tier=EdgeConfidenceTier.STRONG, confidence=0.8, provenance=prov,
    )
    g = RuntimeKnowledgeGraph(
        nodes={n.node_id: n for n in (beh_node, ev_valid, ev_excluded, ev_obs)},
        edges={e_valid.edge_id: e_valid, e_excluded.edge_id: e_excluded},
        outgoing={"entity:tool:S0002": [e_valid, e_excluded]},
        incoming={"evidence:ev-valid": [e_valid], "evidence:ev-excluded": [e_excluded]},
    )

    # 1. Multiple seeds + tier-excluded reachable node excluded from actual traversal
    ev_index = RuntimeEvidenceIndex(records=[{
        "evidence_id": "ev-obs", "source": "sigma_rule",
        "evidence_role": "observation", "evidence_type": "detection",
        "raw_value": "198.51.100.77", "normalized_value": "198.51.100.77",
        "metadata": {"indicator_type": "ipv4"},
    }])
    svc = TicketEnrichmentService(evidence_index=ev_index)
    gs = GraphExpansionService(g)
    linker = BehavioralEntityLinker(runtime_graph=g, repo_root=REPO_ROOT)

    t_multi = _make_ticket("DEV-R2-F04-MULTI", "Alert", "Detected Mimikatz execution and connection to 198.51.100.77.")
    t_multi.observables.append(NormalizedObservable(
        type="ipv4", raw_value="198.51.100.77", normalized_value="198.51.100.77", extraction_source="submitted",
    ))
    res_multi = run_behavioral_linking_and_v2_traversal(
        t_multi, repo_root=REPO_ROOT, linker=linker, enrichment_service=svc, graph_service=gs,
    )
    assert "entity:tool:S0002" in res_multi["seed_resolution"]["actual_traversal_start_nodes"]
    assert "evidence:ev-obs" in res_multi["seed_resolution"]["actual_traversal_start_nodes"]
    assert "ev-excluded" not in res_multi["discovered_evidence_ids"]
    assert all(p["evidence_id"] != "ev-excluded" for p in res_multi["actual_evidence_paths"])
    assert any(p["evidence_id"] == "ev-valid" and p["originating_channel"] == "BEHAVIORAL_SEED" for p in res_multi["behavioral_seed_evidence_paths"])

    # 2. Missing seed case (full linker accepts T1547.001, which is missing from minimal graph g)
    full_linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    t_miss = _make_ticket(
        "DEV-R2-F04-MISS", "Persistence",
        "Adversary modified Windows Registry RunOnce startup keys to maintain persistence.",
    )
    res_miss = run_behavioral_linking_and_v2_traversal(
        t_miss, repo_root=REPO_ROOT, linker=full_linker, enrichment_service=svc, graph_service=gs,
    )
    assert "entity:attack_technique:T1547.001" in res_miss["seed_resolution"]["missing_behavioral_seeds"]
    assert res_miss["empty_or_failed_traversal_reason"] == "ALL_ELIGIBLE_SEEDS_MISSING_FROM_KG_V2"

    # 3. Incomplete/unverified lineage when expansion metadata is missing
    exp = gs.expand(seed_node_ids=["entity:tool:S0002"])
    exp.expansion_stats["evidence_path_metadata"].pop("ev-valid", None)
    verified, incomplete = _reconcile_actual_evidence_paths(exp, beh_seed_set={"entity:tool:S0002"}, obs_seed_set=set())
    assert verified == []
    assert len(incomplete) == 1
    assert incomplete[0]["lineage_status"] == "INCOMPLETE"
    assert incomplete[0]["contribution_eligible"] is False


def test_27_f03_recompute_and_compare_stix_record_hash():
    import json
    from backend.graph.loaders.mitre_stix_loader import DEFAULT_STIX_PATH, _compute_record_hash, _extract_mitre_external_id

    linker = BehavioralEntityLinker(repo_root=REPO_ROOT)
    t = _make_ticket("DEV-R2-F03-HASH", "PowerShell", "Observed execution matching T1059.001.")
    res = linker.link_ticket(t)
    assert len(res["accepted_links"]) == 1
    auth = res["accepted_links"][0]["source_provenance"]["authoritative_stix_provenance"]
    stix_id = auth["source_record_id"]

    bundle = json.loads((REPO_ROOT / DEFAULT_STIX_PATH).read_text(encoding="utf-8"))
    obj = next(o for o in bundle["objects"] if o.get("id") == stix_id)
    assert _extract_mitre_external_id(obj) == "T1059.001"
    assert not obj.get("revoked") and not obj.get("x_mitre_deprecated")
    assert _compute_record_hash(obj) == auth["source_record_hash"]
