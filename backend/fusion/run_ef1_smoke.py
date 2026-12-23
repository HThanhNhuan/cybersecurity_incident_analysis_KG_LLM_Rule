"""Real Pipeline Smoke Test and Artifact Generator for Phase EF-1.

Executes frozen Method D (ADAPTIVE-KG-RERANK) on three representative real tickets:
1. IOC-Heavy Ticket (external IP observable)
2. ATT&CK Behavioral Ticket (T1548 privilege escalation)
3. Composite Alert Ticket (mixed IP indicator + T1059 command execution)

Feeds candidates through EvidenceFusionService and produces:
- outputs/evidence_fusion/ef1_config.json
- outputs/evidence_fusion/ef1_bundle_schema.json
- outputs/evidence_fusion/ef1_sample_bundles.json
- outputs/evidence_fusion/ef1_score_audit.json

Design Reference: docs/THESIS_IMPLEMENTATION_LOG.md (Phase EF-1)
"""

import json
from pathlib import Path

from backend.analysis.kg_adaptive_evaluator import KGAdaptiveEvaluator
from backend.fusion import (
    BundleSerializer,
    EvidenceBundle,
    EvidenceFusionConfig,
    EvidenceFusionService,
)
from backend.models.security_ticket import (
    BrowserTelemetry,
    IOCItem,
    IOCType,
    SecurityTicket,
    TicketSeverity,
)


def run_ef1_smoke_pipeline():
    out_dir = Path("outputs/evidence_fusion")
    out_dir.mkdir(parents=True, exist_ok=True)

    print("1. Initializing EvidenceFusionConfig and saving ef1_config.json...")
    config = EvidenceFusionConfig(
        w_retrieval=0.40,
        w_graph=0.25,
        w_source=0.20,
        w_ticket=0.15,
        max_supporting_evidence=10,
    )
    config_path = out_dir / "ef1_config.json"
    config.save_json(config_path)
    print(f"   Config saved to {config_path} (hash: {config.compute_config_hash()})")

    print("\n2. Exporting ef1_bundle_schema.json...")
    schema = EvidenceBundle.model_json_schema()
    schema_path = out_dir / "ef1_bundle_schema.json"
    with open(schema_path, "w", encoding="utf-8") as f:
        json.dump(schema, f, indent=2)
        f.write("\n")
    print(f"   JSON Schema exported to {schema_path}")

    print("\n3. Loading KGAdaptiveEvaluator (frozen Method D baseline)...")
    evaluator = KGAdaptiveEvaluator(evidence_budget=10, seed_k=3)
    fusion_service = EvidenceFusionService(config=config)

    # 3 representative sample queries
    smoke_queries = [
        {
            "query_id": "SMOKE-Q01",
            "ticket_id": "TICKET-SMOKE-IOC-001",
            "query_type": "ioc_heavy",
            "query_text": "Outbound HTTP beaconing detected to known command and control infrastructure at 87.120.84.230",
            "observables": [{"type": "ipv4", "value": "87.120.84.230"}],
        },
        {
            "query_id": "SMOKE-Q02",
            "ticket_id": "TICKET-SMOKE-BEHAV-002",
            "query_type": "attack_behavioral",
            "query_text": "T1548 Abuse Elevation Control Mechanism sudo setuid bypass privilege escalation",
            "observables": [],
        },
        {
            "query_id": "SMOKE-Q03",
            "ticket_id": "TICKET-SMOKE-COMPOSITE-003",
            "query_type": "composite_alert",
            "query_text": "Mixed alert containing credential harvesting infrastructure 5.206.227.215 combined with T1059 PowerShell command execution",
            "observables": [{"type": "ipv4", "value": "5.206.227.215"}],
        },
    ]

    print("\n4. Generating Method D candidates through frozen upstream pipeline...")
    runtime_records = evaluator.generate_runtime_candidates(smoke_queries)
    assert len(runtime_records) == 3
    print(f"   Successfully generated runtime records for {len(runtime_records)} queries.")

    sample_bundles = []
    score_audits = []

    for q, rec in zip(smoke_queries, runtime_records):
        qid = q["query_id"]
        tid = q["ticket_id"]
        print(f"\n   Fusing bundle for {qid} ({tid})...")
        print(f"   - Method D top candidates count: {len(rec.method_d_candidates)}")
        print(f"   - Adaptive triggered: {rec.adaptive_triggered} (reasons: {rec.trigger_reasons})")
        print(f"   - Expanded nodes: {rec.expanded_node_count}, Traversed edges: {rec.traversed_edges_count}")

        cands_input = (
            rec.method_d_candidate_records
            if rec.method_d_candidate_records
            else rec.method_d_candidates
        )

        bundle = fusion_service.fuse(
            ticket=q,
            method_d_candidates=cands_input,
            path_explanations=rec.path_explanations,
            runtime_graph=evaluator.runtime_graph,
        )

        # Invariant Assertions
        assert bundle.ticket_id == tid
        assert len(bundle.supporting_evidence) <= config.max_supporting_evidence
        assert bundle.provenance_summary.benchmark_ground_truth_present is False
        for gc in bundle.graph_context:
            assert gc.graph_scope != "EVALUATION_ONLY"

        bundle_dict = BundleSerializer.to_canonical_dict(bundle)
        canonical_hash = BundleSerializer.compute_canonical_bundle_hash(bundle)
        bundle_dict["fusion_metadata"]["canonical_bundle_hash"] = canonical_hash

        sample_bundles.append(bundle_dict)

        # Record Score Audit
        audit_entry = {
            "query_id": qid,
            "ticket_id": tid,
            "bundle_id": bundle.bundle_id,
            "canonical_bundle_hash": canonical_hash,
            "candidate_count": len(bundle.supporting_evidence),
            "origin_distribution": bundle.get_candidate_origins(),
            "evidence_scores": [
                {
                    "evidence_id": item.evidence_id,
                    "source": item.source,
                    "candidate_origin": item.candidate_origin.value,
                    "final_fusion_score": item.final_fusion_score,
                    "retrieval_rank": item.retrieval_rank,
                    "graph_hops": item.graph_hops,
                    "score_trace": item.score_trace,
                }
                for item in bundle.supporting_evidence
            ],
            "graph_context_count": len(bundle.graph_context),
            "grounded_techniques": bundle.detection_context.attack_techniques,
            "grounded_log_sources": bundle.detection_context.required_log_sources,
        }
        score_audits.append(audit_entry)

        print(f"   - Bundle ID: {bundle.bundle_id}")
        print(f"   - Canonical Hash: {canonical_hash}")
        print(f"   - Origin distribution: {bundle.get_candidate_origins()}")
        print(f"   - Grounded techniques: {bundle.detection_context.attack_techniques}")
        print(f"   - Required log sources: {bundle.detection_context.required_log_sources}")

    print("\n5. Saving ef1_sample_bundles.json...")
    bundles_path = out_dir / "ef1_sample_bundles.json"
    with open(bundles_path, "w", encoding="utf-8") as f:
        json.dump({"sample_bundles": sample_bundles}, f, indent=2)
        f.write("\n")
    print(f"   Saved {len(sample_bundles)} bundles to {bundles_path}")

    print("\n6. Saving ef1_score_audit.json...")
    audit_path = out_dir / "ef1_score_audit.json"
    with open(audit_path, "w", encoding="utf-8") as f:
        json.dump({"score_audits": score_audits}, f, indent=2)
        f.write("\n")
    print(f"   Saved score audit to {audit_path}")

    print("\nAll EF-1 smoke artifacts generated successfully.")


if __name__ == "__main__":
    run_ef1_smoke_pipeline()
