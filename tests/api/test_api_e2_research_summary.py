"""Regression tests for FINAL06B source-backed E2 research summary API (0 LLM calls)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.api.main import app
from backend.application.seed.frozen_e2_replay_loader import EXPECTED_E2_MANIFEST_SHA256
from backend.application.services.e2_research_service import (
    _compute_sied_for_config,
    build_e2_research_summary,
)


def test_e2_summary_endpoint_reconciles_all_80_cells_and_285_ledger_rows() -> None:
    client = TestClient(app)
    resp = client.get("/api/v1/research/e2-summary")
    assert resp.status_code == 200
    data = resp.json()

    assert data["research_decision"] == "RETAIN_E2_WITH_EXPLICIT_LIMITS"
    assert data["methodology_version"] == "task03j_e2_brgdg_v1"
    assert data["manifest_sha256"] == EXPECTED_E2_MANIFEST_SHA256
    assert data["research_identity"]["manifest_verified"] is True
    assert data["research_identity"]["manuscript_reconciliation_status"] == "PENDING_UPDATED_MANUSCRIPT"

    cohort = data["cohort_summary"]
    assert cohort["total_cases"] == 16
    assert cohort["positive_cases"] == 15
    assert cohort["control_cases"] == 1
    assert cohort["configs_count"] == 5
    assert cohort["total_cells"] == 80
    assert cohort["deterministic_cells"] == 32
    assert cohort["llm_cells"] == 48
    assert cohort["compiled_rule_instances_total"] == 57
    assert cohort["total_evaluation_ledger_rows"] == 285
    assert len(data["case_config_matrix"]) == 80


def test_e2_summary_reconciles_all_5_configs_and_m3_highlights() -> None:
    data = build_e2_research_summary()

    by_cfg = {row["config"]: row for row in data["comparative_configs"]}
    assert set(by_cfg.keys()) == {"D-A", "D-G", "M2_A", "M2_B", "M3"}

    assert by_cfg["D-A"]["tp"] == 11 and by_cfg["D-A"]["fp"] == 2 and by_cfg["D-A"]["tn"] == 17 and by_cfg["D-A"]["fn"] == 2
    assert by_cfg["D-G"]["tp"] == 11 and by_cfg["D-G"]["determinate_events"] == 32
    assert by_cfg["M2_A"]["tp"] == 9 and by_cfg["M2_A"]["determinate_events"] == 31
    assert by_cfg["M2_B"]["tp"] == 7 and by_cfg["M2_B"]["determinate_events"] == 27
    assert by_cfg["M2_B"]["conditional_f1_pct"] == 73.68

    m3 = by_cfg["M3"]
    assert m3["compiled_positive"] == 13
    assert m3["determinate_events"] == 36
    assert m3["tp"] == 11 and m3["fp"] == 2 and m3["tn"] == 19 and m3["fn"] == 4
    assert m3["conditional_precision_pct"] == 84.62
    assert m3["conditional_recall_pct"] == 73.33
    assert m3["conditional_f1_pct"] == 78.57
    assert m3["conditional_fpr_pct"] == 9.52
    assert m3["e2e_attack_recall_fraction"] == "11/17"
    assert m3["e2e_attack_recall_pct"] == 64.71

    hl = data["m3_highlights"]
    assert hl["compiled_positive"] == 13
    assert hl["structural_coverage"] == "10/15"
    assert hl["provisional_core_alignment"] == "6/15"
    assert hl["provisional_full_completeness"] == "3/15"
    assert hl["provisional_partial_completeness"] == "10/15"
    assert hl["provisional_scope_breakdown"] == {"appropriate": 3, "overly_broad": 8, "overly_narrow": 2}
    assert hl["kg_compiled_provenance"] == {"flat_only": 23, "both": 12, "graph_only": 0}


def test_e2_summary_llm_accounting_paired_robustness_and_bp_egdg_isolation() -> None:
    data = build_e2_research_summary()

    llm = data["llm_closure_accounting"]
    assert llm["total_llm_cells"] == 48
    assert llm["response_backed_cells"] == 39
    assert llm["new_live_requests"] == 37
    assert llm["reused_identical_batch_responses"] == 2
    assert llm["deterministic_abstention_cells"] == 9
    assert llm["unique_persisted_responses"] == 37

    kg_pairs = {p["pair"]: p for p in data["kg_contribution"]["paired_kg_comparisons"]}
    assert kg_pairs["D-G_vs_D-A"]["identical_normalized_dnf"] == 12
    llm_pairs = {p["pair"]: p for p in data["kg_contribution"]["paired_llm_comparisons"]}
    assert llm_pairs["D-G_vs_M3"]["identical_normalized_dnf"] == 10

    rob = {r["config"]: r for r in data["benign_robustness"]["by_config"]}
    assert rob["M3"]["fp"] == 3 and rob["M3"]["tn"] == 5 and rob["M3"]["evaluated_events"] == 8
    assert rob["M2_B"]["fp"] == 2 and rob["M2_B"]["tn"] == 2 and rob["M2_B"]["evaluated_events"] == 4

    bp = data["supplementary_bp_egdg"]
    assert bp["experiment_scope"] == "SUPPLEMENTARY_EXPERIMENT_ONLY"
    assert bp["decision"] == "TASK05B_MIXED_RESULTS"
    assert bp["compiled_positive"] == "8/15"
    assert bp["c0_v41_rejected_count"] == 5
    assert bp["behavioral_verification_rejected_count"] == 2
    assert bp["tp"] == 9 and bp["fp"] == 0 and bp["tn"] == 11 and bp["fn"] == 2
    assert bp["conditional_f1_pct"] == 90.0
    assert bp["conditional_fpr_pct"] == 0.0
    assert bp["e2e_attack_recall_fraction"] == "9/17"
    assert bp["e2e_attack_recall_pct"] == 52.94


def test_zero_denominator_eligibility_returns_none_and_missing_manifest_fails_closed(tmp_path: Path) -> None:
    empty_metrics = _compute_sied_for_config([], [], [], [], "M3")
    assert empty_metrics["conditional_precision_pct"] is None
    assert empty_metrics["conditional_recall_pct"] is None
    assert empty_metrics["conditional_f1_pct"] is None
    assert empty_metrics["conditional_fpr_pct"] is None

    try:
        build_e2_research_summary(repo_root=tmp_path)
        assert False, "Expected E2ResearchArtifactError when manifest is missing"
    except Exception as exc:
        assert "manifest" in str(exc).lower()


def test_e2_summary_route_is_strictly_read_only() -> None:
    client = TestClient(app)
    resp = client.post("/api/v1/research/e2-summary", json={})
    assert resp.status_code == 405


def test_artifact_integrity_semantics_and_extended_provenance() -> None:
    data = build_e2_research_summary()
    reg = {r["artifact_id"]: r for r in data["artifact_integrity"]["artifact_registry"]}
    assert reg["task03j_e2_manifest"]["integrity_status"] == "VERIFIED_SHA256"
    assert reg["task05b_frozen_input_manifest"]["integrity_status"] == "VERIFIED_SHA256"
    assert reg["final01_285_event_ledger"]["integrity_status"] == "DIGEST_COMPUTED_ONLY"
    assert reg["final01_285_event_ledger"]["expected_sha256"] is None

    prov = data["metric_provenance"]
    assert len(prov) >= 18
    for item in prov:
        assert item["integrity_status"] in ("VERIFIED_SHA256", "DIGEST_COMPUTED_ONLY")
        assert item["integrity_status"] != "VERIFIED"


def test_matrix_validation_rejects_duplicate_event_uid() -> None:
    import json
    from backend.application.services.e2_research_service import (
        E2ArtifactPaths,
        E2ResearchArtifactError,
        _read_csv,
        _validate_cohort_and_matrix,
    )

    paths = E2ArtifactPaths(repo_root=Path(__file__).resolve().parents[2])
    manifest = json.loads(paths.manifest.read_text(encoding="utf-8"))
    reg = _read_csv(paths.registry_80)
    led = _read_csv(paths.ledger_285)
    sem57 = _read_csv(paths.semantic_57)
    sem80 = _read_csv(paths.semantic_80)

    # Corrupt one ledger row to duplicate an event_uid within M3
    m3_rows = [r for r in led if r["config"] == "M3"]
    m3_rows[1]["event_uid"] = m3_rows[0]["event_uid"]
    try:
        _validate_cohort_and_matrix(manifest, reg, led, sem57, sem80)
        assert False, "Expected E2ResearchArtifactError on duplicate event_uid"
    except E2ResearchArtifactError as exc:
        assert "duplicate event_uid" in str(exc).lower() or "diverge from baseline" in str(exc).lower()


def test_matrix_validation_rejects_mismatched_event_identities_across_configs() -> None:
    import json
    from backend.application.services.e2_research_service import (
        E2ArtifactPaths,
        E2ResearchArtifactError,
        _read_csv,
        _validate_cohort_and_matrix,
    )

    paths = E2ArtifactPaths(repo_root=Path(__file__).resolve().parents[2])
    manifest = json.loads(paths.manifest.read_text(encoding="utf-8"))
    reg = _read_csv(paths.registry_80)
    led = _read_csv(paths.ledger_285)
    sem57 = _read_csv(paths.semantic_57)
    sem80 = _read_csv(paths.semantic_80)

    for row in led:
        if row["config"] == "M3":
            row["event_uid"] = "SYNTHETIC_MISMATCHED_UID"
            break
    try:
        _validate_cohort_and_matrix(manifest, reg, led, sem57, sem80)
        assert False, "Expected E2ResearchArtifactError when M3 event_uid diverges from D-A"
    except E2ResearchArtifactError as exc:
        assert "diverge from baseline" in str(exc).lower()
