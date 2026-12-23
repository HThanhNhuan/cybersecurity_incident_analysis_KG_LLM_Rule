"""Source-backed E2 Research Aggregation Service (read-only, 0 LLM calls).

Derives all authoritative E2 (task03j_e2_brgdg_v1), benign robustness,
paired comparison, semantic assessment, and supplementary BP-EGDG v1.2 metrics
directly from frozen primary research artifacts.

Enforces strict artifact integrity semantics (VERIFIED_SHA256 vs
DIGEST_COMPUTED_ONLY vs NOT_RECORDED vs MISSING vs MISMATCH), cohort/matrix
identity validation, unrounded intermediate metric computation, and complete
metric-to-source provenance. Fails closed on integrity or join contradictions.
"""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.application.seed.frozen_e2_replay_loader import (
    E2_LIMITATIONS,
    EXPECTED_E2_MANIFEST_SHA256,
    METHODOLOGY_VERSION,
)


class E2ResearchArtifactError(RuntimeError):
    """Raised when required frozen research artifacts are missing, tampered, or contradictory."""


@dataclass(frozen=True)
class E2ArtifactPaths:
    repo_root: Path

    @property
    def manifest(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_refinement"
            / "task03j_e2_execution_closure"
            / "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json"
        )

    @property
    def ledger_285(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_finalization"
            / "final01_comparative_evaluation"
            / "FINAL01_285_EVENT_LEDGER.csv"
        )

    @property
    def registry_80(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_finalization"
            / "final01_comparative_evaluation"
            / "FINAL01_80_CELL_EXPERIMENTAL_REGISTRY.csv"
        )

    @property
    def benign_robustness(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_finalization"
            / "final01_comparative_evaluation"
            / "FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv"
        )

    @property
    def computational_cost(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_finalization"
            / "final01_comparative_evaluation"
            / "FINAL01_COMPUTATIONAL_COST.json"
        )

    @property
    def predicate_lineage(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_finalization"
            / "final01_comparative_evaluation"
            / "FINAL01_PREDICATE_LINEAGE_AUDIT.csv"
        )

    @property
    def kg_paired_analysis(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_finalization"
            / "final01_comparative_evaluation"
            / "FINAL01_KG_CONTRIBUTION_PAIRED_ANALYSIS.csv"
        )

    @property
    def llm_paired_analysis(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_finalization"
            / "final01_comparative_evaluation"
            / "FINAL01_LLM_CONTRIBUTION_PAIRED_ANALYSIS.csv"
        )

    @property
    def semantic_57(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_finalization"
            / "final02_semantic_review"
            / "FINAL02_57_RULE_SEMANTIC_ASSESSMENTS.csv"
        )

    @property
    def semantic_80(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_finalization"
            / "final02_semantic_review"
            / "FINAL02_80_CELL_SEMANTIC_OUTCOME_REGISTER.csv"
        )

    @property
    def paired_logic_reconciliation(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_finalization"
            / "final02_semantic_review"
            / "FINAL02_PAIRED_LOGIC_RECONCILIATION.csv"
        )

    @property
    def m3_core_alignment(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_finalization"
            / "core_behavioral_alignment"
            / "M3_15_TICKET_BEHAVIORAL_ALIGNMENT.csv"
        )

    @property
    def task05b_metrics(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_refinement"
            / "task05b_final_evaluation"
            / "TASK05B_COMPARATIVE_METRICS.json"
        )

    @property
    def task05b_cells(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_refinement"
            / "task05b_final_evaluation"
            / "TASK05B_32_CELL_RESULTS.csv"
        )

    @property
    def task05b_rejections(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_refinement"
            / "task05b_final_evaluation"
            / "TASK05B_REJECTION_ROOT_CAUSE.csv"
        )

    @property
    def task05b_manifest(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_refinement"
            / "task05b_final_evaluation"
            / "TASK05B_FROZEN_INPUT_MANIFEST.json"
        )

    @property
    def task05b_integrity(self) -> Path:
        return (
            self.repo_root
            / "docs"
            / "research_refinement"
            / "task05b_final_evaluation"
            / "TASK05B_EXECUTION_INTEGRITY.json"
        )


PRIMARY_CONFIGS = ("D-A", "D-G", "M2_A", "M2_B", "M3")
LLM_CONFIGS = ("M2_A", "M2_B", "M3")
DETERMINISTIC_CONFIGS = ("D-A", "D-G")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _assess_artifact_integrity(
    artifact_id: str,
    path: Path,
    repo_root: Path,
    role: str,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    try:
        rel_path = str(path.relative_to(repo_root)).replace("\\", "/")
    except ValueError:
        rel_path = path.name

    if not path.exists():
        return {
            "artifact_id": artifact_id,
            "path": rel_path,
            "role": role,
            "integrity_status": "MISSING",
            "actual_sha256": None,
            "expected_sha256": expected_sha256,
        }

    actual_sha = _sha256_file(path)
    if expected_sha256 is not None:
        status = "VERIFIED_SHA256" if actual_sha == expected_sha256 else "MISMATCH"
    else:
        status = "DIGEST_COMPUTED_ONLY"

    return {
        "artifact_id": artifact_id,
        "path": rel_path,
        "role": role,
        "integrity_status": status,
        "actual_sha256": actual_sha,
        "expected_sha256": expected_sha256,
    }


def _read_csv(path: Path) -> List[Dict[str, str]]:
    if not path.exists():
        raise E2ResearchArtifactError(f"Required research CSV artifact missing: {path}")
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _read_json(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise E2ResearchArtifactError(f"Required research JSON artifact missing: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _validate_cohort_and_matrix(
    manifest: Dict[str, Any],
    registry_rows: List[Dict[str, str]],
    ledger_rows: List[Dict[str, str]],
    semantic_57_rows: List[Dict[str, str]],
    semantic_80_rows: List[Dict[str, str]],
) -> None:
    """Validate identities, joins, and uniqueness across frozen E2 artifacts."""
    reg_pairs = [(r["case_id"], r["config"]) for r in registry_rows]
    if len(reg_pairs) != 80 or len(set(reg_pairs)) != 80:
        raise E2ResearchArtifactError(
            f"Cohort validation failed: expected 80 unique (case_id, config) cells in registry, got {len(set(reg_pairs))}/{len(reg_pairs)}"
        )

    configs = {r["config"] for r in registry_rows}
    if configs != set(PRIMARY_CONFIGS):
        raise E2ResearchArtifactError(
            f"Cohort validation failed: expected configs {set(PRIMARY_CONFIGS)}, got {configs}"
        )

    cases_roles = {r["case_id"]: r["case_role"] for r in registry_rows}
    if len(cases_roles) != 16:
        raise E2ResearchArtifactError(
            f"Cohort validation failed: expected 16 unique cases, got {len(cases_roles)}"
        )
    if sum(1 for role in cases_roles.values() if role == "POSITIVE_CASE") != 15:
        raise E2ResearchArtifactError("Cohort validation failed: expected 15 POSITIVE_CASE entries")
    if sum(1 for role in cases_roles.values() if role == "CONTROL_CASE") != 1:
        raise E2ResearchArtifactError("Cohort validation failed: expected 1 CONTROL_CASE entry")

    for r in registry_rows:
        if cases_roles[r["case_id"]] != r["case_role"]:
            raise E2ResearchArtifactError(f"Inconsistent case_role for {r['case_id']} in registry")

    manifest_cells = manifest.get("cells", [])
    if len(manifest_cells) != 48:
        raise E2ResearchArtifactError(
            f"Manifest validation failed: expected 48 LLM cells, got {len(manifest_cells)}"
        )
    manifest_pairs = {(c["case_id"], c["config"]) for c in manifest_cells}
    expected_llm_pairs = {(cid, cfg) for cid in cases_roles for cfg in LLM_CONFIGS}
    if manifest_pairs != expected_llm_pairs:
        raise E2ResearchArtifactError("Manifest LLM cell identities do not match 16 cases x 3 LLM configs")

    sem80_pairs = {(r["case_id"], r["config"]) for r in semantic_80_rows}
    if len(semantic_80_rows) != 80 or sem80_pairs != set(reg_pairs):
        raise E2ResearchArtifactError("Semantic 80-cell register does not match 80 registry cells")
    for r in semantic_80_rows:
        if cases_roles.get(r["case_id"]) != r["case_role"]:
            raise E2ResearchArtifactError(f"Inconsistent case_role for {r['case_id']} in semantic_80")

    for r in semantic_57_rows:
        if (r["case_id"], r["config"]) not in sem80_pairs:
            raise E2ResearchArtifactError(f"Semantic 57 row references unknown cell {(r['case_id'], r['config'])}")

    if len(ledger_rows) != 285:
        raise E2ResearchArtifactError(f"Ledger validation failed: expected 285 rows, got {len(ledger_rows)}")
    seen_cfg_events: set[tuple[str, str]] = set()
    baseline_event_sig: Optional[set[tuple[str, str, str]]] = None
    for cfg in PRIMARY_CONFIGS:
        cfg_rows = [r for r in ledger_rows if r["config"] == cfg]
        if len(cfg_rows) != 57:
            raise E2ResearchArtifactError(
                f"Ledger validation failed: expected 57 rows for config {cfg}, got {len(cfg_rows)}"
            )
        cfg_sig = {(r["event_uid"], r["case_id"], r["final_label"]) for r in cfg_rows}
        if baseline_event_sig is None:
            baseline_event_sig = cfg_sig
        elif cfg_sig != baseline_event_sig:
            raise E2ResearchArtifactError(
                f"Ledger validation failed: config {cfg} event identities/case_ids/labels diverge from baseline"
            )
    for r in ledger_rows:
        if r["case_id"] not in cases_roles:
            raise E2ResearchArtifactError(f"Ledger row references unknown case_id {r['case_id']}")
        if r["case_role"] != cases_roles[r["case_id"]]:
            raise E2ResearchArtifactError(f"Inconsistent case_role for {r['case_id']} in event ledger")
        ev_key = (r["config"], r["event_uid"])
        if ev_key in seen_cfg_events:
            raise E2ResearchArtifactError(f"Duplicate event_uid {r['event_uid']} within config {r['config']}")
        seen_cfg_events.add(ev_key)


def _compute_sied_for_config(
    ledger_rows: List[Dict[str, str]],
    registry_rows: List[Dict[str, str]],
    semantic_57_rows: List[Dict[str, str]],
    m3_core_rows: List[Dict[str, str]],
    config: str,
) -> Dict[str, Any]:
    cfg_rows = [r for r in ledger_rows if r["config"] == config]
    cfg_reg = [r for r in registry_rows if r["config"] == config]
    pos_reg = [r for r in cfg_reg if r["case_role"] == "POSITIVE_CASE"]
    compiled_pos = sum(1 for r in pos_reg if r["compiled_sigma"] == "True")
    structural_pos = sum(1 for r in pos_reg if r["structural_coverage"] == "True")
    abstained_cells = sum(
        1 for r in cfg_reg if r["overall_status"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION"
    )
    cfg_sem = [r for r in semantic_57_rows if r["config"] == config]
    provisional_full = sum(
        1 for r in cfg_sem if r["behavioral_alignment_provisional"] == "FULL"
    )
    provisional_core_aligned = (
        sum(1 for r in m3_core_rows if r["core_behavioral_alignment"] == "CORE_BEHAVIOR_ALIGNED")
        if config == "M3"
        else None
    )

    tp = sum(1 for r in cfg_rows if r["reconciled_outcome"] == "TP")
    fp = sum(1 for r in cfg_rows if r["reconciled_outcome"] == "FP")
    tn = sum(1 for r in cfg_rows if r["reconciled_outcome"] == "TN")
    fn = sum(1 for r in cfg_rows if r["reconciled_outcome"] == "FN")
    det = tp + fp + tn + fn

    prec_raw = (tp / (tp + fp)) if (tp + fp) > 0 else None
    rec_raw = (tp / (tp + fn)) if (tp + fn) > 0 else None
    f1_raw = (
        (2.0 * prec_raw * rec_raw / (prec_raw + rec_raw))
        if (prec_raw is not None and rec_raw is not None and (prec_raw + rec_raw) > 0)
        else None
    )
    fpr_raw = (fp / (fp + tn)) if (fp + tn) > 0 else None

    prec = round(prec_raw * 100.0, 2) if prec_raw is not None else None
    rec = round(rec_raw * 100.0, 2) if rec_raw is not None else None
    f1 = round(f1_raw * 100.0, 2) if f1_raw is not None else None
    fpr = round(fpr_raw * 100.0, 2) if fpr_raw is not None else None

    # Derive attack-event denominator from the verified ledger population (expected 17 when non-empty)
    positive_attack_total = sum(1 for r in cfg_rows if r.get("final_label") == "ATTACK")
    if cfg_rows and positive_attack_total != 17:
        raise E2ResearchArtifactError(
            f"Expected 17 ATTACK events in verified ledger for config {config}, got {positive_attack_total}"
        )
    e2e_recall = round((tp / positive_attack_total) * 100.0, 2) if positive_attack_total > 0 else None

    return {
        "config": config,
        "total_events": len(cfg_rows),
        "determinate_events": det,
        "compiled_positive": compiled_pos,
        "compiled_rules": compiled_pos,
        "abstained_cells": abstained_cells,
        "provisional_full": provisional_full,
        "provisional_core_aligned_csv": provisional_core_aligned,
        "total_positive": len(pos_reg),
        "structural_coverage_count": structural_pos,
        "compilation_rate_pct": round((compiled_pos / len(pos_reg)) * 100.0, 2) if pos_reg else None,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "conditional_precision_pct": prec,
        "conditional_recall_pct": rec,
        "conditional_f1_pct": f1,
        "conditional_fpr_pct": fpr,
        "e2e_attack_recall_pct": e2e_recall,
        "e2e_attack_recall_fraction": f"{tp}/{positive_attack_total}" if positive_attack_total > 0 else None,
        "positive_attack_events_total": positive_attack_total,
    }


def _pct_from_unit(val: Any) -> Optional[float]:
    if val is None:
        return None
    return round(float(val) * 100.0, 2)


def build_e2_research_summary(repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """Load and reconcile all authoritative E2, robustness, and BP-EGDG artifacts."""
    root = repo_root or Path(__file__).resolve().parents[3]
    paths = E2ArtifactPaths(repo_root=root)

    # 0. Artifact integrity verification (fail closed on missing or mismatched expected hashes)
    manifest_rec = _assess_artifact_integrity(
        "task03j_e2_manifest",
        paths.manifest,
        root,
        "Primary E2 closure execution manifest",
        expected_sha256=EXPECTED_E2_MANIFEST_SHA256,
    )
    if manifest_rec["integrity_status"] != "VERIFIED_SHA256":
        raise E2ResearchArtifactError(
            f"Authoritative E2 manifest integrity check failed: {manifest_rec['integrity_status']}"
        )

    task05b_integrity_json = _read_json(paths.task05b_integrity)
    expected_task05b_sha = task05b_integrity_json.get("expected_manifest_sha256")
    if not expected_task05b_sha:
        raise E2ResearchArtifactError("TASK05B_EXECUTION_INTEGRITY.json missing expected_manifest_sha256")
    task05b_manifest_rec = _assess_artifact_integrity(
        "task05b_frozen_input_manifest",
        paths.task05b_manifest,
        root,
        "Supplementary BP-EGDG v1.2 frozen input manifest",
        expected_sha256=str(expected_task05b_sha),
    )
    if task05b_manifest_rec["integrity_status"] != "VERIFIED_SHA256":
        raise E2ResearchArtifactError(
            f"Supplementary Task05B manifest integrity check failed: {task05b_manifest_rec['integrity_status']}"
        )

    artifact_registry = [
        manifest_rec,
        task05b_manifest_rec,
        _assess_artifact_integrity("final01_285_event_ledger", paths.ledger_285, root, "SIED 285-event evaluation ledger"),
        _assess_artifact_integrity("final01_80_cell_registry", paths.registry_80, root, "80-cell experimental registry"),
        _assess_artifact_integrity("final01_benign_robustness", paths.benign_robustness, root, "Separate E2 benign robustness ledger"),
        _assess_artifact_integrity("final01_computational_cost", paths.computational_cost, root, "Unique response latency and token cost"),
        _assess_artifact_integrity("final01_predicate_lineage", paths.predicate_lineage, root, "Compiled predicate provenance audit"),
        _assess_artifact_integrity("final01_kg_paired", paths.kg_paired_analysis, root, "Paired KG contribution analysis"),
        _assess_artifact_integrity("final01_llm_paired", paths.llm_paired_analysis, root, "Paired LLM vs deterministic analysis"),
        _assess_artifact_integrity("final02_57_semantic", paths.semantic_57, root, "57 compiled rule provisional semantic review"),
        _assess_artifact_integrity("final02_80_semantic", paths.semantic_80, root, "80-cell semantic outcome register"),
        _assess_artifact_integrity("m3_15_core_alignment", paths.m3_core_alignment, root, "M3 15-ticket core behavioral alignment"),
        _assess_artifact_integrity("task05b_comparative_metrics", paths.task05b_metrics, root, "Supplementary BP-EGDG comparative metrics"),
    ]
    for rec in artifact_registry:
        if rec["integrity_status"] in ("MISSING", "MISMATCH"):
            raise E2ResearchArtifactError(
                f"Artifact {rec['artifact_id']} failed integrity gate: {rec['integrity_status']}"
            )
    status_by_id = {rec["artifact_id"]: rec["integrity_status"] for rec in artifact_registry}

    manifest = _read_json(paths.manifest)
    ledger_rows = _read_csv(paths.ledger_285)
    registry_rows = _read_csv(paths.registry_80)
    benign_rows = _read_csv(paths.benign_robustness)
    cost = _read_json(paths.computational_cost)
    lineage_rows = _read_csv(paths.predicate_lineage)
    kg_paired_rows = _read_csv(paths.kg_paired_analysis)
    llm_paired_rows = _read_csv(paths.llm_paired_analysis)
    semantic_57_rows = _read_csv(paths.semantic_57)
    semantic_80_rows = _read_csv(paths.semantic_80)
    paired_logic_rows = _read_csv(paths.paired_logic_reconciliation)
    m3_core_rows = _read_csv(paths.m3_core_alignment)
    task05b_metrics = _read_json(paths.task05b_metrics)
    task05b_cell_rows = _read_csv(paths.task05b_cells)
    task05b_rejection_rows = _read_csv(paths.task05b_rejections)

    _validate_cohort_and_matrix(manifest, registry_rows, ledger_rows, semantic_57_rows, semantic_80_rows)

    # 1. Cohort & 80-cell experimental accounting
    distinct_cases = {r["case_id"]: r["case_role"] for r in registry_rows}
    positive_cases_count = sum(1 for role in distinct_cases.values() if role == "POSITIVE_CASE")
    control_cases_count = sum(1 for role in distinct_cases.values() if role == "CONTROL_CASE")
    deterministic_cells_count = sum(1 for r in registry_rows if r["config"] in DETERMINISTIC_CONFIGS)
    llm_cells_registry_count = sum(1 for r in registry_rows if r["config"] in LLM_CONFIGS)

    manifest_cells = manifest.get("cells", [])
    new_live_cells = sum(1 for c in manifest_cells if c.get("dispatch_action") == "NEW_LIVE_REQUEST")
    reused_cells = sum(1 for c in manifest_cells if c.get("dispatch_action") == "REUSED_IDENTICAL_BATCH_RESPONSE")
    abstention_cells = sum(1 for c in manifest_cells if c.get("dispatch_action") == "DETERMINISTIC_PREFLIGHT_ABSTENTION")

    # 2. Comparative configurations (5 primary E2 configs)
    comparative_configs = [
        _compute_sied_for_config(ledger_rows, registry_rows, semantic_57_rows, m3_core_rows, cfg)
        for cfg in PRIMARY_CONFIGS
    ]
    m3_metrics = next(c for c in comparative_configs if c["config"] == "M3")

    # 3. M3 semantic, alignment, and provenance highlights
    m3_sem = [r for r in semantic_57_rows if r["config"] == "M3"]
    m3_full = sum(1 for r in m3_sem if r["behavioral_alignment_provisional"] == "FULL")
    m3_partial = sum(1 for r in m3_sem if r["behavioral_alignment_provisional"] == "PARTIAL")
    m3_appropriate = sum(1 for r in m3_sem if r["detection_scope_provisional"] == "APPROPRIATE")
    m3_overly_broad = sum(1 for r in m3_sem if r["detection_scope_provisional"] == "OVERLY_BROAD")
    m3_overly_narrow = sum(1 for r in m3_sem if r["detection_scope_provisional"] == "OVERLY_NARROW")
    m3_core_aligned = sum(1 for r in m3_core_rows if r["core_behavioral_alignment"] == "CORE_BEHAVIOR_ALIGNED")

    m3_lineage = [r for r in lineage_rows if r["config"] == "M3"]
    m3_flat_only = sum(int(r["comp_flat_only"]) for r in m3_lineage)
    m3_both = sum(int(r["comp_both"]) for r in m3_lineage)
    m3_graph_only = sum(int(r["comp_graph_only"]) for r in m3_lineage)

    # 4. Per-config semantic breakdown
    semantic_by_config: List[Dict[str, Any]] = []
    for cfg in PRIMARY_CONFIGS:
        rows = [r for r in semantic_57_rows if r["config"] == cfg]
        semantic_by_config.append(
            {
                "config": cfg,
                "compiled_rules": len(rows),
                "positive_denominator": positive_cases_count,
                "provisional_full": sum(1 for r in rows if r["behavioral_alignment_provisional"] == "FULL"),
                "provisional_partial": sum(1 for r in rows if r["behavioral_alignment_provisional"] == "PARTIAL"),
                "scope_appropriate": sum(1 for r in rows if r["detection_scope_provisional"] == "APPROPRIATE"),
                "scope_overly_broad": sum(1 for r in rows if r["detection_scope_provisional"] == "OVERLY_BROAD"),
                "scope_overly_narrow": sum(1 for r in rows if r["detection_scope_provisional"] == "OVERLY_NARROW"),
                "researcher_acceptance": "PENDING_RESEARCHER_REVIEW",
            }
        )

    # 5. Case-by-configuration 80-cell matrix
    sem80_index = {(r["config"], r["case_id"]): r for r in semantic_80_rows}
    sied_by_cell: Dict[tuple[str, str], Dict[str, int]] = {}
    for row in ledger_rows:
        key = (row["config"], row["case_id"])
        bucket = sied_by_cell.setdefault(key, {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "total": 0})
        bucket["total"] += 1
        outcome = row["reconciled_outcome"]
        if outcome in ("TP", "FP", "TN", "FN"):
            bucket[outcome.lower()] += 1

    case_config_matrix: List[Dict[str, Any]] = []
    for r in registry_rows:
        key = (r["config"], r["case_id"])
        sem_row = sem80_index.get(key, {})
        sied = sied_by_cell.get(key, {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "total": 0})
        det_count = sied["tp"] + sied["fp"] + sied["tn"] + sied["fn"]
        case_config_matrix.append(
            {
                "case_id": r["case_id"],
                "ticket_title": r["ticket_title"],
                "logsource_category": r["logsource_category"],
                "case_role": r["case_role"],
                "config": r["config"],
                "batch_id": r["batch_id"],
                "overall_status": r["overall_status"],
                "terminal_outcome": r["terminal_outcome"],
                "compiled_sigma": r["compiled_sigma"] == "True",
                "structural_coverage": r["structural_coverage"] == "True",
                "behavioral_alignment_provisional": sem_row.get("behavioral_alignment_provisional") or None,
                "detection_scope_provisional": sem_row.get("detection_scope_provisional") or None,
                "sied_total_events": sied["total"],
                "sied_determinate_events": det_count,
                "sied_tp": sied["tp"],
                "sied_fp": sied["fp"],
                "sied_tn": sied["tn"],
                "sied_fn": sied["fn"],
            }
        )

    # 6. KG provenance & paired comparisons
    provenance_by_config: List[Dict[str, Any]] = []
    for cfg in PRIMARY_CONFIGS:
        rows = [r for r in lineage_rows if r["config"] == cfg]
        provenance_by_config.append(
            {
                "config": cfg,
                "retrieved_graph_refs_total": sum(int(r["retrieved_graph_refs"]) for r in rows),
                "cand_flat_only": sum(int(r["cand_flat_only"]) for r in rows),
                "cand_both": sum(int(r["cand_both"]) for r in rows),
                "cand_graph_only": sum(int(r["cand_graph_only"]) for r in rows),
                "compiled_total": sum(int(r["compiled_count"]) for r in rows),
                "comp_flat_only": sum(int(r["comp_flat_only"]) for r in rows),
                "comp_both": sum(int(r["comp_both"]) for r in rows),
                "comp_graph_only": sum(int(r["comp_graph_only"]) for r in rows),
            }
        )

    paired_summaries: List[Dict[str, Any]] = []
    for pair_name in ("D-G_vs_D-A", "M3_vs_M2_A", "M3_vs_M2_B"):
        prows = [r for r in kg_paired_rows if r["pair_comparison"] == pair_name]
        both_succeeded = sum(1 for r in prows if r["a_status"] == "SUCCEEDED" and r["b_status"] == "SUCCEEDED")
        identical_dnf = sum(
            1
            for r in prows
            if r["a_status"] == "SUCCEEDED"
            and r["b_status"] == "SUCCEEDED"
            and r["normalized_dnf_identical"] == "True"
        )
        paired_summaries.append(
            {
                "pair": pair_name,
                "cases_compared": len(prows),
                "both_succeeded": both_succeeded,
                "identical_normalized_dnf": identical_dnf,
                "tp_diff_sum": sum(int(r["tp_diff_a_minus_b"]) for r in prows),
                "fp_diff_sum": sum(int(r["fp_diff_a_minus_b"]) for r in prows),
            }
        )

    llm_paired_summaries: List[Dict[str, Any]] = []
    for pair_name in ("D-A_vs_M2_A", "D-G_vs_M3"):
        prows = [r for r in llm_paired_rows if r["pair_comparison"] == pair_name]
        identical_dnf = sum(1 for r in prows if r["logic_classification"] == "IDENTICAL_DETECTION_LOGIC")
        both_succeeded = sum(1 for r in prows if r["det_status"] == "SUCCEEDED" and r["llm_status"] == "SUCCEEDED")
        llm_paired_summaries.append(
            {
                "pair": pair_name,
                "cases_compared": len(prows),
                "both_succeeded": both_succeeded,
                "identical_normalized_dnf": identical_dnf,
                "tp_diff_llm_minus_det": sum(int(r["tp_diff_llm_minus_det"]) for r in prows),
                "fp_diff_llm_minus_det": sum(int(r["fp_diff_llm_minus_det"]) for r in prows),
            }
        )

    # 7. Separate E2 Benign Robustness population
    benign_robustness_by_config: List[Dict[str, Any]] = []
    for cfg in PRIMARY_CONFIGS:
        brows = [r for r in benign_rows if r["config"] == cfg]
        bfp = sum(1 for r in brows if r["outcome"] == "FP")
        btn = sum(1 for r in brows if r["outcome"] == "TN")
        beval = bfp + btn
        benign_robustness_by_config.append(
            {
                "config": cfg,
                "population": "SEPARATE_E2_BENIGN_ROBUSTNESS",
                "evaluated_events": beval,
                "fp": bfp,
                "tn": btn,
                "fpr_pct": round((bfp / beval) * 100.0, 2) if beval > 0 else None,
            }
        )

    # 8. Supplementary BP-EGDG v1.2 (derived from Task05B primary artifacts; no zero fallbacks)
    bp_da = task05b_metrics.get("task05b_bp_configurations", {}).get("D-A_BP", {})
    bp_dg = task05b_metrics.get("task05b_bp_configurations", {}).get("D-G_BP", {})
    bp_c0_v41_rejected = sum(
        1 for r in task05b_cell_rows if r["config"] == "D-G_BP" and r["overall_status"] == "C0_V41_REJECTED"
    )
    bp_beh_rejected = sum(
        1
        for r in task05b_cell_rows
        if r["config"] == "D-G_BP" and r["overall_status"] == "BEHAVIORAL_VERIFICATION_REJECTED"
    )
    bp_compiled_pos = sum(
        1
        for r in task05b_cell_rows
        if r["config"] == "D-G_BP" and r["case_role"] == "POSITIVE_CASE" and r["compiled_sigma"] == "True"
    )
    bp_f1_pct = _pct_from_unit(bp_dg.get("conditional_f1"))
    bp_fpr_pct = _pct_from_unit(bp_dg.get("conditional_fpr"))
    bp_e2e_pct = _pct_from_unit(bp_dg.get("end_to_end_attack_recall"))
    bp_prec_pct = _pct_from_unit(bp_dg.get("conditional_precision"))
    bp_rec_pct = _pct_from_unit(bp_dg.get("conditional_recall"))
    bp_tp = bp_dg.get("tp")
    bp_att_total = bp_dg.get("positive_attack_events_total")

    # 9. Complete metric provenance registry covering all primary visualizations
    metric_provenance: List[Dict[str, Any]] = [
        {
            "metric_id": "e2_total_experimental_cells",
            "label": "Total Experimental Cells",
            "value": len(registry_rows),
            "numerator": len(registry_rows),
            "denominator": len(registry_rows),
            "counting_unit": "case-by-configuration cell",
            "population": "E2 Primary Cohort (16 cases x 5 configs)",
            "configuration": "ALL_5_PRIMARY",
            "eligibility": "ALL_CELLS",
            "source_artifact": "FINAL01_80_CELL_EXPERIMENTAL_REGISTRY.csv",
            "derivation_method": "Validated unique (case_id, config) cell count",
            "integrity_status": status_by_id["final01_80_cell_registry"],
        },
        {
            "metric_id": "e2_llm_closure_cells",
            "label": "LLM Closure Manifest Cells",
            "value": len(manifest_cells),
            "numerator": new_live_cells + reused_cells,
            "denominator": len(manifest_cells),
            "counting_unit": "LLM configuration cell",
            "population": "E2 LLM Configurations (M2_A, M2_B, M3)",
            "configuration": "M2_A, M2_B, M3",
            "eligibility": "MANIFEST_CELLS",
            "source_artifact": "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json",
            "derivation_method": "37 NEW_LIVE_REQUEST + 2 REUSED + 9 DETERMINISTIC_PREFLIGHT_ABSTENTION",
            "integrity_status": status_by_id["task03j_e2_manifest"],
        },
        {
            "metric_id": "e2_compiled_rule_instances_total",
            "label": "Compiled Rule Instances",
            "value": len(semantic_57_rows),
            "numerator": len(semantic_57_rows),
            "denominator": len(registry_rows),
            "counting_unit": "compiled Sigma rule instance",
            "population": "Compiled positive cells across 5 configs",
            "configuration": "ALL_5_PRIMARY",
            "eligibility": "COMPILED_SIGMA_TRUE",
            "source_artifact": "FINAL02_57_RULE_SEMANTIC_ASSESSMENTS.csv",
            "derivation_method": "Row count across D-A(12), D-G(12), M2_A(10), M2_B(10), M3(13)",
            "integrity_status": status_by_id["final02_57_semantic"],
        },
        {
            "metric_id": "e2_total_evaluation_ledger_rows",
            "label": "SIED Evaluation Ledger Rows",
            "value": len(ledger_rows),
            "numerator": len(ledger_rows),
            "denominator": len(ledger_rows),
            "counting_unit": "config-event evaluation row",
            "population": "SIED 57-event fixture x 5 configs",
            "configuration": "ALL_5_PRIMARY",
            "eligibility": "ALL_LEDGER_ROWS",
            "source_artifact": "FINAL01_285_EVENT_LEDGER.csv",
            "derivation_method": "Validated 57 unique events per config x 5 configs",
            "integrity_status": status_by_id["final01_285_event_ledger"],
        },
        {
            "metric_id": "m3_kg_compiled_both",
            "label": "M3 Compiled Predicates with BOTH Provenance",
            "value": m3_both,
            "numerator": m3_both,
            "denominator": m3_flat_only + m3_both + m3_graph_only,
            "counting_unit": "compiled predicate occurrence",
            "population": "M3 13 compiled rules",
            "configuration": "M3",
            "eligibility": "COMPILED_PREDICATES",
            "source_artifact": "FINAL01_PREDICATE_LINEAGE_AUDIT.csv",
            "derivation_method": "Sum of comp_both across M3 (23 FLAT_ONLY, 12 BOTH, 0 GRAPH_ONLY)",
            "integrity_status": status_by_id["final01_predicate_lineage"],
        },
        {
            "metric_id": "m3_core_behavioral_alignment",
            "label": "M3 Provisional Core Behavioral Alignment",
            "value": m3_core_aligned,
            "numerator": m3_core_aligned,
            "denominator": len(m3_core_rows),
            "counting_unit": "positive security ticket",
            "population": "E2 15 Positive Cases",
            "configuration": "M3",
            "eligibility": "PROVISIONAL_RESEARCHER_REVIEW_PENDING",
            "source_artifact": "M3_15_TICKET_BEHAVIORAL_ALIGNMENT.csv",
            "derivation_method": "Count of CORE_BEHAVIOR_ALIGNED rows in M3_15_TICKET_BEHAVIORAL_ALIGNMENT",
            "integrity_status": status_by_id["m3_15_core_alignment"],
        },
        {
            "metric_id": "e2_closure_unique_response_latency_s",
            "label": "Unique Response Total Inference Latency",
            "value": cost["total_inference_latency_seconds"],
            "numerator": cost["unique_responses_total"],
            "denominator": cost["unique_responses_total"],
            "counting_unit": "seconds across 37 unique persisted responses",
            "population": "37 unique LLM responses (10 E1 migrated + 27 E2 new)",
            "configuration": "M2_A, M2_B, M3 (deduplicated)",
            "eligibility": "UNIQUE_PERSISTED_RESPONSES",
            "source_artifact": "FINAL01_COMPUTATIONAL_COST.json",
            "derivation_method": "Aggregate inference latency over 37 unique responses (not M3-only)",
            "integrity_status": status_by_id["final01_computational_cost"],
        },
    ]

    for cfg_row in comparative_configs:
        cfg_name = cfg_row["config"]
        metric_provenance.extend(
            [
                {
                    "metric_id": f"{cfg_name.lower()}_conditional_f1",
                    "label": f"{cfg_name} Conditional F1",
                    "value": cfg_row["conditional_f1_pct"],
                    "numerator": 2 * cfg_row["tp"],
                    "denominator": (2 * cfg_row["tp"]) + cfg_row["fp"] + cfg_row["fn"],
                    "counting_unit": "harmonic mean of determinate Precision & Recall (2*TP / (2*TP + FP + FN))",
                    "population": f"SIED Determinate Events ({cfg_row['determinate_events']}/57)",
                    "configuration": cfg_name,
                    "eligibility": "DETERMINATE_SIED_ONLY",
                    "source_artifact": "FINAL01_285_EVENT_LEDGER.csv",
                    "derivation_method": f"2*TP/(2*TP+FP+FN) = {2 * cfg_row['tp']}/{(2 * cfg_row['tp']) + cfg_row['fp'] + cfg_row['fn']} (unrounded before rounding)",
                    "integrity_status": status_by_id["final01_285_event_ledger"],
                },
                {
                    "metric_id": f"{cfg_name.lower()}_e2e_attack_recall",
                    "label": f"{cfg_name} End-to-End Attack Recall",
                    "value": cfg_row["e2e_attack_recall_pct"],
                    "numerator": cfg_row["tp"],
                    "denominator": cfg_row["positive_attack_events_total"],
                    "counting_unit": "ATTACK events across all 15 positive tickets",
                    "population": "All 17 SIED ATTACK events (including abstained cases)",
                    "configuration": cfg_name,
                    "eligibility": "ALL_POSITIVE_ATTACK_EVENTS",
                    "source_artifact": "FINAL01_285_EVENT_LEDGER.csv",
                    "derivation_method": f"TP / ATTACK_EVENTS ({cfg_row['tp']}/{cfg_row['positive_attack_events_total']})",
                    "integrity_status": status_by_id["final01_285_event_ledger"],
                },
            ]
        )

    for rob_row in benign_robustness_by_config:
        cfg_name = rob_row["config"]
        metric_provenance.append(
            {
                "metric_id": f"{cfg_name.lower()}_benign_robustness_fpr",
                "label": f"{cfg_name} Separate Benign Robustness FPR",
                "value": rob_row["fpr_pct"],
                "numerator": rob_row["fp"],
                "denominator": rob_row["evaluated_events"],
                "counting_unit": "benign robustness events",
                "population": "Separate E2 Benign Robustness fixture",
                "configuration": cfg_name,
                "eligibility": "SEPARATE_BENIGN_ROBUSTNESS_POPULATION",
                "source_artifact": "FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv",
                "derivation_method": f"FP / (FP + TN) = {rob_row['fp']}/{rob_row['evaluated_events']}",
                "integrity_status": status_by_id["final01_benign_robustness"],
            }
        )

    metric_provenance.append(
        {
            "metric_id": "bp_egdg_e2e_attack_recall",
            "label": "BP-EGDG v1.2 End-to-End Attack Recall",
            "value": bp_e2e_pct,
            "numerator": bp_tp,
            "denominator": bp_att_total,
            "counting_unit": "ATTACK events across all 15 positive tickets",
            "population": "Supplementary Task05B BP-EGDG v1.2",
            "configuration": "D-G_BP",
            "eligibility": "SUPPLEMENTARY_EXPERIMENT_ONLY",
            "source_artifact": "TASK05B_COMPARATIVE_METRICS.json",
            "derivation_method": f"TP / ATTACK_EVENTS ({bp_tp}/{bp_att_total})",
            "integrity_status": status_by_id["task05b_comparative_metrics"],
        }
    )

    return {
        "research_decision": "RETAIN_E2_WITH_EXPLICIT_LIMITS",
        "methodology_version": METHODOLOGY_VERSION,
        "manifest_sha256": manifest_rec["actual_sha256"],
        "research_identity": {
            "methodology_version": METHODOLOGY_VERSION,
            "research_decision": "RETAIN_E2_WITH_EXPLICIT_LIMITS",
            "manifest_sha256": manifest_rec["actual_sha256"],
            "manifest_verified": True,
            "manuscript_reconciliation_status": "PENDING_UPDATED_MANUSCRIPT",
            "historical_manuscript_scope": "ThesisTemplate (2).docx (Rev 292) covers historical C01/AW-08 experiments only",
            "task05c_status": "DEFERRED",
        },
        "cohort_summary": {
            "total_cases": len(distinct_cases),
            "positive_cases": positive_cases_count,
            "control_cases": control_cases_count,
            "configs_count": len(PRIMARY_CONFIGS),
            "total_cells": len(registry_rows),
            "deterministic_cells": deterministic_cells_count,
            "llm_cells": llm_cells_registry_count,
            "compiled_rule_instances_total": len(semantic_57_rows),
            "total_evaluation_ledger_rows": len(ledger_rows),
        },
        "m3_highlights": {
            "compiled_positive": m3_metrics["compiled_positive"],
            "total_positive": m3_metrics["total_positive"],
            "abstained_total": sum(
                1 for r in registry_rows if r["config"] == "M3" and r["overall_status"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION"
            ),
            "structural_coverage": f"{m3_metrics['structural_coverage_count']}/{m3_metrics['total_positive']}",
            "provisional_core_alignment": f"{m3_core_aligned}/{len(m3_core_rows)}",
            "provisional_full_completeness": f"{m3_full}/{m3_metrics['total_positive']}",
            "provisional_partial_completeness": f"{m3_partial}/{m3_metrics['total_positive']}",
            "provisional_scope_breakdown": {
                "appropriate": m3_appropriate,
                "overly_broad": m3_overly_broad,
                "overly_narrow": m3_overly_narrow,
            },
            "provisional_status": "PENDING_RESEARCHER_REVIEW",
            "cohort_e2e_attack_recall": (
                f"{m3_metrics['e2e_attack_recall_fraction']} ({m3_metrics['e2e_attack_recall_pct']:.2f}%)"
                if m3_metrics["e2e_attack_recall_pct"] is not None
                else "N/A"
            ),
            "kg_compiled_provenance": {
                "flat_only": m3_flat_only,
                "both": m3_both,
                "graph_only": m3_graph_only,
            },
        },
        "llm_closure_accounting": {
            "total_llm_cells": len(manifest_cells),
            "response_backed_cells": new_live_cells + reused_cells,
            "new_live_requests": new_live_cells,
            "reused_identical_batch_responses": reused_cells,
            "deterministic_abstention_cells": abstention_cells,
            "unique_persisted_responses": cost["unique_responses_total"],
            "migrated_e1_responses": cost["migrated_e1_responses"],
            "newly_executed_e2_responses": cost["newly_executed_e2_responses"],
            "total_inference_latency_seconds": cost["total_inference_latency_seconds"],
            "mean_latency_seconds": cost["mean_latency_seconds"],
            "median_latency_seconds": cost["median_latency_seconds"],
            "total_prompt_tokens": cost["total_prompt_tokens"],
            "total_output_tokens": cost["total_output_tokens"],
            "total_tokens": cost["total_tokens"],
            "cost_source": "FINAL01_COMPUTATIONAL_COST.json",
        },
        "comparative_configs": comparative_configs,
        "case_config_matrix": case_config_matrix,
        "semantic_assessment": {
            "assessment_mode": "RETROSPECTIVE_SOURCE_GROUNDED_REVIEW",
            "researcher_acceptance": "PENDING_RESEARCHER_REVIEW",
            "compiled_instances_total": len(semantic_57_rows),
            "by_config": semantic_by_config,
        },
        "kg_contribution": {
            "provenance_by_config": provenance_by_config,
            "paired_kg_comparisons": paired_summaries,
            "paired_llm_comparisons": llm_paired_summaries,
            "paired_logic_reconciliation_notes": paired_logic_rows,
        },
        "benign_robustness": {
            "population_scope": "SEPARATE_E2_BENIGN_ROBUSTNESS_POPULATION",
            "note": "Evaluated on a separate 8-event benign robustness fixture (M2_B evaluated on 4 events); do not merge with SIED Conditional FPR.",
            "by_config": benign_robustness_by_config,
        },
        "supplementary_bp_egdg": {
            "experiment": "BP-EGDG v1.2 (Task05B)",
            "experiment_scope": "SUPPLEMENTARY_EXPERIMENT_ONLY",
            "decision": "TASK05B_MIXED_RESULTS",
            "compiled_positive": f"{bp_compiled_pos}/15",
            "c0_v41_rejected_count": bp_c0_v41_rejected,
            "behavioral_verification_rejected_count": bp_beh_rejected,
            "rejected": f"{bp_c0_v41_rejected} C0_V41_REJECTED + {bp_beh_rejected} BEHAVIORAL_VERIFICATION_REJECTED",
            "rejection_root_causes_count": len(task05b_rejection_rows),
            "tp": bp_tp,
            "fp": bp_dg.get("fp"),
            "tn": bp_dg.get("tn"),
            "fn": bp_dg.get("fn"),
            "determinate_evaluated": bp_dg.get("determinate_evaluated"),
            "conditional_precision_pct": bp_prec_pct,
            "conditional_recall_pct": bp_rec_pct,
            "conditional_f1_pct": bp_f1_pct,
            "conditional_fpr_pct": bp_fpr_pct,
            "e2e_attack_recall_pct": bp_e2e_pct,
            "e2e_attack_recall_fraction": f"{bp_tp}/{bp_att_total}" if (bp_tp is not None and bp_att_total is not None) else None,
            "cohort_e2e_attack_recall": (
                f"{bp_tp}/{bp_att_total} ({bp_e2e_pct:.2f}%)"
                if (bp_tp is not None and bp_att_total is not None and bp_e2e_pct is not None)
                else "N/A"
            ),
            "benign_robustness": {
                "fp": bp_dg.get("benign_robustness_fp"),
                "tn": bp_dg.get("benign_robustness_tn"),
                "evaluated": bp_dg.get("benign_robustness_evaluated"),
                "fpr_pct": _pct_from_unit(bp_dg.get("benign_robustness_fpr")),
            },
            "da_bp_identical_to_dg_bp": bp_da == bp_dg,
        },
        "metric_provenance": metric_provenance,
        "artifact_integrity": {
            "manifest_path": manifest_rec["path"],
            "manifest_sha256": manifest_rec["actual_sha256"],
            "expected_manifest_sha256": EXPECTED_E2_MANIFEST_SHA256,
            "manifest_verified": True,
            "artifact_registry": artifact_registry,
        },
        "limitations": list(E2_LIMITATIONS),
    }
