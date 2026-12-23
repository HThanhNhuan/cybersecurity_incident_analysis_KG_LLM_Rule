"""
Static extraction mappings for the AW-08 C01 final evidence pipeline.

ONLY definitions live here: experiment identifiers, labels, locators, recalculation recipes and
interpretation boundaries.  No empirical value is declared in this file -- every observed number,
string and count is read from the physical source artifact at run time by extract_evidence.py.
"""

CTI = "outputs/cti_extraction_recall_metrics.json"
ER = "outputs/entity_resolution_adjudication_metrics.json"
RET = "outputs/retrieval_v1_1/retrieval_holdout_evaluation_metrics.json"
K4A = "outputs/kg_adaptive_eval/kg4a_metrics.json"
K4A_PQ = "outputs/kg_adaptive_eval/kg4a_per_query.json"
K4A_DISP = "outputs/kg_adaptive_eval/kg4a_displacement_analysis.json"
K4A_REPORT = "outputs/kg_adaptive_eval/kg4a_report.md"
K4B = "outputs/kg_strong_eval/kg4b_metrics.json"
KGM_BASE = "outputs/kg_v1_runtime/runtime_manifest.json"
KGM_STRONG = "outputs/kg_strong_eval/runtime_strong/runtime_manifest.json"
GRD = "outputs/grounding_evaluation/grounding_quality_report_controlled_test_provider.json"
STAB = "outputs/llm_stability_gemini_final/llm_stability_summary.json"
STAB_CSV = "outputs/llm_stability_gemini_final/llm_stability_trials.csv"
R5 = "outputs/rule_evaluation/summary.json"
R5_EV = "outputs/rule_evaluation/benchmark/labeled_events.jsonl"
ROB = "outputs/behavioral_robustness/robustness_summary.json"
ROB_CSV = "outputs/behavioral_robustness/robustness_results.csv"
SMOKE = "outputs/experiments/no_kg_ablation/hardened_smoke_test_run_01/hardened_smoke_test_summary.json"
A44B_DB = "outputs/experiments/app44b_kg_paired_ablation_snapshot.db"
PRE_REPORT = "docs/experiments/prospective_preflight/PREFLIGHT_READINESS_REPORT.md"
PRE_BACKLOG = "docs/experiments/prospective_preflight/DEFERRED_LIVE_READINESS_BACKLOG.md"
PROSP1 = "outputs/experiments/prospective_pilot/EXP-PROSP-01/manifest.json"
PROSP2 = "outputs/experiments/prospective_pilot/EXP-PROSP-02/manifest.json"
APP_DB = "data/app.db"
GATE_TS = "frontend/src/utils/evaluationGate.ts"
BOOL_TEST = "tests/test_app44d_boolean_semantics.py"

CASES = {
    "case_01_powershell_encoded": {"ticket": "TICKET-LLM-001", "technique": "T1059.001", "short": "c01"},
    "case_02_scheduled_task": {"ticket": "TICKET-ST2-002", "technique": "T1053.005", "short": "c02"},
    "case_03_c2_network_connection": {"ticket": "TICKET-DS-003", "technique": "T1071.001", "short": "c03"},
}

# claim-status vocabulary for the specs: see evidence_lib.CLAIM_STATUSES


def J(path, field):
    return {"type": "json", "path": path, "field": field}


def ratio(inputs, num, den):
    return {"op": "ratio", "inputs": inputs, "num": num, "den": den}


SPECS: list[dict] = []


def add(**kw):
    kw.setdefault("vo", "HISTORICAL_REPORTED")
    kw.setdefault("gt", "NOT_APPLICABLE")
    kw.setdefault("elig", "NOT_APPLICABLE")
    kw.setdefault("recalc", None)
    kw.setdefault("boundary", "")
    SPECS.append(kw)


# ----------------------------------------------------------------- EXP-CTI-01 / EXP-01 --
_occ = "aggregate_metrics.micro_metrics.occurrence_level"
_unq = "aggregate_metrics.micro_metrics.unique_level"
_CTI_META = dict(qid="EXP-CTI-01", hid="EXP-01", gt="AVAILABLE")
add(id="CTI-OCC-RECALL", desc="Micro occurrence-level recall", kind="PROPORTION", agg="MICRO_POOLED",
    src=J(CTI, f"{_occ}.recall"), unit="entity occurrences", scope="9 annotated reports",
    recalc=ratio({"tp": J(CTI, f"{_occ}.tp"), "fn": J(CTI, f"{_occ}.fn")}, [["tp", 1]], [["tp", 1], ["fn", 1]]),
    boundary="Occurrence-level pooled over all reports; not comparable with unique-level values.", **_CTI_META)
add(id="CTI-OCC-PRECISION", desc="Micro occurrence-level precision", kind="PROPORTION", agg="MICRO_POOLED",
    src=J(CTI, f"{_occ}.precision"), unit="entity occurrences", scope="9 annotated reports",
    recalc=ratio({"tp": J(CTI, f"{_occ}.tp"), "fp": J(CTI, f"{_occ}.fp")}, [["tp", 1]], [["tp", 1], ["fp", 1]]),
    boundary="False positives are dominated by benign infrastructure/namespace strings per the source's own FP categories.", **_CTI_META)
add(id="CTI-OCC-F1", desc="Micro occurrence-level F1", kind="PROPORTION", agg="MICRO_POOLED",
    src=J(CTI, f"{_occ}.f1"), unit="entity occurrences", scope="9 annotated reports",
    recalc=ratio({"tp": J(CTI, f"{_occ}.tp"), "fp": J(CTI, f"{_occ}.fp"), "fn": J(CTI, f"{_occ}.fn")},
                 [["tp", 2]], [["tp", 2], ["fp", 1], ["fn", 1]]), **_CTI_META)
add(id="CTI-UNQ-RECALL", desc="Micro unique-level recall", kind="PROPORTION", agg="MICRO_POOLED",
    src=J(CTI, f"{_unq}.recall"), unit="unique entities", scope="9 annotated reports",
    recalc=ratio({"tp": J(CTI, f"{_unq}.tp_unique"), "fn": J(CTI, f"{_unq}.fn_unique")}, [["tp", 1]], [["tp", 1], ["fn", 1]]),
    boundary="Counts are unique-entity counts recorded in the source, not occurrence counts.", **_CTI_META)
add(id="CTI-UNQ-PRECISION", desc="Micro unique-level precision", kind="PROPORTION", agg="MICRO_POOLED",
    src=J(CTI, f"{_unq}.precision"), unit="unique entities", scope="9 annotated reports",
    recalc=ratio({"tp": J(CTI, f"{_unq}.tp_unique"), "fp": J(CTI, f"{_unq}.fp_unique")}, [["tp", 1]], [["tp", 1], ["fp", 1]]), **_CTI_META)
add(id="CTI-GOLD-OCCURRENCES", desc="Total ground-truth occurrences", kind="COUNT", agg="SCALAR_COUNT",
    src=J(CTI, f"{_occ}.total_ground_truth"), unit="entity occurrences", scope="9 annotated reports",
    recalc={"op": "sum_of_locators", "locators": [J(CTI, f"{_occ}.tp"), J(CTI, f"{_occ}.fn")]}, **_CTI_META)
add(id="CTI-REPORT-COUNT", desc="Number of CTI reports evaluated", kind="COUNT", agg="SCALAR_COUNT",
    src=J(CTI, "metadata.total_reports"), unit="reports", scope="CTI extraction evaluation",
    recalc={"op": "len_of", "loc": J(CTI, "report_summaries")}, **_CTI_META)
add(id="CTI-MACRO-OCC-PRECISION", desc="Macro (mean over applicable reports) occurrence precision", kind="MEAN_AGGREGATE",
    agg="MACRO_AVERAGE_OF_UNITS", src=J(CTI, "aggregate_metrics.macro_metrics.occurrence_level.macro_precision"),
    unit="applicable reports", scope="reports where precision is defined",
    recalc={"op": "mean_of_dict_field", "dict": J(CTI, "report_summaries"), "field": "occurrence_metrics.precision",
            "allowed_na_tokens": ["not_applicable"],
            "expected_unit_count_loc": J(CTI, "aggregate_metrics.macro_metrics.occurrence_level.applicable_reports_precision_count"),
            "unit": "applicable reports"},
    boundary="Macro average over reports; applicable count verified against source. Not a fairness measure.", **_CTI_META)
add(id="CTI-REPORT-IDENTITIES", desc="CTI report identities recorded in source (id -> title)", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "json_dict_map", "path": CTI, "field": "report_summaries", "value_field": "title"},
    unit="reports", scope="CTI extraction evaluation", **_CTI_META)
add(id="CTI-ANNOTATOR-COUNT", desc="Number of annotators / annotation procedure fields", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "json_keys_probe", "path": CTI, "key_regex": r"annotator|annotation_procedure|adjudicat|inter_?annotator|reviewer"},
    unit="n/a", scope="keys anywhere in the metrics artifact",
    boundary="Probe covers this artifact only. An empty result means the artifact does not record it, not that it never happened.", **_CTI_META)

# ----------------------------------------------------------------- EXP-ER-01 / EXP-02 --
_ER = dict(qid="EXP-ER-01", hid="EXP-02", gt="AVAILABLE")
_cam = "combined_auto_merges"
add(id="ER-AUTO-MERGE-PRECISION", desc="Auto-merge precision (deterministic + strong)", kind="PROPORTION", agg="SIMPLE_PROPORTION",
    src=J(ER, f"{_cam}.auto_merge_precision"), unit="reviewed merges", scope="manual review of stratified evaluation set",
    recalc=ratio({"c": J(ER, f"{_cam}.correct_merge_count"), "n": J(ER, f"{_cam}.reviewed_count")}, [["c", 1]], [["n", 1]]),
    boundary="Precision over reviewed merges only; entity-resolution recall is stated unavailable by the source.", **_ER)
add(id="ER-PROVENANCE-PRESERVATION", desc="Provenance preservation rate on applicable merges", kind="PROPORTION", agg="SIMPLE_PROPORTION",
    src=J(ER, f"{_cam}.provenance_preservation.preservation_rate"), unit="applicable merges", scope="manual review",
    recalc=ratio({"p": J(ER, f"{_cam}.provenance_preservation.preserved_count"),
                  "a": J(ER, f"{_cam}.provenance_preservation.applicable_count")}, [["p", 1]], [["a", 1]]), **_ER)
add(id="ER-DETERMINISTIC-PRECISION", desc="Deterministic-merge precision", kind="PROPORTION", agg="SIMPLE_PROPORTION",
    src=J(ER, "deterministic_merges.merge_precision"), unit="reviewed merges", scope="manual review",
    recalc=ratio({"c": J(ER, "deterministic_merges.correct_merge_count"), "n": J(ER, "deterministic_merges.reviewed_count")},
                 [["c", 1]], [["n", 1]]), **_ER)
add(id="ER-STRONG-PRECISION", desc="Strong-merge precision", kind="PROPORTION", agg="SIMPLE_PROPORTION",
    src=J(ER, "strong_merges.merge_precision"), unit="reviewed merges", scope="manual review",
    recalc=ratio({"c": J(ER, "strong_merges.correct_merge_count"), "n": J(ER, "strong_merges.reviewed_count")},
                 [["c", 1]], [["n", 1]]), **_ER)
add(id="ER-CANDIDATE-USEFULNESS", desc="Candidate-relation usefulness rate", kind="PROPORTION", agg="SIMPLE_PROPORTION",
    src=J(ER, "candidate_relations.candidate_usefulness_rate"), unit="reviewed candidates", scope="manual review",
    recalc=ratio({"u": J(ER, "candidate_relations.candidate_useful_count"), "n": J(ER, "candidate_relations.reviewed_count")},
                 [["u", 1]], [["n", 1]]), **_ER)
add(id="ER-SAMPLE-SIZE", desc="Adjudication sample size", kind="COUNT", agg="SCALAR_COUNT",
    src=J(ER, "metadata.sample_size"), unit="reviewed candidate pairs", scope="all review groups",
    recalc={"op": "sum_of_locators", "locators": [J(ER, "deterministic_merges.reviewed_count"), J(ER, "strong_merges.reviewed_count"),
                                                   J(ER, "candidate_relations.reviewed_count"), J(ER, "unresolved_entities.reviewed_count")]},
    **_ER)
add(id="ER-ANALYST-COUNT", desc="Number of adjudicating analysts / procedure", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "json_keys_probe", "path": ER, "key_regex": r"analyst|annotator|adjudicator|reviewer_count|blind|consensus|inter_?rater"},
    unit="n/a", scope="keys anywhere in the metrics artifact",
    boundary="Unless fields are found, the analyst count and blind/consensus procedure are NOT_RECORDED.", **_ER)

# ----------------------------------------------------------------- EXP-RET-01 / EXP-03 --
_RET = dict(qid="EXP-RET-01", hid="EXP-03", gt="AVAILABLE")
_ABL = {"Ablation_A_BM25": "A BM25", "Ablation_B_Dense": "B Dense", "Ablation_C_Exact_BM25": "C Exact+BM25",
        "Ablation_D_Exact_Dense": "D Exact+Dense", "Ablation_E_Hybrid_RRF": "E Hybrid RRF",
        "Ablation_F_Query_Aware_Weighted": "F Query-aware weighted"}
_RETM = {"mean_mrr": ("mrr", "MRR"), "mean_ndcg_at_10": ("ndcg_at_10", "nDCG@10"),
         "mean_r_at_10": ("r_at_10", "Recall@10"), "mean_p_at_5": ("p_at_5", "Precision@5")}
for ak, an in _ABL.items():
    for mk, (qf, ml) in _RETM.items():
        add(id=f"RET-{ak.split('_')[1]}-{qf.upper()}", desc=f"{ml}, ablation {an}", kind="MEAN_AGGREGATE", agg="MEAN_OF_PER_QUERY",
            src=J(RET, f"ablations.{ak}.{mk}"), unit="queries", scope="10-query holdout set; point estimates only",
            recalc={"op": "mean_of_list_field", "list": J(RET, f"ablations.{ak}.queries"), "field": qf, "unit": "queries"},
            boundary="Mean over per-query values. No statistical test is recorded; no significance or percentage-improvement claim is made.",
            **_RET)
add(id="RET-QUERY-COUNT", desc="Number of holdout queries", kind="COUNT", agg="SCALAR_COUNT", src=J(RET, "metadata.total_queries"),
    unit="queries", scope="holdout set", recalc={"op": "len_of", "loc": J(RET, "ablations.Ablation_E_Hybrid_RRF.queries")}, **_RET)
add(id="RET-GROUND-TRUTH-TOTAL", desc="Total ground-truth targets (sum of per-query counts)", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "json_sum_field", "path": RET, "field": "ablations.Ablation_E_Hybrid_RRF.queries", "item_field": "ground_truth_count"},
    vo="RECALCULATED", unit="targets", scope="holdout set",
    boundary="Derived by summing per-query ground_truth_count; the artifact does not record this total itself.", **_RET)
add(id="RET-EMBEDDING-MODEL", desc="Dense embedding model identifier", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "json_keys_probe", "path": RET, "key_regex": r"embed|model"}, unit="n/a", scope="keys in the retrieval metrics artifact",
    boundary="Probe covers only this artifact. A model name appearing elsewhere is not attributed to this experiment here.", **_RET)

# ----------------------------------------------------------------- EXP-KG-4A --
_K = dict(qid="EXP-KG-4A", hid="KG-4A", gt="AVAILABLE")
_KM = {"method_a_flat_rrf": ("method_a", "A flat RRF"), "method_b_fixed_kg_det": ("method_b", "B fixed-hop KG"),
       "method_c_adaptive_kg": ("method_c", "C adaptive KG"), "method_d_adaptive_kg_rerank": ("method_d", "D adaptive rerank")}
_KMET = {"mean_recall_at_10": "recall_at_10", "mean_precision_at_10": "precision_at_10", "mrr": "mrr", "ndcg_at_10": "ndcg_at_10"}
for mk, (pq, ml) in _KM.items():
    for sk, pf in _KMET.items():
        add(id=f"KG4A-{pq.upper()}-{pf.upper()}", desc=f"{pf} - method {ml}", kind="MEAN_AGGREGATE", agg="MEAN_OF_PER_QUERY",
            src=J(K4A, f"{mk}.{sk}"), unit="queries", scope="10 holdout queries, KG-4A configuration",
            recalc={"op": "mean_of_list_field", "list": J(K4A_PQ, ""), "field": f"{pq}.{pf}", "unit": "queries"},
            boundary="Comparator and graph snapshot are those of the KG-4A run; not comparable across graph snapshots.", **_K)
add(id="KG4A-DELTA-RECALL-D-VS-FLAT", desc="Recall@10 delta, method D minus flat baseline", kind="MEAN_AGGREGATE", agg="MEAN_OF_PER_QUERY",
    src=J(K4A, "deltas_vs_flat_baseline.method_d_delta_recall"), unit="queries", scope="10 holdout queries",
    range_min=-1.0, range_max=1.0, is_signed_delta=True,
    recalc={"op": "diff", "a": J(K4A, "method_d_adaptive_kg_rerank.mean_recall_at_10"), "b": J(K4A, "method_a_flat_rrf.mean_recall_at_10"),
            "unit": "queries", "n": J(K4A_PQ, "")},
    boundary="Difference of two means; recorded to 4 decimals. Zero net recall change vs flat baseline.", **_K)
add(id="KG4A-DELTA-RECALL-B-VS-FLAT", desc="Recall@10 delta, method B (fixed-hop) minus flat baseline", kind="MEAN_AGGREGATE", agg="MEAN_OF_PER_QUERY",
    src=J(K4A, "deltas_vs_flat_baseline.method_b_delta_recall"), unit="queries", scope="10 holdout queries",
    range_min=-1.0, range_max=1.0, is_signed_delta=True,
    recalc={"op": "diff", "a": J(K4A, "method_b_fixed_kg_det.mean_recall_at_10"), "b": J(K4A, "method_a_flat_rrf.mean_recall_at_10"),
            "unit": "queries", "n": J(K4A_PQ, "")}, **_K)
for key, label in (("method_b_fixed_kg_det.degraded", "queries degraded, method B vs flat"),
                   ("method_d_adaptive_kg_rerank.degraded", "queries degraded, method D vs flat"),
                   ("method_d_adaptive_kg_rerank.unchanged", "queries unchanged, method D vs flat")):
    add(id="KG4A-" + key.split(".")[0].split("_")[1].upper() + "-" + key.split(".")[1].upper(), desc=label.capitalize(), kind="COUNT",
        agg="SCALAR_COUNT", src=J(K4A, key), unit="queries", scope="10 holdout queries", **_K)
for m in ("flat_hits", "method_b_hits", "method_d_hits"):
    pq = {"flat_hits": "method_a", "method_b_hits": "method_b", "method_d_hits": "method_d"}[m]
    add(id=f"KG4A-Q05-{pq.upper()}-RECALL", desc=f"HOLDOUT-Q05 recall@10, {pq}", kind="PROPORTION", agg="SIMPLE_PROPORTION",
        src=J(K4A_PQ, f"[query_id=HOLDOUT-Q05].{pq}.recall_at_10"), unit="ground-truth targets", scope="single query HOLDOUT-Q05",
        recalc=ratio({"h": J(K4A_DISP, f"queries[query_id=HOLDOUT-Q05].{m}"), "t": J(K4A_DISP, "queries[query_id=HOLDOUT-Q05].target_count")},
                     [["h", 1]], [["t", 1]]),
        boundary="Single-query value. Q05 'recovery' is method D relative to method B (fixed-hop), not relative to the flat baseline.", **_K)
add(id="KG4A-GRAPH-VERSION-IN-REPORT", desc="Graph snapshot named in the KG-4A report", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "text_regex_probe", "path": K4A_REPORT, "pattern": r"kg_v1_runtime|runtime_strong|kg_v1\b"},
    unit="n/a", scope="kg4a_report.md text", boundary="A name match in the report is not proof of which snapshot files were loaded.", **_K)
add(id="KG-RUNTIME-BASE-NODES", desc="kg_v1_runtime node count (manifest)", kind="COUNT", agg="SCALAR_COUNT", src=J(KGM_BASE, "total_nodes"),
    unit="nodes", scope="manifest outputs/kg_v1_runtime", recalc={"op": "independent", "loc": J(KGM_BASE, "stats.total_runtime_nodes")},
    qid="EXP-KG-4A", hid="KG-4A")
add(id="KG-RUNTIME-BASE-EDGES", desc="kg_v1_runtime edge count (manifest)", kind="COUNT", agg="SCALAR_COUNT", src=J(KGM_BASE, "total_edges"),
    unit="edges", scope="manifest outputs/kg_v1_runtime", recalc={"op": "independent", "loc": J(KGM_BASE, "stats.total_runtime_edges")},
    qid="EXP-KG-4A", hid="KG-4A")
add(id="KG-RUNTIME-BASE-ARTIFACT-VERSION", desc="artifact_version string, base runtime graph", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(KGM_BASE, "artifact_version"), unit="n/a", scope="manifest",
    boundary="Same artifact_version string is used by the Tier-2 strong snapshot: the string alone does not identify a snapshot.",
    qid="EXP-KG-4A", hid="KG-4A")
add(id="KG-RUNTIME-BASE-EDGES-FILE-HASH", desc="Manifest-declared edges file SHA-256 vs physical file", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(KGM_BASE, "edges_file_hash"), unit="file", scope="outputs/kg_v1_runtime/runtime_edges.jsonl",
    recalc={"op": "file_sha256", "path": "outputs/kg_v1_runtime/runtime_edges.jsonl"}, qid="EXP-KG-4A", hid="KG-4A")

# ----------------------------------------------------------------- EXP-KG-4B --
_K4B = dict(qid="EXP-KG-4B", hid="KG-4B", gt="AVAILABLE")
for k, d in (("strong_edges_added", "Strong edges added"), ("strong_entities_activated", "Strong entities activated"),
             ("net_target_gain", "Net target gain"), ("harmful_displacements", "Harmful displacements"),
             ("lost_target_hits", "Lost target hits"), ("queries_using_strong_paths", "Queries using strong paths"),
             ("strong_candidates_generated", "Strong candidates generated")):
    add(id="KG4B-" + k.upper(), desc=d, kind="COUNT", agg="SCALAR_COUNT", src=J(K4B, f"tier2_specific_summary.{k}"),
        unit="count", scope="KG-4B Tier-2 summary, 10 queries", **_K4B)
add(id="KG4B-STRONG-EDGES-VS-MANIFESTS", desc="Strong edges added vs manifest edge-count difference", kind="COUNT", agg="SCALAR_COUNT",
    src=J(K4B, "tier2_specific_summary.strong_edges_added"), unit="edges", scope="KG-4B strong snapshot minus base runtime snapshot",
    recalc={"op": "diff_int", "a": J(KGM_STRONG, "total_edges"), "b": J(KGM_BASE, "total_edges")},
    boundary="Two distinct graph snapshots (different node/edge counts) share artifact_version 'kg_v1_runtime'.", **_K4B)
add(id="KG4B-STRONG-NODES", desc="Strong snapshot node count (manifest)", kind="COUNT", agg="SCALAR_COUNT", src=J(KGM_STRONG, "total_nodes"),
    unit="nodes", scope="manifest runtime_strong", **_K4B)
add(id="KG4B-VERDICT-IMPROVED-VS-D", desc="Queries improved vs method D", kind="COUNT", agg="SCALAR_COUNT",
    src=J(K4B, "tier2_specific_summary.query_verdicts_vs_method_d.improved"), unit="queries", scope="10 queries", **_K4B)
add(id="KG4B-VERDICT-DEGRADED-VS-D", desc="Queries degraded vs method D", kind="COUNT", agg="SCALAR_COUNT",
    src=J(K4B, "tier2_specific_summary.query_verdicts_vs_method_d.degraded"), unit="queries", scope="10 queries", **_K4B)

# ----------------------------------------------------------------- EXP-LLM-1 (controlled grounding) --
_G = dict(qid="EXP-LLM-1", hid="LLM-1/EXP-05")
add(id="GRD-VERIFICATION-PASS-RATE", desc="Grounding verification pass rate (controlled provider)", kind="PROPORTION", agg="SIMPLE_PROPORTION",
    src=J(GRD, "validation_outcomes.verification_pass_rate"), unit="drafts", scope="28 controlled drafts",
    recalc=ratio({"v": J(GRD, "validation_outcomes.verified_count"), "n": J(GRD, "validation_outcomes.total_drafts")}, [["v", 1]], [["n", 1]]),
    boundary="Controlled test provider: the source states it is NOT valid for live LLM performance claims.", **_G)
add(id="GRD-NEEDS-REVISION-RATE", desc="Needs-revision rate (controlled provider)", kind="PROPORTION", agg="SIMPLE_PROPORTION",
    src=J(GRD, "validation_outcomes.needs_revision_rate"), unit="drafts", scope="28 controlled drafts",
    recalc=ratio({"v": J(GRD, "validation_outcomes.needs_revision_count"), "n": J(GRD, "validation_outcomes.total_drafts")}, [["v", 1]], [["n", 1]]), **_G)
add(id="GRD-PROVIDER-MODE", desc="Provider mode recorded in grounding report", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(GRD, "scope.provider_mode"), unit="n/a", scope="report scope", **_G)
add(id="GRD-MODEL-IDENTIFIER", desc="Model identifier recorded in grounding report", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(GRD, "scope.model_identifier"), unit="n/a", scope="report scope", **_G)
add(id="GRD-SCIENTIFIC-NOTICE", desc="Scientific notice recorded by the source", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(GRD, "scope.scientific_notice"), unit="n/a", scope="report scope", **_G)
add(id="GRD-UNIQUE-TICKETS", desc="Unique tickets in cohort", kind="COUNT", agg="SCALAR_COUNT", src=J(GRD, "scope.unique_tickets_in_cohort"),
    unit="tickets", scope="controlled cohort", **_G)
add(id="GRD-ERROR-COUNTS", desc="Error counts by category", kind="CATEGORICAL", agg="CATEGORICAL", src=J(GRD, "error_counts"),
    unit="drafts", scope="28 controlled drafts", **_G)
add(id="GRD-INJECTION-PROCEDURE", desc="Whether defects were deliberately injected (procedure fields)", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "text_regex_probe", "path": GRD, "pattern": r"inject\w*|seeded|adversarial"}, unit="n/a", scope="grounding report text",
    boundary="If empty, the report does not state that defects were injected; do not describe the corpus as injected.", **_G)

# ----------------------------------------------------------------- EXP-STAB-01 / EXP-06 --
_S = dict(qid="EXP-STAB-01", hid="EXP-06")
add(id="STAB-ATTEMPTS", desc="Total attempted provider calls", kind="COUNT", agg="SCALAR_COUNT", src=J(STAB, "total_attempted_calls"),
    unit="trials", scope="3 tickets x 5 repetitions (repeated trials, not independent cases)",
    recalc={"op": "independent", "loc": {"type": "csv_count", "path": STAB_CSV, "where": {}}}, **_S)
add(id="STAB-SUCCESS", desc="Successful provider responses", kind="COUNT", agg="SCALAR_COUNT", src=J(STAB, "successful_provider_responses"),
    unit="trials", scope="trial CSV", recalc={"op": "independent", "loc": {"type": "csv_count", "path": STAB_CSV, "where": {"provider_call_status": "SUCCESS"}}}, **_S)
add(id="STAB-FAILED", desc="Failed API calls", kind="COUNT", agg="SCALAR_COUNT", src=J(STAB, "failed_api_calls"),
    unit="trials", scope="trial CSV", recalc={"op": "independent", "loc": {"type": "csv_count", "path": STAB_CSV, "where": {"provider_call_status": "FAILED"}}}, **_S)
add(id="STAB-TIMEOUTS", desc="Trials failed with a timeout error message", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "csv_count", "path": STAB_CSV, "where": {"generation_error__startswith": "Gemini request timed out"}},
    vo="RECALCULATED", unit="trials", scope="trial CSV generation_error text",
    boundary="Classified from error text recorded per trial; the summary JSON does not record a timeout count.", **_S)
add(id="STAB-HTTP-429", desc="Trials failed with an HTTP 429 quota message", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "csv_count", "path": STAB_CSV, "where": {"generation_error__startswith": "Gemini quota/billing exhausted (HTTP 429"}},
    vo="RECALCULATED", unit="trials", scope="trial CSV generation_error text", **_S)
add(id="STAB-TIMEOUT-INTERNAL-ATTEMPTS", desc="Internal attempt counts quoted in timeout messages", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "text_regex_probe", "path": STAB_CSV, "pattern": r"timed out after (\d+) attempt"}, unit="n/a", scope="trial CSV text",
    boundary="Messages indicate provider-level internal attempts; actual HTTP request volume may exceed the number of trials.", **_S)
add(id="STAB-PROVIDER-SUCCESS-RATE", desc="Provider success rate", kind="PROPORTION", agg="SIMPLE_PROPORTION", src=J(STAB, "overall_provider_success_rate"),
    unit="trials", scope="all attempted calls",
    recalc=ratio({"s": J(STAB, "successful_provider_responses"), "n": J(STAB, "total_attempted_calls")}, [["s", 1]], [["n", 1]]), **_S)
add(id="STAB-SCHEMA-VALID-RATE", desc="Schema-valid rate among successful responses", kind="PROPORTION", agg="SIMPLE_PROPORTION",
    src=J(STAB, "overall_structured_output_success_rate"), unit="successful responses", scope="successful provider responses",
    recalc=ratio({"v": J(STAB, "schema_valid_model_responses"), "n": J(STAB, "successful_provider_responses")}, [["v", 1]], [["n", 1]]),
    boundary="Conditional on a successful response; unrelated to grounding validity.", **_S)
add(id="STAB-GROUNDING-PASS-RATE-CONDITIONAL", desc="Verified (grounding-pass) rate among successful responses", kind="PROPORTION", agg="SIMPLE_PROPORTION",
    src=J(STAB, "overall_verification_pass_rate"), unit="successful responses", scope="successful provider responses",
    recalc=ratio({"v": J(STAB, "overall_status_distribution.VERIFIED"), "n": J(STAB, "successful_validator_executions")}, [["v", 1]], [["n", 1]]),
    boundary="Conditional rate (denominator = executed validations), not overall yield.", **_S)
add(id="STAB-VERIFIED-YIELD-OVERALL", desc="Verified specifications per attempted call (derived)", kind="PROPORTION", agg="SIMPLE_PROPORTION",
    src=J(STAB, "overall_status_distribution.VERIFIED"), vo="RECALCULATED", unit="attempted calls", scope="all attempted calls",
    recalc=ratio({"v": J(STAB, "overall_status_distribution.VERIFIED"), "n": J(STAB, "total_attempted_calls")}, [["v", 1]], [["n", 1]]),
    boundary="Derived from source counts; the summary does not record this ratio. Downstream rule generation outcome is not recorded here.", derived_only=True, **_S)
add(id="STAB-MODEL-IDENTIFIER", desc="Model identifier recorded in summary vs trial rows", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(STAB, "model_identifier"), unit="n/a", scope="summary",
    recalc={"op": "independent_distinct", "loc": {"type": "csv_distinct", "path": STAB_CSV, "column": "model_identifier", "where": {}}}, **_S)
add(id="STAB-REQUESTED-VS-RUNTIME-MODEL", desc="Separate requested vs actual runtime model fields", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "json_keys_probe", "path": STAB, "key_regex": r"requested_model|runtime_model|response_model|actual_model|model_version"},
    unit="n/a", scope="keys in the summary", boundary="Empty means requested and runtime model are not separately recorded.", **_S)
add(id="STAB-TICKET-IDENTITIES", desc="Ticket identities in trial rows", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "csv_distinct", "path": STAB_CSV, "column": "ticket_id", "where": {}}, vo="RECALCULATED", unit="tickets", scope="trial CSV", **_S)
add(id="STAB-TICKET-COUNT", desc="Number of tickets", kind="COUNT", agg="SCALAR_COUNT", src=J(STAB, "number_of_tickets"), unit="tickets", scope="summary",
    recalc={"op": "len_of", "loc": {"type": "csv_distinct", "path": STAB_CSV, "column": "ticket_id", "where": {}}}, **_S)
add(id="STAB-OUTCOMES-BY-TICKET", desc="Provider call outcome per ticket and status", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "csv_value_counts", "path": STAB_CSV, "column": "ticket_id", "where": {"provider_call_status": "FAILED"}},
    vo="RECALCULATED", unit="failed trials per ticket", scope="trial CSV",
    boundary="Failed-trial counts per ticket; shows failures are concentrated, so ticket-level success is not uniform.", **_S)
add(id="STAB-UNSUPPORTED-LOG-SERVICES", desc="Log-source services named in validation messages", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "text_regex_probe", "path": STAB_CSV, "pattern": r"Unsupported log source service '([^']+)'"}, unit="n/a", scope="trial CSV validation_messages",
    boundary="Extracted verbatim from validator messages.", **_S)
add(id="STAB-CLOUD-PROVIDER-LOGSOURCE-MENTIONS", desc="Mentions of AWS/CloudTrail/auditd in trial rows", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "text_regex_probe", "path": STAB_CSV, "pattern": r"cloudtrail|\baws\b|auditd|syslog"}, unit="n/a", scope="trial CSV text",
    boundary="Used to test an earlier narrative about hallucinated cloud/Linux sources; empty means the narrative is unsupported by this artifact.", **_S)
add(id="STAB-JACCARD-SELECTION-VALUES", desc="Mean selection-values Jaccard", kind="MEAN_AGGREGATE", agg="MEAN_OF_PER_TICKET",
    src=J(STAB, "mean_selection_values_jaccard"), unit="evaluable tickets", scope="tickets with stability_evaluable == true",
    recalc={"op": "mean_of_locators", "unit": "tickets", "locators": [J(STAB, "ticket_metrics.TICKET-LLM-001.selection_values_jaccard.mean"),
                                                                   J(STAB, "ticket_metrics.TICKET-LIVE-E2E-002.selection_values_jaccard.mean")]},
    boundary="Mean of per-ticket mean pairwise Jaccard over the evaluable tickets named in the source.", **_S)
add(id="STAB-JACCARD-REQUIRED-FIELDS", desc="Mean required-fields Jaccard", kind="MEAN_AGGREGATE", agg="MEAN_OF_PER_TICKET",
    src=J(STAB, "mean_field_jaccard"), unit="evaluable tickets", scope="tickets with stability_evaluable == true",
    recalc={"op": "mean_of_locators", "unit": "tickets", "locators": [J(STAB, "ticket_metrics.TICKET-LLM-001.required_fields_jaccard.mean"),
                                                                   J(STAB, "ticket_metrics.TICKET-LIVE-E2E-002.required_fields_jaccard.mean")]}, **_S)
add(id="STAB-EVALUABLE-TICKETS", desc="Tickets evaluable for stability", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(STAB, "tickets_evaluable_for_stability"), unit="tickets", scope="summary", **_S)

# ----------------------------------------------------------------- EXP-RULE-5 / EXP-07 --
_R = dict(qid="EXP-RULE-5", hid="RULE-5/EXP-07", gt="AVAILABLE")
for case, meta in CASES.items():
    c = meta["short"].upper()
    base = f"case_results.{case}"
    for k in ("tp", "fp", "tn", "fn"):
        add(id=f"R5-{c}-{k.upper()}", desc=f"{case}: {k.upper()}", kind="COUNT", agg="SCALAR_COUNT", src=J(R5, f"{base}.confusion_matrix.{k}"),
            unit="event-rule pairs", scope=f"{case} controlled benchmark", gate_case=case, **_R)
    add(id=f"R5-{c}-EVENTS", desc=f"{case}: evaluated events (summary vs labeled events file)", kind="COUNT", agg="SCALAR_COUNT",
        src=J(R5, f"{base}.metrics.evaluated_event_count"), unit="events", scope=f"{case} controlled benchmark", gate_case=case,
        recalc={"op": "independent", "loc": {"type": "jsonl_count", "path": R5_EV, "where": {"target_case_ids": case}}}, **_R)
    add(id=f"R5-{c}-ATTACK-LABELS", desc=f"{case}: ATTACK labels owned by case", kind="COUNT", agg="SCALAR_COUNT",
        src=J(R5, f"{base}.metrics.support_attack"), unit="events", scope=f"{case}", gate_case=case,
        recalc={"op": "independent", "loc": {"type": "jsonl_count", "path": R5_EV, "where": {"target_case_ids": case, "ground_truth_label": "ATTACK"}}}, **_R)
    add(id=f"R5-{c}-BENIGN-LABELS", desc=f"{case}: BENIGN labels owned by case", kind="COUNT", agg="SCALAR_COUNT",
        src=J(R5, f"{base}.metrics.support_benign"), unit="events", scope=f"{case}", gate_case=case,
        recalc={"op": "independent", "loc": {"type": "jsonl_count", "path": R5_EV, "where": {"target_case_ids": case, "ground_truth_label": "BENIGN"}}}, **_R)
    for mk, (num, den, label) in {"precision": (["tp"], ["tp", "fp"], "precision"), "recall": (["tp"], ["tp", "fn"], "recall"),
                                  "false_positive_rate": (["fp"], ["fp", "tn"], "FPR")}.items():
        inputs = {n: J(R5, f"{base}.confusion_matrix.{n}") for n in set(num + den)}
        add(id=f"R5-{c}-{mk.upper()}", desc=f"{case}: {label}", kind="PROPORTION", agg="SIMPLE_PROPORTION", src=J(R5, f"{base}.metrics.{mk}"),
            unit="event-rule pairs", scope=f"{case} controlled benchmark", gate_case=case,
            recalc=ratio(inputs, [[n, 1] for n in num], [[n, 1] for n in den]),
            boundary="Diagnostic benchmark value; evaluation_status is PARTIALLY_EVALUATED and leakage status is UNRESOLVED.", **_R)
    add(id=f"R5-{c}-EVALUATION-STATUS", desc=f"{case}: evaluation status", kind="CATEGORICAL", agg="CATEGORICAL", src=J(R5, f"{base}.evaluation_status"),
        unit="n/a", scope=case, gate_case=case, **_R)
    add(id=f"R5-{c}-LEAKAGE-STATUS", desc=f"{case}: leakage status", kind="CATEGORICAL", agg="CATEGORICAL", src=J(R5, f"{base}.leakage_status"),
        unit="n/a", scope=case, gate_case=case, **_R)
    add(id=f"R5-{c}-RULE-ID-IN-SUMMARY", desc=f"{case}: rule identifier recorded in summary.json", kind="CATEGORICAL", agg="CATEGORICAL",
        src=J(R5, f"{base}.rule_id"), unit="n/a", scope=case,
        boundary="Namespace is resolved in the identifier reconciliation report (this value is a Sigma YAML UUID, not the database sigma_rules.id).",
        gate_case=case, **_R)

_cm = lambda n: [J(R5, f"case_results.{c}.confusion_matrix.{n}") for c in CASES]  # noqa: E731
_names = lambda n: {f"{n}{i}": loc for i, loc in enumerate(_cm(n), 1)}  # noqa: E731


def _micro(metric, label, num, den, key):
    inputs = {}
    for n in set(num + den):
        inputs.update(_names(n))
    add(id=f"R5-MICRO-{metric.upper()}", desc=f"Micro-pooled {label} (15 pairs)", kind="PROPORTION", agg="MICRO_POOLED", src=J(R5, f"micro_metrics.{key}"),
        unit="event-rule pairs", scope="all three cases pooled", gate_case="ALL",
        recalc=ratio(inputs, [[f"{n}{i}", 1] for n in num for i in (1, 2, 3)], [[f"{n}{i}", 1] for n in den for i in (1, 2, 3)]),
        boundary="Pooled counts. Not a measure of accuracy; precision is the share of alerts that were labelled ATTACK.", **_R)


_micro("precision", "precision", ["tp"], ["tp", "fp"], "precision")
_micro("recall", "recall", ["tp"], ["tp", "fn"], "recall")
_micro("fpr", "false-positive rate", ["fp"], ["fp", "tn"], "false_positive_rate")
for mk, label in (("precision", "precision"), ("recall", "recall"), ("f1_score", "F1"), ("false_positive_rate", "FPR")):
    add(id=f"R5-MACRO-{mk.upper()}", desc=f"Macro-averaged {label} over cases", kind="MEAN_AGGREGATE", agg="MACRO_AVERAGE_OF_UNITS",
        src=J(R5, f"macro_metrics.{mk}"), unit="cases", scope="mean of three per-case values", gate_case="ALL",
        recalc={"op": "mean_of_locators", "unit": "cases", "locators": [J(R5, f"case_results.{c}.metrics.{mk}") for c in CASES]},
        boundary="Unweighted mean of per-case values (each case counts once regardless of event count). Not a fairness measure.", **_R)
add(id="R5-TOTAL-EVENTS", desc="Benchmark total events (summary vs labeled events file)", kind="COUNT", agg="SCALAR_COUNT", src=J(R5, "benchmark_total_events"),
    unit="events", scope="controlled benchmark", gate_case="ALL", recalc={"op": "independent", "loc": {"type": "jsonl_count", "path": R5_EV, "where": {}}}, **_R)
add(id="R5-ATTACK-EVENTS", desc="Benchmark ATTACK events", kind="COUNT", agg="SCALAR_COUNT", src=J(R5, "benchmark_attack_events"), unit="events",
    scope="controlled benchmark", gate_case="ALL",
    recalc={"op": "independent", "loc": {"type": "jsonl_count", "path": R5_EV, "where": {"ground_truth_label": "ATTACK"}}}, **_R)
add(id="R5-BENIGN-EVENTS", desc="Benchmark BENIGN events", kind="COUNT", agg="SCALAR_COUNT", src=J(R5, "benchmark_benign_events"), unit="events",
    scope="controlled benchmark", gate_case="ALL",
    recalc={"op": "independent", "loc": {"type": "jsonl_count", "path": R5_EV, "where": {"ground_truth_label": "BENIGN"}}}, **_R)
add(id="R5-LABEL-METHOD", desc="Ground-truth label methods in labeled events", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "jsonl_distinct", "path": R5_EV, "field": "ground_truth_method", "where": {}}, vo="RECALCULATED", unit="events", scope="labeled events",
    boundary="Labels are controlled-fixture labels, not independently confirmed operational ground truth.", **_R)
add(id="R5-OFFICE-MAINTENANCE-EVENT-LABEL", desc="Label of the microsoft_office_maintenance fixture event", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "jsonl_distinct", "path": R5_EV, "field": "ground_truth_label", "where": {"scenario_id": "microsoft_office_maintenance"}},
    vo="RECALCULATED", unit="events", scope="labeled events",
    boundary="The BENIGN label is a fixture label. The interpretation that the alert reflects Office Click-to-Run activity is provisional and not independently confirmed.", **_R)
add(id="R5-SUMMARY-OFFICE-CTR-NOTE", desc="Source-recorded limitation text about Office ClickToRun in Case 02", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "json_regex", "path": R5, "field": "verdict_limitations[2]", "pattern": r"^(.*)$"}, unit="n/a", scope="verdict_limitations",
    boundary="Provisional interpretation recorded by the original evaluator; not independently confirmed as operational ground truth.", **_R)
add(id="R5-SUMMARY-CASE03-TELEMETRY-NOTE", desc="Source-recorded note on Case 03 telemetry availability", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "json_regex", "path": R5, "field": "verdict_limitations[1]", "pattern": r"^(.*)$"}, unit="n/a", scope="verdict_limitations", **_R)
add(id="R5-LEAKAGE-ALL-CASES-CLEAN", desc="leakage_audit_summary.all_cases_clean", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(R5, "leakage_audit_summary.all_cases_clean"), unit="n/a", scope="leakage audit",
    boundary="Leakage remains unresolved; this must not be turned into a clean claim.", **_R)

# ----------------------------------------------------------------- EXP-ROB-01 / EXP-08 --
_B = dict(qid="EXP-ROB-01", hid="EXP-08", gt="AVAILABLE")
add(id="ROB-VARIANT-RECALL", desc="Positive-variant recall", kind="PROPORTION", agg="SIMPLE_PROPORTION", src=J(ROB, "variant_recall"),
    unit="positive variants", scope="26 variants for case_01_powershell_encoded",
    recalc=ratio({"m": J(ROB, "matched_positive_variants"), "n": J(ROB, "positive_variants_count")}, [["m", 1]], [["n", 1]]),
    boundary="Syntactic CLI/path variants of one technique; not general evasion robustness.", **_B)
add(id="ROB-HARD-NEGATIVE-FPR", desc="Hard-negative false-positive rate", kind="PROPORTION", agg="SIMPLE_PROPORTION", src=J(ROB, "hard_negative_fpr"),
    unit="hard negatives", scope="10 hard negatives",
    recalc=ratio({"m": J(ROB, "matched_negative_variants"), "n": J(ROB, "hard_negatives_count")}, [["m", 1]], [["n", 1]]), **_B)
add(id="ROB-ROBUSTNESS-GAP", desc="Robustness gap (missed positive variants / positives)", kind="PROPORTION", agg="SIMPLE_PROPORTION",
    src=J(ROB, "robustness_gap"), unit="positive variants", scope="16 positive variants",
    recalc=ratio({"m": J(ROB, "missed_positive_variants"), "n": J(ROB, "positive_variants_count")}, [["m", 1]], [["n", 1]]), **_B)
add(id="ROB-CSV-MATCHED-POSITIVES", desc="Matched positives recounted from result rows", kind="COUNT", agg="SCALAR_COUNT", src=J(ROB, "matched_positive_variants"),
    unit="variants", scope="results CSV",
    recalc={"op": "independent", "loc": {"type": "csv_count", "path": ROB_CSV, "where": {"expected_label": "MALICIOUS", "predicted_match": "True"}}}, **_B)
add(id="ROB-CSV-TOTAL-VARIANTS", desc="Total variants (summary vs results rows)", kind="COUNT", agg="SCALAR_COUNT", src=J(ROB, "total_variants"),
    unit="variants", scope="results CSV", recalc={"op": "independent", "loc": {"type": "csv_count", "path": ROB_CSV, "where": {}}}, **_B)
add(id="ROB-MISSED-VARIANT-DESCRIPTIONS", desc="Descriptions of positive variants not matched (from rows)", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "csv_distinct", "path": ROB_CSV, "column": "description", "where": {"expected_label": "MALICIOUS", "predicted_match": "False"}},
    vo="RECALCULATED", unit="variants", scope="results CSV", **_B)
add(id="ROB-RULE-ID-IN-SUMMARY", desc="Rule id recorded in robustness summary", kind="CATEGORICAL", agg="CATEGORICAL", src=J(ROB, "rule_id"),
    unit="n/a", scope="summary", boundary="Sigma YAML UUID namespace; see identifier reconciliation.", **_B)
add(id="ROB-LOGICAL-RULE-ID", desc="Logical rule id recorded in robustness summary", kind="CATEGORICAL", agg="CATEGORICAL", src=J(ROB, "logical_rule_id"),
    unit="n/a", scope="summary", **_B)
add(id="ROB-FAILURE-TAXONOMY", desc="Failure taxonomy distribution recorded by the evaluator", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(ROB, "failure_taxonomy_distribution"), unit="variants", scope="summary", **_B)

# ----------------------------------------------------------------- EXP-ABL-SMOKE / EXP-09 --
_A = dict(qid="EXP-ABL-SMOKE", hid="EXP-09")
_c4 = "checks[check_number=4].details"
add(id="SMOKE-A0-TRAVERSED-EDGES", desc="Arm A0 traversed edges", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "json_regex", "path": SMOKE, "field": _c4, "pattern": r"A0: (\d+) traversed edges", "convert": "int"}, unit="edges",
    scope="single smoke ticket TICKET-SMOKE-PS-001", **_A)
add(id="SMOKE-A0-PROMPT-TRIPLES", desc="Arm A0 triples serialized into prompt", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "json_regex", "path": SMOKE, "field": _c4, "pattern": r"A0: \d+ traversed edges vs (\d+) prompt triples", "convert": "int"},
    unit="triples", scope="single smoke ticket",
    boundary="Zero injected triples in the treatment arm means there is no valid treatment contrast; no causal KG claim follows.", **_A)
add(id="SMOKE-A1-PROMPT-TRIPLES", desc="Arm A1 triples serialized into prompt", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "json_regex", "path": SMOKE, "field": _c4, "pattern": r"A1: .*?(\d+) prompt triples", "convert": "int"}, unit="triples",
    scope="single smoke ticket", **_A)
add(id="SMOKE-PROVIDER-BEHAVIOR", desc="Provider behaviour recorded by check 1", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(SMOKE, "checks[check_number=1].details"), unit="n/a", scope="check 1", **_A)
add(id="SMOKE-RANKING-INVARIANCE", desc="Fusion ranking invariance statement recorded by check 5", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(SMOKE, "checks[check_number=5].details"), unit="n/a", scope="check 5", **_A)
add(id="SMOKE-TOKEN-BUDGET", desc="Token budget value recorded in the smoke summary", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "text_regex_probe", "path": SMOKE, "pattern": r"token[ _]budget|3,?072|max_tokens|context[ _]budget"}, unit="n/a", scope="smoke summary text",
    boundary="Empty means the summary records no token-budget value; an earlier '3,072 tokens' statement is then unsupported by this artifact.", **_A)
add(id="SMOKE-PROMPT-FINGERPRINTS", desc="Prompt/context fingerprint fields in the smoke summary", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "text_regex_probe", "path": SMOKE, "pattern": r"(?:prompt|context)[ _-]?fingerprint"}, unit="n/a", scope="smoke summary text", **_A)
add(id="SMOKE-RULE-OUTPUT-COMPARISON", desc="Rule-output comparison statements (identical / bit-for-bit)", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "text_regex_probe", "path": SMOKE, "pattern": r"bit[- ]for[- ]bit|byte[- ]identical|compiled rule[^\"]{0,60}identical"}, unit="n/a",
    scope="smoke summary text", boundary="If empty, byte-identical compiled output is not stated by this artifact.", **_A)

# ----------------------------------------------------------------- EXP-APP44B --
_P = dict(qid="EXP-APP44B", hid="APP-4.4B")
add(id="APP44B-CLAIMED-PAIRED-CASES", desc="Paired cases per preflight report", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_regex", "path": PRE_REPORT, "pattern": r"\*\*Sample Size:\*\* (\d+) paired cases", "group": 1}, convert="int", unit="paired cases",
    scope="PREFLIGHT_READINESS_REPORT section 2.1", **_P)
add(id="APP44B-CLAIMED-RUNS", desc="Generation runs per preflight report", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_regex", "path": PRE_REPORT, "pattern": r"paired cases across (\d+) generation runs", "group": 1}, convert="int", unit="runs",
    scope="PREFLIGHT_READINESS_REPORT section 2.1",
    recalc={"op": "independent", "loc": {"type": "sqlite_scalar", "path": A44B_DB,
            "sql": "SELECT count(*) FROM generation_runs WHERE generation_architecture IN ('KG_ASSISTED','FLAT_RETRIEVAL_NO_KG')"}},
    boundary="Compared with all KG_ASSISTED/FLAT_RETRIEVAL_NO_KG runs in the snapshot; a difference means the report's 20-run subset cannot be isolated from this snapshot alone.", **_P)
add(id="APP44B-CLAIMED-COMPLETED-PAIRS", desc="Completed pairs per preflight report", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_regex", "path": PRE_REPORT, "pattern": r"\*\*Completion Rate:\*\* (\d+) completed pairs", "group": 1}, convert="int", unit="pairs",
    scope="PREFLIGHT_READINESS_REPORT section 2.1",
    recalc={"op": "independent", "loc": {"type": "sqlite_scalar", "path": A44B_DB,
            "sql": "SELECT count(*) FROM (SELECT ticket_id FROM generation_runs WHERE generation_architecture IN ('KG_ASSISTED','FLAT_RETRIEVAL_NO_KG') AND status='COMPLETED' GROUP BY ticket_id HAVING count(DISTINCT generation_architecture)=2)"}},
    boundary="Snapshot-derived count = tickets with a COMPLETED run in both arms (any repetition); definition differs from the report's pair definition.", **_P)
add(id="APP44B-SNAPSHOT-RUNS-BY-ARCH-STATUS", desc="Snapshot runs by architecture and status", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "sqlite_rows", "path": A44B_DB, "sql": "SELECT generation_architecture, status, count(*) FROM generation_runs GROUP BY 1,2 ORDER BY 1,2"},
    vo="RECALCULATED", unit="runs", scope="read-only snapshot query", **_P)
add(id="APP44B-SNAPSHOT-TICKETS", desc="Distinct tickets with KG/Flat runs in snapshot", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "sqlite_scalar", "path": A44B_DB,
         "sql": "SELECT count(DISTINCT ticket_id) FROM generation_runs WHERE generation_architecture IN ('KG_ASSISTED','FLAT_RETRIEVAL_NO_KG')"},
    vo="RECALCULATED", unit="tickets", scope="read-only snapshot query", **_P)
add(id="APP44B-PROVIDER-STATEMENT", desc="Provider/logic-parity statement in preflight report", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "md_regex", "path": PRE_REPORT, "pattern": r"\*\*Executable Logic Parity:\*\* ([^\n]+)", "group": 1}, unit="n/a",
    scope="PREFLIGHT_READINESS_REPORT section 2.1",
    boundary="Logic parity is stated for normalized executable Sigma logic; byte-identical output is not stated. The controlled provider model id is not recorded here.", **_P)
add(id="APP44B-CONTROLLED-MODEL-ID-IN-REPORT", desc="controlled-deterministic-v1 mentioned in preflight report", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "text_regex_probe", "path": PRE_REPORT, "pattern": r"controlled-deterministic-v\d"}, unit="n/a", scope="preflight report text", **_P)

# ----------------------------------------------------------------- suites / gate --
for suite, qid, hid, files in (
    ("app44c", "EXP-APP44C-SUP", "APP-4.4C-SUP", ["tests/test_app44c_sup_citation_reassignment.py", "tests/test_app44c_sup_grounding_regressions.py",
                                                  "tests/test_app44c_sup_negation_grounding.py", "tests/test_app44c_sup_revision_safety.py",
                                                  "tests/test_app44c_llm_validator_explainability.py"]),
    ("app44d", "EXP-APP44D", "APP-4.4D", ["tests/test_app44d_boolean_semantics.py", "tests/test_app44d_mde_mapping.py", "tests/test_app44d_metrics_adapter.py",
                                          "tests/test_app44d_pipeline.py", "tests/test_app44d_raw_spec_guard.py", "tests/test_app44d_real_predicates.py",
                                          "tests/test_app44d_replay_adapter.py", "tests/test_app44d_rule_preflight.py",
                                          "tests/test_app44d_spec_sigma_consistency.py", "tests/test_app44d_tristate_semantics.py"])):
    for f in files:
        add(id=f"{suite.upper()}-TESTDEFS-{f.split('/')[-1].replace('.py', '').upper()}", desc=f"Test function definitions in {f}", kind="COUNT", agg="SCALAR_COUNT",
            src={"type": "md_count", "path": f, "pattern": r"^\s*(?:async\s+)?def test_"}, vo="RECALCULATED", qid=qid, hid=hid,
            unit="test definitions", scope="static source count",
            boundary="Static count of test definitions. This is NOT an execution result and not scientific validation of AW-08.")
add(id="APP44D-BOOLEAN-NOT-XFAIL-REASON", desc="Reason text of the frozen Boolean-NOT xfail", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "md_regex", "path": BOOL_TEST, "pattern": r"@pytest\.mark\.xfail\((?:.|\n)*?reason=\s*\(?\s*((?:\"[^\"]*\"\s*)+)", "group": 1},
    qid="EXP-APP44D", hid="APP-4.4D", unit="n/a", scope="tests/test_app44d_boolean_semantics.py",
    boundary="Source wording is preserved verbatim; reviewer-paraphrased wording is not substituted for it.")
add(id="APP44E-GATE-REQUIRES-EVALUATED", desc="Canonical gate requires evaluation_status === EVALUATED", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "md_regex", "path": GATE_TS, "pattern": r"(2\. evaluation_status === \"EVALUATED\")", "group": 1},
    qid="EXP-APP44E-GATE", hid="APP-4.4E", unit="n/a", scope="evaluationGate.ts doc comment")

# ----------------------------------------------------------------- DB invariants --
for tbl, expect in (("generation_runs", 54), ("evaluation_runs", 10), ("replay_runs", 17)):
    add(id=f"DB-COUNT-{tbl.upper()}", desc=f"Rows in {tbl} (read-only query)", kind="COUNT", agg="SCALAR_COUNT",
        src={"type": "sqlite_scalar", "path": APP_DB, "sql": f"SELECT count(*) FROM {tbl}"}, vo="RECALCULATED", qid="EXP-DB-INVARIANT", hid="AW-07-DB",
        unit="rows", scope="data/app.db read-only", expected_value=expect, expected_source="reviewer mandate (AW-08 C01 prompt, section 8)")

# ----------------------------------------------------------------- EXP-PROSP-PREFLIGHT --
_PR = dict(qid="EXP-PROSP-PREFLIGHT", hid="EXP-PREFLIGHT")
add(id="PROSP01-CALL-BUDGET", desc="EXP-PROSP-01 maximum LLM requests per protocol", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_regex", "path": PRE_REPORT, "pattern": r"EXP-PROSP-01: Live Integration Pilot.*?Strictly \*\*(\d+) actual LLM requests\*\*", "group": 1, "dotall": True},
    convert="int", unit="requests", scope="protocol", **_PR)
add(id="PROSP02-CALL-BUDGET", desc="EXP-PROSP-02 maximum LLM requests per protocol", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_regex", "path": PRE_REPORT, "pattern": r"EXP-PROSP-02: Prospective Paired.*?Strictly \*\*(\d+) actual LLM requests\*\*", "group": 1, "dotall": True},
    convert="int", unit="requests", scope="protocol", **_PR)
add(id="PROSP02-CASES-COUNT", desc="EXP-PROSP-02 candidate case count", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_regex", "path": PRE_REPORT, "pattern": r"Candidate Cases:\*\* (\d+) incident cases", "group": 1}, convert="int", unit="cases", scope="protocol", **_PR)
add(id="PROSP02-REPETITIONS", desc="EXP-PROSP-02 repetitions per case", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_regex", "path": PRE_REPORT, "pattern": r"(\d+) repetitions per case", "group": 1}, convert="int", unit="repetitions", scope="protocol", **_PR)
add(id="PROSP02-ARMS", desc="EXP-PROSP-02 architectural arms", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_regex", "path": PRE_REPORT, "pattern": r"repetitions per case × (\d+) architectural arms", "group": 1}, convert="int", unit="arms", scope="protocol", **_PR)
add(id="PROSP02-TOTAL-TRIALS", desc="EXP-PROSP-02 total trials per protocol", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_regex", "path": PRE_REPORT, "pattern": r"= \*\*(\d+) total trials\*\*", "group": 1}, convert="int", unit="trials", scope="protocol",
    boundary="Maximum planned attempts, not executed attempts.", **_PR)
add(id="PROSP-UNSEEN-OR-HELDOUT-CLAIM", desc="'unseen' / 'held-out' / '20 tickets' wording in preflight report", kind="CATEGORICAL", agg="CATEGORICAL", probe=True,
    src={"type": "text_regex_probe", "path": PRE_REPORT, "pattern": r"unseen|held[- ]?out|\b20 (?:unseen |investigation |incident )*tickets"}, unit="n/a", scope="preflight report text",
    boundary="Cases must not be described as unseen or held-out without verified evidence.", **_PR)
add(id="PROSP01-MANIFEST-CALLS-CONSUMED", desc="EXP-PROSP-01 manifest total_calls_consumed", kind="COUNT", agg="SCALAR_COUNT", src=J(PROSP1, "total_calls_consumed"),
    unit="requests", scope="dry-run manifest", **_PR)
add(id="PROSP01-MANIFEST-MODE", desc="EXP-PROSP-01 manifest execution_mode", kind="CATEGORICAL", agg="CATEGORICAL", src=J(PROSP1, "execution_mode"),
    unit="n/a", scope="manifest", boundary="DRY_RUN manifests are not evidence of live execution.", **_PR)
add(id="PROSP02-MANIFEST-CALLS-CONSUMED", desc="EXP-PROSP-02 manifest total_calls_consumed", kind="COUNT", agg="SCALAR_COUNT", src=J(PROSP2, "total_calls_consumed"),
    unit="requests", scope="dry-run manifest", **_PR)
add(id="PROSP02-MANIFEST-MODE", desc="EXP-PROSP-02 manifest execution_mode", kind="CATEGORICAL", agg="CATEGORICAL", src=J(PROSP2, "execution_mode"),
    unit="n/a", scope="manifest", **_PR)
add(id="PROSP-BACKLOG-FINDINGS", desc="Deferred readiness findings F1-F8 present", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_count", "path": PRE_BACKLOG, "pattern": r"^#{2,3} Finding F[1-8]\b"}, vo="RECALCULATED", unit="findings", scope="backlog document", **_PR)
add(id="PROSP-BACKLOG-DEFERRED-STATUS", desc="Findings marked DEFERRED", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_count", "path": PRE_BACKLOG, "pattern": r"\*\*Status:\*\* DEFERRED"}, vo="RECALCULATED", unit="findings", scope="backlog document", **_PR)

# ----------------------------------------------------------------- EXP-KG-CONSTRUCT & EXP-EF-01 --
KG_TOPO = "outputs/kg_topology_audit/kg_topology_summary.json"
KG_V1_M = "outputs/kg_v1/kg_v1_manifest.json"
EF1_AUDIT = "outputs/evidence_fusion/ef1_score_audit.json"
LLM12A = "outputs/live_llm_pilot/llm12a_integration_report.md"
LLM12B = "outputs/live_llm_pilot/llm12b_live_pilot_report.md"
A44B_JSON = "docs/frontend/app44_scientific_completeness/kg_paired_ablation_results.json"
AW06_RES = "docs/frontend/aw06_evidence_correction01/CORRECTED_EXPERIMENT_RESULTS.json"
AW07_RES = "docs/frontend/aw07_production_implementation/AW07_PRODUCTION_TEST_RESULTS.md"

_KGC = dict(qid="EXP-KG-CONSTRUCT", hid="KG-3.3/KG-1.0")
add(id="KGC-RUNTIME-NODES", desc="Runtime KG total nodes (topology audit)", kind="COUNT", agg="SCALAR_COUNT",
    src=J(KG_TOPO, "runtime_graph_totals.total_nodes"), unit="nodes", scope="KG-3.3 topology audit", **_KGC)
add(id="KGC-RUNTIME-EDGES", desc="Runtime KG total edges (topology audit)", kind="COUNT", agg="SCALAR_COUNT",
    src=J(KG_TOPO, "runtime_graph_totals.total_edges"), unit="edges", scope="KG-3.3 topology audit", **_KGC)
add(id="KGC-EVAL-ONLY-EDGES", desc="Evaluation-only edges in runtime KG", kind="COUNT", agg="SCALAR_COUNT",
    src=J(KG_TOPO, "runtime_graph_totals.evaluation_only_edges"), unit="edges", scope="KG-3.3 isolation check", **_KGC)
add(id="KGC-ISOLATED-NODES", desc="Isolated nodes in runtime KG", kind="COUNT", agg="SCALAR_COUNT",
    src=J(KG_TOPO, "degree_summary.isolated_nodes"), unit="nodes", scope="KG-3.3 topology audit", **_KGC)
add(id="EF1-AUDITED-ITEMS", desc="Evidence Fusion EF-1.1 audited score records", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "json_len", "path": EF1_AUDIT, "field": ""}, vo="RECALCULATED", qid="EXP-EF-01", hid="EF-1.1",
    unit="evidence items", scope="ef1_score_audit.json")

# ----------------------------------------------------------------- EXP-LLM-12A & EXP-LLM-12B --
add(id="LLM12A-STATUS-HEADER", desc="LLM-1.2A report status line", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "md_regex", "path": LLM12A, "pattern": r"\*\*Status:\*\*\s*([^\n]+)", "group": 1},
    qid="EXP-LLM-12A", hid="LLM-1.2A", unit="n/a", scope="llm12a_integration_report.md",
    boundary="Records offline dry-run verification; one prior smoke attempt failed at API parameter validation before generation.")
add(id="LLM12B-RECORDED-MODEL", desc="LLM-1.2B recorded model identifier in pilot report", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "md_regex", "path": LLM12B, "pattern": r"conducted with `([^`]+)`", "group": 1},
    qid="EXP-LLM-12B", hid="LLM-1.2B", unit="n/a", scope="llm12b_live_pilot_report.md",
    boundary="Summary-recorded model identifier in historical report; independent provider response headers are NOT_RECORDED.")
add(id="LLM12B-ATTEMPT2-STATUS", desc="LLM-1.2B Attempt #2 validator status & confidence excerpt", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "md_regex", "path": LLM12B, "pattern": r"In Attempt #2:.*?(ValidationStatus\.NEEDS_REVISION[^\n]+)", "group": 1, "dotall": True},
    qid="EXP-LLM-12B", hid="LLM-1.2B", unit="n/a", scope="llm12b_live_pilot_report.md")
add(id="LLM12B-ATTEMPT3-STATUS", desc="LLM-1.2B Attempt #3 validator status excerpt", kind="CATEGORICAL", agg="CATEGORICAL",
    src={"type": "md_regex", "path": LLM12B, "pattern": r"In Attempt #3.*?\*\*Validation Status:\*\*\s*`([^`]+)`", "group": 1, "dotall": True},
    qid="EXP-LLM-12B", hid="LLM-1.2B", unit="n/a", scope="llm12b_live_pilot_report.md")

# ----------------------------------------------------------------- EXP-APP44B (additional JSON sources) --
add(id="APP44B-RECORDED-PROVIDER-CLASS", desc="APP-4.4B controlled provider class (results JSON)", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(A44B_JSON, "pairs[0].provider_class"), qid="EXP-APP44B", hid="APP-4.4B", unit="n/a", scope="kg_paired_ablation_results.json")
add(id="APP44B-RECORDED-MODEL-IDENTIFIER", desc="APP-4.4B controlled provider model identifier (results JSON)", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(A44B_JSON, "pairs[0].model_identifier"), qid="EXP-APP44B", hid="APP-4.4B", unit="n/a", scope="kg_paired_ablation_results.json")
add(id="APP44B-JSON-TOTAL-PAIRS", desc="APP-4.4B total paired experiments (results JSON)", kind="COUNT", agg="SCALAR_COUNT",
    src=J(A44B_JSON, "total_paired_experiments"), qid="EXP-APP44B", hid="APP-4.4B", unit="pairs", scope="kg_paired_ablation_results.json")
add(id="APP44B-JSON-SUCCESS-PAIRS", desc="APP-4.4B completed pairs (results JSON)", kind="COUNT", agg="SCALAR_COUNT",
    src=J(A44B_JSON, "successful_pairs_count"), qid="EXP-APP44B", hid="APP-4.4B", unit="pairs", scope="kg_paired_ablation_results.json")
add(id="APP44B-JSON-FAILED-PAIRS", desc="APP-4.4B failed pairs (results JSON)", kind="COUNT", agg="SCALAR_COUNT",
    src=J(A44B_JSON, "failed_pairs_count"), qid="EXP-APP44B", hid="APP-4.4B", unit="pairs", scope="kg_paired_ablation_results.json",
    recalc={"op": "diff_int", "a": J(A44B_JSON, "total_paired_experiments"), "b": J(A44B_JSON, "successful_pairs_count")})
add(id="APP44B-LEVEL7-RULE-INFLUENCE", desc="APP-4.4B funnel level 7 (rule predicate altered by KG)", kind="COUNT", agg="SCALAR_COUNT",
    src=J(A44B_JSON, "kg_influence_funnel.level_7_kg_influenced_rule_predicate"), qid="EXP-APP44B", hid="APP-4.4B",
    unit="pairs", scope="kg_paired_ablation_results.json",
    boundary="Reflects RobustAblationControlledLLMProvider predicate insensitivity under normalized YAML comparison, not general live LLM invariance.")

# ----------------------------------------------------------------- EXP-APP44C-SUP V1-V3 --
for vnum, ts in ((1, "20261117T090708453088Z"), (2, "20261117T095606331031Z"), (3, "20261117T102833197198Z")):
    mp = f"outputs/experiments/app44c_sup_controlled/{ts}/manifest.json"
    sp = f"outputs/experiments/app44c_sup_controlled/{ts}/summary.json"
    add(id=f"APP44C-V{vnum}-SAMPLES", desc=f"APP-4.4C-SUP V{vnum} sample count", kind="COUNT", agg="SCALAR_COUNT",
        src=J(mp, "sample_count"), qid="EXP-APP44C-SUP", hid=f"APP-4.4C-SUP-V{vnum}", unit="samples", scope=f"controlled run {ts}")
    add(id=f"APP44C-V{vnum}-R1-RECOVERY", desc=f"APP-4.4C-SUP V{vnum} R1 single-revision recovery rate", kind="PROPORTION",
        agg="SIMPLE_PROPORTION", src=J(sp, "[4].recovery_rate"), qid="EXP-APP44C-SUP", hid=f"APP-4.4C-SUP-V{vnum}",
        unit="rejected initial specs", scope=f"controlled run {ts} policy=R1_SINGLE_REVISION (group=ALL)",
        recalc=ratio({"r": J(sp, "[4].recovered"), "n": J(sp, "[4].initial_rejected")}, [["r", 1]], [["n", 1]]),
        boundary="Synthetic author-labelled corpus with deterministic repair engine, not LLM revision.")

# ----------------------------------------------------------------- EXP-AW06-WP3 (Frozen EXP-01..06) --
_W = dict(qid="EXP-AW06-WP3", hid="APP-4.4D/AW06-WP3")
add(id="AW06-EXP01-POS-DECISION", desc="AW-06 WP3 EXP-01 positive control gate decision", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(AW06_RES, "EXP-01.positive_control.gate_decision"), unit="n/a", scope="test_aw06_wp3_experiments.py output", **_W)
add(id="AW06-EXP01-NEG-CONTROLS", desc="AW-06 WP3 EXP-01 negative controls count", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "json_len", "path": AW06_RES, "field": "EXP-01.negative_controls"}, vo="RECALCULATED",
    unit="negative controls", scope="test_aw06_wp3_experiments.py output", **_W)
add(id="AW06-EXP02-REPETITIONS", desc="AW-06 WP3 EXP-02 determinism repetitions", kind="COUNT", agg="SCALAR_COUNT",
    src=J(AW06_RES, "EXP-02.repetitions"), unit="repetitions", scope="test_aw06_wp3_experiments.py output", **_W)
add(id="AW06-EXP02-DISTINCT-HASHES", desc="AW-06 WP3 EXP-02 distinct output YAML hashes", kind="COUNT", agg="SCALAR_COUNT",
    src=J(AW06_RES, "EXP-02.distinct_output_yaml_hashes"), unit="distinct hashes", scope="test_aw06_wp3_experiments.py output", **_W)
add(id="AW06-EXP06-CRITERION-AVAIL", desc="AW-06 WP3 EXP-06 historical criterion telemetry availability", kind="CATEGORICAL", agg="CATEGORICAL",
    src=J(AW06_RES, "EXP-06.historical_criterion_telemetry_availability"), unit="n/a", scope="test_aw06_wp3_experiments.py output", **_W)

# ----------------------------------------------------------------- EXP-AW07-VERIF & Canonical DB Rule/Eval/Replay Ownership --
add(id="AW07-RECORDED-VITEST-PASS", desc="AW-07 recorded Vitest passed count", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_regex", "path": AW07_RES, "pattern": r"\*\*Vitest Frontend Suites\*\* \| [^|]+ \| (\d+)", "group": 1},
    convert="int", qid="EXP-AW07-VERIF", hid="AW-07-VERIF", unit="assertions", scope="AW07_PRODUCTION_TEST_RESULTS.md",
    boundary="Historical reported verification count; does not constitute AW-08 scientific validation.")
add(id="AW07-RECORDED-PYTEST-CONTRACT", desc="AW-07 recorded Pytest contract passed count", kind="COUNT", agg="SCALAR_COUNT",
    src={"type": "md_regex", "path": AW07_RES, "pattern": r"\*\*Pytest AW-07 Production Contract\*\* \| [^|]+ \| (\d+)", "group": 1},
    convert="int", qid="EXP-AW07-VERIF", hid="AW-07-VERIF", unit="tests", scope="AW07_PRODUCTION_TEST_RESULTS.md")

for case, meta in CASES.items():
    c = meta["short"].upper()
    add(id=f"DB-RULE-ID-{c}", desc=f"{case}: database sigma_rules.id primary key", kind="CATEGORICAL", agg="CATEGORICAL",
        src={"type": "sqlite_scalar", "path": APP_DB, "sql": "SELECT id FROM sigma_rules WHERE authoritative_case_id = ? AND version = 1", "params": [case]},
        vo="RECALCULATED", qid="EXP-RULE-5", hid="RULE-5/DB", unit="n/a", scope="data/app.db sigma_rules.id")
    add(id=f"DB-MANIFEST-UUID-{c}", desc=f"{case}: compilation manifest / Sigma YAML UUID", kind="CATEGORICAL", agg="CATEGORICAL",
        src={"type": "sqlite_scalar", "path": APP_DB, "sql": "SELECT json_extract(manifest, '$.rule_id') FROM sigma_rules WHERE authoritative_case_id = ? AND version = 1", "params": [case]},
        vo="RECALCULATED", qid="EXP-RULE-5", hid="RULE-5/YAML", unit="n/a", scope="data/app.db sigma_rules.manifest.rule_id")
    add(id=f"DB-TICKET-ID-{c}", desc=f"{case}: authoritative security_tickets.ticket_id via generation_runs", kind="CATEGORICAL", agg="CATEGORICAL",
        src={"type": "sqlite_scalar", "path": APP_DB,
             "sql": "SELECT st.ticket_id FROM sigma_rules sr JOIN generation_runs gr ON gr.id=sr.generation_run_id JOIN security_tickets st ON st.id=gr.ticket_id WHERE sr.authoritative_case_id = ? AND sr.version = 1",
             "params": [case]},
        vo="RECALCULATED", qid="EXP-RULE-5", hid="RULE-5/DB", unit="n/a", scope="data/app.db relational ticket ownership")
    add(id=f"DB-MANIFEST-TICKET-ID-{c}", desc=f"{case}: ticket_id recorded inside sigma_rules.manifest JSON", kind="CATEGORICAL", agg="CATEGORICAL",
        src={"type": "sqlite_scalar", "path": APP_DB, "sql": "SELECT json_extract(manifest, '$.ticket_id') FROM sigma_rules WHERE authoritative_case_id = ? AND version = 1", "params": [case]},
        vo="RECALCULATED", qid="EXP-RULE-5", hid="RULE-5/YAML", unit="n/a", scope="data/app.db manifest JSON metadata",
        boundary="Notice: Case 02 and Case 03 carry historical TICKET-LLM-002 / TICKET-LLM-003 tags inside manifest JSON while DB relational ticket_id is TICKET-ST2-002 / TICKET-DS-003.")
    add(id=f"DB-EVAL-RUNS-{c}", desc=f"{case}: evaluation_runs count owned in data/app.db", kind="COUNT", agg="SCALAR_COUNT",
        src={"type": "sqlite_scalar", "path": APP_DB,
             "sql": "SELECT count(*) FROM evaluation_runs er JOIN sigma_rules sr ON sr.id=er.rule_id WHERE sr.authoritative_case_id = ?",
             "params": [case]},
        vo="RECALCULATED", qid="EXP-RULE-5", hid="RULE-5/DB", unit="evaluation runs", scope="data/app.db")
    add(id=f"DB-REPLAY-RUNS-{c}", desc=f"{case}: replay_runs count owned in data/app.db", kind="COUNT", agg="SCALAR_COUNT",
        src={"type": "sqlite_scalar", "path": APP_DB,
             "sql": "SELECT count(*) FROM replay_runs rr JOIN sigma_rules sr ON sr.id=rr.rule_id WHERE sr.authoritative_case_id = ?",
             "params": [case]},
        vo="RECALCULATED", qid="EXP-RULE-5", hid="RULE-5/DB", unit="replay runs", scope="data/app.db")


def artifact_paths() -> list[str]:
    """All artifact paths referenced by specs (sources and recalculation inputs)."""
    paths: set[str] = set()

    def walk(o):
        if isinstance(o, dict):
            p = o.get("path")
            if isinstance(p, str):
                paths.add(p)
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for e in o:
                walk(e)
    for s in SPECS:
        walk(s.get("src"))
        walk(s.get("recalc"))
    paths.update({"outputs/kg_v1_runtime/runtime_edges.jsonl"})
    return sorted(paths)
