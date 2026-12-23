# AW-08 C01 Protected Artifacts — Before vs. After Verification Manifest

Pre-closure baseline captured at `2026-12-02T03:30:23.738776+00:00` prior to final targeted closure edits (F01–F05), verified against post-execution bytes (`all_unchanged: true`).

| Protected Artifact Path | Pre-Closure Size (B) | Pre-Closure SHA-256 | Post-Closure Size (B) | Post-Closure SHA-256 | Status |
| :--- | ---: | :--- | ---: | :--- | :--- |
| `data/app.db` | 1,445,888 | `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5` | 1,445,888 | `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5` | `UNCHANGED` |
| `frontend/src/utils/evaluationGate.ts` | 10,723 | `d83e0170e6b65e7687869d09a252e1158846d9c7ef224ce01804a0ec257f43df` | 10,723 | `d83e0170e6b65e7687869d09a252e1158846d9c7ef224ce01804a0ec257f43df` | `UNCHANGED` |
| `outputs/experiments/app44b_kg_paired_ablation_snapshot.db` | 2,048,000 | `5356c93980a94daf2b1be57d28e1da14acdc555503bd58807ac873bbaf03550a` | 2,048,000 | `5356c93980a94daf2b1be57d28e1da14acdc555503bd58807ac873bbaf03550a` | `UNCHANGED` |
| `docs/frontend/app44_scientific_completeness/kg_paired_ablation_results.json` | 1,131,856 | `07407ecd34d15b818b4f0901b675afbb29e0137ba18f766fb48e74988be5f6fe` | 1,131,856 | `07407ecd34d15b818b4f0901b675afbb29e0137ba18f766fb48e74988be5f6fe` | `UNCHANGED` |
| `outputs/rule_evaluation/summary.json` | 50,683 | `6da22801bf04f9c9afe0f8bfeaf5843722d8a23c48e489f558c5200571a27a59` | 50,683 | `6da22801bf04f9c9afe0f8bfeaf5843722d8a23c48e489f558c5200571a27a59` | `UNCHANGED` |
| `outputs/rule_evaluation/benchmark/labeled_events.jsonl` | 14,698 | `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7` | 14,698 | `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7` | `UNCHANGED` |
| `docs/frontend/aw08_research_dashboard_design/final_evidence_patch/extract_evidence.py` | 41,990 | `b5a8ea70655a748d7fa9a4f5b69dab0f6617252dd41d6e520f28f896863cfcc8` | 41,990 | `b5a8ea70655a748d7fa9a4f5b69dab0f6617252dd41d6e520f28f896863cfcc8` | `UNCHANGED` |
| `docs/frontend/aw08_research_dashboard_design/final_evidence_patch/validate_registry.py` | 12,259 | `08a7c042d3fe9b0344dda4f1fc814e1e6999af87ba81ce882ff0bc2a83451ecb` | 12,259 | `08a7c042d3fe9b0344dda4f1fc814e1e6999af87ba81ce882ff0bc2a83451ecb` | `UNCHANGED` |
| `docs/frontend/aw08_research_dashboard_design/final_evidence_patch/AW08_C01_GENERATED_SCIENTIFIC_REGISTRY.json` | 459,526 | `229433a9cb7df0b11687722c659a3280eaf4c9c31449666cb2704781f02d3cf0` | 459,526 | `229433a9cb7df0b11687722c659a3280eaf4c9c31449666cb2704781f02d3cf0` | `UNCHANGED` |
| `aw08_c01_final_evidence_patch.zip` | 125,919 | `4f23a6380d3ddf2b0181277cc8e3377a9360000973436264a540f068d937ca95` | 125,919 | `4f23a6380d3ddf2b0181277cc8e3377a9360000973436264a540f068d937ca95` | `UNCHANGED` |
| `aw08_c01_acceptance_hardening.zip` | 135,995 | `b44074f839076c2090b7986e1ba32a55f8c226d420b70d57cfd9ad9216d58df2` | 135,995 | `b44074f839076c2090b7986e1ba32a55f8c226d420b70d57cfd9ad9216d58df2` | `UNCHANGED` |
