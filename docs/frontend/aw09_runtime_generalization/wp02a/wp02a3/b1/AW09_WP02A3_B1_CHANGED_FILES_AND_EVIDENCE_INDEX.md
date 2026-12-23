# AW09-WP02A.3-B1 — Changed Files and Evidence Index

**Document ID:** `AW09_WP02A3_B1_CHANGED_FILES_AND_EVIDENCE_INDEX.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.3-B1`

---

## 1. Changed & New Source/Test File Inventory (All 19 Files Snapshotted under `snapshots/`)

| File Path | Category | Bytes | SHA-256 |
|---|---|---|---|
| `backend/detection_spec/detection_spec_validator.py` | Allowlisted Source | `117720` | `e911de81faf431f3a5a3dddf43b464474e80be9bb16edf32a930c7e502cea8bd` |
| `backend/detection_spec/detection_spec_service.py` | Allowlisted Source | `16528` | `4fba369265c33b5aa04c35aac885fc5491fac80f6f23e3597f6cdf9538fc1362` |
| `backend/detection_spec/prompt_builder.py` | Allowlisted Source | `13495` | `ad85b1ab12be73525a5f243ad5349af7330508e8044ff95c3cbd2aadc4826dc5` |
| `backend/detection_spec/draft_revision.py` | Allowlisted Source | `40488` | `6286775419793683f292a7a032d5c69cf2546ba2753383fde552ad82932e7514` |
| `backend/application/services/generation_workflow_service.py` | Allowlisted Source | `146736` | `39d0b83e5691fb714f6e3bec9635142e6346d68446b9456bdc352e2ab588354b` |
| `backend/application/services/replay_workflow_service.py` | Allowlisted Source | `13098` | `7f2892100a23753256c31df0723fd4f13397ff86f87347f3af2c6f12b0e32500` |
| `backend/application/integration/retrieval_runtime_loader.py` | Allowlisted Source | `13859` | `2c3c17fd81d425a375e6e6a10d4ccd88090ecb4fb89d7ec5716f7f94ed81d75c` |
| `backend/application/integration/runtime_graph_loader.py` | Allowlisted Source | `15516` | `3800d91e8ee6e201cda4b67c14d2c9d0cd67d24448d8762080bf514c562ab2dc` |
| `backend/application/integration/grounding_contract_adapter.py` | Allowlisted Source | `17725` | `bc26af6b35c548525ada1368672a17d39f6eb4c924e921dbeebd7368bacaafd2` |
| `backend/services/hybrid_retrieval_service.py` | Allowlisted Source | `18129` | `2120bac2df02637e7752a7d414bc20baa4d3a687a4c4e0497a8976fa87fb99fc` |
| `backend/services/normalization_service.py` | Allowlisted Source | `7906` | `ac62e5a74d74490c7580049a6b4f941e2a608f061ad191bbf13cdbc68c2c5a5f` |
| `backend/tickets/observable_extractor.py` | Allowlisted Source | `21268` | `2d45d129e0fcea6a069d54a8574c5e324354af961fec8688e3bdda4be843786f` |
| `backend/tickets/observable_normalizer.py` | Allowlisted Source | `29257` | `2b03f7a65743073aec0eb391f4aa7e156be928cf461f8b55f34fc6afbed03b1b` |
| `backend/rule_execution/app44d_mde_mapping.py` | Allowlisted Source | `13568` | `5f99b4798a50d18c0be4008a600d475987a5c49d6fca4e8ad33c067d04995b85` |
| `tests/integration/test_wp02a2_lineage_and_attribution.py` | Updated Existing Test | `53240` | `6e78a0d044f3b89552504fafa7d1227ec71b474d30ee088f5b82ccb1d8e32c31` |
| `tests/test_detection_specification.py` | Updated Existing Test | `96406` | `41a3b39cdfaac9c1594636c2778580ff0fe2fd846fcd8057084e257cf41577ad` |
| `tests/unit/test_wp02a3_grounding_and_observables.py` | New B1 Test | `26015` | `9ab3efc72fb1d22f50a05872155c12e2d72a1b4cc4f91a642454298ef12a477b` |
| `tests/unit/test_wp02a3_runtime_safe_projection.py` | New B1 Test | `18461` | `c1f48ea7ec0820a541f8da479efecd51a5ebeb7c05941bf973020384af56791a` |
| `tests/integration/test_wp02a3_e2e_multi_category_offline.py` | New B1 Test | `12414` | `b52ea49f428f2c86951c24ca69c419a4ec92852cb2d57a4bc9fd85a58bb20d7f` |

---

## 2. B1 Evidence & Deliverable Artifacts (`docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b1/`)

- 10 Markdown Reports: `AW09_WP02A3_B1_*.md`
- Machine-readable artifacts:
  - `wp02a3_b1_acceptance_matrix.json`
  - `wp02a3_b1_diagnostics.json`
  - `wp02a3_b1_manifest_reconciliation.json`
  - `wp02a3_b1_protected_before.json` (`752` files)
  - `wp02a3_b1_protected_after.json` (`752` files, `752/752` matched)
  - `wp02a3_b1_changed_inventory.json` (`19` files)
  - `wp02a3_b1_pre_git_status.txt`, `wp02a3_b1_post_git_status.txt`
- Isolation helpers: `run_b1_isolated.py`, `_b1_rule_exec_plugin.py`
- Raw logs & JSON summaries: `logs/batch*.log`, `logs/batch*.json`
- Complete file snapshots: `snapshots/**`
- Review Archive: `AW09_WP02A3_B1_REVIEW.zip`
