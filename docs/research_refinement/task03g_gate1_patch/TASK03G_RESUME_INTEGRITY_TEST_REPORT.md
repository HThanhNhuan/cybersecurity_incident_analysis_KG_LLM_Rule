# SIGMAGEN — TASK 03G RESUME INTEGRITY TEST REPORT

- **Pre-Dispatch Barrier (`validate_all_cells_pre_dispatch`):** Validates manifest SHA-256, `48` cell count, unique `(case_id, config)` identities, ordering, all `48` `request_payload_sha256` / `canonical_registry_sha256` / `alias_map_sha256` hashes, `budget_safe`, `runtime_config`, dependency hashes, and compatible alias maps before any inference (zero `assert` statements).
- **Checkpoint Validation (`_validate_checkpoint` in [test_task03g_patch.py](file:///c:/CT502H/thesis-cti/tests/unit/test_task03g_patch.py)):** Verified that matching `manifest_sha256` passes while foreign-run (`manifest_sha256="foreign"`) or mismatched checkpoints are rejected.
- **Atomic Persistence:** Raw responses and cell checkpoints are written via `tempfile.mkstemp` + `os.replace` into manifest-scoped `docs/research_refinement/task03g_runs/<manifest_sha[:12]>/`.
