# FINAL-04A-R1 — Root Cause Analysis and Corrective Actions

## 1. Scope & Authoritative Baseline

- **Decision Context:** `RETAIN_E2_WITH_EXPLICIT_LIMITS`
- **Primary Methodology:** `task03j_e2_brgdg_v1`
- **Frozen Execution Manifest SHA-256:** `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`
- **Additional LLM Inference:** `0`

## 2. Root Causes Identified in FINAL-04A Review & Corrections Applied in R1

### R1.2-A: KG Graph Projection Fidelity
- **Root Cause:** Initial projection risked surfacing synthetic/fabricated `traversed_edges` when E2 frozen artifacts only record `evidence_graph_refs` (node/reference pointers without persisted edge-traversal paths).
- **Correction:** `backend/application/seed/frozen_e2_replay_loader.py` never fabricates `traversed_edges`; it projects actual graph references and explicitly records `NOT_AVAILABLE` / `GRAPH_REFERENCES_ONLY_NO_PERSISTED_PATHS`.

### R1.2-B: LLM Confidence & External Sigma Conformance Fidelity
- **Root Cause:** `DetectionSpecificationRecord.validated_confidence` was non-nullable or defaulted to synthetic confidence values, and validation needed real external `ExternalSigmaValidator` (pySigma + SigmaHQ schema) execution rather than synthetic pass flags.
- **Corrections:**
  - `backend/persistence/models.py` (line 181): `validated_confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)`
  - `backend/application/dto/generation_dto.py` (line 115): `validated_confidence: Optional[float] = None`
  - `backend/api/schemas/generation.py` (lines 75–77): `validated_confidence: Optional[float] = Field(None, ...)`
  - `backend/application/seed/frozen_e2_replay_loader.py`: executes `ExternalSigmaValidator().validate_yaml(sigma_yaml)` and records real `pysigma_valid`, `schema_valid`, `conformance_status`, and structured `issues` while keeping `validated_confidence=None`.

### R1.2-C & R1.2-D: Evaluation & Replay Projection Fidelity
- **Root Cause:** Cases with zero determinate events in `FINAL01_285_EVENT_LEDGER.csv` (or missing ledger/case rows) could be misrepresented as `0/0/0/0` metrics or confused with live telemetry replay.
- **Corrections:**
  - `FrozenE2ReplayLoader` explicitly distinguishes `AVAILABLE`, `MISSING_LEDGER_ARTIFACT`, and `MISSING_CASE_ROWS`.
  - When `determinate_events == 0`, persisted `tp`, `fp`, `tn`, `fn` are `None` (`null`), `evaluation_status` is `NOT_EVALUATED`, and UI summary displays `NON_DETERMINATE_ONLY` rather than `0/0/0/0`.
  - Replay runs are explicitly labeled `HISTORICAL_LEDGER_PROJECTION` with `telemetry_source="FINAL01_285_EVENT_LEDGER.csv (HISTORICAL_LEDGER_PROJECTION)"`.

### R1.2-E & R1.2-F: Cross-Stage Integrity, DNF Equivalence, and Atomic Reopen
- **Root Cause:** Needed strict cross-case response substitution checks, checkpoint identity checks, E2-native AST-to-DNF spec-to-YAML equivalence (`_ast_to_dnf` + `parse_condition`), atomic rollback on projection failure, and stale/corrupted projection detection on reopen.
- **Corrections:** Implemented full SHA-256 verification across manifest, request, registry, alias map, requirement bundle, checkpoint (`case_id` + `config`), response (`request_sha256` + `alias_map_sha256`), E2-native DNF consistency check, SQLite transaction rollback on failure, and `_verify_existing_projection` on reopen.

### R1.4: Frontend Cohort Separation (`AuthoritativeCasesView.vue`)
- **Root Cause:** E2 Research Replay was appended below Legacy Frozen Demo (`case_01..03`), risking mixed `f38dd00` and E2 manifest metadata.
- **Correction:** `frontend/src/views/AuthoritativeCasesView.vue` now separates cohorts into clean horizontal tabs (`E2 Research Replay` | `Legacy Frozen Demo`), each with its own hero metadata badges, truthful counts (`16 Cases` vs `3 Cases`), methodology/checkpoint identity, execution mode, loading/error/refresh states, and limitations.
