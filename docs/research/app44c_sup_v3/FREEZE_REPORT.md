# APP-4.4C-SUP V3 — Research Evidence Freeze Report

**Freeze ID:** `APP44C_SUP_V3_2026-11-17`  
**Recorded:** 2026-11-17  
**Scope:** Validator, controlled revision policies, preservation, scoped evidence grounding, Safety Gate, controlled synthetic corpus.  
**Status:** Evidence artifacts frozen by checksums; no assertion of production detection effectiveness.

## 1. Reproducibility and controls

- Corpus `app44c-sup-corpus-v1`: 27 author-labeled synthetic/reconstructed fixtures: 6 VALID, 20 INVALID, V07 AMBIGUOUS.
- Three policies: R0=0 revision, R1=1 revision, R2=3 revisions; 81 evaluations per version.
- Run IDs: V1 `20261117T090708453088Z`, V2 `20261117T095606331031Z`, V3 `20261117T102833197198Z`.
- `data/app.db` SHA-256 before/after experiment: `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` (confirmed with run manifests and current database).
- 43 tests passed in the recorded targeted regression/integration command; **this freeze script did not rerun them**.
- Current Git HEAD: `ab0e29736888b1e5b7114418b88be23867042d0e`. Git worktree clean: `False`. The separate source-file checksums capture uncommitted or untracked code, if any.
- See `FREEZE_MANIFEST.json` and `ARTIFACT_SHA256.csv` for complete hashes, file sizes, and machine-checkable metadata.

## 2. Controlled policy results

| Policy | V1 VERIFIED / 27 | V2 VERIFIED / 27 | V3 VERIFIED / 27 | V3 recovered |
|---|---:|---:|---:|---:|
| R0 (no revision) | 9 | 6 | 6 | 0 |
| R1 (max 1) | 15 | 11 | 11 | 5 |
| R2 (max 3) | 15 | 11 | 11 | 5 |

- V3 R1/R2 recovery: 5/21 initially non-VERIFIED = **23.81%**, as calculated by the runner. These are validator-confirmed revised drafts, **not five independently proven correct revisions**.
- V2→V3: **0/81** changes across `initial_status`, `final_status`, or `stop_reason`.
- I04 under R1 and R2: `REVIEW_REQUIRED`, `DETECTION_WEAKENING_REVIEW_REQUIRED` (not auto-approved).
- R2 did not recover more than R1 on this corpus.

## 3. Original-label confusion matrices (exclude V07)

Positive class = original author label VALID; predicted positive = final VERIFIED. This is **not** an independently labeled revised-draft validity test.

| Version | Policy | TP | FP | TN | FN |
|---|---|---:|---:|---:|---:|
| V1 | R0 | 4 | 4 | 16 | 2 |
| V1 | R1 | 4 | 10 | 10 | 2 |
| V1 | R2 | 4 | 10 | 10 | 2 |
| V2 | R0 | 5 | 0 | 20 | 1 |
| V2 | R1 | 5 | 5 | 15 | 1 |
| V2 | R2 | 5 | 5 | 15 | 1 |
| V3 | R0 | 5 | 0 | 20 | 1 |
| V3 | R1 | 5 | 5 | 15 | 1 |
| V3 | R2 | 5 | 5 | 15 | 1 |

R0 initial draft V2/V3: sensitivity = 5/6 = **83.33%**; specificity = 20/20 = **100%**. R0 V1 sensitivity = 4/6 = 66.67%; specificity = 16/20 = 80%. Final status against *original* labels for R1/R2 must not be interpreted as revised-draft false acceptance.

## 4. V3 hardening and tests

- Evidence grounding scoped explicit English negation and contradiction controls; independent positive and mixed-claim controls.
- Regression tests for citation reassignment: negative candidate not selected; valid candidate repaired and revalidated.
- Preservation metrics extended without removing historical `invalid_predicates_remaining`: new `invalid_predicates_still_invalid`, `invalid_predicates_repaired_in_place`.
- 8 grounding controls + 2 reassignment controls + 33 prior regression/integration checks = **43 pass** in the recorded test run.

## 5. Provenance and claims boundary

- A common final SHA-256 for I02/I03/I06/I08/I17 reflects convergence to one revised draft in the recorded experiments, not independent adjudication.
- Lexical grounding does not constitute full natural-language entailment; V3 safeguards cover tested patterns only.
- `detection_weakened` proxy is based on selector count, not verified Boolean equivalence.
- Benchmarks are controlled synthetic fixtures; no claim of SIEM correctness, attack detection precision, or broad statistical generalization.
- Source reconstruction history means do not retroactively present this corpus as an unmodified original frozen dataset; provenance remains explicitly `CONTROLLED_SYNTHETIC_FIXTURE_AUTHOR_LABELLED` / reconstructed where applicable.

## 6. Change control and next stages

- **Do not overwrite** V1/V2/V3 experiment directories; maintain checksum freeze.
- Any future validator/repair changes require a new version, dedicated tests and new experiment output directory, never back-editing V1–V3 claims.
- Next: **APP-4.4D** (Sigma syntax/conversion/schema/semantics and labeled telemetry replay), then **APP-4.4E** (case diversity and story-first UI).
- Thesis writing can proceed in parallel. See `THESIS_RESULTS.md` for source-grounded chapter wording.
