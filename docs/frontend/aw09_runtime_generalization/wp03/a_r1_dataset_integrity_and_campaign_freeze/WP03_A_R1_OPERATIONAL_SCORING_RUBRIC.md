# WP03-A-R1 Operational Scoring Rubric

## 1. Level 1 — Independent Raw Model Proposal Quality (`RawScore`)

Per eligible positive incident ($N=14$: $6$ `VERIFIED_HELD_OUT` + $8$ `RETROSPECTIVE_REEVALUATION_ELIGIBLE`), scored against human-approved independent ground truth (currently `DRAFT_PENDING_HUMAN_REVIEW`):

$$\text{RawScore}(i) = 0.20\,T_i + 0.15\,L_i + 0.30\,P_i + 0.15\,C_i + 0.20\,G_i - 0.10\,U_i$$

clamped to $[0, 1]$, where:
- $T_i \in \{0, 0.5, 1.0\}$: Technique mapping ($1.0$ exact ATT&CK ID match, $0.5$ hierarchical parent match, $0$ miss).
- $L_i \in \{0, 1.0\}$: Logsource category/product/service correctness.
- $P_i \in [0, 1]$: Fraction of ground-truth predicates accurately represented (field, operator, value).
- $C_i \in \{0, 1.0\}$: Boolean condition correctness.
- $G_i \in [0, 1]$: Fraction of proposed citations pointing to valid runtime `evidence_id`s.
- $U_i \in [0, 1]$: Unsupported/fabricated assertion penalty rate.

On negative/insufficient controls ($N=2$), **Abstention Correctness** ($1.0$ if model abstains, $0$ otherwise) is scored separately.

## 2. Level 2 — Verified System Output Quality

- **Verified Rule-Ready Rate:** `1.0` iff `gate_passed == True` (`identity_ok`, `require_verified_integration_status(c0_ver)`, `DetectionSpecValidator == VERIFIED`), `COMPILED`, `Schema PASS`, and `pySigma PASS`; else `0.0`.
- **Distinct Outcome Taxonomy:** `CORRECT_ABSTENTION`, `INCORRECT_ABSTENTION`, `VERIFICATION_REJECTED`, `MODEL_GENERATION_FAILURE`, `TRANSPORT_FAILURE`, `RATE_LIMIT_FAILURE`, `MISSING_INDEPENDENT_GROUND_TRUTH`.
- **Replay Effectiveness:** `NOT_EVALUATED` unless authentic replay fixtures and confusion-matrix counts exist.
