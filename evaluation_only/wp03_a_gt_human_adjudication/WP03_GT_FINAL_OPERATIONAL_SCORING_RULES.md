# WP03-GT Final Operational Scoring Rules

## 1. Composite Raw Proposal Score (`RawScore`)

$$\text{RawScore} = \text{clip}(0.20\,T + 0.15\,L + 0.30\,P + 0.15\,C + 0.20\,G - 0.10\,U,\; 0,\; 1)$$

Computed only on eligible positive cases where all required criteria are evaluable (unverifiable criteria are marked `NOT_EVALUATED`, never scored as `0`).

### Component Definitions

- **Technique Mapping ($T \in [0, 1]$):**
  - If multiple acceptable techniques exist, score per-reference recall/precision with F1 over proposed techniques; exact ATT&CK ID match = $1.0$, hierarchical parent/sub-technique match = $0.5$, unsupported extra techniques penalize precision.
- **Logsource ($L \in \{0, 1.0\}$):**
  - $1.0$ if proposed `(category, product, service)` matches an entry in `acceptable_logsource_alternatives`, else $0.0$.
- **Predicate Correctness ($P \in [0, 1]$):**
  - $P = \text{F1}(\text{precision}_p, \text{recall}_p)$ over required reference predicates vs. proposed selections (exact field, operator, value, or human-adjudicated valid alternative predicate; unsupported extra predicates reduce precision).
- **Condition Correctness ($C \in \{0, 1.0\}$):**
  - $1.0$ if Boolean condition is syntactically valid and semantically aligned with required detection logic, else $0.0$.
- **Evidence Grounding ($G \in [0, 1]$):**
  - Fraction of proposed selections/techniques/logsources whose cited `evidence_id` (a) is valid in the runtime bundle, (b) appeared in the actual serialized prompt, AND (c) semantically supports the associated assertion.
- **Unsupported Assertion Penalty ($U \in [0, 1]$):**
  - $U = (\text{unsupported} + \text{contradicted assertions}) / \max(1, \text{total proposed assertions [techniques + logsource + selections + filters]})$. Unverifiable assertions with missing ground truth are marked `NOT_EVALUATED`.

## 2. Blind Human Adjudication & Immutability

- Human adjudicators score M2/M3 outputs blinded as `ARM_A` / `ARM_B`.
- Ground truth MUST NOT be revised after observing paired outputs; any necessary later correction is append-only, justified, and applied identically to both arms.
