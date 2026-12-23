# Minimal Corrective Method Proposal (`SIED_V2` / `GSEL_V2` — Pending Researcher Approval)

**Status:** PROPOSAL ONLY — Zero code changes made. Do not implement before explicit researcher approval.

---

## Smallest Scientifically Defensible Corrective Approach (3 Surgical Steps)

### Step 1 — Sound Disjunctive Multi-Observation Verification in `C0` (No Weakening)
- **Target:** `backend/detection_spec/typed_predicate_grounding_r1.py:1082-1105`.
- **Change:** Parse `cond_str` into Disjunctive Normal Form (DNF) clauses `[C_1, ..., C_k]`. Accept a multi-observation condition **if and only if** every disjunct `C_i` maps cleanly to a single admitted source observation `ev_j` and satisfies source support for `ev_j` (rejecting cross-observation flat `OR`s like `SYN_02-M2`'s `Image_1 or CommandLine_1 or ...` where a disjunct lacks a complete observation's required predicates).
- **Expected Impact:** Unlocks sound compilation for `10/11` multi-observation synthetic DNF specs while still blocking `SYN_02-M2`.

### Step 2 — Controlled Subset Equivalence & Incident-Relevant Field Selection in `C0`
- **Target:** `backend/detection_spec/typed_predicate_grounding_r1.py:1093`.
- **Change:** Instead of requiring exact truth-table equivalence to *all* extracted fields (which forced `PUB_01-M3` and `PUB_03-M3` to include incidental `ParentImage`), require that each branch conjunct includes the **core behavioral field(s)** (e.g., `Image` + `CommandLine` / `TargetObject` / `QueryName` / `TargetFilename`) grounded in that observation.

### Step 3 — Epistemic Behavioral Predicate Abstraction Backed by `outputs/kg_v2_runtime/` `analytic` Nodes
- **Target:** Separately versioned `grounded_predicate_selection_v2.py` (preserving V1 untouched).
- **Change:**
  1. Retrieve `analytic` (`1,758`) and `detection_strategy` (`697`) nodes from `outputs/kg_v2_runtime/` for M3.
  2. Allow deterministic, source-entailed behavioral predicates (`contains` / `endswith`, e.g., `Image endswith "\schtasks.exe"` + `CommandLine contains "/Create"`, or `CommandLine contains ".dll"`) **only** when (a) the exact observed `E_gen` string contains the token/suffix and (b) paired with `Image` or secondary constraints to prevent single-token over-matching.
  3. **Evaluation Hygiene:** Because SIED V1 was used to diagnose these bottlenecks, evaluate any `V2` method on **newly acquired, held-out public + synthetic cases** rather than treating SIED V1 as an unseen test set.
