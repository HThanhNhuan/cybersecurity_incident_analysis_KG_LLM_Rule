# TASK 03J-A — Proposed Task 03J-B Empirical Protocol

**Status**: PROPOSAL ONLY — NOT EXECUTED (`Additional LLM inference executed = 0`).

## 1. Protocol Comparison

| Dimension | Protocol A: Full Paired 48-Cell First-Pass Benchmark | Protocol B: Bounded Verification-Guided Revision |
|---|---|---|
| **Planned Unique Live Requests** | `37` (`NEW_LIVE_REQUEST`) | Up to `45` (if targeting all non-complete positive cells) or subset of `12`–`15` failed/incomplete cells |
| **Identical-Input Reuse** | `2` (`REUSED_IDENTICAL_BATCH_RESPONSE`) | `0` (revision feedback depends on cell-specific prior decision) |
| **Deterministic Abstentions** | `9` (`DETERMINISTIC_PREFLIGHT_ABSTENTION` for unsupported/insufficient cases including `syn_08`) | N/A (operates on prior run) |
| **Prompt & Schema Token Estimates** | `min_buffered_tokens = 2282`, `max_buffered_tokens = 5426` (`num_ctx = 16384`, `num_predict = 6144`, `all_budget_safe = true`) | ~3,500–6,000 buffered tokens per revision request (`all_budget_safe = true`) |
| **Runtime Constraints** | Local Ollama pinned model digest, `.run.lock`, durable dispatch journal, exact cache validation | Same runtime constraints + strict separation from first-pass metrics |
| **Scientific Clarity** | **Highest** — clean end-to-end paired first-pass comparison across `M2_A`, `M3`, `M2_B` using the BRG-DG prompt/schema contract | **Lower** — mixes Task 03I first-pass prompt with Task 03J-A revision feedback; harder to isolate first-pass BRG-DG effect |
| **Result Isolation** | Written to new `task03j_runs/<manifest_sha[:12]>/`, never overwriting Task 03I | Must be reported as `BOUNDED_REVISION_RECOVERY` separately from first-pass |

## 2. Recommendation & Scientific Limitations

- **Preferred Protocol**: **Protocol A (Full Paired 48-Cell First-Pass Benchmark)** (`37` unique live requests, `2` identical-input reuses, `9` deterministic preflight abstentions), because it directly tests whether exposing typed behavioral requirements, alternative groups, and requirement-to-candidate mappings in the first-pass `BrgdgSelectionDecision` contract prevents P20/P21 failures without post-hoc revision.
- **Dataset Exposure Limitation**: The existing 16 cases (`15` positive + `1` control) have been inspected throughout Task 03C–03J-A development and **must not be presented as an independent held-out test set**. Any future live run measures development-benchmark behavior under the new methodology and requires independent researcher semantic review (`SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER`).
