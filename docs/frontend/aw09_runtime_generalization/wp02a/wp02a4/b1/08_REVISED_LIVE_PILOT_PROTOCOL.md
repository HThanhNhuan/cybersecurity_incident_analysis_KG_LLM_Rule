# AW09-WP02A.4-B1 — Revised Bounded Live Pilot Protocol

**Hard Budget Ceiling:** `<= 10` actual external LLM dispatches total (enforced fail-closed by `PilotDispatchBudgetGuard`, `max_dispatches=10`).
**Execution Status:** `NOT_EXECUTED` (Awaiting explicit reviewer authorization).

## Pilot Matrix (Up to 6 Primary + Up to 2 Repair + Up to 2 Retry = 10 Max)

| Slot | Provider | Target | Condition / Mode | Notes |
|---|---|---|---|---|
| **P01** | GroqCloud (`primary`) | Historical Case 01 (`process_creation`, integration control) | `KG_ASSISTED` | Identical non-treatment settings with P05 |
| **P02** | GroqCloud (`primary`) | Fresh Integration Ticket (`file_event`) | `KG_ASSISTED` | Multi-category grounding verification |
| **P03** | GroqCloud (`primary`) | Fresh Integration Ticket (`registry_event`) | `KG_ASSISTED` | Expect honest `TOOL_ERROR (UNSUPPORTED_DATASET)` if replay reached |
| **P04** | GroqCloud (`primary`) | Fresh Integration Ticket (`dns_query`) | `KG_ASSISTED` | Record actual stage/outcome (`NOT_REACHED` vs `TOOL_ERROR`) |
| **P05** | GroqCloud (`primary`) | Historical Case 01 (`FLAT_RETRIEVAL` counterpart of P01) | `FLAT_RETRIEVAL` | Identical non-treatment settings with P01 |
| **P06** | Gemini (`secondary`, optional) | Historical Case 01 (explicit secondary check) | `KG_ASSISTED` | Requires explicit operator config & reviewer approval |
| **N01** | Negative Control | Insufficient-grounding ticket | `KG_ASSISTED` | Expected **0** external dispatches (fail-closed pre-LLM) |

- Unused budget is never consumed merely to reach 10 dispatches.
- Historical cases are integration controls, not held-out evaluation benchmarks.
- If replay or evaluation is not reached, report `NOT_REACHED` explicitly.
