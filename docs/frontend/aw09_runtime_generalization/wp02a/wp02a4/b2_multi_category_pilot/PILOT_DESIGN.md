# AW09-WP02A.4-B2 — Multi-Category Live Integration Pilot Design

## 1. Objective

Prepare an offline-verified, human-only 7-case integration pilot (`P01`–`P06` positive candidates across all six authoritative telemetry categories + `N01` insufficient-grounding negative control) under the locked `groq_condition_aligned_pilot_v1` configuration.

## 2. Pilot Case Scope

| Slot | Ticket ID | Provenance | Expected Telemetry Category | Role |
|---|---|---|---|---|
| `P01` | `TICKET-LIVE-E2E-005` | Authoritative historical control (`990a16bb...`) | `process_creation` | Positive integration control |
| `P02` | `TICKET-DS-003` | Authoritative seed (`AuthoritativeSeedLoader`) | `network_connection` | Positive integration candidate |
| `P03` | `PILOT-B2-P02-FILE` | Controlled synthetic (reused from `b2_preflight_r2`) | `file_event` | Positive integration candidate |
| `P04` | `PILOT-B2-P03-REG` | Controlled synthetic (reused from `b2_preflight_r2`) | `registry_event` | Positive integration candidate |
| `P05` | `PILOT-B2-P04-DNS` | Controlled synthetic (reused from `b2_preflight_r2`) | `dns_query` | Positive integration candidate |
| `P06` | `PILOT-MC-P06-ACCESS` | Controlled synthetic (`process_access`) | `process_access` | Positive integration candidate |
| `N01` | `PILOT-B2-N01-NEG` | Controlled synthetic (reused from `b2_preflight_r2`) | `none` | Negative grounding control (`0` dispatches) |

All cases remain `scientific_cohort_eligible = false` and `evidence_scope = "MULTI_CATEGORY_INTEGRATION_DIAGNOSTIC_ONLY"`. No Precision, Recall, F1, FPR, or causal KG contribution metrics may be claimed from this pilot.
