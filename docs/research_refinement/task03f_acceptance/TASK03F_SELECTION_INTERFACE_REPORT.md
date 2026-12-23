# SIGMAGEN — TASK 03F SELECTION INTERFACE REPORT

`build_task03f_selection_payload` ([task03f_recovery.py](file:///c:/CT502H/thesis-cti/backend/services/task03f_recovery.py)) exposes machine-readable constraints directly to the structured LLM selection interface without leaking evaluation-derived optimal selections:

- **Top-Level `selection_constraints`:** `same_observation_conjunction_required: true`, `empty_registry_requires_abstention: true`, `preflight_feasibility_class`, `structural_feasible`, `grounding_feasible`, `objective_compatible`.
- **Per-Candidate Constraints (`candidate_registry`):** `alias` (`Cxx`), `canonical_candidate_id`, `observation_id`, `logsource_category`, `field`, `operator`, `value`, `support_strengths`, `supporting_reference_count`, `has_graph_support`, `verification_requirements`, and `required_companion_fields_in_same_observation`.
- **Representative Frozen Payloads:** Saved under `docs/research_refinement/task03f_acceptance/sample_requests/` (`pub_05_splunk_schtasks__M3_request.json`, `syn_04_lsass_procdump__M2_A_request.json`, `syn_06_dns_dga_beacon__M2_A_request.json`, `syn_08_insufficient_evidence_ctrl__M2_A_request.json`).
