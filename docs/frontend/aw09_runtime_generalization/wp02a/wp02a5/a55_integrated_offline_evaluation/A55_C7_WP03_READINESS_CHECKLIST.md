# A5.5-C7 WP03 Readiness Checklist

- [x] Residual verifier blockers closed (`C1.2`: `AND->OR`, negate positive, unsupported filter, `process_creation->sysmon`)
- [x] Actual lineage & canonical evidence guard verified (`C1.3`: `source_ticket_id`, `discovered_evidence_ids`, `traversed_edges`, `lineage_status`, provenance hashes)
- [x] Real `EvidenceBundle` + `DetectionContextAssembler` + `DetectionGenerationContext` integrated (`C2`)
- [x] Real `DetectionPromptBuilder` offline serialization & leakage audit verified (`C3`, `dispatched_to_llm=False`, `0` leakage)
- [x] Priority KG-only (`facf1181-42cf-5013-b93a-dc9d0e0d7845`, `55efacab-f33d-5aa9-8b41-f569e68f9b37`) and 9 dual-origin records traced into context and prompt (`C3.1`)
- [x] All 15 controlled proposal verification categories exercised (`C4`)
- [x] `DeterministicSigmaCompiler`, `SigmaSchemaValidatorAdapter`, and `PySigmaAdapter` exercised (`C5`, `replay_status=NOT_EVALUATED`)
- [x] 11-case M2/M3 integrated comparison and 7-case negative-control parity verified (`C6`)
- [x] Continuation budget preserved (`1/5 USED, 4/5 REMAINING`); `LIVE_AUTHORIZATION: NOT_GRANTED`; `WP03: NOT_AUTHORIZED`
- [ ] Separate explicit human authorization for WP03 live/paired execution (pending)
