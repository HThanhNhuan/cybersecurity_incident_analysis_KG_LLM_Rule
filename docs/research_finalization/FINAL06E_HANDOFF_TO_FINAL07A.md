# FINAL06E Handoff to FINAL07A

*(Inventory only — no FINAL07A root-cause analysis or methodology changes performed.)*

1. **Startup Folder Dual-Run Case (`469940de-89e4-5182-b9d0-cbbfdc2b8514`):**
   - Frozen E2 replay (`d1ef1cdd-2a9f-5419-bd31-3b942cc943b4`): `FROZEN_E2_RESEARCH_REPLAY`, `SUCCEEDED`, rule `LR-E2-M3-SYN_07_STARTUP_FOLDER_DROP`.
   - Live application run (`2ba17182-411b-4fa6-864b-bc0123930691`): `LIVE_GENERATION`, `ABSTAINED` (deterministic preflight abstention, `0` LLM dispatches, `NOT_RECORDED` executed provider).
2. **EncodedCommand Preflight Abstention (Run 001):** `073637e9-2101-4f85-9e0c-ca8957be994c` (`TKT-FINAL04C-SMOKE-001`), `ABSTAINED` (`NO_SUPPORTED_CANDIDATE_MAPPING`, `0` LLM dispatches).
3. **Hidden Window Specificity Limitation (Run 003):** `4b388066-3ed8-4ed0-8f16-5f69cc3bb568`, compiled rule `dba23720-bc8b-4679-bfb4-e5905f314087` (`CommandLine|contains: -WindowStyle`), evaluated `TP=2, FP=2, TN=3, FN=0` (`7/8` determinate, `EV-08 UNKNOWN`).
4. **Retrieval & KG Contribution Limitations:** E2 M3 compiled predicate provenance = `23 FLAT_ONLY, 12 BOTH, 0 GRAPH_ONLY`; Run 003 effective request contained `0` graph entries despite Stage 5 KG traversal.
5. **Behavioral Completeness Limitations:** M3 `13/15` compiled, `10/15` structural coverage, `6/15` provisional core alignment, `3/15` provisional full completeness (`8/13` `OVERLY_BROAD`).
6. **Provider Latency & Execution Metadata Limitations:** E2 closure unique-response aggregate latency = `10200.622s` (`275.69s` mean across `37` unique responses); zero-dispatch abstentions carry no executed provider response.
