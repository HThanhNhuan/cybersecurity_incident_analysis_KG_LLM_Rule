# DEMO-01 — Thesis Defense Manual Demonstration Guide

## Demo A: Recorded Frozen E2 Research Replay (`PUB-05`)
1. Open **Security Tickets** -> select `E2-M3-PUB_05_SPLUNK_SCHTASKS` (`pub_05_splunk_schtasks`) or navigate directly to **Analysis Workspace** for run `7b1fb40e-1286-5f43-8878-08acd7ea3bd6`.
2. **Phase 1**: Show Quality Gate `PASS`, `2` behavioral requirements, and `NOT_APPLICABLE (Frozen E2)` for unrecorded numeric intake scores.
3. **Phase 2**: Show `14` flat retrieval items, `GRAPH_REFERENCES_ONLY_NO_PERSISTED_PATHS` (`AN1221`, `AN0578`), and effective model request (`2` graph entries; no false abstention banner).
4. **Phase 3**: Show `1` authorized observation, `2` requirements, `8` canonical candidates, `MIGRATED_FROM_E1_BATCH_01` (`gpt-oss:20b`), and compiled `DetectionSpecification`.
5. **Phase 4**: Show `C0=PASSED`, `BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE`, `COMPILED` rule `5d9219d5-b8cc-5908-87b8-61db5d881c3b`, and `FROZEN_RESEARCH_CHECKPOINT` storage status.
6. **Phase 5**: Show Primary `SIED_V1` (`TP=1, TN=2, FP=0, FN=0`, `3` events) and the separate Benign Robustness card (`FP=2, TN=2`, `50.0%` FPR, `4` events).

## Demo B: Live New Security Ticket Submission (Upon Researcher Approval)
1. Ensure FastAPI (`127.0.0.1:8000`), Vue (`127.0.0.1:5173`), and Ollama (`127.0.0.1:11434`, `gpt-oss:20b`) are running.
2. In **Security Tickets** -> **Ingest Report**, enter `DEMO-LIVE-01` or `DEMO-LIVE-02` using the exact multiline `Platform / Logsource / Image / CommandLine` text from `DEMO01_LIVE_DEMO_SCENARIOS.md`.
3. Click **Generate Sigma Rule** (`methodology="task03j_e2_brgdg_v1"`) and inspect Phases 1–5.
