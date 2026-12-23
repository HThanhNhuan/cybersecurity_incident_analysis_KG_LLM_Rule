# Minimal Controlled Evaluation Plan (Not Executed)

## 1. Design & Preservation
- **Preserved Baselines:** Keep E2 (`task03j_e2_brgdg_v1`), Task 04A–04B, FINAL-01, FINAL-02, and Core Alignment artifacts 100% unmodified.
- **Zero-Inference Offline Gate First:** Build an isolated, versioned prototype (e.g., `task05_behavior_preserving_v1`) and verify all general mechanisms on **neutral synthetic unit fixtures** (URL schemes, directory qualifiers, multi-observation binary variants, and negative controls) with `0` LLM calls.

## 2. Minimal Controlled Live Experiment (If Authorized Later)
- **Scope:** Evaluate `M3` (KG-augmented) and a deterministic no-LLM selector (`D-G_v2`) on the 7 `PARTIALLY_CORE_ALIGNED` positive tickets (`pub_02`, `pub_03`, `pub_08`, `syn_02`, `syn_03`, `syn_04`, `syn_07`) + `3` `FULL` controls (`pub_07`, `syn_01`, `syn_05`) + `3` abstention controls (`pub_04`, `syn_06`, `syn_08`) = **13 unique live LLM requests** (`~1.0 hour` at `~276s`/request on `gpt-oss:20b`, `~80k` tokens).
- **Scientific Claim Boundary:** Explicitly label any run on the 16 existing tickets as a **retrospective development-exposed evaluation**; an **independent held-out benchmark** of unseen Security Tickets is required before claiming out-of-sample generalization.
