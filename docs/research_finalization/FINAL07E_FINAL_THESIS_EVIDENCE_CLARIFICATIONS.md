# FINAL07E — Final Thesis Evidence Clarifications (Additive)

1. **Authoritative E2 Research Terminology**:
   - **16** benchmark cases (`15` positive, `1` negative control)
   - **5** primary configurations (`D-A`, `D-G`, `M2_A`, `M2_B`, `M3`)
   - **80** execution cells (`48` LLM configuration cells)
   - **57** compiled rule instances
   - **285** SIED evaluation ledger rows (across 5 configurations over the 57-event SIED evaluation suite—not 285 independent telemetry events)
   - **M3 Denominators**: Conditional `Precision = 84.62%` (`11/13`), `Recall = 73.33%` (`11/15`), `F1 = 78.57%`, `FPR = 9.52%` (`2/21`) over `36/57` determinate evaluation events; end-to-end attack recall `11/17` (`64.71%`).
2. **Causal Scope Boundaries**:
   - `attrs=[]` in `e2_pipeline.py` is recorded as a parity difference, **not** claimed as a confirmed causal root cause.
   - Lexical corpus findings (`0` `encodedcommand`/`-enc` and `0` combined `schtasks`+`/create` hits across `11,539` indexed records in `evidence_catalog_cache.json`) are qualified lexical coverage observations, not claims of complete semantic absence across all original CTI sources.
   - `FINAL07D` `POS-01` evaluation (`TP=2, FP=2, TN=3, FN=0`, `7/8` determinate events, `Precision=0.50`, `Recall=1.00`, `F1=0.666667`, `FPR=0.40`, `8/8` agreement with Run 003) confirms synthetic regression reproducibility, not unseen generalization or independent KG effectiveness.
   - `FINAL07C` did not separately persist an approved preflight request fingerprint (`NOT_RECORDED`); `selection_request.json` (`SHA-256 = 51216e82...`) was persisted upon dispatch.
