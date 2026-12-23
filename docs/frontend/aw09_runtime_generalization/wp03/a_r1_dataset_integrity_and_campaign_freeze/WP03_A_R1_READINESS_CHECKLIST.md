# WP03-A-R1 Readiness Checklist

- [x] **R1-F01:** SQLite `security_tickets` schema inspected (`raw_content` root cause established); all 16 incident bodies restored
- [x] **R1-F02:** Full historical exposure audit completed (`8` `VERIFIED_HELD_OUT` + `8` `RETROSPECTIVE_REEVALUATION_ELIGIBLE`)
- [x] **R1-F03:** Isolated draft case-level ground truth written to `evaluation_only/wp03_a_r1_ground_truth/case_ground_truth_drafts.json` (`DRAFT_PENDING_HUMAN_REVIEW`, `0` leakage)
- [x] **R1-F04:** Category counts reconciled (`TKT-8838`, `TKT-8837` -> `positive_incident`; `14` positive + `2` negative/insufficient)
- [x] **R1-F05:** Valid-ID actual validator rejection, parenthesized grouping abstention, mandatory `lineage_status`, and prompt inclusion guards closed
- [x] **R1-F06:** Operational `RawScore` formula and mixed-partition paired analysis protocol frozen
- [x] **R1-F07:** `32` paired requests regenerated with `raw_content` and canonical full-request SHA-256 (`dispatched_to_llm=False`); prior WP03-A artifacts preserved
- [x] **R1-F08:** Live campaign authorization plan updated (`116,649` est. input tokens, `378,793` worst-case total, `4` same / `12` changed prompts)
- [x] `197` regression + R1 tests passed (`0` failed, `0` skipped, `81.01s`, exit code `0`)
- [ ] Human approval of isolated ground-truth drafts (`DRAFT_PENDING_HUMAN_REVIEW`) and explicit `WP03-B` authorization (pending)
