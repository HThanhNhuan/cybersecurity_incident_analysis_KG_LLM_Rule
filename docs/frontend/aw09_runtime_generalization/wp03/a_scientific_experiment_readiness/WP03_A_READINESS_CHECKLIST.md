# WP03-A Readiness Checklist

- [x] **WP03-A1:** Actual validator gating, multi-source/filter condition abstention, single-pass ID replacement, actual graph metadata, exact prompt inclusion measurement
- [x] **WP03-A2:** Re-run 11 dev/pilot cases (`87/88`, `37` discovered, `11` relational = `9` dual + `2` KG-only, `7/7` parity) and trace priority KG-only evidence
- [x] **WP03-A3:** Held-out dataset inventory (`16` eligible non-overlapping cases: `12` positive + `4` controls) and overlap/leakage audit
- [x] **WP03-A4:** Frozen M2/M3 paired experimental configuration (`KG_V1` default outside experiment, `KG_V2` isolated to M3)
- [x] **WP03-A5:** Two-level evaluation rubric (raw model proposal vs. verified system output)
- [x] **WP03-A6:** Pre-registered co-primary & secondary metrics and paired analysis plan
- [x] **WP03-A7:** `32` paired offline requests prepared (`120,435` est. tokens, `dispatched_to_llm=False`, `0` leakage)
- [x] **WP03-A8:** Live campaign authorization plan (`32` max dispatches, `WP03-B_LIVE_PAIRED_CAMPAIGN_NOT_AUTHORIZED`)
- [x] `193` regression + readiness tests passed (`0` failed, `0` skipped, `80.23s`, exit code `0`)
- [ ] Separate explicit human authorization for `WP03-B` live campaign (pending)
