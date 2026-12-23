# WP03-A-R1 Live Campaign Authorization Plan (Not Executed)

**Status:** `WP03-B_NOT_AUTHORIZED`  
**Continuation Budget:** `1/5 USED, 4/5 REMAINING` (not valid for WP03; separate explicit human authorization required).

## 1. Corrected Campaign Parameters

- **Eligible incidents:** `16` (`14` positive + `2` negative/insufficient; `8` `VERIFIED_HELD_OUT` + `8` `RETROSPECTIVE_REEVALUATION_ELIGIBLE`)
- **Paired requests:** `32` (`16` M2 + `16` M3; alternating `M2/M3` vs `M3/M2` order)
- **Estimated input tokens:** `116,649` (`M2=56,216`, `M3=60,433` via `heuristic:chars_div_4`)
- **Completion-token ceiling:** `8,192` per request (`262,144` worst-case completion tokens across 32 requests)
- **Estimated worst-case total token demand:** `378,793` tokens
- **Same-prompt vs. changed-prompt pairs:** `4` identical-prompt pairs, `12` changed-prompt pairs
- **Effective frozen provider config:** `groq` / `openai/gpt-oss-20b`, `effective_timeout_seconds=45.0` (reconciled from historical `45s` vs code default `30.0s`), `automatic_retries=False`, `automatic_fallback=False`
- **Maximum authorized dispatch proposal:** `32` requests (hard cap; zero mid-campaign model switching)
- **Rate-limit-aware scheduling & capture:** Sequential pacing with append-only request/response capture; preserve transport, 429 rate-limit, timeout, malformed-response, and abstention outcomes separately.
- **Stop conditions:** Abort on `>= 3` consecutive transport/auth failures, quota exhaustion, or forbidden metadata detection.
