# WP03-A8 Live Campaign Authorization Plan (Not Executed)

**Status:** `WP03-B_LIVE_PAIRED_CAMPAIGN_NOT_AUTHORIZED`  
**Continuation Budget:** `1/5 USED, 4/5 REMAINING` (not valid for WP03; separate explicit human authorization required).

## 1. Planned Dispatch Scope

- **Eligible held-out incidents:** `16` (`12` positive + `4` negative/ambiguous/benign controls)
- **M2 requests:** `16`
- **M3 requests:** `16`
- **Total planned requests:** `32` (`1` execution per arm per incident; alternating `M2/M3` vs `M3/M2` order)
- **Repetition count:** `1`
- **Estimated input token demand:** `120,435` tokens (offline estimator `heuristic:chars_div_4`, not provider-reported)
- **Model configuration:** `groq` / `openai/gpt-oss-20b`, proposed timeout `45s` (historical reference; code default `30.0s`), `max_completion_tokens=8192`
- **Maximum permitted dispatch count:** `32` (hard cap; zero mid-campaign model switching)

## 2. Rate-Limit, Failure & Stop Policies

- **No silent retries or fallback:** Preserve transport errors, HTTP 429 rate limits, timeouts, malformed responses, and model abstentions as distinct recorded outcomes.
- **Stop conditions:** Abort campaign if `>= 3` consecutive transport/auth failures occur, if quota is exhausted, or if any forbidden evaluation key is detected.
- **Required authorization:** Explicit human approval of `WP03-B` before any credential access or external request dispatch.
