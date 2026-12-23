# AW09-WP02A.1 Reviewer Decision Addendum

**Status:** Addendum recorded without modifying historical `WP02A.0` audit artifacts.  
**Official Thesis Title:** *“Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện”*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator

---

## 1. Decision Confirmations Incorporated into `WP02A.1`

- Primary vendor designated for the future `WP02A.4` pilot (currently unexecuted and unauthorized in `WP02A.1`): **Gemini**, subject to future model availability, credentials, and quota verification.
- **OpenAI** `Responses` provider compatibility remains fully preserved.
- Controlled-only `/api/v1/capabilities` status for `live_generation` is **`CONTROLLED_ONLY`**.
- Authorized implementation scope in `WP02A.1` is strictly **`CHG-01` through `CHG-04`** (offline implementation and verification only; zero external LLM calls).
- Deferred modules remain untouched (`WP02A.2`, `WP02A.3`, `WP02A.4`, `WP02B`, `WP02C`, `WP03`).

---

## 2. Targeted Audit Corrections (Recorded Without Altering `WP02A.0` Files)

1. **Seven `KG_ASSISTED` Runs Reaching `CONTEXT_BUILT` Then Failing:**  
   - **Correction:** These `7` runs did reach Stage 7 (`CONTEXT_BUILT`) before subsequent stage failure and are classified as **`CONTEXT_BUILD_NOT_SUCCESSFUL`** (replacing the earlier ambiguous `NOT_REACHED_CONTEXT_BUILD` label).
2. **131 Total Generation Runs Breakdown (`115` Canonical + `16` Non-Canonical Stage-12):**  
   - **Correction:** Of `131` generation runs, `115` follow the canonical pipeline while `16` non-canonical Stage-12 runs reflect **`STAGE12_NOT_REACHABLE`** / **`FROZEN_CASE_DIRECT_ARTIFACT`** artifact structures rather than uniform canonical Stage-12 execution.
3. **Case 03 `sigmagen.db` vs. Frozen Case Discrepancy:**  
   - **Correction:** This discrepancy reflects intentional **historical/operational separation** between frozen authoritative reference artifacts and live operational database rows, not a broken database lookup path.
4. **Baseline Design Gate Validity:**  
   - **Confirmation:** Original `WP02A.0` files remain bit-for-bit unmodified as the design baseline gate; zero historical `outputs/**`, `sigmagen.db`, or `ThesisTemplate (2).docx` edits occurred.
