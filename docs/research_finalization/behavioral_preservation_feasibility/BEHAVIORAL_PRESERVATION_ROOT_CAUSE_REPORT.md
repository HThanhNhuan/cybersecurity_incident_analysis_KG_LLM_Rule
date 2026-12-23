# Behavioral Preservation Root-Cause Report (P57 & P58)

**Decision Gate:** **`GENERAL_BEHAVIORAL_PRESERVATION_IMPROVEMENT_FEASIBLE`** (`Additional LLM inference executed = 0`).

## 1. P57 — Claim-Level Information-Loss Attribution ([CLAIM_LEVEL_INFORMATION_LOSS_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/behavioral_preservation_feasibility/CLAIM_LEVEL_INFORMATION_LOSS_MATRIX.csv))
Tracing all `38` essential/context claims across the 16 tickets in `M3`:
- **`23 / 38` (`PRESERVED`):** Core actors, switches, and paths preserved in compiled rules.
- **Primary Bottlenecks Identified in Upstream Code (`task03j_e_brgdg.py` & `gsel_v2.py`):**
  1. **Bottleneck C — Incomplete Behavioral Requirement Extraction (`extract_behavioral_requirements_v2`):** Regex-only extraction captures executables, `-`/`/` switches, extensions, and registry paths, but omits **URL schemes** (`http://`/`https://` in `pub_01`, `syn_02`, `syn_03`), **directory context qualifiers** (`AppData\Local\Temp` in `pub_01`, `pub_08`), **action verbs** (`add`/`allow` in `pub_02`), and **target nouns** (`SAM` in `pub_03`).
  2. **Bottleneck D — Missing Candidate Representation (`build_gsel_v2_behavioral_bundle`):** Every candidate requires literal token corroboration in retrieved CTI reference text (`NO_REFERENCE_SUPPORT_FOR_IMAGE_SUFFIX` / token filter). Authoritative observed telemetry tokens (`procdump64.exe` in `syn_04`, `wscript.exe` in `syn_07`, `\Updater` in `pub_06`, `http://`, `\Temp\`) are discarded whenever retrieved CTI text does not literally echo that exact token.
  3. **Legitimate Single-Event / Source Limits (Not Bottlenecks):** `pub_04` (`dns_query` `WORKSTATION5` only), `syn_06` (synthetic DGA domain without behavioral DGA telemetry), `syn_08` (negative control, 0 telemetry), and `pub_05` unobservable malicious intent.

## 2. P58 — Predicate-Level Evidence Support ([PREDICATE_EVIDENCE_SUPPORT_AUDIT.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/behavioral_preservation_feasibility/PREDICATE_EVIDENCE_SUPPORT_AUDIT.csv))
- Across all **`35 / 35`** compiled `M3` predicates: `evidence_id_exists = True`, `evidence_field_exists = True`, `evidence_value_supports_predicate = True`, `evidence_supports_operator = True`, `reference_corroborated = True`, and `c0_accepted = True`.
- **Conclusion:** Compiled `M3` predicates are 100% grounded; the gap is **omission of essential qualifiers upstream**, not hallucinated predicates.
