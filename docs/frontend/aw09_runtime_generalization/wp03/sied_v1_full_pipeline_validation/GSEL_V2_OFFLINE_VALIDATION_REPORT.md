# GSEL V2 Offline Validation Report (Checkpoint B2)

**Test Suite:** `tests/unit/test_gsel_v2_grounding.py` (**2 passed in 0.33s**, `0` failed, `0` skipped)

---

## Offline Fixture Verification Results

1. **Admits Source-Entailed & Reference-Supported Behavioral Candidates (`test_gsel_v2_admits_entailed_and_reference_supported_candidates`):**
   - Given `schtasks.exe /Create /F /TN "TaskA" ...` and reference guidance mentioning `schtasks.exe` + `/Create`, `build_gsel_v2_behavioral_bundle` admitted `Image endswith \schtasks.exe` and `CommandLine contains /Create`, preserving `observed_source_ref`, `reference_knowledge_id`, and `verification_requirements`.
2. **Rejects Unentailed Reference Tokens & Unsupported Observations (`test_gsel_v2_rejects_unentailed_reference_tokens_and_unsupported_observations`):**
   - Given `schtasks.exe /query` and reference guidance mentioning `/Create` and `-enc`, `GSEL V2` rejected `/Create` and `-enc` (`NOT_ENTAILED_BY_OBSERVED_EVENT`).
   - Given `schtasks.exe /query` with **no** reference guidance (`reference_records=[]`), `GSEL V2` admitted `0` behavioral hypotheses, confirming observation entailment alone is insufficient.
