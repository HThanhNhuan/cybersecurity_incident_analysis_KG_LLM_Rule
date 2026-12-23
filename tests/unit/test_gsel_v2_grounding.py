"""Offline unit tests for GSEL V2 behavioral grounding contract."""

from __future__ import annotations

from backend.detection_spec.gsel_v2 import build_gsel_v2_behavioral_bundle


def test_gsel_v2_admits_entailed_and_reference_supported_candidates():
    obs = [
        {
            "evidence_id": "obs_1",
            "normalized_fields": {
                "Image": r"C:\Windows\System32\schtasks.exe",
                "CommandLine": r'schtasks.exe /Create /F /TN "TaskA" /TR "cmd.exe"',
            },
        }
    ]
    refs = [
        {
            "evidence_id": "kg_analytic_1",
            "canonical_text": "Adversaries may abuse schtasks.exe with /Create to register persistent scheduled tasks.",
        }
    ]
    bundle = build_gsel_v2_behavioral_bundle(
        logsource_category="process_creation",
        detection_objective="Detect scheduled task persistence creation via schtasks.exe",
        observed_records=obs,
        reference_records=refs,
    )
    vals = {(h.field, h.operator, h.value.lower()) for h in bundle.behavioral_hypotheses}
    assert ("Image", "endswith", r"\schtasks.exe") in vals
    assert ("CommandLine", "contains", "/create") in vals
    assert all(h.reference_knowledge_id == "kg_analytic_1" for h in bundle.behavioral_hypotheses)


def test_gsel_v2_rejects_unentailed_reference_tokens_and_unsupported_observations():
    obs = [
        {
            "evidence_id": "obs_1",
            "normalized_fields": {
                "Image": r"C:\Windows\System32\schtasks.exe",
                "CommandLine": "schtasks.exe /query",
            },
        }
    ]
    refs_unentailed = [
        {
            "evidence_id": "kg_analytic_1",
            "canonical_text": "Adversaries invoke schtasks.exe with /Create or powershell.exe -enc.",
        }
    ]
    b1 = build_gsel_v2_behavioral_bundle(
        logsource_category="process_creation",
        detection_objective="Detect scheduled task creation",
        observed_records=obs,
        reference_records=refs_unentailed,
    )
    # /Create and -enc are NOT entailed by "schtasks.exe /query" -> must be rejected
    assert not any(h.field == "CommandLine" for h in b1.behavioral_hypotheses)
    assert any(r["reason"] == "NOT_ENTAILED_BY_OBSERVED_EVENT" for r in b1.rejected_candidates)

    # Without reference guidance, observation entailment alone yields 0 behavioral hypotheses
    b2 = build_gsel_v2_behavioral_bundle(
        logsource_category="process_creation",
        detection_objective="Detect scheduled task creation",
        observed_records=obs,
        reference_records=[],
    )
    assert len(b2.behavioral_hypotheses) == 0
