"""FINAL07B Checkpoint B3 — Targeted E2 Adapter Safety & Stage 7 Observability Regression Tests."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

from backend.application.e2_methodology.e2_adapter import adapt_application_to_e2_inputs
from backend.application.e2_methodology.e2_pipeline import run_retained_e2_pipeline


def _mk_inputs(
    *,
    ticket_id: str = "TKT-TEST-001",
    title: str = "Test Ticket",
    raw_content: str = "",
    observables: list | None = None,
    supporting_evidence: list | None = None,
    fusion_metadata: dict | None = None,
):
    ticket = SimpleNamespace(ticket_id=ticket_id, title=title, raw_content=raw_content)
    enriched = SimpleNamespace(ticket=SimpleNamespace(observables=observables or []))
    bundle = SimpleNamespace(
        supporting_evidence=supporting_evidence or [],
        fusion_metadata=fusion_metadata or {},
    )
    return ticket, enriched, bundle


def test_01_structured_telemetry_survives_without_duplicate_executable_name():
    t, e, b = _mk_inputs(
        raw_content=(
            "Platform: windows\n"
            "Logsource: process_creation\n"
            "Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n"
            "CommandLine: powershell.exe -WindowStyle Hidden"
        ),
        observables=[
            {
                "observable_id": "OBS-1",
                "type": "executable_name",
                "raw_value": "powershell.exe",
                "role": "INDICATOR",
                "tags": ["strict_file_extension"],
            }
        ],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert len(res["observed_records"]) == 1
    assert res["observed_records"][0]["normalized_fields"] == {
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "CommandLine": "powershell.exe -WindowStyle Hidden",
    }
    assert res["ticket_dict"]["platform"] == "windows"
    assert res["ticket_dict"]["logsource_category"] == "process_creation"
    assert res["adapter_diagnostics"]["field_conflicts"] == []


def test_02_explicit_observed_executable_name_promotes_verbatim_without_fabrication():
    raw = "Observed schtasks.exe /Create configuring scheduled task persistence."
    t, e, b = _mk_inputs(
        ticket_id="TKT-SCHTASKS",
        title="Schtasks Persistence Creation Variants",
        raw_content=raw,
        observables=[
            {
                "observable_id": "OBS-SCH-1",
                "type": "executable_name",
                "raw_value": "schtasks.exe",
                "normalized_value": "schtasks.exe",
                "role": "INDICATOR",
                "tags": ["strict_file_extension"],
                "char_span": [9, 21],
            }
        ],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert len(res["observed_records"]) == 1
    nf = res["observed_records"][0]["normalized_fields"]
    # Must preserve verbatim executable_name and never fabricate full path or CommandLine
    assert nf == {"Image": "schtasks.exe"}
    assert "CommandLine" not in nf
    assert res["adapter_diagnostics"]["authorized_observed_count"] == 1
    assert res["adapter_diagnostics"]["retained_observables"][0]["disposition"] == "PROMOTED_TO_AUTHORIZED_OBSERVATION"


def test_03_reference_only_executable_mention_is_not_promoted():
    raw = "Techniques associated with persistence, e.g., schtasks.exe or at.exe, are commonly abused."
    idx = raw.find("schtasks.exe")
    t, e, b = _mk_inputs(
        raw_content=raw,
        observables=[
            {
                "observable_id": "OBS-REF-1",
                "type": "executable_name",
                "raw_value": "schtasks.exe",
                "role": "INDICATOR",
                "char_span": [idx, idx + len("schtasks.exe")],
            }
        ],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert res["observed_records"] == []
    non_auth = res["adapter_diagnostics"]["non_authorized_observables"]
    assert len(non_auth) == 1
    assert non_auth[0]["category"] == "REFERENCE_OR_DOCUMENTATION_MENTION"


def test_04_hypothetical_or_recommendation_mention_is_not_promoted():
    raw = "Analysts should monitor for rundll32.exe and consider hunting suspicious child processes."
    t, e, b = _mk_inputs(
        raw_content=raw,
        observables=[
            {
                "observable_id": "OBS-HYP-1",
                "type": "executable_name",
                "raw_value": "rundll32.exe",
                "role": "INDICATOR",
                "char_span": [28, 40],
            }
        ],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert res["observed_records"] == []
    non_auth = res["adapter_diagnostics"]["non_authorized_observables"]
    assert len(non_auth) == 1
    assert non_auth[0]["category"] == "HYPOTHETICAL_OR_RECOMMENDATION"


def test_05_negated_observation_is_not_promoted():
    raw = "No schtasks.exe execution was observed on the host."
    t, e, b = _mk_inputs(
        raw_content=raw,
        observables=[
            {
                "observable_id": "OBS-NEG-1",
                "type": "executable_name",
                "raw_value": "schtasks.exe",
                "role": "INDICATOR",
                "tags": ["negated_observation"],
                "char_span": [3, 15],
            }
        ],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert res["observed_records"] == []
    non_auth = res["adapter_diagnostics"]["non_authorized_observables"]
    assert len(non_auth) == 1
    assert non_auth[0]["category"] == "NEGATED_OBSERVATION"


def test_06_ambiguous_indicator_without_execution_context_is_not_promoted():
    raw = "Alert summary with schtasks.exe."
    t, e, b = _mk_inputs(
        raw_content=raw,
        observables=[
            {
                "observable_id": "OBS-AMB-1",
                "type": "executable_name",
                "raw_value": "schtasks.exe",
                "role": "INDICATOR",
                "char_span": [19, 31],
            }
        ],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert res["observed_records"] == []
    non_auth = res["adapter_diagnostics"]["non_authorized_observables"]
    assert len(non_auth) == 1
    assert non_auth[0]["category"] == "AMBIGUOUS_INDICATOR"


def test_07_structured_image_conflict_never_overwritten():
    raw = "Image: C:\\Windows\\System32\\cmd.exe\nObserved powershell.exe in secondary note."
    idx = raw.find("powershell.exe")
    t, e, b = _mk_inputs(
        raw_content=raw,
        observables=[
            {
                "observable_id": "OBS-CONF-1",
                "type": "executable_name",
                "raw_value": "powershell.exe",
                "role": "ACTOR",
                "char_span": [idx, idx + len("powershell.exe")],
            }
        ],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert len(res["observed_records"]) == 1
    assert res["observed_records"][0]["normalized_fields"]["Image"] == "C:\\Windows\\System32\\cmd.exe"
    conflicts = res["adapter_diagnostics"]["field_conflicts"]
    assert len(conflicts) == 1
    assert conflicts[0]["retained_value"] == "C:\\Windows\\System32\\cmd.exe"
    assert conflicts[0]["conflicting_value"] == "powershell.exe"
    assert conflicts[0]["resolution"] == "RETAINED_STRUCTURED_TELEMETRY"


def test_08_domain_without_dns_role_not_promoted_to_query_name():
    t, e, b = _mk_inputs(
        raw_content="Suspicious domain evil.example.com mentioned in report.",
        observables=[{"observable_id": "OBS-DOM-1", "type": "domain", "raw_value": "evil.example.com", "role": "INDICATOR"}],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert res["observed_records"] == []
    assert res["adapter_diagnostics"]["non_authorized_observables"][0]["reason"] == "UNGROUNDED_DOMAIN_WITHOUT_DNS_QUERY_ROLE"


def test_09_domain_with_dns_query_tag_promoted_to_query_name():
    t, e, b = _mk_inputs(
        raw_content="DNS query to evil.example.com observed.",
        observables=[
            {
                "observable_id": "OBS-DOM-2",
                "type": "domain",
                "raw_value": "evil.example.com",
                "role": "INDICATOR",
                "tags": ["dns_query"],
            }
        ],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert len(res["observed_records"]) == 1
    assert res["observed_records"][0]["normalized_fields"] == {"QueryName": "evil.example.com"}


def test_10_ip_without_network_role_not_promoted_to_destination_ip():
    t, e, b = _mk_inputs(
        raw_content="IP address 198.51.100.10 appeared in notes.",
        observables=[{"observable_id": "OBS-IP-1", "type": "ipv4", "raw_value": "198.51.100.10", "role": "INDICATOR"}],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert res["observed_records"] == []
    assert res["adapter_diagnostics"]["non_authorized_observables"][0]["reason"] == "UNGROUNDED_IP_WITHOUT_NETWORK_DESTINATION_ROLE"


def test_11_file_path_process_image_not_promoted_to_target_filename():
    t, e, b = _mk_inputs(
        raw_content="Logsource: process_creation\nImage: C:\\Windows\\System32\\cmd.exe",
        observables=[
            {
                "observable_id": "OBS-FP-1",
                "type": "file_path",
                "raw_value": "C:\\Windows\\System32\\cmd.exe",
                "role": "INDICATOR",
            }
        ],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert len(res["observed_records"]) == 1
    assert "TargetFilename" not in res["observed_records"][0]["normalized_fields"]


def test_12_unknown_platform_and_logsource_never_silently_default_to_windows():
    t, e, b = _mk_inputs(
        raw_content="Suspicious activity in startup folder without structured telemetry.",
        observables=[],
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    assert res["ticket_dict"]["platform"] == "unknown"
    assert res["ticket_dict"]["logsource_category"] == "unknown"


def test_13_provenance_mapping_preserves_origins_and_never_defaults_missing_to_flat():
    t, e, b = _mk_inputs(
        raw_content="Test provenance",
        supporting_evidence=[
            {"evidence_id": "E1", "summary": "Flat ref"},
            {"evidence_id": "E2", "summary": "Graph ref"},
            {"evidence_id": "E3", "summary": "Dual ref"},
            {"evidence_id": "E4", "summary": "Missing origin ref"},
        ],
        fusion_metadata={
            "selected_evidence_ids_by_origin": {
                "FLAT_ONLY": ["E1"],
                "KG_ONLY": ["E2"],
                "DUAL": ["E3"],
            }
        },
    )
    res = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    by_id = {r["evidence_id"]: (r["origin"], r["retrieval_origin"]) for r in res["reference_records"]}
    assert by_id["E1"] == ("FLAT", "FLAT")
    assert by_id["E2"] == ("GRAPH", "GRAPH_DISCOVERED")
    assert by_id["E3"] == ("BOTH", "DUAL")
    assert by_id["E4"] == ("UNKNOWN", "UNKNOWN")


def test_14_stage7_diagnostics_persisted_and_schtasks_without_cmdline_abstains_safely():
    raw = "Observed schtasks.exe /Create configuring scheduled task persistence."
    t, e, b = _mk_inputs(
        ticket_id="E2-M3-PUB_05_SPLUNK_SCHTASKS",
        title="Schtasks Persistence Creation Variants",
        raw_content=raw,
        observables=[
            {
                "observable_id": "OBS-SCH-1",
                "type": "executable_name",
                "raw_value": "schtasks.exe",
                "role": "INDICATOR",
                "char_span": [9, 21],
            }
        ],
        supporting_evidence=[
            {
                "evidence_id": "054a9891-5ee4-5598-8701-1a2e6cea224e",
                "summary": "Adversaries may abuse the cron utility to perform task scheduling on macOS.",
                "retrieval_origin": "GRAPH_DISCOVERED",
            }
        ],
    )
    adapted = adapt_application_to_e2_inputs(ticket=t, enriched_ticket=e, bundle=b)
    with tempfile.TemporaryDirectory() as tmpdir:
        out = run_retained_e2_pipeline(
            run_id="test-final07b-schtasks-diag",
            ticket_dict=adapted["ticket_dict"],
            observed_records=adapted["observed_records"],
            reference_records=adapted["reference_records"],
            provider_mode=None,
            artifacts_root=Path(tmpdir),
            adapter_diagnostics=adapted["adapter_diagnostics"],
        )
        assert out.terminal_status == "ABSTAINED"
        assert out.provider_executed is False
        assert out.abstention_origin == "PREFLIGHT_FEASIBILITY"
        assert out.stage7_diagnostics["observed_records_count"] == 1
        assert out.stage7_diagnostics["reference_origin_counts"] == {"GRAPH_DISCOVERED": 1}
        assert out.stage7_diagnostics["adapter_diagnostics"]["authorized_observed_count"] == 1
        reqs_json = json.loads((Path(tmpdir) / "test-final07b-schtasks-diag" / "requirements.json").read_text(encoding="utf-8"))
        assert "stage7_diagnostics" in reqs_json
        assert reqs_json["stage7_diagnostics"]["deterministic_feasible"] is False
        manifest_json = json.loads((Path(tmpdir) / "test-final07b-schtasks-diag" / "manifest.json").read_text(encoding="utf-8"))
        assert manifest_json["stage7_diagnostics"]["observed_records_count"] == 1
