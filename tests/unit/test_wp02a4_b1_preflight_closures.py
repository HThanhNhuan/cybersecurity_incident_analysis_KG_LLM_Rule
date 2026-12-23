"""AW09-WP02A.4-B1 Targeted B0 Preflight Closure Tests (B0-F01, B0-F02, B0-F03).

Covers:
- B0-F01: Source-specific observable negation & exact span alignment across raw_text,
  analyst_note, combined conflicting negation, and submitted observables.
- B0-F02: Negation-aware grounding across all 5 negative controls (process_creation,
  registry_event, process_access, dns_query, network_connection) including ATT&CK
  reference negative controls, while preserving positive mixed-context tickets.
- B0-F03: MDE normalization contract version & CreationUtcTime strictly UNMAPPED.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from backend.application.integration.grounding_contract_adapter import GroundingContractAdapter
from backend.rule_execution.app44d_mde_mapping import (
    MDE_NORMALIZATION_CONTRACT_VERSION,
    MDE_PATH_HEURISTIC_LIMITATIONS,
    map_mde_file_event,
)
from backend.tickets.observable_extractor import ObservableExtractor
from backend.tickets.observable_normalizer import ObservableNormalizer
from backend.tickets.ticket_models import RawSecurityTicketInput, SubmittedObservable


def test_b0_f01_source_specific_extraction_and_negation() -> None:
    extractor = ObservableExtractor()

    # 1. Analyst-note-only input
    note_only = RawSecurityTicketInput(
        title="Analyst Note Only",
        raw_text="",
        analyst_note=r"Verified no C:\Windows\Temp\benign.exe was observed.",
    )
    cands_note = extractor.extract_all(note_only)
    fp_note = [c for c in cands_note if c.claimed_type == "file_path"]
    assert len(fp_note) == 1
    assert fp_note[0].extraction_source == "analyst_note"
    assert fp_note[0].char_span is not None
    assert note_only.analyst_note[fp_note[0].char_span[0] : fp_note[0].char_span[1]] == fp_note[0].raw_value
    assert "negated_observation" in fp_note[0].tags

    # 2. Raw-text-only input
    raw_only = RawSecurityTicketInput(
        title="Raw Text Only",
        raw_text=r"Observed dropped file C:\Users\Public\payload.dll on host.",
        analyst_note="",
    )
    cands_raw = extractor.extract_all(raw_only)
    fp_raw = [c for c in cands_raw if c.claimed_type == "file_path"]
    assert len(fp_raw) == 1
    assert fp_raw[0].extraction_source == "raw_text"
    assert fp_raw[0].char_span is not None
    assert raw_only.raw_text[fp_raw[0].char_span[0] : fp_raw[0].char_span[1]] == fp_raw[0].raw_value
    assert "negated_observation" not in fp_raw[0].tags

    # 3. Combined raw_text + analyst_note with conflicting negation
    combined = RawSecurityTicketInput(
        title="Combined Conflicting Negation",
        raw_text=r"Observed C:\Users\Public\payload.dll dropped on host.",
        analyst_note=r"Note: no C:\Windows\Temp\clean.exe was involved.",
    )
    cands_comb = extractor.extract_all(combined)
    by_val = {c.raw_value: c for c in cands_comb if c.claimed_type == "file_path"}
    assert by_val[r"C:\Users\Public\payload.dll"].extraction_source == "raw_text"
    assert "negated_observation" not in by_val[r"C:\Users\Public\payload.dll"].tags
    assert by_val[r"C:\Windows\Temp\clean.exe"].extraction_source == "analyst_note"
    assert "negated_observation" in by_val[r"C:\Windows\Temp\clean.exe"].tags

    # 4. Submitted observables without char_spans
    submitted = RawSecurityTicketInput(
        title="Submitted Only",
        raw_text="",
        submitted_observables=[SubmittedObservable(type="domain", value="c2.example.org", tags=["dns_query_context"])],
    )
    cands_sub = extractor.extract_all(submitted)
    assert len(cands_sub) == 1
    assert cands_sub[0].extraction_source == "submitted"
    assert cands_sub[0].char_span is None
    assert "negated_observation" not in cands_sub[0].tags

    # 5. Exact trimmed CommandLine span alignment
    cli_text = 'Execution CommandLine="  powershell.exe -NoP -Enc AAAA  " detected.'
    cands_cli = extractor.extract_from_text(cli_text, source_label="raw_text")
    cli_items = [c for c in cands_cli if c.claimed_type == "command_line"]
    assert len(cli_items) == 1
    assert cli_items[0].raw_value == "powershell.exe -NoP -Enc AAAA"
    s, e = cli_items[0].char_span  # type: ignore[misc]
    assert cli_text[s:e] == cli_items[0].raw_value
    assert "negated_observation" not in cli_items[0].tags


@pytest.mark.parametrize(
    "negated_text,forbidden_category",
    [
        ("No process execution occurred; powershell.exe was not executed.", "process_creation"),
        (r"Registry key HKLM\Software\Microsoft\Windows\CurrentVersion\Run was not modified; no registry_event.", "registry_event"),
        (r"No process_access or GrantedAccess observed on C:\Windows\System32\lsass.exe.", "process_access"),
        ("No DNS query or nslookup to c2.evil.org occurred.", "dns_query"),
        ("No outbound connection or network_connection to 198.51.100.77 observed.", "network_connection"),
    ],
)
def test_b0_f02_negated_narrative_and_attack_negative_controls(
    negated_text: str,
    forbidden_category: str,
) -> None:
    extractor = ObservableExtractor()
    normalizer = ObservableNormalizer()
    cands = extractor.extract_from_text(negated_text, source_label="raw_text")
    norm_items = [r[0] for r in (normalizer.normalize_candidate(c) for c in cands) if r[0] is not None]
    norm_obs, _ = normalizer.deduplicate(norm_items)

    ticket = SimpleNamespace(
        title="Negated Control",
        description=negated_text,
        raw_text=negated_text,
        observables=norm_obs,
        grounded_attacks=[SimpleNamespace(attack_id="T1059.001"), SimpleNamespace(attack_id="T1071.001")],
        attack_references=[],
    )
    bundle = SimpleNamespace(
        observables=[],
        attack_techniques=["T1059.001", "T1071.001"],
        detection_context=SimpleNamespace(attack_techniques=["T1059.001", "T1071.001"]),
        ticket_summary=SimpleNamespace(raw_text=negated_text),
    )
    GroundingContractAdapter().apply_grounding(bundle, ticket)
    grounded = list(getattr(bundle.detection_context, "required_log_sources", []) or [])
    assert forbidden_category not in grounded


def test_b0_f02_preserves_positive_mixed_context_ticket() -> None:
    mixed_text = (
        r"Verified no C:\Windows\Temp\benign.exe file_event occurred; "
        r'however, process execution observed for image=powershell.exe command_line="powershell.exe -NoP -Enc SQBFAFgA".'
    )
    extractor = ObservableExtractor()
    normalizer = ObservableNormalizer()
    cands = extractor.extract_from_text(mixed_text, source_label="raw_text")
    norm_items = [r[0] for r in (normalizer.normalize_candidate(c) for c in cands) if r[0] is not None]
    norm_obs, _ = normalizer.deduplicate(norm_items)

    ticket = SimpleNamespace(
        title="Mixed Context",
        description=mixed_text,
        raw_text=mixed_text,
        observables=norm_obs,
        grounded_attacks=[],
        attack_references=[],
    )
    bundle = SimpleNamespace(
        observables=[],
        attack_techniques=[],
        detection_context=SimpleNamespace(attack_techniques=[]),
        ticket_summary=SimpleNamespace(raw_text=mixed_text),
    )
    GroundingContractAdapter().apply_grounding(bundle, ticket)
    grounded = list(getattr(bundle.detection_context, "required_log_sources", []) or [])
    assert "process_creation" in grounded
    assert "file_event" not in grounded


def test_b0_f03_normalization_contract_version_and_unmapped_creation_time() -> None:
    assert MDE_NORMALIZATION_CONTRACT_VERSION == "app44d_mde_v1.1"
    assert "UNMAPPED" in MDE_PATH_HEURISTIC_LIMITATIONS
    res = map_mde_file_event(
        {
            "Timestamp": "2026-01-15T10:20:30Z",
            "FolderPath": r"C:\Users\Public",
            "FileName": "payload.dll",
            "FileCreationTime": "2026-01-15T10:19:00Z",
        }
    )
    assert res.provenance["CreationUtcTime"] == "UNMAPPED"
    assert "CreationUtcTime" not in res.normalized_fields
