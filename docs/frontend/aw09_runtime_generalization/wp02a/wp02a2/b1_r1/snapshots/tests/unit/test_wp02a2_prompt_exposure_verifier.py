"""AW09-WP02A.2-B1 Offline Unit Tests: Structured Prompt Exposure, Envelope & Paired Diff Verification."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict

import httpx

from backend.detection_spec.context_assembler import DetectionContextAssembler
from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextGraphPathItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.gemini_provider import GeminiProvider
from backend.detection_spec.openai_provider import OpenAIResponsesProvider
from backend.detection_spec.prompt_builder import DetectionPromptBuilder
from backend.detection_spec.prompt_exposure_verifier import (
    compare_paired_prompt_payloads,
    extract_untrusted_security_data_block,
    verify_provider_outbound_envelope,
    verify_serialized_prompt_exposure,
)


def _sample_context(
    *,
    with_kg_item: bool = False,
    with_triple: bool = False,
    short_obs: bool = False,
    non_ascii: bool = False,
) -> DetectionGenerationContext:
    ev1 = ContextEvidenceItem(
        evidence_id="ev_flat_1",
        evidence_role="observation",
        evidence_type="indicator",
        source="digitalside",
        normalized_value="80" if short_obs else "198.51.100.77",
        raw_value="80" if short_obs else "198.51.100.77",
        context="Port 80" if short_obs else "C2 IP observed",
        candidate_origin="FLAT",
        final_score=0.75,
    )
    ev_items = [ev1]
    if with_kg_item:
        ev_items.append(
            ContextEvidenceItem(
                evidence_id="ev_kg_2",
                evidence_role="observation",
                evidence_type="analytic",
                source="cti_realm",
                normalized_value="-encodedcommand",
                raw_value="-EncodedCommand",
                context="PowerShell encoded execution via KG discovery",
                candidate_origin="GRAPH_DISCOVERED",
                final_score=0.58,
                graph_hops=1,
                graph_relevance_score=1.0,
            )
        )
    desc = "Phân tích sự cố an ninh mạng powershell.exe" if non_ascii else "PowerShell encoded command contacting ev_decoy_999."
    ctx = DetectionGenerationContext(
        ticket=ContextTicketSummary(
            ticket_id="TKT-VER-01",
            title="Test Ticket",
            description=desc,
            severity="high",
            source="analyst_manual",
        ),
        grounded_attacks=[{"attack_id": "T1059.001", "technique_name": "PowerShell"}],
        grounded_entities=[],
        evidence_bundle_summary={"bundle_id": "BND-1", "supporting_evidence_count": len(ev_items)},
        evidence_items=ev_items,
        detection_context={
            "attack_techniques": ["T1059.001"],
            "required_fields": ["Image", "CommandLine", "DestinationPort"],
            "required_log_sources": ["process_creation", "windows", "sysmon"],
        },
        generation_constraints=["Cite ONLY evidence IDs that exist in 'evidence_items'."],
        context_provenance={"assembled_at": "2026-12-03T00:00:00Z", "total_context_evidence_items": len(ev_items)},
        context_truncation_diagnostics={},
    )
    if with_triple:
        ctx.graph_context = [
            ContextGraphPathItem(
                source_node_id="evidence:ev_flat_1",
                relation_type="EVIDENCE_REFERS_TO",
                target_node_id="entity:attack_technique:T1059.001",
                hop=1,
                confidence_tier="DETERMINISTIC",
                context_origin="METHOD_D_TRAVERSAL",
            )
        ]
    return ctx


def test_b0_f07_rejects_naive_substring_decoy_and_supports_short_observables() -> None:
    """Decoy ID in ticket text is NOT serialized; 2-char legitimate observable ('80') verifies cleanly without len>=4 cutoff."""
    ctx = _sample_context(short_obs=True)
    sys_p, usr_p = DetectionPromptBuilder.build_prompt(ctx)
    assert "ev_decoy_999" in usr_p  # Present as substring in description ONLY

    res = verify_serialized_prompt_exposure(
        system_prompt=sys_p,
        user_prompt=usr_p,
        trusted_context=ctx,
        origin_by_evidence_id={"ev_flat_1": "FLAT"},
    )
    assert res["verification_status"] == "VERIFIED"
    assert res["prompt_serialized_evidence_ids"] == ["ev_flat_1"]
    assert "ev_decoy_999" not in res["prompt_serialized_evidence_ids"]
    assert res["prompt_evidence_body_verified_ids"] == ["ev_flat_1"]


def test_b0_f07_adverse_prompt_block_parsing_rejections() -> None:
    """Reject missing tags, ambiguous duplicate tags, malformed JSON, duplicate JSON keys, conflicting IDs, and telemetry leaks."""
    ctx = _sample_context()
    sys_p, usr_p = DetectionPromptBuilder.build_prompt(ctx)

    # 1. Missing block
    r_missing = verify_serialized_prompt_exposure(system_prompt=sys_p, user_prompt="plain text", trusted_context=ctx)
    assert r_missing["error_code"] == "UNTRUSTED_BLOCK_MISSING_OR_AMBIGUOUS"

    # 2. Ambiguous duplicate block
    r_dup_tag = verify_serialized_prompt_exposure(
        system_prompt=sys_p,
        user_prompt=usr_p + "\n<UNTRUSTED_SECURITY_DATA>{}</UNTRUSTED_SECURITY_DATA>",
        trusted_context=ctx,
    )
    assert r_dup_tag["error_code"] == "UNTRUSTED_BLOCK_MISSING_OR_AMBIGUOUS"

    # 3. Duplicate JSON keys
    dup_key_prompt = 'Head\n<UNTRUSTED_SECURITY_DATA>\n{"ticket": {}, "ticket": {}, "detection_context": {}, "evidence_items": []}\n</UNTRUSTED_SECURITY_DATA>'
    r_dup_key = verify_serialized_prompt_exposure(system_prompt=sys_p, user_prompt=dup_key_prompt)
    assert r_dup_key["error_code"] == "DUPLICATE_JSON_KEY"

    # 4. Conflicting duplicate evidence_id in evidence_items
    conflicting_prompt = (
        '<UNTRUSTED_SECURITY_DATA>\n'
        + json.dumps({
            "ticket": {"ticket_id": "T1"},
            "detection_context": {"required_fields": ["Image"]},
            "evidence_items": [
                {"evidence_id": "ev_1", "raw_value": "a"},
                {"evidence_id": "ev_1", "raw_value": "b"},
            ],
        })
        + "\n</UNTRUSTED_SECURITY_DATA>"
    )
    r_conf_eid = verify_serialized_prompt_exposure(system_prompt=sys_p, user_prompt=conflicting_prompt)
    assert r_conf_eid["error_code"] == "CONFLICTING_DUPLICATE_EVIDENCE_ID"

    # 5. Telemetry contamination key inside prompt JSON
    contam_prompt = (
        '<UNTRUSTED_SECURITY_DATA>\n'
        + json.dumps({
            "ticket": {"ticket_id": "T1"},
            "detection_context": {"required_fields": ["Image"]},
            "evidence_items": [{"evidence_id": "ev_1", "raw_value": "a", "candidate_origin": "GRAPH_DISCOVERED"}],
        })
        + "\n</UNTRUSTED_SECURITY_DATA>"
    )
    r_contam = verify_serialized_prompt_exposure(system_prompt=sys_p, user_prompt=contam_prompt)
    assert r_contam["error_code"] == "FORBIDDEN_TELEMETRY_IN_PROMPT"


def test_b0_f07_utf8_byte_vs_unicode_char_and_mocked_provider_envelopes() -> None:
    """Keep Unicode chars, UTF-8 bytes, heuristic tokens, and provider envelopes separate; actual dispatches == 0."""
    ctx = _sample_context(with_kg_item=True, with_triple=True, non_ascii=True)
    sys_p, usr_p = DetectionPromptBuilder.build_prompt(ctx)

    ver = verify_serialized_prompt_exposure(system_prompt=sys_p, user_prompt=usr_p, trusted_context=ctx)
    assert ver["user_prompt_utf8_byte_count"] > ver["user_prompt_char_count"]
    assert ver["kg_triples_injected_count"] == 1
    assert ver["kg_prompt_injection_status"] == "KG_TRIPLES_INJECTED = 1"

    # 1. Mocked GeminiProvider outbound envelope verification (zero actual external HTTP dispatch)
    captured_gemini_payload: Dict[str, Any] = {}

    def _gemini_handler(request: httpx.Request) -> httpx.Response:
        captured_gemini_payload.update(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "modelVersion": "gemini-2.5-flash",
                "candidates": [{"content": {"parts": [{"text": json.dumps({"title": "ok"})}]}}],
                "usageMetadata": {"promptTokenCount": 444, "candidatesTokenCount": 55, "totalTokenCount": 499},
            },
            headers={"x-request-id": "mock-gem-req-1"},
        )

    mock_http = httpx.Client(transport=httpx.MockTransport(_gemini_handler))
    gem_prov = GeminiProvider(
        api_key="AIza_fake_offline_unit_key_12345",
        model="gemini-2.5-flash",
        live_enabled=True,
        client=mock_http,
    )
    gem_res = gem_prov.generate_with_telemetry(sys_p, usr_p, generation_run_id="run-gem-1")
    assert gem_res.telemetry.actual_external_dispatch_count == 0
    assert gem_res.telemetry.external_execution_verified is False
    assert gem_res.telemetry.execution_origin == "MOCKED_EXTERNAL_TRANSPORT"
    # Vendor token count (444) stays distinct from heuristic estimate
    assert gem_res.telemetry.prompt_tokens == 444
    assert gem_res.telemetry.prompt_tokens != ver["estimated_tokens_char_div_4"]

    gem_env = verify_provider_outbound_envelope(
        provider_vendor="gemini",
        envelope=captured_gemini_payload,
        expected_system_prompt=sys_p,
        expected_user_prompt=usr_p,
        trusted_context=ctx,
    )
    assert gem_env["envelope_verified"] is True

    # Independent SHA-256 check of canonical request parameters
    expected_fp_src = json.dumps(
        {
            "provider_vendor": "gemini",
            "requested_model": "gemini-2.5-flash",
            "invocation_purpose": "SPEC_DRAFT",
            "system_prompt": sys_p,
            "user_prompt": usr_p,
            "response_schema": None,
            "temperature": gem_prov.temperature,
            "max_output_tokens": gem_prov.max_output_tokens,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    assert gem_res.telemetry.request_fingerprint_sha256 == hashlib.sha256(expected_fp_src.encode("utf-8")).hexdigest()

    # 2. Mocked OpenAIResponsesProvider outbound envelope verification
    captured_oai_kwargs: Dict[str, Any] = {}

    class _FakeRespObj:
        id = "resp_mock_1"
        model = "gpt-5-mini"
        output_text = json.dumps({"title": "ok"})
        usage = type("U", (), {"input_tokens": 333, "output_tokens": 44, "total_tokens": 377})()

    class _FakeResponsesAPI:
        def parse(self, **kwargs):
            captured_oai_kwargs.update(kwargs)
            return _FakeRespObj()

    class _FakeOpenAIClient:
        responses = _FakeResponsesAPI()

    oai_prov = OpenAIResponsesProvider(
        api_key="sk-fake-offline-key-123456789",
        model="gpt-5-mini",
        live_enabled=True,
        client=_FakeOpenAIClient(),
    )
    oai_res = oai_prov.generate_with_telemetry(sys_p, usr_p, generation_run_id="run-oai-1")
    assert oai_res.telemetry.actual_external_dispatch_count == 0
    assert oai_res.telemetry.external_execution_verified is False
    oai_env = verify_provider_outbound_envelope(
        provider_vendor="openai",
        envelope=captured_oai_kwargs,
        expected_system_prompt=sys_p,
        expected_user_prompt=usr_p,
        expected_model="gpt-5-mini",
        trusted_context=ctx,
    )
    assert oai_env["envelope_verified"] is True


def test_b0_f04_paired_prompt_comparison_purity_and_diffs() -> None:
    """Identical prompt-facing content yields exact prompt equality; diffs distinguish ordering, added evidence, and triples."""
    ctx_flat = _sample_context(with_kg_item=False, with_triple=False)
    ctx_flat_dup = _sample_context(with_kg_item=False, with_triple=False)
    # Differing internal timestamps/telemetry must NOT affect prompt serialization
    ctx_flat_dup.context_provenance["assembled_at"] = "2099-01-01T00:00:00Z"
    ctx_flat_dup.context_provenance["generation_architecture"] = "KG_ASSISTED"
    ctx_flat_dup.evidence_items[0].candidate_origin = "GRAPH_DISCOVERED"

    s1, u1 = DetectionPromptBuilder.build_prompt(ctx_flat)
    s2, u2 = DetectionPromptBuilder.build_prompt(ctx_flat_dup)
    same_cmp = compare_paired_prompt_payloads(
        flat_system_prompt=s1, flat_user_prompt=u1, kg_system_prompt=s2, kg_user_prompt=u2
    )
    assert same_cmp["exact_user_prompt_equal"] is True
    assert same_cmp["has_substantive_content_change"] is False

    # KG with relational triple only (valid KG exposure without KG_ONLY evidence selection)
    ctx_triple_only = _sample_context(with_kg_item=False, with_triple=True)
    s3, u3 = DetectionPromptBuilder.build_prompt(ctx_triple_only)
    rel_cmp = compare_paired_prompt_payloads(
        flat_system_prompt=s1, flat_user_prompt=u1, kg_system_prompt=s3, kg_user_prompt=u3
    )
    assert rel_cmp["has_new_evidence_exposure"] is False
    assert rel_cmp["has_relational_exposure"] is True
    assert len(rel_cmp["added_graph_triples"]) == 1
    assert rel_cmp["has_substantive_content_change"] is True

    # KG with added evidence + triple
    ctx_full_kg = _sample_context(with_kg_item=True, with_triple=True)
    s4, u4 = DetectionPromptBuilder.build_prompt(ctx_full_kg)
    full_cmp = compare_paired_prompt_payloads(
        flat_system_prompt=s1, flat_user_prompt=u1, kg_system_prompt=s4, kg_user_prompt=u4
    )
    assert full_cmp["added_evidence_ids"] == ["ev_kg_2"]
    assert full_cmp["has_new_evidence_exposure"] is True
    assert full_cmp["has_relational_exposure"] is True


def test_r1_04_graph_triple_duplicates_missing_trusted_ctx_and_empty_bodies_fail_closed() -> None:
    """R1-04: Duplicate/conflicting graph triples, missing trusted context, empty/altered bodies, and invocation mismatches fail closed."""
    ctx = _sample_context(with_kg_item=True, with_triple=True)
    sys_p, usr_p = DetectionPromptBuilder.build_prompt(ctx)

    # 1. Missing trusted_context fails closed (never VERIFIED)
    r_no_ctx = verify_serialized_prompt_exposure(system_prompt=sys_p, user_prompt=usr_p, trusted_context=None)
    assert r_no_ctx["verification_status"] == "FAILED_MISSING_TRUSTED_CONTEXT"
    assert r_no_ctx["error_code"] == "MISSING_TRUSTED_CONTEXT"
    assert r_no_ctx["prompt_serialized_evidence_ids"] == []

    # 2. Envelope verification with missing trusted_context also fails closed
    env_no_ctx = verify_provider_outbound_envelope(
        provider_vendor="gemini",
        envelope={"system_instruction": {"parts": [{"text": sys_p}]}, "contents": [{"parts": [{"text": usr_p}]}]},
        expected_system_prompt=sys_p,
        expected_user_prompt=usr_p,
        trusted_context=None,
    )
    assert env_no_ctx["envelope_verified"] is False
    assert env_no_ctx["prompt_exposure_check"]["verification_status"] == "FAILED_MISSING_TRUSTED_CONTEXT"

    # 3. Exact duplicate graph triple inside <UNTRUSTED_SECURITY_DATA> fails closed
    parsed = extract_untrusted_security_data_block(usr_p)["parsed"]
    dup_triple_payload = json.loads(json.dumps(parsed))
    dup_triple_payload["graph_context"].append(dict(dup_triple_payload["graph_context"][0]))
    dup_triple_prompt = f"<UNTRUSTED_SECURITY_DATA>\n{json.dumps(dup_triple_payload)}\n</UNTRUSTED_SECURITY_DATA>"
    r_dup_tr = verify_serialized_prompt_exposure(system_prompt=sys_p, user_prompt=dup_triple_prompt, trusted_context=ctx)
    assert r_dup_tr["verification_status"] == "FAILED_INVALID_PROMPT_BLOCK"
    assert r_dup_tr["error_code"] == "DUPLICATE_GRAPH_TRIPLE"

    # 4. Conflicting duplicate graph triple (same src/rel/dst, altered hop/confidence_tier) fails closed
    conf_triple_payload = json.loads(json.dumps(parsed))
    altered_triple = dict(conf_triple_payload["graph_context"][0])
    altered_triple["hop"] = 2
    conf_triple_payload["graph_context"].append(altered_triple)
    conf_triple_prompt = f"<UNTRUSTED_SECURITY_DATA>\n{json.dumps(conf_triple_payload)}\n</UNTRUSTED_SECURITY_DATA>"
    r_conf_tr = verify_serialized_prompt_exposure(system_prompt=sys_p, user_prompt=conf_triple_prompt, trusted_context=ctx)
    assert r_conf_tr["verification_status"] == "FAILED_INVALID_PROMPT_BLOCK"
    assert r_conf_tr["error_code"] == "CONFLICTING_DUPLICATE_GRAPH_TRIPLE"

    # 5. Altered body fails exact body match; empty body fails verification
    alt_payload = json.loads(json.dumps(parsed))
    alt_payload["evidence_items"][0]["raw_value"] = "999.999.999.999"
    alt_prompt = f"<UNTRUSTED_SECURITY_DATA>\n{json.dumps(alt_payload)}\n</UNTRUSTED_SECURITY_DATA>"
    r_alt = verify_serialized_prompt_exposure(system_prompt=sys_p, user_prompt=alt_prompt, trusted_context=ctx)
    assert r_alt["verification_status"] == "FAILED_CONTEXT_MISMATCH"
    assert "ev_flat_1" in r_alt["prompt_mismatched_body_ids"]

    empty_ctx = _sample_context()
    empty_ctx.evidence_items[0].raw_value = ""
    empty_ctx.evidence_items[0].normalized_value = ""
    empty_ctx.evidence_items[0].context = "   "
    s_emp, u_emp = DetectionPromptBuilder.build_prompt(empty_ctx)
    r_emp = verify_serialized_prompt_exposure(system_prompt=s_emp, user_prompt=u_emp, trusted_context=empty_ctx)
    assert r_emp["verification_status"] == "FAILED_CONTEXT_MISMATCH"
    assert "ev_flat_1" in r_emp["prompt_empty_body_ids"]

    # 6. Invocation correlation mismatch fails closed
    r_inv_mis = verify_serialized_prompt_exposure(
        system_prompt=sys_p,
        user_prompt=usr_p,
        trusted_context=ctx,
        expected_invocation_id="inv-expected-1",
        observed_invocation_id="inv-other-2",
    )
    assert r_inv_mis["verification_status"] == "FAILED_INVOCATION_MISMATCH"
    assert r_inv_mis["error_code"] == "INVOCATION_CORRELATION_MISMATCH"
