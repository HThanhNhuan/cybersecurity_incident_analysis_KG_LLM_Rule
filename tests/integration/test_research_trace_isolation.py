"""Integration test for evaluation isolation and anti-leakage assertions (Phase APP-3.6B)."""

from __future__ import annotations

import pytest

from backend.application.research_trace import (
    KnowledgeGraphTrace,
    ResearchIntegrationTrace,
    ResearchTraceBuilder,
    TraversedEdgeTrace,
)


def _make_sample_trace() -> ResearchIntegrationTrace:
    return ResearchIntegrationTrace(
        trace_version="1.0.0",
        generation_run_id="run-uuid-001",
        ticket_id="TICKET-001",
        mode="LIVE_GENERATION",
        generation_architecture="KG_ASSISTED",
        generation_run_status="COMPLETED",
        created_at="2026-11-04T12:00:00Z",
    )


def test_clean_trace_passes_isolation_check():
    """Verify standard clean trace passes anti-leakage assertions."""
    trace = _make_sample_trace()
    # Must not raise
    ResearchTraceBuilder.verify_evaluation_isolation(trace)


@pytest.mark.parametrize(
    "forbidden_key",
    [
        "ground_truth_label",
        "target_evidence_ids",
        "expected_label",
        "expected_match",
        "evaluation_answer",
    ],
)
def test_evaluation_isolation_assertion_blocks_leakage_keys(forbidden_key: str):
    """Verify any forbidden evaluation ground-truth key raises ValueError."""
    trace = _make_sample_trace()
    trace.st1.quality_gate_result[forbidden_key] = "malicious_eval_value"

    with pytest.raises(ValueError, match="Evaluation leakage detected"):
        ResearchTraceBuilder.verify_evaluation_isolation(trace)


@pytest.mark.parametrize(
    "privacy_term",
    [
        "chain_of_thought",
        "internal_cot",
        "model_reasoning",
    ],
)
def test_evaluation_isolation_blocks_privacy_violations(privacy_term: str):
    """Verify chain-of-thought or internal reasoning is rejected."""
    trace = _make_sample_trace()
    trace.llm_draft.model_identifier = f"gpt-4o-with-{privacy_term}"

    with pytest.raises(ValueError, match="Privacy boundary violation"):
        ResearchTraceBuilder.verify_evaluation_isolation(trace)


def test_evaluation_isolation_blocks_api_keys():
    """Verify API key patterns trigger immediate failure."""
    trace = _make_sample_trace()
    trace.st1.normalized_observable_summaries.append({
        "type": "token",
        "normalized_value": "sk-proj-test12345secretkey",
    })

    with pytest.raises(ValueError, match="API key pattern detected"):
        ResearchTraceBuilder.verify_evaluation_isolation(trace)


def test_evaluation_isolation_blocks_evaluation_only_graph_edges():
    """Verify Knowledge Graph edges marked with evaluation scopes are strictly forbidden."""
    trace = _make_sample_trace()
    trace.knowledge_graph = KnowledgeGraphTrace(
        kg_execution_status="EXECUTED",
        traversed_edges=[
            TraversedEdgeTrace(
                source_node="node:operational:01",
                relation="EVALUATED_AGAINST",
                target_node="node:eval:ground_truth",
            )
        ],
    )

    with pytest.raises(ValueError, match="Evaluation edge detected in KnowledgeGraphTrace"):
        ResearchTraceBuilder.verify_evaluation_isolation(trace)

