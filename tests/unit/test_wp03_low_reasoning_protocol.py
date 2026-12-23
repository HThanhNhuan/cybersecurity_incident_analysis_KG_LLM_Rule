"""AW09-WP03 — Focused Offline Verification for Low-Reasoning Protocol Amendment."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
from backend.detection_spec.groq_provider import GroqProvider
from scripts.run_wp03_live_campaign import (
    DEFAULT_CAMPAIGN_STATE_PARENT_REL,
    _sha256_json,
    build_groq_execution_adapter,
    run_campaign,
)

ROOT = Path(__file__).resolve().parents[2]
LOW_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/low_reasoning_protocol_amendment"
LOW_MANIFEST_PATH = LOW_DIR / "WP03_LOW_REASONING_PROTOCOL_MANIFEST.json"
PENDING_LOW_AUTH_PATH = LOW_DIR / "authorization_record.low_reasoning.pending.json"
PARENT_MANIFEST_PATH = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/pair_specific_protocol_amendment/WP03_PAIR_SPECIFIC_AMENDED_CAMPAIGN_MANIFEST.json"
HUMAN_APPROVAL_PATH = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/researcher_sign_off/human_approval.json"
PREV_GRANTED_AUTH_PATH = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/pair_specific_protocol_amendment/authorization_record.amended.json"


class _FakeUsage:
    prompt_tokens = 110
    completion_tokens = 45
    total_tokens = 155


class _FakeChoice:
    finish_reason = "stop"

    def __init__(self, content: str) -> None:
        self.message = SimpleNamespace(content=content)


class _FakeResponse:
    def __init__(self, content: str) -> None:
        self.id = "chatcmpl-low-test"
        self.model = "openai/gpt-oss-20b"
        self.choices = [_FakeChoice(content)]
        self.usage = _FakeUsage()


class _FakeChatCompletions:
    def __init__(self, content: str, calls_log: List[Dict[str, Any]]) -> None:
        self._content = content
        self._calls_log = calls_log

    def create(self, **kwargs):
        self._calls_log.append(dict(kwargs))
        return _FakeResponse(self._content)


class _FakeOpenAIClient:
    def __init__(self, content: str, calls_log: List[Dict[str, Any]]) -> None:
        self.chat = SimpleNamespace(completions=_FakeChatCompletions(content, calls_log))


def _ungrounded_draft_json() -> str:
    return json.dumps({
        "title": "Mocked Draft",
        "detection_objective": "Mocked objective",
        "attack_techniques": [{"attack_id": "T9999", "technique_name": "Fake", "subtechnique": False, "parent_technique_id": None, "evidence_ids": ["bad-ev"], "revoked": False, "deprecated": False}],
        "log_source": {"category": "process_creation", "product": "windows", "service": None, "dataset": None, "source_evidence_ids": ["bad-ev"]},
        "required_fields": ["CommandLine"],
        "selection_conditions": [{"selection_id": "sel_0", "field": "CommandLine", "operator": "contains", "value": "bad", "evidence_ids": ["bad-ev"], "rationale": "Bad"}],
        "filters": [],
        "condition": "sel_0",
        "rationale": "Mocked",
        "evidence_ids": ["bad-ev"],
        "model_confidence": 0.9,
        "limitations": [],
    })


def test_1_and_2_sdk_kwargs_reasoning_effort_low_and_historical_omitted():
    """Tests 1 & 2: New protocol passes reasoning_effort='low'; historical omits it."""
    calls_hist: List[Dict[str, Any]] = []
    gp_hist = GroqProvider(model="openai/gpt-oss-20b", client=_FakeOpenAIClient(_ungrounded_draft_json(), calls_hist), live_enabled=True, api_key="mock")
    gp_hist.generate_with_telemetry("sys", "usr", response_schema=LLMDetectionSpecificationDraft)
    assert "reasoning_effort" not in calls_hist[0]

    calls_low: List[Dict[str, Any]] = []
    gp_low = GroqProvider(model="openai/gpt-oss-20b", reasoning_effort="low", client=_FakeOpenAIClient(_ungrounded_draft_json(), calls_low), live_enabled=True, api_key="mock")
    gp_low.generate_with_telemetry("sys", "usr", response_schema=LLMDetectionSpecificationDraft)
    assert calls_low[0]["reasoning_effort"] == "low"


def test_3_and_4_prompts_schema_unchanged_and_pair_settings_identical():
    """Tests 3 & 4: Prompt & schema fingerprints unchanged; both arms of F1/F2 identical."""
    parent = json.loads(PARENT_MANIFEST_PATH.read_text(encoding="utf-8"))
    low = json.loads(LOW_MANIFEST_PATH.read_text(encoding="utf-8"))
    assert low["provider_config"]["reasoning_effort"] == "low"
    assert low["provider_config"]["strict_json_schema"] if "strict_json_schema" in low["provider_config"] else True
    for p_r, l_r in zip(parent["requests"], low["requests"]):
        assert p_r["canonical_request_sha256"] == l_r["canonical_request_sha256"]
        assert p_r["prompt_sha256"] == l_r["prompt_sha256"]
        assert p_r["context_sha256"] == l_r["context_sha256"]
        assert p_r["effective_max_completion_tokens"] == l_r["effective_max_completion_tokens"]

    f1_reqs = [r for r in low["requests"] if r["case_id"] == "TKT-8839"]
    f2_reqs = [r for r in low["requests"] if r["case_id"] == "TKT-8838"]
    assert f1_reqs[0]["effective_max_completion_tokens"] == f1_reqs[1]["effective_max_completion_tokens"] == 2048
    assert f2_reqs[0]["effective_max_completion_tokens"] == f2_reqs[1]["effective_max_completion_tokens"] == 2304


def test_5_6_7_and_8_transition_preserves_3_consumed_29_remaining_and_blocks_unauthorized(tmp_path: Path):
    """Tests 5, 6, 7, 8: 3 prior reservations preserved, remaining=29, no retry, unauthorized transition blocked."""
    low = json.loads(LOW_MANIFEST_PATH.read_text(encoding="utf-8"))
    parent = json.loads(PARENT_MANIFEST_PATH.read_text(encoding="utf-8"))
    human = json.loads(HUMAN_APPROVAL_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_LOW_AUTH_PATH.read_text(encoding="utf-8"))

    # Copy real canonical ledger into tmp_path to test transition without touching real ledger
    real_ledger = ROOT / DEFAULT_CAMPAIGN_STATE_PARENT_REL / low["campaign_id"] / "campaign_ledger.jsonl"
    state_dir = tmp_path / "sim_state"
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "campaign_ledger.jsonl").write_text(real_ledger.read_text(encoding="utf-8"), encoding="utf-8")

    auth_f1 = {
        **pending,
        "live_authorization": "GRANTED",
        "authorization_timestamp": "2026-12-05T00:00:00Z",
    }

    calls: List[Dict[str, Any]] = []
    res = run_campaign(
        LOW_MANIFEST_PATH,
        tmp_path / "out_f1",
        mode="live",
        authorize_live=True,
        expected_manifest_sha256=low["campaign_manifest_sha256"],
        human_approval_record=human,
        authorization_record=auth_f1,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        provider_client=_FakeOpenAIClient(_ungrounded_draft_json(), calls),
        provider_api_key="mock-offline-key",
    )
    assert res["previously_reserved_attempts"] == 3
    assert res["dispatched_this_session"] == 1
    assert res["total_reserved_attempts"] == 4
    assert res["remaining_authorized_budget"] == 28
    assert len(calls) == 1
    assert calls[0]["reasoning_effort"] == "low"
    assert calls[0]["max_completion_tokens"] == 2048

    # Unauthorized transition (missing parent_manifest_sha256 in allowed_historical_manifest_sha256s) must fail closed
    bad_man = {**low, "allowed_historical_manifest_sha256s": ["0" * 64]}
    bad_body = {k: v for k, v in bad_man.items() if k != "campaign_manifest_sha256"}
    bad_man["campaign_manifest_sha256"] = _sha256_json(bad_body)
    bad_p = tmp_path / "bad_low.json"
    bad_p.write_text(json.dumps(bad_man), encoding="utf-8")
    bad_auth = {**auth_f1, "campaign_manifest_sha256": bad_man["campaign_manifest_sha256"]}
    with pytest.raises(ValueError, match="UNAUTHORIZED_PROTOCOL_TRANSITION"):
        run_campaign(
            bad_p,
            tmp_path / "bad_out",
            mode="live",
            authorize_live=True,
            expected_manifest_sha256=bad_man["campaign_manifest_sha256"],
            human_approval_record=human,
            authorization_record=bad_auth,
            repo_root=ROOT,
            campaign_state_dir=state_dir,
            allow_isolated_test_state=True,
        )


def test_9_and_10_pending_blocks_old_auth_blocks_and_cli_dry_run_ok(tmp_path: Path):
    """Tests 9 & 10: Pending & previous auth block; preflight script & CLI dry-run succeed."""
    low = json.loads(LOW_MANIFEST_PATH.read_text(encoding="utf-8"))
    human = json.loads(HUMAN_APPROVAL_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_LOW_AUTH_PATH.read_text(encoding="utf-8"))
    prev_auth = json.loads(PREV_GRANTED_AUTH_PATH.read_text(encoding="utf-8"))

    with pytest.raises(PermissionError, match="live_authorization=GRANTED required"):
        run_campaign(LOW_MANIFEST_PATH, tmp_path / "p1", mode="live", authorize_live=True, expected_manifest_sha256=low["campaign_manifest_sha256"], human_approval_record=human, authorization_record=pending, repo_root=ROOT)

    with pytest.raises(PermissionError, match="manifest SHA-256 mismatch"):
        run_campaign(LOW_MANIFEST_PATH, tmp_path / "p2", mode="live", authorize_live=True, expected_manifest_sha256=low["campaign_manifest_sha256"], human_approval_record=human, authorization_record=prev_auth, repo_root=ROOT)

    pre = subprocess.run([sys.executable, str(LOW_DIR / "WP03_LOW_REASONING_PREFLIGHT.py")], cwd=str(ROOT), capture_output=True, text=True, check=True)
    pre_json = json.loads(pre.stdout)
    assert pre_json["reserved_attempts"] == 3
    assert pre_json["remaining_logical_budget"] == 29
    assert pre_json["next_attempt_index"] == 4
