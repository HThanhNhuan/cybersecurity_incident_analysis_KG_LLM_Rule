"""AW09-WP03 — Focused Acceptance Tests (A–G) for Pair-Specific Protocol Amendment."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from scripts.run_wp03_live_campaign import (
    DEFAULT_ADJUDICATION_REL_PATH,
    FrozenRequestContextResolver,
    _sha256_file_bytes,
    _sha256_json,
    run_campaign,
)

ROOT = Path(__file__).resolve().parents[2]
ORIG_MANIFEST_PATH = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json"
AMEND_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/pair_specific_protocol_amendment"
AMENDED_MANIFEST_PATH = AMEND_DIR / "WP03_PAIR_SPECIFIC_AMENDED_CAMPAIGN_MANIFEST.json"
PENDING_AMENDED_AUTH_PATH = AMEND_DIR / "authorization_record.amended.pending.json"
HUMAN_APPROVAL_PATH = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/researcher_sign_off/human_approval.json"
ORIG_GRANTED_AUTH_PATH = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/researcher_sign_off/authorization_record.json"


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
        self.id = "chatcmpl-amend-test"
        self.model = "openai/gpt-oss-20b"
        self.choices = [_FakeChoice(content)]
        self.usage = _FakeUsage()


class _FakeChatCompletions:
    def __init__(self, content: str, calls_log: List[Dict[str, Any]]) -> None:
        self._content = content
        self._calls_log = calls_log

    def create(self, **kwargs):
        self._calls_log.append({
            "model": kwargs.get("model"),
            "max_completion_tokens": kwargs.get("max_completion_tokens"),
            "messages": kwargs.get("messages"),
        })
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


def _mock_amended_granted_auth(approved_ids: List[str]) -> Dict[str, Any]:
    amended = json.loads(AMENDED_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AMENDED_AUTH_PATH.read_text(encoding="utf-8"))
    return {
        **pending,
        "live_authorization": "GRANTED",
        "approved_request_ids": approved_ids,
        "total_authorized_cap": len(approved_ids),
        "authorization_timestamp": "2026-12-05T00:00:00Z",
        "campaign_manifest_sha256": amended["campaign_manifest_sha256"],
    }


def test_a_amended_manifest_integrity():
    """Test A: Original manifest unchanged; amended manifest has new valid hash & preserves 32 ordered requests."""
    orig = json.loads(ORIG_MANIFEST_PATH.read_text(encoding="utf-8"))
    amended = json.loads(AMENDED_MANIFEST_PATH.read_text(encoding="utf-8"))
    assert _sha256_json({k: v for k, v in orig.items() if k != "campaign_manifest_sha256"}) == orig["campaign_manifest_sha256"]
    assert _sha256_json({k: v for k, v in amended.items() if k != "campaign_manifest_sha256"}) == amended["campaign_manifest_sha256"]
    assert amended["campaign_manifest_sha256"] != orig["campaign_manifest_sha256"]
    assert amended["parent_manifest_sha256"] == orig["campaign_manifest_sha256"]
    assert len(amended["requests"]) == 32
    assert [r["planned_request_id"] for r in amended["requests"]] == [r["planned_request_id"] for r in orig["requests"]]
    assert [(r["case_id"], r["arm"]) for r in amended["requests"]] == [(r["case_id"], r["arm"]) for r in orig["requests"]]
    assert len({r["planned_request_id"] for r in amended["requests"]}) == 32


def test_b_scientific_payload_preservation():
    """Test B: Prompts, evidence bundles, and all 32 contexts remain unchanged and verifiable."""
    orig = json.loads(ORIG_MANIFEST_PATH.read_text(encoding="utf-8"))
    amended = json.loads(AMENDED_MANIFEST_PATH.read_text(encoding="utf-8"))
    resolver = FrozenRequestContextResolver(ROOT)
    for o_r, a_r in zip(orig["requests"], amended["requests"]):
        assert o_r["canonical_request_sha256"] == a_r["canonical_request_sha256"]
        assert o_r["prompt_sha256"] == a_r["prompt_sha256"]
        assert o_r["context_sha256"] == a_r["context_sha256"]
        assert o_r["input_fingerprint"] == a_r["input_fingerprint"]
        req_obj = json.loads((ROOT / a_r["request_artifact_path"]).read_text(encoding="utf-8"))
        resolver.resolve_and_verify(req_obj)


def test_c_pair_budget_binding():
    """Test C: 16 case budgets, 32 request budgets, M2==M3 equality, no 8192 fallback."""
    amended = json.loads(AMENDED_MANIFEST_PATH.read_text(encoding="utf-8"))
    case_budgets = amended["case_completion_budgets"]
    assert len(case_budgets) == 16
    by_case: Dict[str, Dict[str, int]] = {}
    for r in amended["requests"]:
        b = r["effective_max_completion_tokens"]
        assert isinstance(b, int) and b > 0 and b % 128 == 0
        assert b != 8192
        assert b == case_budgets[r["case_id"]]
        by_case.setdefault(r["case_id"], {})[r["arm"]] = b
    assert all(arms["M2"] == arms["M3"] for arms in by_case.values())


def test_d_actual_provider_adapter_binding(tmp_path: Path):
    """Test D: Injected fake client receives pair-specific max_completion_tokens (2176, 1536, 4224) identically across M2/M3."""
    amended = json.loads(AMENDED_MANIFEST_PATH.read_text(encoding="utf-8"))
    human = json.loads(HUMAN_APPROVAL_PATH.read_text(encoding="utf-8"))
    target_cases = {"TKT-8841", "TICKET-ST2-002", "TICKET-LIVE-NEG-001"}
    approved_ids = [r["planned_request_id"] for r in amended["requests"] if r["case_id"] in target_cases]
    assert len(approved_ids) == 6
    auth = _mock_amended_granted_auth(approved_ids)

    calls: List[Dict[str, Any]] = []
    state_dir = tmp_path / "test_d_state"
    res = run_campaign(
        AMENDED_MANIFEST_PATH,
        tmp_path / "test_d_out",
        mode="live",
        authorize_live=True,
        expected_manifest_sha256=amended["campaign_manifest_sha256"],
        human_approval_record=human,
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        provider_client=_FakeOpenAIClient(_ungrounded_draft_json(), calls),
        provider_api_key="mock-offline-key",
    )
    assert res["dispatched_this_session"] == 6
    assert [c["max_completion_tokens"] for c in calls] == [2176, 2176, 4224, 4224, 1536, 1536]


def test_e_authorization_fail_closed(tmp_path: Path):
    """Test E: Amended pending blocks; original GRANTED blocked on amended & active campaign; modified/missing budget blocks."""
    amended = json.loads(AMENDED_MANIFEST_PATH.read_text(encoding="utf-8"))
    orig = json.loads(ORIG_MANIFEST_PATH.read_text(encoding="utf-8"))
    human = json.loads(HUMAN_APPROVAL_PATH.read_text(encoding="utf-8"))
    pending_amended = json.loads(PENDING_AMENDED_AUTH_PATH.read_text(encoding="utf-8"))
    orig_granted = json.loads(ORIG_GRANTED_AUTH_PATH.read_text(encoding="utf-8"))

    # 1. Amended pending authorization blocks
    with pytest.raises(PermissionError, match="live_authorization=GRANTED required"):
        run_campaign(AMENDED_MANIFEST_PATH, tmp_path / "e1", mode="live", authorize_live=True, expected_manifest_sha256=amended["campaign_manifest_sha256"], human_approval_record=human, authorization_record=pending_amended, repo_root=ROOT)

    # 2. Original GRANTED authorization cannot authorize amended manifest
    with pytest.raises(PermissionError, match="manifest SHA-256 mismatch"):
        run_campaign(AMENDED_MANIFEST_PATH, tmp_path / "e2", mode="live", authorize_live=True, expected_manifest_sha256=amended["campaign_manifest_sha256"], human_approval_record=human, authorization_record=orig_granted, repo_root=ROOT)

    # 3. Superseded original manifest + original GRANTED blocked through active campaign
    with pytest.raises(PermissionError, match="SUPERSEDED_FOR_ACTIVE_EXECUTION"):
        run_campaign(ORIG_MANIFEST_PATH, tmp_path / "e3", mode="live", authorize_live=True, expected_manifest_sha256=orig["campaign_manifest_sha256"], human_approval_record=human, authorization_record=orig_granted, repo_root=ROOT)

    # 4. Modified pair budget or missing budget blocks
    bad_man = json.loads(AMENDED_MANIFEST_PATH.read_text(encoding="utf-8"))
    bad_man["requests"][0]["effective_max_completion_tokens"] = 8192
    bad_man_body = {k: v for k, v in bad_man.items() if k != "campaign_manifest_sha256"}
    bad_man["campaign_manifest_sha256"] = _sha256_json(bad_man_body)
    bad_p = tmp_path / "bad_man.json"
    bad_p.write_text(json.dumps(bad_man), encoding="utf-8")
    with pytest.raises(ValueError, match="CASE_REQUEST_BUDGET_MISMATCH"):
        run_campaign(bad_p, tmp_path / "e4", mode="dry-run", repo_root=ROOT)


def test_f_canonical_budget_preservation(tmp_path: Path):
    """Test F: Logical cap=32, 0 existing reservations, non-canonical state dir blocked."""
    amended = json.loads(AMENDED_MANIFEST_PATH.read_text(encoding="utf-8"))
    human = json.loads(HUMAN_APPROVAL_PATH.read_text(encoding="utf-8"))
    auth = _mock_amended_granted_auth([r["planned_request_id"] for r in amended["requests"]])
    assert amended["max_authorized_dispatches"] == 32
    canonical_ledger = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/campaign_state/WP03_B_PAIRED_M2_VS_M3/campaign_ledger.jsonl"
    assert not canonical_ledger.exists() or canonical_ledger.read_text(encoding="utf-8").strip() == ""

    with pytest.raises(PermissionError, match="CANONICAL_CAMPAIGN_STATE_REQUIRED"):
        run_campaign(
            AMENDED_MANIFEST_PATH,
            tmp_path / "f1",
            mode="live",
            authorize_live=True,
            expected_manifest_sha256=amended["campaign_manifest_sha256"],
            human_approval_record=human,
            authorization_record=auth,
            repo_root=ROOT,
            campaign_state_dir=tmp_path / "rogue_state",
        )


def test_g_final_cli_dry_run(tmp_path: Path):
    """Test G: Actual amended-manifest CLI dry-run processes 32 requests with correct budgets & 0 external dispatches."""
    out_dir = tmp_path / "cli_dry_amended"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/run_wp03_live_campaign.py"), "--manifest", str(AMENDED_MANIFEST_PATH), "--out-dir", str(out_dir), "--mode", "dry-run"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "WP03_CAMPAIGN_RUNNER_OK" in proc.stdout
    summary = json.loads((out_dir / "campaign_run_summary.json").read_text(encoding="utf-8"))
    assert summary["is_amended_manifest"] is True
    assert summary["dispatched_this_session"] == 0
    assert summary["records_written_this_session"] == 32
    plan_lines = [json.loads(line) for line in (out_dir / "dry_run_plan.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(plan_lines) == 32
    assert all(p["effective_max_completion_tokens"] != 8192 for p in plan_lines)
