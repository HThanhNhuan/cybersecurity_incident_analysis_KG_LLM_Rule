"""AW09-WP03-B0 — Final Adjudication & Live Dispatch Preflight Tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.run_wp03_live_campaign import run_campaign
from scripts.score_wp03_blind_eval import compute_raw_score, create_blinded_scoring_packet

ROOT = Path(__file__).resolve().parents[2]
B0_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/b0_final_dispatch_preflight"
MANIFEST_PATH = B0_DIR / "WP03_B0_FROZEN_CAMPAIGN_MANIFEST.json"


def test_b0_adjudication_and_approval_status_remain_pending():
    st = json.loads((B0_DIR / "WP03_B0_HUMAN_APPROVAL_STATUS.json").read_text(encoding="utf-8"))
    assert st["overall_status"] == "PENDING_HUMAN_APPROVAL"
    assert st["approved_count"] == 0
    assert st["pending_count"] == 16

    elig = json.loads((B0_DIR / "WP03_B0_FINAL_METRIC_ELIGIBILITY.json").read_text(encoding="utf-8"))
    assert elig["cohort_summary"]["total_candidates"] == 16
    assert elig["cohort_summary"]["positive_candidates"] == 14
    assert elig["cohort_summary"]["insufficient_evidence_controls"] == 2
    assert all(c["replay_effectiveness"] == "NOT_EVALUATED" for c in elig["cases"])


def test_b0_runner_dry_run_default_and_live_fail_closed(tmp_path: Path):
    res_dry = run_campaign(MANIFEST_PATH, tmp_path / "dry", mode="dry-run", repo_root=ROOT)
    assert res_dry["mode"] == "dry-run"
    assert res_dry["dispatched_this_session"] == 0
    assert res_dry["records_written_this_session"] == 32

    # Live without authorization must fail closed
    with pytest.raises(PermissionError, match="LIVE_DISPATCH_BLOCKED"):
        run_campaign(MANIFEST_PATH, tmp_path / "live1", mode="live", authorize_live=False, repo_root=ROOT)

    # Live with wrong manifest SHA-256 must fail closed
    from scripts.run_wp03_live_campaign import DEFAULT_ADJUDICATION_REL_PATH, _sha256_file_bytes
    adj_sha = _sha256_file_bytes(ROOT / DEFAULT_ADJUDICATION_REL_PATH)
    human_ok = {
        "overall_status": "APPROVED",
        "researcher_approval_ref": "HUMAN-REF-001",
        "approved_adjudication_artifact_sha256": adj_sha,
        "approved_evaluation_scope": "WP03_B_PAIRED_M2_VS_M3",
    }
    with pytest.raises(PermissionError, match="manifest SHA-256 mismatch"):
        run_campaign(
            MANIFEST_PATH,
            tmp_path / "live2",
            mode="live",
            authorize_live=True,
            expected_manifest_sha256="0" * 64,
            human_approval_record=human_ok,
            authorization_record={
                "live_authorization": "GRANTED",
                "campaign_id": "WP03_B_PAIRED_M2_VS_M3",
                "campaign_manifest_sha256": "0" * 64,
                "approved_adjudication_artifact_sha256": adj_sha,
                "researcher_approval_ref": "HUMAN-REF-001",
                "approved_request_ids": ["REQ-R1-02-M3", "REQ-R1-02-M2"],
                "total_authorized_cap": 2,
                "authorization_timestamp": "2026-12-05T00:00:00Z",
                "provider_config": {"provider": "groq", "model": "openai/gpt-oss-20b"},
            },
            repo_root=ROOT,
        )


def test_b0_runner_mocked_dispatch_cap_and_append_only_resumption(tmp_path: Path):
    from scripts.run_wp03_live_campaign import DEFAULT_ADJUDICATION_REL_PATH, _sha256_file_bytes
    adj_sha = _sha256_file_bytes(ROOT / DEFAULT_ADJUDICATION_REL_PATH)
    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    sha = man["campaign_manifest_sha256"]
    req_ids = [r["planned_request_id"] for r in man["requests"][:4]]
    calls = []

    def _fake_provider(req_obj):
        calls.append(req_obj["planned_request_id"])
        return {
            "outcome_classification": "MODEL_ABSTENTION",
            "raw_content": '{"abstain": true}',
            "usage": {"prompt_tokens": 100, "completion_tokens": 10},
            "latency_ms": 12.5,
        }

    out = tmp_path / "mock_live"
    state_dir = tmp_path / "mock_state"
    human_ok = {
        "overall_status": "APPROVED",
        "researcher_approval_ref": "HUMAN-REF-001",
        "approved_adjudication_artifact_sha256": adj_sha,
        "approved_evaluation_scope": man["campaign_id"],
    }
    auth_ok = {
        "live_authorization": "GRANTED",
        "campaign_id": man["campaign_id"],
        "campaign_manifest_sha256": sha,
        "approved_adjudication_artifact_sha256": adj_sha,
        "researcher_approval_ref": "HUMAN-REF-001",
        "approved_request_ids": req_ids,
        "total_authorized_cap": 4,
        "authorization_timestamp": "2026-12-05T00:00:00Z",
        "provider_config": man["provider_config"],
    }
    # First session capped at 2 dispatches out of total_authorized_cap=4
    r1 = run_campaign(
        MANIFEST_PATH,
        out,
        mode="live",
        authorize_live=True,
        expected_manifest_sha256=sha,
        human_approval_record=human_ok,
        authorization_record=auth_ok,
        session_max_dispatches=2,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        provider_dispatch_fn=_fake_provider,
    )
    assert r1["dispatched_this_session"] == 2
    assert r1["remaining_authorized_budget"] == 2
    assert len(calls) == 2

    # Resume session must skip the 2 already completed and dispatch remaining 2
    r2 = run_campaign(
        MANIFEST_PATH,
        out,
        mode="live",
        authorize_live=True,
        expected_manifest_sha256=sha,
        human_approval_record=human_ok,
        authorization_record=auth_ok,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        provider_dispatch_fn=_fake_provider,
    )
    assert r2["previously_reserved_attempts"] == 2
    assert r2["dispatched_this_session"] == 2
    assert r2["remaining_authorized_budget"] == 0
    assert len(calls) == 4
    assert len(set(calls)) == 4


def test_b0_blind_scoring_and_raw_score_formula(tmp_path: Path):
    pkt = create_blinded_scoring_packet("TKT-8841", {"arm": "M2", "title": "A"}, {"arm": "M3", "title": "B"}, private_key_dir=tmp_path)
    assert set(pkt["blinded_arms"].keys()) == {"ARM_A", "ARM_B"}
    assert "arm" not in pkt["blinded_arms"]["ARM_A"]
    assert "_unblinding_key_isolated" not in pkt
    assert (tmp_path / "TKT-8841_unblinding_key.json").exists()
    assert compute_raw_score(1.0, 1.0, 1.0, 1.0, 1.0, 0.0) == 1.0
    assert compute_raw_score(0.0, 0.0, 0.0, 0.0, 0.0, 1.0) == 0.0
