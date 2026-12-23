"""FINAL-04A-R1 Failure-First Integration & Full 16-Case Acceptance Tests (0 LLM calls).

Tests all 16 M3 tickets (13 compiled + 3 abstentions), all 20 negative acceptance
conditions using temporary isolated artifact copies, idempotent reopen consistency,
atomic rollback on failure, fail-on-invocation LLM spy, and legacy case_01..03.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from backend.api.dependencies import get_db
from backend.api.main import create_app
from backend.application.seed.authoritative_seed_loader import AuthoritativeSeedLoader
from backend.application.seed.frozen_e2_replay_loader import (
    EXPECTED_E2_MANIFEST_SHA256,
    FrozenE2ReplayError,
    FrozenE2ReplayLoader,
    _det_uuid,
)
from backend.persistence import (
    DetectionSpecificationRecord,
    EvaluationRunRecord,
    GenerationRunRecord,
    ReplayRunRecord,
    SigmaRuleRecord,
    ValidationRunRecord,
    get_engine,
    get_session_factory,
    init_db,
)


@pytest.fixture
def isolated_db_and_client(tmp_path: Path):
    db_file = tmp_path / "final04a_r1_test.db"
    engine = get_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = get_session_factory(engine)
    session = factory()

    AuthoritativeSeedLoader(session).seed_all()

    app = create_app()
    app.dependency_overrides[get_db] = lambda: session
    client = TestClient(app)
    try:
        yield session, client
    finally:
        app.dependency_overrides.clear()
        session.close()
        engine.dispose()


def test_01_full_16_case_cohort_projection_api_idempotency_and_reconciliation(isolated_db_and_client):
    session, client = isolated_db_and_client

    # Fail-on-invocation spy ensuring 0 live LLM calls during any projection/API call
    with patch("scripts.run_task03_experiment._call_ollama_once", side_effect=AssertionError("OLLAMA_INVOKED")), \
         patch("backend.detection_spec.openai_provider.OpenAIResponsesProvider.__init__", side_effect=AssertionError("OPENAI_INVOKED")), \
         patch("backend.detection_spec.gemini_provider.GeminiProvider.__init__", side_effect=AssertionError("GEMINI_INVOKED")):
        list_resp = client.get("/api/v1/cases/e2-research")
        assert list_resp.status_code == 200
        cohort = list_resp.json()
        assert len(cohort) == 16
        assert len({c["case_id"] for c in cohort}) == 16

        compiled_count = 0
        abstained_count = 0
        tot_tp = tot_fp = tot_tn = tot_fn = 0

        for item in cohort:
            cid = item["case_id"]
            open_resp = client.post(f"/api/v1/cases/e2-research/{cid}/open")
            assert open_resp.status_code == 200
            body = open_resp.json()
            run_id = body["generation_run"]["id"]
            assert body["generation_run"]["mode"] == "FROZEN_E2_RESEARCH_REPLAY"
            assert body["generation_run"]["generation_architecture"] == "task03j_e2_brgdg_v1"

            # Reopen idempotency check
            reopen_resp = client.post(f"/api/v1/cases/e2-research/{cid}/open")
            assert reopen_resp.status_code == 200
            assert reopen_resp.json()["generation_run"]["id"] == run_id

            # Research trace check
            tr = client.get(f"/api/v1/generation-runs/{run_id}/research-trace").json()
            assert tr["mode"] == "FROZEN_E2_RESEARCH_REPLAY"
            # R1.2-A: No fabricated traversed_edges
            assert tr["knowledge_graph"]["traversed_edges"] == []

            if item["compiled"]:
                compiled_count += 1
                assert body["generation_run"]["status"] == "SUCCEEDED"
                rule_id = body["rule"]["id"]
                assert tr["sigma"]["rule_id"] == rule_id
                assert tr["llm_draft"]["draft_status"] == "SUCCESS"
                # R1.2-B: Confidence must be None (null), never invented 1.0
                spec_rec = session.get(DetectionSpecificationRecord, _det_uuid(cid, "detection_spec"))
                assert spec_rec.validated_confidence is None

                ev_list = client.get(f"/api/v1/rules/{rule_id}/evaluation-runs").json()
                assert len(ev_list) == 1
                ev = ev_list[0]
                assert ev["leakage_status"] == "REQUEST_PAYLOAD_SCANNED_ONLY"
                if ev["tp"] is not None:
                    tot_tp += ev["tp"]
                    tot_fp += ev["fp"]
                    tot_tn += ev["tn"]
                    tot_fn += ev["fn"]
                else:
                    # e.g. pub_03 has 0 determinate events -> None, never 0/0/0/0
                    assert ev["evaluation_status"] == "NOT_EVALUATED"
            else:
                abstained_count += 1
                assert cid in ("pub_04_otrf_psh_httplistener", "syn_06_dns_dga_beacon", "syn_08_insufficient_evidence_ctrl")
                assert body["generation_run"]["status"] == "ABSTAINED"
                assert body["rule"] is None
                assert tr["sigma"]["rule_id"] is None

        assert compiled_count == 13
        assert abstained_count == 3
        # Reconcile M3 cohort aggregates against FINAL-01 (TP=11, FP=2, TN=19, FN=4)
        assert (tot_tp, tot_fp, tot_tn, tot_fn) == (11, 2, 19, 4)


def test_02_negative_acceptance_matrix_isolated_copies(isolated_db_and_client, tmp_path: Path):
    session, client = isolated_db_and_client
    loader = FrozenE2ReplayLoader(session)

    # 1. Unknown case identity
    with pytest.raises(FrozenE2ReplayError, match="UNKNOWN_CASE_ID"):
        loader.project_m3_case("nonexistent_case_99")

    # 2. Invalid manifest hash
    bad_m = tmp_path / "bad_manifest.json"
    bad_m.write_text('{"cells": []}', encoding="utf-8")
    with pytest.raises(FrozenE2ReplayError, match="MANIFEST_HASH_MISMATCH"):
        FrozenE2ReplayLoader(session, manifest_path=bad_m)

    # Create temporary isolated copy of closure & run dirs for syn_01 negative tampering tests
    tmp_closure = tmp_path / "closure"
    tmp_run = tmp_path / "run"
    tmp_closure.mkdir(parents=True, exist_ok=True)
    shutil.copy2(loader.manifest_path, tmp_closure / "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json")
    for sub in ("requests", "registries", "alias_maps", "requirements"):
        (tmp_closure / sub).mkdir(parents=True, exist_ok=True)
        shutil.copy2(loader.closure_dir / sub / "syn_01_certutil_decode__M3.json", tmp_closure / sub / "syn_01_certutil_decode__M3.json")
    (tmp_run / "checkpoints").mkdir(parents=True, exist_ok=True)
    (tmp_run / "responses").mkdir(parents=True, exist_ok=True)
    shutil.copy2(loader.run_dir / "checkpoints" / "syn_01_certutil_decode__M3.json", tmp_run / "checkpoints" / "syn_01_certutil_decode__M3.json")
    for rf in (loader.run_dir / "responses").glob("*.json"):
        shutil.copy2(rf, tmp_run / "responses" / rf.name)

    def _tmp_loader(**kw):
        return FrozenE2ReplayLoader(session, closure_dir=tmp_closure, run_dir=tmp_run, **kw)

    # 3. Missing intermediate artifacts (request, registry, alias_map, requirement_bundle, checkpoint)
    for sub in ("requests", "registries", "alias_maps", "requirements"):
        fp = tmp_closure / sub / "syn_01_certutil_decode__M3.json"
        bak = fp.read_bytes()
        fp.unlink()
        with pytest.raises(FrozenE2ReplayError, match="MISSING_INTERMEDIATE_ARTIFACT"):
            _tmp_loader().verify_cell_integrity("syn_01_certutil_decode")
        fp.write_bytes(bak)

    ckp = tmp_run / "checkpoints" / "syn_01_certutil_decode__M3.json"
    ckp_bak = ckp.read_bytes()
    ckp.unlink()
    with pytest.raises(FrozenE2ReplayError, match="MISSING_INTERMEDIATE_ARTIFACT"):
        _tmp_loader().verify_cell_integrity("syn_01_certutil_decode")
    ckp.write_bytes(ckp_bak)

    # 4. Registry and alias-map hash mismatches
    for sub, code in (("registries", "REGISTRY"), ("alias_maps", "ALIAS_MAP")):
        fp = tmp_closure / sub / "syn_01_certutil_decode__M3.json"
        bak = fp.read_bytes()
        fp.write_text('{"tampered": true}', encoding="utf-8")
        with pytest.raises(FrozenE2ReplayError, match=f"HASH_MISMATCH \\({code}\\)"):
            _tmp_loader().verify_cell_integrity("syn_01_certutil_decode")
        fp.write_bytes(bak)

    # 5. Missing raw response & modified raw response
    syn01_ck = json.loads(ckp.read_text(encoding="utf-8"))
    resp_idx = _tmp_loader()._get_resp_index()
    syn01_rf = resp_idx[syn01_ck["response_sha256"]]
    syn01_rf_bak = syn01_rf.read_bytes()
    syn01_rf.unlink()
    with pytest.raises(FrozenE2ReplayError, match="RESPONSE_HASH_MISMATCH"):
        _tmp_loader().verify_cell_integrity("syn_01_certutil_decode")
    syn01_rf.write_bytes(syn01_rf_bak)

    rd = json.loads(syn01_rf_bak.decode("utf-8"))
    rd["content"] = '{"tampered": true}'
    syn01_rf.write_text(json.dumps(rd), encoding="utf-8")
    with pytest.raises(FrozenE2ReplayError, match="RESPONSE_HASH_MISMATCH"):
        _tmp_loader().verify_cell_integrity("syn_01_certutil_decode")
    syn01_rf.write_bytes(syn01_rf_bak)

    # 6. Cross-case response substitution
    other_rsha = next(k for k in resp_idx if k != syn01_ck["response_sha256"])
    with pytest.raises(FrozenE2ReplayError, match="CROSS_CASE_RESPONSE_SUBSTITUTION"):
        _tmp_loader().verify_cell_integrity("syn_01_certutil_decode", override_response_sha256=other_rsha)

    # 7. Checkpoint case/config identity mismatch
    ck_bad = dict(syn01_ck)
    ck_bad["case_id"] = "pub_01_otrf_bitsadmin_download"
    ckp.write_text(json.dumps(ck_bad), encoding="utf-8")
    with pytest.raises(FrozenE2ReplayError, match="CHECKPOINT_IDENTITY_MISMATCH"):
        _tmp_loader().verify_cell_integrity("syn_01_certutil_decode")
    ckp.write_bytes(ckp_bak)

    # 8. Missing specification when compiled YAML exists
    ck_nospec = json.loads(ckp_bak.decode("utf-8"))
    ck_nospec["result"]["final_spec_dict"] = {}
    ckp.write_text(json.dumps(ck_nospec), encoding="utf-8")
    runs_before = session.query(GenerationRunRecord).count()
    with pytest.raises(FrozenE2ReplayError, match="MISSING_SPECIFICATION_FOR_COMPILED_YAML"):
        _tmp_loader().project_m3_case("syn_01_certutil_decode")
    assert session.query(GenerationRunRecord).count() == runs_before  # Atomic rollback!
    ckp.write_bytes(ckp_bak)

    # 9. Spec/YAML mismatch
    with pytest.raises(FrozenE2ReplayError, match="YAML_SPEC_MISMATCH"):
        loader.verify_spec_yaml_consistency(
            spec_dict={"log_source": {"category": "process_creation", "product": "windows"}, "selection_conditions": [{"selection_id": "s1", "field": "Image", "operator": "endswith", "value": "\\a.exe"}], "condition": "s1"},
            sigma_yaml="title: x\nlogsource:\n  category: dns_query\n  product: windows\ndetection:\n  other:\n    Image|endswith: '\\b.exe'\n  condition: other\n",
        )

    # 10. Missing evaluation ledger & missing evaluation rows
    missing_ledger = tmp_path / "no_ledger.csv"
    l_missing = FrozenE2ReplayLoader(session, ledger_path=missing_ledger)
    assert l_missing._load_sied_and_semantic("syn_01_certutil_decode")["ledger_status"] == "MISSING_LEDGER_ARTIFACT"
    empty_ledger = tmp_path / "empty_ledger.csv"
    empty_ledger.write_text("config,source_e2_config,case_id,case_role,event_uid,final_label,final_variant_kind,compiled_sigma,replay_status,ledger_category,reconciled_outcome,stream\n", encoding="utf-8")
    l_empty = FrozenE2ReplayLoader(session, ledger_path=empty_ledger)
    assert l_empty._load_sied_and_semantic("syn_01_certutil_decode")["ledger_status"] == "MISSING_CASE_ROWS"

    # 11. Forbidden evaluation information in generation payload
    with pytest.raises(FrozenE2ReplayError, match="EVALUATION_LABEL_LEAKAGE"):
        loader.assert_no_evaluation_leakage({"ground_truth_label": "ATTACK"})

    # 12. Existing-record corruption detected on reopen
    loader.project_m3_case("syn_01_certutil_decode")
    rule_rec = session.get(SigmaRuleRecord, _det_uuid("syn_01_certutil_decode", "sigma_rule_v1"))
    orig_yaml = rule_rec.sigma_yaml
    rule_rec.sigma_yaml = "tampered: true"
    session.flush()
    with pytest.raises(FrozenE2ReplayError, match="CORRUPTED_OR_STALE_PROJECTION"):
        loader.project_m3_case("syn_01_certutil_decode")
    rule_rec.sigma_yaml = orig_yaml
    session.commit()

    # 13. Live provider disabled & legacy case_01..03 preserved
    leg = client.get("/api/v1/cases/authoritative")
    assert leg.status_code == 200 and len(leg.json()) == 3
    t_id = _det_uuid("syn_08_insufficient_evidence_ctrl", "ticket")
    loader.project_m3_case("syn_08_insufficient_evidence_ctrl")
    assert client.post(f"/api/v1/tickets/{t_id}/generation-runs", json={}).status_code == 409
