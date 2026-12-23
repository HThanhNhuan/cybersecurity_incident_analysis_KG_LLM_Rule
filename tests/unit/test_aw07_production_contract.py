"""
AW-07 Production Contract & Integration Tests (test_aw07_production_contract.py).
Comprehensive FastAPI HTTP endpoint tests and database invariant verification.
Operates in strict SQLite read-only mode with zero database writes.
"""

import sqlite3
import hashlib
import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.api.schemas.evaluation import EvaluationRunResponse
from backend.api.schemas.replay import ReplayRunResponse

REPO_ROOT = Path("C:/CT502H/thesis-cti")
DB_PATH = REPO_ROOT / "data/app.db"
EXPECTED_DB_HASH = "a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5"

client = TestClient(app)


def get_ro_connection():
    return sqlite3.connect(f"file:{DB_PATH.as_posix()}?mode=ro", uri=True)


class TestAW07DatabaseInvariants:
    def test_database_invariant_hash(self):
        h = hashlib.sha256(open(DB_PATH, "rb").read()).hexdigest()
        assert h == EXPECTED_DB_HASH, f"Database hash mismatch! Expected {EXPECTED_DB_HASH}, got {h}"

    def test_record_counts(self):
        conn = get_ro_connection()
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM evaluation_runs")
        eval_count = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM replay_runs")
        replay_count = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM sigma_rules")
        rule_count = c.fetchone()[0]
        conn.close()

        assert eval_count == 10, f"Expected 10 evaluation_runs, got {eval_count}"
        assert replay_count == 17, f"Expected 17 replay_runs, got {replay_count}"
        assert rule_count == 29, f"Expected 29 sigma_rules, got {rule_count}"


class TestAW07HttpApiEvaluationEndpoints:
    def test_evaluation_endpoint_health_and_all_10_records_ownership(self):
        """Verifies exact API response-to-record ownership for all 10 evaluation runs via HTTP GET."""
        conn = get_ro_connection()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM evaluation_runs")
        db_evals = {r["id"]: dict(r) for r in c.fetchall()}
        c.execute("SELECT DISTINCT rule_id FROM evaluation_runs")
        rule_ids = [r[0] for r in c.fetchall()]
        conn.close()

        total_api_evals = 0
        for rid in rule_ids:
            res = client.get(f"/api/v1/rules/{rid}/evaluation-runs")
            assert res.status_code == 200, f"Failed for rule {rid}: {res.status_code}"
            items = res.json()
            assert isinstance(items, list)
            for item in items:
                # Schema compliance
                resp = EvaluationRunResponse.model_validate(item)
                assert resp.rule_id == rid
                assert resp.id in db_evals
                db_item = db_evals[resp.id]
                assert resp.evaluation_status == db_item["evaluation_status"]
                assert resp.ground_truth_status == db_item["ground_truth_status"]
                assert resp.tp == db_item["tp"]
                assert resp.fp == db_item["fp"]
                total_api_evals += 1

        assert total_api_evals == 10, f"Expected 10 evaluations via API, got {total_api_evals}"

    def test_case_01_evaluation_record_switching(self):
        """Tests Case 01 rule returns exactly 3 distinct evaluation runs with correct switching metadata."""
        rule_id = "6cb694b7-535c-5461-a920-b51bdeebd822"
        res = client.get(f"/api/v1/rules/{rule_id}/evaluation-runs")
        assert res.status_code == 200
        items = res.json()
        assert len(items) == 3

        ids = {it["id"] for it in items}
        expected_ids = {
            "a40498ee-deb8-59f0-b159-da8f1495ee9e",
            "21873974-08e1-411d-83db-909fbdc22606",
            "3e73d020-95e1-41db-82ef-e93c253fa409",
        }
        assert ids == expected_ids

        # Run 2 is controlled completed rule WITHOUT ground truth
        no_gt_run = next(it for it in items if it["id"] == "21873974-08e1-411d-83db-909fbdc22606")
        assert no_gt_run["ground_truth_status"] == "GROUND_TRUTH_UNAVAILABLE"
        assert no_gt_run["tp"] is None
        assert no_gt_run["precision"] is None


class TestAW07HttpApiReplayEndpoints:
    def test_replay_endpoint_health_and_all_17_records_ownership(self):
        """Verifies exact API response-to-record ownership for all 17 replay runs via HTTP GET."""
        conn = get_ro_connection()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM replay_runs")
        db_replays = {r["id"]: dict(r) for r in c.fetchall()}
        c.execute("SELECT DISTINCT rule_id FROM replay_runs")
        rule_ids = [r[0] for r in c.fetchall()]
        conn.close()

        total_api_replays = 0
        for rid in rule_ids:
            res = client.get(f"/api/v1/rules/{rid}/replay-runs")
            assert res.status_code == 200, f"Failed for rule {rid}: {res.status_code}"
            items = res.json()
            assert isinstance(items, list)
            for item in items:
                # Schema compliance
                resp = ReplayRunResponse.model_validate(item)
                assert resp.rule_id == rid
                assert resp.id in db_replays
                db_item = db_replays[resp.id]
                assert resp.replay_status == db_item["replay_status"]
                assert resp.events_evaluated == db_item["events_evaluated"]
                assert resp.match_count == db_item["match_count"]
                assert resp.execution_error_count == db_item["execution_error_count"]
                total_api_replays += 1

        assert total_api_replays == 17, f"Expected 17 replays via API, got {total_api_replays}"

    def test_case_02_exact_replay_event_identities_and_payloads(self):
        """
        Exact Case 02 replay membership test:
        Compares both replay records by actual record ID against their persisted raw_matches payloads.
        Asserts exact event IDs, matched predicates, command lines, and UNKNOWN alert classification.
        Does NOT rely on response ordering.
        """
        rule_id = "86978a21-bc70-5f69-9558-fb74db23993e"
        res = client.get(f"/api/v1/rules/{rule_id}/replay-runs")
        assert res.status_code == 200
        replays = res.json()
        assert len(replays) == 2

        conn = get_ro_connection()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute(
            "SELECT id, replay_status, events_evaluated, match_count, execution_error_count, raw_matches FROM replay_runs WHERE rule_id=?",
            (rule_id,),
        )
        db_replays = {r["id"]: dict(r) for r in c.fetchall()}
        conn.close()

        expected_ids = {
            "90879de0-0fe5-5834-b2e8-439c500644d8",
            "09c0ec4c-b493-4ee3-84d4-f48920dc6ad3",
        }
        assert set(db_replays.keys()) == expected_ids
        api_replays = {r["id"]: r for r in replays}
        assert set(api_replays.keys()) == expected_ids

        expected_prefix = "mde_"
        first_event_id = "mde_dc4336d81aa56c5388a6b154c1cbabef0e7e3564bc3a9571894c284b25e61032"

        for rec_id in expected_ids:
            api_run = api_replays[rec_id]
            db_run = db_replays[rec_id]
            assert api_run["replay_status"] == db_run["replay_status"] == "PASS"
            assert api_run["match_count"] == db_run["match_count"] == 17
            assert api_run["events_evaluated"] == db_run["events_evaluated"]
            assert api_run["execution_error_count"] == db_run["execution_error_count"] == 0

            db_matches = json.loads(db_run["raw_matches"])
            api_matches = api_run["raw_matches"]
            assert len(api_matches) == len(db_matches) == 17
            assert api_matches == db_matches

            for m in api_matches:
                assert m["event_id"].startswith(expected_prefix)
                assert m["case_id"] == "case_02_scheduled_task"
                assert m["matched_predicates"] == ["sel_schtasks", "sel_create_flag"]
                assert m["condition_result"] is True
                assert m["alert_classification"] == "UNKNOWN"
                assert "schtasks.exe" in m["selected_field_values"]["CommandLine"]
                assert m["selected_field_values"]["Image"] == "C:\\Windows\\System32\\schtasks.exe"
                assert "Raw predicate match only" in m["notice"]

            assert api_matches[0]["event_id"] == first_event_id

    def test_case_03_independent_tool_error_records(self):
        """Case 03 replay error separation: distinguishes missing telemetry vs AST engine error."""
        rule_id = "640bd46d-e4c3-539e-8534-b9b511db43e2"
        res = client.get(f"/api/v1/rules/{rule_id}/replay-runs")
        assert res.status_code == 200
        replays = res.json()
        assert len(replays) == 2

        r_zero = next(r for r in replays if r["id"] == "3e1f545d-7fad-515a-88d9-47617d02ceba")
        assert r_zero["replay_status"] == "TOOL_ERROR"
        assert r_zero["execution_error_count"] == 0

        r_err = next(r for r in replays if r["id"] == "9289a53b-0204-4583-937f-378074160e3f")
        assert r_err["replay_status"] == "TOOL_ERROR"
        assert r_err["execution_error_count"] == 1


class TestAW07BlockedAndUpstreamPipelineStates:
    def test_nonexistent_rule_returns_empty_or_404(self):
        """Requests for non-existent rule must return 404 or empty list cleanly without server error."""
        res_eval = client.get("/api/v1/rules/00000000-0000-0000-0000-000000000000/evaluation-runs")
        assert res_eval.status_code in [200, 404]
        if res_eval.status_code == 200:
            assert res_eval.json() == []

        res_rep = client.get("/api/v1/rules/00000000-0000-0000-0000-000000000000/replay-runs")
        assert res_rep.status_code in [200, 404]
        if res_rep.status_code == 200:
            assert res_rep.json() == []

    def test_database_integrity_post_test_execution(self):
        """Guarantees zero database writes occurred during test execution."""
        h = hashlib.sha256(open(DB_PATH, "rb").read()).hexdigest()
        assert h == EXPECTED_DB_HASH, f"Database mutated during tests! Hash: {h}"
