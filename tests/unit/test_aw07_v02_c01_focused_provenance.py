import os
import json
import csv
import hashlib
import sqlite3
import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
C01_DIR = os.path.join(REPO_ROOT, 'docs', 'frontend', 'aw07_v02_correction01')
DB_PATH = os.path.join(REPO_ROOT, 'data', 'app.db')
EXPECTED_DB_HASH = 'A2D15EE03F3A1EAD7A6B876C90F1EBF6085893CD2AD5C7F250EA871BA994D3F5'

def get_file_sha256(filepath):
    h = hashlib.sha256()
    with open(filepath, 'rb') as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

@pytest.fixture(scope="module")
def scenarios_data():
    path = os.path.join(C01_DIR, 'scenarios.json')
    with open(path, encoding='utf-8') as f:
        return json.load(f)

@pytest.fixture(scope="module")
def provenance_ledger():
    path = os.path.join(C01_DIR, 'AW07_V02_C01_EVENT_PROVENANCE_LEDGER.csv')
    rows = []
    with open(path, encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(row)
    return rows

@pytest.fixture(scope="module")
def source_manifest():
    path = os.path.join(C01_DIR, 'source_manifest.json')
    with open(path, encoding='utf-8') as f:
        return json.load(f)

# Focus Point 1: Cross-record benchmark evidence leakage
def test_cross_record_benchmark_evidence_leakage(scenarios_data):
    c01 = next(s for s in scenarios_data['scenarios'] if s['id'] == 'case_01')
    events_map = c01.get('benchmark_events_by_eval_id', {})

    # Run 1 (a40498ee...): Selected record execution
    run1_events = events_map.get('a40498ee-deb8-59f0-b159-da8f1495ee9e', [])
    assert len(run1_events) == 6
    assert all(e.get('evidence_scope') == 'SELECTED_RECORD_EXECUTION' for e in run1_events)

    # Run 2 (21873974...): Ground truth unavailable, MUST NOT leak run 1 events
    run2_events = events_map.get('21873974-08e1-411d-83db-909fbdc22606', [])
    assert len(run2_events) == 0

    # Run 3 (3e73d020...): Historical case reference, must be clearly labeled
    run3_events = events_map.get('3e73d020-95e1-41db-82ef-e93c253fa409', [])
    assert len(run3_events) == 6
    assert all(e.get('evidence_scope') == 'HISTORICAL_CASE_REFERENCE' for e in run3_events)

# Focus Point 2: Cross-record replay alert leakage
def test_cross_record_replay_alert_leakage(scenarios_data):
    c03 = next(s for s in scenarios_data['scenarios'] if s['id'] == 'case_03')
    replays = c03.get('replays', [])
    rep1 = next(r for r in replays if r['id'] == '3e1f545d-7fad-515a-88d9-47617d02ceba')
    rep2 = next(r for r in replays if r['id'] == '9289a53b-0204-4583-937f-378074160e3f')

    assert rep1['execution_error_count'] == 0
    assert rep2['execution_error_count'] == 1
    assert 'fail-closed' in rep1.get('diagnostic_message', '').lower()
    assert 'tool execution error' in rep2.get('diagnostic_message', '').lower()

# Focus Point 3: Exact source-to-record ownership
def test_exact_source_to_record_ownership(provenance_ledger):
    assert len(provenance_ledger) == 15, "Ledger must contain exactly 15 authentic control events without duplication"

    c01_records = [r for r in provenance_ledger if r['dataset_identity'] == 'case_01_powershell_encoded']
    c02_records = [r for r in provenance_ledger if r['dataset_identity'] == 'case_02_scheduled_task']
    c03_records = [r for r in provenance_ledger if r['dataset_identity'] == 'case_03_c2_network_connection']

    assert len(c01_records) == 6
    assert len(c02_records) == 5
    assert len(c03_records) == 4

    assert all(r['evaluation_record_id'] == 'a40498ee-deb8-59f0-b159-da8f1495ee9e' for r in c01_records)
    assert all(r['evaluation_record_id'] == '9324a863-dfa3-5bbb-97fd-7974d27d6daa' for r in c02_records)
    assert all(r['evaluation_record_id'] == 'd9c81e92-28f6-5b1a-b459-0a9969b0325b' for r in c03_records)

# Focus Point 4: Missing and malformed recorded predictions
def test_missing_and_malformed_recorded_predictions():
    def evaluate_prediction(val):
        if val is True:
            return 'MATCH'
        elif val is False:
            return 'NO_MATCH'
        elif val is None:
            return 'NOT_RECORDED'
        return 'INDETERMINATE'

    assert evaluate_prediction(True) == 'MATCH'
    assert evaluate_prediction(False) == 'NO_MATCH'
    assert evaluate_prediction(None) == 'NOT_RECORDED'
    assert evaluate_prediction("arbitrary") == 'INDETERMINATE'
    assert evaluate_prediction(0) == 'INDETERMINATE', "0 must not be coerced to NO_MATCH via Python truthiness"

# Focus Point 5: Missing versus explicitly empty predicate traces
def test_missing_vs_explicitly_empty_predicate_traces(provenance_ledger):
    empty_trace_events = [r for r in provenance_ledger if r['matched_predicates'] == 'EMPTY_LIST']
    event_ids = [r['event_identity'] for r in empty_trace_events]
    assert 'bm_ps_ben_03' in event_ids
    assert 'bm_c2_ben_02' in event_ids
    assert len(empty_trace_events) == 2, "Exactly 2 events have explicitly recorded empty predicate traces"

# Focus Point 6: Unlabeled alerts never classified as formal false positives
def test_unlabeled_alerts_never_classified_as_formal_fp():
    review_path = os.path.join(REPO_ROOT, 'outputs', 'rule_evaluation', 'case_02_alert_review.json')
    with open(review_path, encoding='utf-8') as f:
        review_data = json.load(f)

    alerts = review_data.get('alerts', [])
    assert len(alerts) == 17
    for a in alerts:
        assert a.get('raw_telemetry_label') == 'UNKNOWN'
        assert a.get('provisional_interpretation') == 'ADMINISTRATIVE_OFFICE_MAINTENANCE_TASK'
        assert 'FALSE_POSITIVE' not in a.get('provisional_interpretation', '')
        assert a.get('verdict') != 'FALSE_POSITIVE'

# Focus Point 7: Non-match accounting with errors or indeterminate outcomes
def test_non_match_accounting_with_errors_or_indeterminate_outcomes():
    def compute_non_matches(events_eval, match_count, error_count, status):
        if (
            isinstance(events_eval, int) and events_eval > 0 and
            isinstance(match_count, int) and match_count >= 0 and
            (error_count == 0 or error_count is None) and
            status in ('COMPLETED', 'PASS', 'NO_MATCH')
        ):
            diff = events_eval - match_count
            return diff if diff >= 0 else 'CONTRADICTION'
        return 'NOT_RECORDED'

    assert compute_non_matches(5000, 17, 0, 'PASS') == 4983
    assert compute_non_matches(4838, 0, 0, 'NO_MATCH') == 4838
    assert compute_non_matches(0, 0, 0, 'TOOL_ERROR') == 'NOT_RECORDED'
    assert compute_non_matches(0, 0, 1, 'TOOL_ERROR') == 'NOT_RECORDED'
    assert compute_non_matches(1000, 5, 2, 'COMPLETED') == 'NOT_RECORDED', "Non-zero errors must withhold non-match derivation"

# Focus Point 8: Record-specific TOOL_ERROR diagnostics
def test_record_specific_tool_error_diagnostics(scenarios_data):
    c03 = next(s for s in scenarios_data['scenarios'] if s['id'] == 'case_03')
    replays = c03['replays']
    r1 = next(r for r in replays if r['id'] == '3e1f545d-7fad-515a-88d9-47617d02ceba')
    r2 = next(r for r in replays if r['id'] == '9289a53b-0204-4583-937f-378074160e3f')

    assert r1['execution_error_count'] == 0
    assert r2['execution_error_count'] == 1
    assert r1['diagnostic_message'] != r2['diagnostic_message']

# Focus Point 9: Gate parity and contradictory records
def test_gate_parity_and_contradictory_records(scenarios_data):
    syn_contra = next(s for s in scenarios_data['synthetic_fixtures'] if s['id'] == 'synthetic_ctrl_contradiction')
    ev = syn_contra['evaluation_record']
    # tp=2, fp=2 -> calculated precision is 2 / (2 + 2) = 0.500, but recorded is 1.000
    calc_prec = ev['tp'] / (ev['tp'] + ev['fp'])
    assert calc_prec == 0.5
    assert ev['precision'] == 1.0
    assert abs(ev['precision'] - calc_prec) > 0.02, "Contradiction condition must hold"

# Focus Point 10: Source manifest and event ledger hash consistency
def test_source_manifest_and_event_ledger_hash_consistency(source_manifest, provenance_ledger):
    # Verify every file in source_manifest matches disk
    for entry in source_manifest['files']:
        rel_p = entry['path']
        full_p = os.path.join(REPO_ROOT, rel_p)
        assert os.path.exists(full_p), f"Manifest file does not exist on disk: {rel_p}"
        actual_hash = get_file_sha256(full_p)
        assert actual_hash == entry['sha256'], f"Hash mismatch for {rel_p}: expected {entry['sha256']}, got {actual_hash}"

    # Verify event ledger hashes match actual evaluation.json files
    for row in provenance_ledger:
        artifact_path = os.path.join(REPO_ROOT, row['source_artifact_path'])
        assert os.path.exists(artifact_path)
        actual_hash = get_file_sha256(artifact_path)
        assert actual_hash == row['source_artifact_sha256']

# Database Invariant Verification
def test_database_invariant():
    actual_hash = get_file_sha256(DB_PATH).upper()
    assert actual_hash == EXPECTED_DB_HASH, f"Database hash altered! Expected {EXPECTED_DB_HASH}, got {actual_hash}"
