"""Unit tests for Phase 4 Confidence Micro-Patch (M1).

Validates strict finite numeric factor handling, boolean/NaN/Inf rejection,
contradictory telemetry detection, legitimate numeric zero preservation,
and authoritative formula branch alignment with DetectionSpecValidator.
"""

import math
import pytest
from backend.application.services.phase4_evidence_service import (
    validate_confidence_factor,
    recalculate_confidence_from_telemetry,
)


class TestValidateConfidenceFactor:
    """Test suite for validate_confidence_factor."""

    def test_valid_numbers(self):
        is_v, val, err = validate_confidence_factor(0.75, 0.0, 1.0)
        assert is_v is True
        assert val == 0.75
        assert err is None

    def test_legitimate_numeric_zero_preserved(self):
        is_v, val, err = validate_confidence_factor(0.0, 0.0, 1.0)
        assert is_v is True
        assert val == 0.0
        assert err is None

    def test_legitimate_numeric_one_preserved(self):
        is_v, val, err = validate_confidence_factor(1.0, 0.0, 1.0)
        assert is_v is True
        assert val == 1.0
        assert err is None

    def test_boolean_explicitly_rejected(self):
        is_v_true, _, err_true = validate_confidence_factor(True, 0.0, 1.0)
        assert is_v_true is False
        assert "BOOLEAN_DISALLOWED" in err_true

        is_v_false, _, err_false = validate_confidence_factor(False, 0.0, 1.0)
        assert is_v_false is False
        assert "BOOLEAN_DISALLOWED" in err_false

    def test_nan_rejected(self):
        is_v, _, err = validate_confidence_factor(float("nan"), 0.0, 1.0)
        assert is_v is False
        assert err == "NAN_DISALLOWED"

    def test_infinity_rejected(self):
        is_v_pos, _, err_pos = validate_confidence_factor(float("inf"), 0.0, 1.0)
        assert is_v_pos is False
        assert err_pos == "INFINITY_DISALLOWED"

        is_v_neg, _, err_neg = validate_confidence_factor(float("-inf"), 0.0, 1.0)
        assert is_v_neg is False
        assert err_neg == "INFINITY_DISALLOWED"

    def test_out_of_range_rejected(self):
        is_v_low, _, err_low = validate_confidence_factor(-0.01, 0.0, 1.0)
        assert is_v_low is False
        assert "OUT_OF_RANGE" in err_low

        is_v_high, _, err_high = validate_confidence_factor(1.01, 0.0, 1.0)
        assert is_v_high is False
        assert "OUT_OF_RANGE" in err_high

    def test_none_handled_as_missing(self):
        is_v, val, err = validate_confidence_factor(None, 0.0, 1.0)
        assert is_v is False
        assert err == "MISSING"

    def test_string_type_rejected(self):
        is_v, _, err = validate_confidence_factor("0.85", 0.0, 1.0)
        assert is_v is False
        assert "NON_NUMERIC_TYPE" in err


class TestRecalculateConfidenceFromTelemetry:
    """Test suite for recalculate_confidence_from_telemetry."""

    def test_rejected_branch_deterministic_zero(self):
        recalc, branch, decomp = recalculate_confidence_from_telemetry(
            "REJECTED",
            step_meta={},
            recorded_confidence=0.40,
        )
        assert recalc == 0.0
        assert branch == "REJECTED"
        assert decomp["recalculation_status"] == "REPRODUCIBLE"
        assert decomp["recorded_confidence"] == 0.40  # Independently preserved

    def test_rejected_branch_contradictory_trace(self):
        # Trace has final_score = 0.95 which contradicts REJECTED status
        step_meta = {
            "confidence_trace": {
                "formula_branch": "VERIFIED",
                "final_score": 0.95,
            }
        }
        recalc, branch, decomp = recalculate_confidence_from_telemetry(
            "REJECTED",
            step_meta=step_meta,
            recorded_confidence=0.0,
        )
        assert recalc is None
        assert branch == "REJECTED"
        assert decomp["recalculation_status"] == "CONTRADICTORY_TELEMETRY"

    def test_needs_revision_none_aware_sel_ratio_and_sel_score(self):
        # Case 1: Only sel_ratio present
        meta_ratio = {"confidence_trace": {"sel_ratio": 0.50, "formula_branch": "NEEDS_REVISION"}}
        recalc, branch, decomp = recalculate_confidence_from_telemetry("NEEDS_REVISION", meta_ratio)
        assert recalc == round(min(0.40, 0.40 * 0.50), 4)  # 0.2000
        assert decomp["recalculation_status"] == "REPRODUCIBLE"

        # Case 2: Only sel_score present
        meta_score = {"confidence_trace": {"sel_score": 0.75, "formula_branch": "NEEDS_REVISION"}}
        recalc, branch, decomp = recalculate_confidence_from_telemetry("NEEDS_REVISION", meta_score)
        assert recalc == round(min(0.40, 0.40 * 0.75), 4)  # 0.3000
        assert decomp["recalculation_status"] == "REPRODUCIBLE"

        # Case 3: Both present and agreeing
        meta_agree = {"confidence_trace": {"sel_ratio": 0.50, "sel_score": 0.50, "formula_branch": "NEEDS_REVISION"}}
        recalc, branch, decomp = recalculate_confidence_from_telemetry("NEEDS_REVISION", meta_agree)
        assert recalc == 0.2000
        assert decomp["recalculation_status"] == "REPRODUCIBLE"

        # Case 4: Both present and contradictory
        meta_conflict = {"confidence_trace": {"sel_ratio": 0.20, "sel_score": 0.80, "formula_branch": "NEEDS_REVISION"}}
        recalc, branch, decomp = recalculate_confidence_from_telemetry("NEEDS_REVISION", meta_conflict)
        assert recalc is None
        assert decomp["recalculation_status"] == "CONTRADICTORY_TELEMETRY"

    def test_needs_revision_capping_at_0_40(self):
        meta_capped = {"confidence_trace": {"sel_ratio": 1.0, "formula_branch": "NEEDS_REVISION"}}
        recalc, branch, decomp = recalculate_confidence_from_telemetry("NEEDS_REVISION", meta_capped)
        assert recalc == 0.4000
        assert decomp["recalculation_status"] == "REPRODUCIBLE"

    def test_verified_full_formula_and_clamping(self):
        # raw = 0.40*1.0 + 0.30*1.0 + 0.20*1.0 + 0.10*1.0 = 1.0
        meta_full = {
            "confidence_trace": {
                "sel_score": 1.0,
                "tech_score": 1.0,
                "log_score": 1.0,
                "ev_score": 1.0,
                "formula_branch": "VERIFIED",
            }
        }
        recalc, branch, decomp = recalculate_confidence_from_telemetry("VERIFIED", meta_full, 0.95)
        assert recalc == 1.0
        assert branch == "VERIFIED"
        assert decomp["recalculation_status"] == "REPRODUCIBLE"
        assert decomp["recorded_confidence"] == 0.95

        # raw = 0.40*0.1 + 0.30*0.1 + 0.20*0.1 + 0.10*0.1 = 0.10 -> clamped to 0.70
        meta_low = {
            "confidence_trace": {
                "sel_score": 0.1,
                "tech_score": 0.1,
                "log_score": 0.1,
                "ev_score": 0.1,
                "formula_branch": "VERIFIED",
            }
        }
        recalc, branch, decomp = recalculate_confidence_from_telemetry("VERIFIED", meta_low)
        assert recalc == 0.7000
        assert decomp["recalculation_status"] == "REPRODUCIBLE"

    def test_verified_missing_factors_return_not_reproducible(self):
        meta_missing = {
            "confidence_trace": {
                "sel_score": 1.0,
                "tech_score": None,  # Missing
                "log_score": 1.0,
                "ev_score": 1.0,
            }
        }
        recalc, branch, decomp = recalculate_confidence_from_telemetry("VERIFIED", meta_missing, 0.95)
        assert recalc is None
        assert branch == "VERIFIED"
        assert decomp["recalculation_status"] == "NOT_REPRODUCIBLE"
        assert "technique_score" in decomp["missing_factors"]
        assert decomp["recorded_confidence"] == 0.95

    def test_verified_malformed_factors_return_malformed(self):
        # tech_score is a boolean True (which should be rejected)
        meta_bool = {
            "confidence_trace": {
                "sel_score": 1.0,
                "tech_score": True,
                "log_score": 1.0,
                "ev_score": 1.0,
            }
        }
        recalc, branch, decomp = recalculate_confidence_from_telemetry("VERIFIED", meta_bool)
        assert recalc is None
        assert decomp["recalculation_status"] == "MALFORMED"

        # ev_score is NaN
        meta_nan = {
            "confidence_trace": {
                "sel_score": 1.0,
                "tech_score": 1.0,
                "log_score": 1.0,
                "ev_score": float("nan"),
            }
        }
        recalc, branch, decomp = recalculate_confidence_from_telemetry("VERIFIED", meta_nan)
        assert recalc is None
        assert decomp["recalculation_status"] == "MALFORMED"

    def test_verified_contradictory_trace_scores(self):
        # Trace final_score claims 0.40 while formula produces 1.0
        meta_conflict = {
            "confidence_trace": {
                "sel_score": 1.0,
                "tech_score": 1.0,
                "log_score": 1.0,
                "ev_score": 1.0,
                "formula_branch": "VERIFIED",
                "final_score": 0.40,
            }
        }
        recalc, branch, decomp = recalculate_confidence_from_telemetry("VERIFIED", meta_conflict)
        assert recalc is None
        assert decomp["recalculation_status"] == "CONTRADICTORY_TELEMETRY"

    def test_historical_telemetry_absent_trace(self):
        recalc, branch, decomp = recalculate_confidence_from_telemetry("VERIFIED", {}, 0.95)
        assert recalc is None
        assert branch == "VERIFIED"
        assert decomp["recalculation_status"] == "NOT_REPRODUCIBLE"
        assert decomp["recorded_confidence"] == 0.95
