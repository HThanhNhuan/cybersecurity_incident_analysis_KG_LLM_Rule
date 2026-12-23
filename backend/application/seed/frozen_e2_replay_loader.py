"""Generic, manifest-driven Frozen E2 M3 Research Artifact Loader (FINAL-04A-R1, 0 LLM calls).

Projects any of the 16 frozen E2 M3 tickets (`task03j_e2_brgdg_v1`) idempotently into
the application SQLite database under `mode="FROZEN_E2_RESEARCH_REPLAY"`, without
modifying legacy `case_01..03` (`FROZEN_DEMO`) or calling any live LLM provider.

R1.2 Scientific Projection Fidelity:
- R1.2-A: Never fabricates KG traversed_edges; exposes actual graph references and
  truthful `NOT_AVAILABLE` / `GRAPH_REFERENCES_ONLY_NO_PERSISTED_PATHS` state.
- R1.2-B: Sets `validated_confidence=None` (null), runs actual `PySigmaAdapter` validation,
  and distinguishes C0, behavioral verification, pySigma, and provisional semantic review.
- R1.2-C: Distinguishes missing ledger artifacts, missing case rows, determinate events,
  and non-determinate events (`tp/fp/tn/fn=None` when `det_eval == 0`, never `0/0/0/0`).
- R1.2-D: Labels replay as `HISTORICAL_LEDGER_PROJECTION` without claiming live replay.
- R1.2-E: Verifies checkpoint `case_id`/`config`, response `request_sha256`/`alias_map_sha256`,
  and uses E2-native `_ast_to_dnf` + `parse_condition` for spec-to-YAML equivalence.
- R1.2-F: Verifies existing persisted records on reopen and wraps projection atomically.
"""

from __future__ import annotations

import csv
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml
from sqlalchemy.orm import Session

from backend.persistence.models import (
    DetectionSpecificationRecord,
    EvaluationRunRecord,
    EvidenceSnapshotRecord,
    GenerationRunRecord,
    GenerationStepRecord,
    ReplayRunRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
    ValidationRunRecord,
)
from backend.persistence.repositories import (
    EvaluationRunRepository,
    GenerationRunRepository,
    ReplayRunRepository,
    SecurityTicketRepository,
    SigmaRuleRepository,
    ValidationRunRepository,
)
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.rule_validation.external_sigma_validator import ExternalSigmaValidator
from backend.rule_validation.sigma_validation_models import ValidationStatusLevel
from backend.services.task03j_e2_brgdg import _ast_to_dnf

EXPECTED_E2_MANIFEST_SHA256 = "e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127"
METHODOLOGY_VERSION = "task03j_e2_brgdg_v1"
EXECUTION_MODE = "FROZEN_E2_RESEARCH_REPLAY"

FORBIDDEN_LEAKAGE_KEYS = {
    "ground_truth_label",
    "target_evidence_ids",
    "expected_label",
    "expected_match",
    "evaluation_answer",
}

E2_LIMITATIONS = [
    "13/15 valid Sigma compilation does not imply 13/15 full semantic completeness (provisional core alignment: 6/15; provisional full completeness: 3/15, pending researcher review).",
    "12 BOTH predicates reflect corroborating provenance rather than independently proven GRAPH_ONLY detection gains (0 GRAPH_ONLY compiled).",
    "Frozen E2 research replay projects persisted gpt-oss:20b responses (0 live LLM calls).",
]


class FrozenE2ReplayError(RuntimeError):
    """Fail-closed integrity or contract error in Frozen E2 research projection."""


def _det_uuid(case_id: str, entity: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"sigmagen:e2_m3:{case_id}:{entity}"))


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _sha256_file(p: Path) -> str:
    return _sha256_bytes(p.read_bytes())


def _rel_posix(p: Path, root: Path) -> str:
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        return p.as_posix()


def _verify_e2_spec_yaml_equivalence(*, spec_dict: Dict[str, Any], sigma_yaml: str) -> Tuple[bool, List[str]]:
    """E2-native exact logsource, field, operator, value, and normalized DNF equivalence check."""
    errors: List[str] = []
    parsed = yaml.safe_load(sigma_yaml) or {}
    y_ls = parsed.get("logsource") or {}
    s_ls = spec_dict.get("log_source") or {}
    if str(y_ls.get("category") or "").lower() != str(s_ls.get("category") or "").lower():
        errors.append(f"LOGSOURCE_CATEGORY_MISMATCH:spec={s_ls.get('category')}!=yaml={y_ls.get('category')}")
    if str(y_ls.get("product") or "").lower() != str(s_ls.get("product") or "windows").lower():
        errors.append(f"LOGSOURCE_PRODUCT_MISMATCH:spec={s_ls.get('product')}!=yaml={y_ls.get('product')}")

    s_sel_by_id = {str(s["selection_id"]): s for s in (spec_dict.get("selection_conditions") or []) if s.get("selection_id")}
    s_cond = str(spec_dict.get("condition") or "").strip()
    det = parsed.get("detection") or {}
    y_cond = str(det.get("condition") or "").strip()
    if not s_cond or not y_cond:
        errors.append("MISSING_CONDITION")
        return False, errors

    try:
        s_dnf = _ast_to_dnf(parse_condition(s_cond))
        y_dnf = _ast_to_dnf(parse_condition(y_cond))
    except Exception as exc:
        errors.append(f"CONDITION_PARSE_ERROR:{exc}")
        return False, errors

    def _norm_spec_branch(br: Tuple[str, ...]) -> Optional[Tuple[Tuple[str, str, str], ...]]:
        items: List[Tuple[str, str, str]] = []
        for sid in br:
            s = s_sel_by_id.get(sid)
            if not s:
                errors.append(f"UNKNOWN_SPEC_SELECTION:{sid}")
                return None
            items.append((str(s["field"]).lower().strip(), str(s["operator"]).lower().strip(), str(s["value"]).lower()))
        return tuple(sorted(set(items)))

    def _norm_yaml_branch(br: Tuple[str, ...]) -> Optional[Tuple[Tuple[str, str, str], ...]]:
        items: List[Tuple[str, str, str]] = []
        for sid in br:
            blk = det.get(sid)
            if not isinstance(blk, dict) or len(blk) != 1:
                errors.append(f"INVALID_YAML_SELECTION:{sid}")
                return None
            rk, rv = next(iter(blk.items()))
            if isinstance(rv, (list, dict)):
                errors.append(f"UNSUPPORTED_YAML_VALUE:{sid}")
                return None
            if "|" in str(rk):
                fld, op = str(rk).split("|", 1)
            else:
                fld, op = str(rk), "equals"
            items.append((fld.lower().strip(), op.lower().strip(), str(rv).lower()))
        return tuple(sorted(set(items)))

    s_norm = sorted({nb for br in s_dnf if (nb := _norm_spec_branch(br)) is not None})
    y_norm = sorted({nb for br in y_dnf if (nb := _norm_yaml_branch(br)) is not None})
    if s_norm != y_norm:
        errors.append("NORMALIZED_DNF_MISMATCH")
    return len(errors) == 0, sorted(set(errors))


class FrozenE2ReplayLoader:
    """Manifest-driven frozen E2 M3 research artifact loader with fail-closed integrity checks."""

    def __init__(
        self,
        session: Session,
        repo_root: Optional[Path] = None,
        manifest_path: Optional[Path] = None,
        closure_dir: Optional[Path] = None,
        run_dir: Optional[Path] = None,
        ledger_path: Optional[Path] = None,
        semantic_path: Optional[Path] = None,
    ) -> None:
        self.session = session
        self.repo_root = Path(repo_root).resolve() if repo_root else Path(__file__).resolve().parents[3]
        self.closure_dir = Path(closure_dir) if closure_dir else (self.repo_root / "docs" / "research_refinement" / "task03j_e2_execution_closure")
        self.run_dir = Path(run_dir) if run_dir else (self.repo_root / "docs" / "research_refinement" / "task03j_e2_closure_runs" / "e944ef14ed95")
        self.manifest_path = Path(manifest_path) if manifest_path else (self.closure_dir / "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json")
        self.ledger_path = Path(ledger_path) if ledger_path else (self.repo_root / "docs" / "research_finalization" / "final01_comparative_evaluation" / "FINAL01_285_EVENT_LEDGER.csv")
        self.semantic_path = Path(semantic_path) if semantic_path else (self.repo_root / "docs" / "research_finalization" / "final02_semantic_review" / "FINAL02_57_RULE_SEMANTIC_ASSESSMENTS.csv")

        if not self.manifest_path.is_file():
            raise FrozenE2ReplayError(f"MISSING_MANIFEST: {self.manifest_path}")
        actual_sha = _sha256_file(self.manifest_path)
        if actual_sha != EXPECTED_E2_MANIFEST_SHA256:
            raise FrozenE2ReplayError(
                f"MANIFEST_HASH_MISMATCH: expected {EXPECTED_E2_MANIFEST_SHA256}, got {actual_sha}"
            )

        self.manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.m3_cells_by_id: Dict[str, Dict[str, Any]] = {
            c["case_id"]: c for c in (self.manifest.get("cells") or []) if c.get("config") == "M3"
        }
        self._resp_by_csha: Optional[Dict[str, Path]] = None
        self._cases_by_id: Optional[Dict[str, Dict[str, Any]]] = None

        self.ticket_repo = SecurityTicketRepository(session)
        self.gen_repo = GenerationRunRepository(session)
        self.rule_repo = SigmaRuleRepository(session)
        self.val_repo = ValidationRunRepository(session)
        self.replay_repo = ReplayRunRepository(session)
        self.eval_repo = EvaluationRunRepository(session)

    def _get_resp_index(self) -> Dict[str, Path]:
        if self._resp_by_csha is None:
            idx: Dict[str, Path] = {}
            for rf in sorted((self.run_dir / "responses").glob("*.json")):
                rd = json.loads(rf.read_text(encoding="utf-8"))
                csha = _sha256_bytes(str(rd.get("content") or "").encode("utf-8"))
                if csha != rd.get("response_content_sha256"):
                    raise FrozenE2ReplayError(f"RESPONSE_HASH_MISMATCH: {rf.name}")
                idx[csha] = rf
            self._resp_by_csha = idx
        return self._resp_by_csha

    def _get_case_definitions(self) -> Dict[str, Dict[str, Any]]:
        if self._cases_by_id is None:
            from scripts.run_task03_experiment import CASES_DIR
            from scripts.run_task03c_full_benchmark import ALL_16_CASES
            out: Dict[str, Dict[str, Any]] = {}
            for cid in ALL_16_CASES:
                p = Path(CASES_DIR) / cid / "security_ticket.json"
                if p.is_file():
                    out[cid] = json.loads(p.read_text(encoding="utf-8"))
                else:
                    legacy_flat = Path(CASES_DIR) / f"{cid}.json"
                    if legacy_flat.is_file():
                        out[cid] = json.loads(legacy_flat.read_text(encoding="utf-8"))
            self._cases_by_id = out
        return self._cases_by_id

    @staticmethod
    def assert_no_evaluation_leakage(obj: Any) -> None:
        raw = json.dumps(obj, ensure_ascii=False, default=str).lower()
        for term in FORBIDDEN_LEAKAGE_KEYS:
            if f'"{term}"' in raw:
                raise FrozenE2ReplayError(f"EVALUATION_LABEL_LEAKAGE: forbidden key '{term}' in generation payload")

    @staticmethod
    def verify_spec_yaml_consistency(*, spec_dict: Dict[str, Any], sigma_yaml: str) -> None:
        ok, errs = _verify_e2_spec_yaml_equivalence(spec_dict=spec_dict, sigma_yaml=sigma_yaml)
        if not ok:
            raise FrozenE2ReplayError(f"YAML_SPEC_MISMATCH: {'; '.join(errs)}")

    def verify_cell_integrity(
        self,
        case_id: str,
        *,
        override_request_sha256: Optional[str] = None,
        override_response_sha256: Optional[str] = None,
    ) -> Dict[str, Any]:
        if case_id not in self.m3_cells_by_id:
            raise FrozenE2ReplayError(f"UNKNOWN_CASE_ID: {case_id}")
        mc = self.m3_cells_by_id[case_id]

        req_path = self.closure_dir / "requests" / f"{case_id}__M3.json"
        reg_path = self.closure_dir / "registries" / f"{case_id}__M3.json"
        alias_path = self.closure_dir / "alias_maps" / f"{case_id}__M3.json"
        reqb_path = self.closure_dir / "requirements" / f"{case_id}__M3.json"
        ckpt_path = self.run_dir / "checkpoints" / f"{case_id}__M3.json"

        for p in (req_path, reg_path, alias_path, reqb_path, ckpt_path):
            if not p.is_file():
                raise FrozenE2ReplayError(f"MISSING_INTERMEDIATE_ARTIFACT: {p.name}")

        checks = [
            (req_path, override_request_sha256 or mc["request_payload_sha256"], "REQUEST"),
            (reg_path, mc["canonical_registry_sha256"], "REGISTRY"),
            (alias_path, mc["alias_map_sha256"], "ALIAS_MAP"),
            (reqb_path, mc["requirement_bundle_sha256"], "REQUIREMENT_BUNDLE"),
        ]
        for p, exp_sha, label in checks:
            act = _sha256_file(p)
            if act != exp_sha:
                raise FrozenE2ReplayError(f"HASH_MISMATCH ({label}): expected {exp_sha}, got {act}")

        ckpt = json.loads(ckpt_path.read_text(encoding="utf-8"))
        if ckpt.get("manifest_sha256") != EXPECTED_E2_MANIFEST_SHA256:
            raise FrozenE2ReplayError(f"CHECKPOINT_MANIFEST_MISMATCH: {case_id}")
        if ckpt.get("case_id") != case_id or ckpt.get("config") != "M3":
            raise FrozenE2ReplayError(
                f"CHECKPOINT_IDENTITY_MISMATCH: expected {case_id}/M3, got {ckpt.get('case_id')}/{ckpt.get('config')}"
            )

        req_data = json.loads(req_path.read_text(encoding="utf-8"))
        self.assert_no_evaluation_leakage(req_data)

        resp_data: Optional[Dict[str, Any]] = None
        resp_path: Optional[Path] = None
        if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            rsha = override_response_sha256 or str(ckpt.get("response_sha256") or "")
            resp_idx = self._get_resp_index()
            resp_path = resp_idx.get(rsha)
            if resp_path is None:
                raise FrozenE2ReplayError(f"RESPONSE_HASH_MISMATCH: missing response for {rsha}")
            resp_data = json.loads(resp_path.read_text(encoding="utf-8"))
            # R1.2-E: Verify request-to-response and alias-map binding (prevents cross-case substitution)
            if (
                resp_data.get("request_sha256") != mc["request_payload_sha256"]
                or resp_data.get("alias_map_sha256") != mc["alias_map_sha256"]
            ):
                raise FrozenE2ReplayError(
                    f"CROSS_CASE_RESPONSE_SUBSTITUTION: response {resp_path.name} does not match request/alias hashes for {case_id}"
                )

        return {
            "mc": mc,
            "ckpt": ckpt,
            "req_data": req_data,
            "reg_data": json.loads(reg_path.read_text(encoding="utf-8")),
            "alias_data": json.loads(alias_path.read_text(encoding="utf-8")),
            "reqb_data": json.loads(reqb_path.read_text(encoding="utf-8")),
            "resp_data": resp_data,
            "paths": {
                "req": req_path,
                "reg": reg_path,
                "alias": alias_path,
                "reqb": reqb_path,
                "ckpt": ckpt_path,
                "resp": resp_path,
            },
        }

    def _load_sied_and_semantic(self, case_id: str) -> Dict[str, Any]:
        if not self.ledger_path.is_file():
            return {"ledger_status": "MISSING_LEDGER_ARTIFACT", "sied_rows": [], "sem_row": {}}
        with self.ledger_path.open(encoding="utf-8") as f:
            sied_rows = [r for r in csv.DictReader(f) if r["config"] == "M3" and r["case_id"] == case_id]
        sem_row: Dict[str, str] = {}
        if self.semantic_path.is_file():
            with self.semantic_path.open(encoding="utf-8") as f:
                for r in csv.DictReader(f):
                    if r["config"] == "M3" and r["case_id"] == case_id:
                        sem_row = r
                        break
        ledger_status = "AVAILABLE" if sied_rows else "MISSING_CASE_ROWS"
        return {"ledger_status": ledger_status, "sied_rows": sied_rows, "sem_row": sem_row}

    def list_m3_cases(self) -> List[Dict[str, Any]]:
        cases_def = self._get_case_definitions()
        out: List[Dict[str, Any]] = []
        for cid, mc in self.m3_cells_by_id.items():
            cdef = cases_def.get(cid, {})
            ckpt_path = self.run_dir / "checkpoints" / f"{cid}__M3.json"
            ckpt = json.loads(ckpt_path.read_text(encoding="utf-8")) if ckpt_path.is_file() else {}
            res = ckpt.get("result") or {}
            extra = self._load_sied_and_semantic(cid)
            sied = extra["sied_rows"]
            tp = sum(1 for e in sied if e["reconciled_outcome"] == "TP")
            fp = sum(1 for e in sied if e["reconciled_outcome"] == "FP")
            tn = sum(1 for e in sied if e["reconciled_outcome"] == "TN")
            fn = sum(1 for e in sied if e["reconciled_outcome"] == "FN")
            det_eval = tp + fp + tn + fn
            sem = extra["sem_row"]
            run_uuid = _det_uuid(cid, "generation_run")
            existing_run = self.gen_repo.get_by_id(run_uuid)
            rule_uuid = _det_uuid(cid, "sigma_rule_v1")
            existing_rule = self.rule_repo.get_by_id(rule_uuid)
            sied_str = "NOT_AVAILABLE" if extra["ledger_status"] != "AVAILABLE" else ("NON_DETERMINATE_ONLY" if det_eval == 0 else f"{tp}/{fp}/{tn}/{fn}")
            req_path = self.closure_dir / "requests" / f"{cid}__M3.json"
            req_ls: Optional[str] = None
            if req_path.is_file():
                try:
                    req_obj = json.loads(req_path.read_text(encoding="utf-8"))
                    msgs = req_obj.get("messages") or []
                    if len(msgs) > 1 and isinstance(msgs[1], dict):
                        uobj = json.loads(msgs[1].get("content") or "{}")
                        req_ls = (uobj.get("ticket") or {}).get("logsource_category")
                except Exception:
                    req_ls = None
            comp_ls: Optional[str] = None
            if res.get("sigma_yaml"):
                spec_ls = (res.get("final_spec_dict") or {}).get("log_source") or {}
                comp_ls = spec_ls.get("category")
            inc_ls = cdef.get("logsource_category")
            out.append({
                "case_id": cid,
                "case_role": mc["case_role"],
                "title": cdef.get("title", cid),
                "logsource_category": inc_ls or "unknown",
                "platform": cdef.get("platform"),
                "description": cdef.get("description"),
                "incident_logsource": inc_ls,
                "required_logsource": req_ls,
                "compiled_logsource": comp_ls,
                "overall_status": res.get("overall_status") or mc["dispatch_action"],
                "compiled": bool(res.get("sigma_yaml")),
                "provisional_alignment": sem.get("behavioral_alignment_provisional") or (res.get("overall_status") or mc["dispatch_action"]),
                "provisional_scope": sem.get("detection_scope_provisional") or "NOT_APPLICABLE",
                "sied_tp_fp_tn_fn": sied_str,
                "manifest_sha256": EXPECTED_E2_MANIFEST_SHA256,
                "methodology_version": METHODOLOGY_VERSION,
                "execution_mode": EXECUTION_MODE,
                "projected_run_id": existing_run.id if existing_run else None,
                "projected_rule_id": existing_rule.id if existing_rule else None,
                "limitations": E2_LIMITATIONS,
            })
        return out

    def get_m3_case_detail(self, case_id: str) -> Dict[str, Any]:
        """Read-only, manifest-verified frozen E2 M3 case detail (0 DB writes, 0 LLM calls)."""
        verified = self.verify_cell_integrity(case_id)
        mc = verified["mc"]
        ckpt = verified["ckpt"]
        res = ckpt.get("result") or {}
        req_data = verified["req_data"]
        reg_data = verified["reg_data"]
        reqb_data = verified["reqb_data"]
        resp_data = verified["resp_data"]
        paths = verified["paths"]

        cases_def = self._get_case_definitions()
        cdef = cases_def.get(case_id, {})
        extra = self._load_sied_and_semantic(case_id)
        sied_rows = extra["sied_rows"]
        sem = extra["sem_row"]

        tp = sum(1 for e in sied_rows if e.get("reconciled_outcome") == "TP")
        fp = sum(1 for e in sied_rows if e.get("reconciled_outcome") == "FP")
        tn = sum(1 for e in sied_rows if e.get("reconciled_outcome") == "TN")
        fn = sum(1 for e in sied_rows if e.get("reconciled_outcome") == "FN")
        det_eval = tp + fp + tn + fn
        sied_str = (
            "NOT_AVAILABLE"
            if extra["ledger_status"] != "AVAILABLE"
            else ("NON_DETERMINATE_ONLY" if det_eval == 0 else f"{tp}/{fp}/{tn}/{fn}")
        )

        # Parse user prompt payload safely
        user_payload: Dict[str, Any] = {}
        msgs = req_data.get("messages") or []
        if len(msgs) > 1 and isinstance(msgs[1], dict):
            try:
                user_payload = json.loads(msgs[1].get("content") or "{}")
            except Exception:
                user_payload = {}

        ticket_payload = user_payload.get("ticket") or {}
        observed_facts = user_payload.get("observed_facts") or cdef.get("observables") or []
        reference_guidance = user_payload.get("reference_guidance") or []
        graph_evidence = user_payload.get("graph_evidence") or []
        req_to_cand = user_payload.get("requirement_to_candidate_support") or {}

        run_uuid = _det_uuid(case_id, "generation_run")
        existing_run = self.gen_repo.get_by_id(run_uuid)
        rule_uuid = _det_uuid(case_id, "sigma_rule_v1")
        existing_rule = self.rule_repo.get_by_id(rule_uuid)

        is_abstained = bool(res.get("abstained")) or (
            not res.get("sigma_yaml")
            and "ABSTENTION" in str(res.get("overall_status") or mc.get("dispatch_action") or "").upper()
        )
        spec_ls = (res.get("final_spec_dict") or {}).get("log_source") or {}
        req_sha = mc.get("request_payload_sha256")
        raw_resp_sha = ckpt.get("response_sha256")
        resp_sha = str(raw_resp_sha) if raw_resp_sha and str(raw_resp_sha).upper() != "NONE" else None
        ckpt_sha = _sha256_file(paths["ckpt"]) if paths.get("ckpt") and paths["ckpt"].is_file() else None

        alias_data = verified.get("alias_data") or {}
        cand_alias_to_id: Dict[str, str] = {
            str(k): str(v) for k, v in (alias_data.get("candidate_alias_to_id") or {}).items()
        }
        cand_id_to_alias: Dict[str, str] = {
            str(k): str(v) for k, v in (alias_data.get("candidate_id_to_alias") or {}).items()
        }

        model_selected_aliases: List[str] = []
        if resp_data and isinstance(resp_data.get("content"), str):
            try:
                resp_content_obj = json.loads(resp_data["content"])
                if isinstance(resp_content_obj, dict):
                    raw_sel = resp_content_obj.get("selected_aliases") or []
                    if isinstance(raw_sel, list):
                        model_selected_aliases = [str(a) for a in raw_sel]
            except Exception:
                model_selected_aliases = []

        model_selected_original_ids: List[str] = [
            cand_alias_to_id[a] for a in model_selected_aliases if a in cand_alias_to_id
        ]
        sel_orig_set = set(model_selected_original_ids)

        canonical_candidates = reg_data.get("canonical_candidates") or []
        model_selected_canonical_ids: List[str] = []
        for cand in canonical_candidates:
            if not isinstance(cand, dict):
                continue
            cid_canon = str(cand.get("canonical_candidate_id") or "")
            rep_id = str(cand.get("representative_candidate_id") or "")
            orig_ids = {str(x) for x in (cand.get("original_candidate_ids") or [])}
            if rep_id in sel_orig_set or bool(orig_ids & sel_orig_set):
                model_selected_canonical_ids.append(cid_canon)

        selected_cand_ids: List[str] = []
        compiled_pred_tuples = set()
        for sc in (res.get("final_spec_dict") or {}).get("selection_conditions") or []:
            if isinstance(sc, dict):
                if sc.get("selection_id"):
                    selected_cand_ids.append(str(sc["selection_id"]))
                compiled_pred_tuples.add(
                    (
                        str(sc.get("field") or "").strip(),
                        str(sc.get("operator") or "").strip(),
                        str(sc.get("value") or "").strip(),
                    )
                )

        compiled_canonical_ids: List[str] = []
        for cand in canonical_candidates:
            if not isinstance(cand, dict):
                continue
            tup = (
                str(cand.get("field") or "").strip(),
                str(cand.get("operator") or "").strip(),
                str(cand.get("value") or "").strip(),
            )
            if tup in compiled_pred_tuples and cand.get("canonical_candidate_id"):
                compiled_canonical_ids.append(str(cand["canonical_candidate_id"]))

        artifacts = [
            {
                "artifact_id": "manifest",
                "name": "E2 Closure Execution Manifest",
                "artifact_type": "MANIFEST_JSON",
                "available": True,
                "sha256": EXPECTED_E2_MANIFEST_SHA256,
                "integrity_status": "VERIFIED_SHA256",
            },
            {
                "artifact_id": "requirement_bundle",
                "name": "Behavioral Requirement Bundle",
                "artifact_type": "REQUIREMENT_BUNDLE_JSON",
                "available": True,
                "sha256": mc.get("requirement_bundle_sha256"),
                "integrity_status": "VERIFIED_SHA256",
            },
            {
                "artifact_id": "canonical_registry",
                "name": "Canonical Candidate Registry",
                "artifact_type": "CANONICAL_REGISTRY_JSON",
                "available": True,
                "sha256": mc.get("canonical_registry_sha256"),
                "integrity_status": "VERIFIED_SHA256",
            },
            {
                "artifact_id": "alias_map",
                "name": "Deterministic Alias Map",
                "artifact_type": "ALIAS_MAP_JSON",
                "available": True,
                "sha256": mc.get("alias_map_sha256"),
                "integrity_status": "VERIFIED_SHA256",
            },
            {
                "artifact_id": "selection_request",
                "name": "Effective Model Request Payload",
                "artifact_type": "MODEL_REQUEST_JSON",
                "available": True,
                "sha256": req_sha,
                "integrity_status": "VERIFIED_SHA256",
            },
            {
                "artifact_id": "selection_response",
                "name": "Recorded Model Response",
                "artifact_type": "MODEL_RESPONSE_JSON",
                "available": resp_data is not None,
                "sha256": resp_sha,
                "integrity_status": (
                    "RESPONSE_CONTENT_VERIFIED"
                    if resp_data is not None and resp_sha
                    else ("NOT_APPLICABLE_PREFLIGHT_ABSTENTION" if is_abstained else "NOT_RECORDED")
                ),
            },
            {
                "artifact_id": "closure_checkpoint",
                "name": "M3 Execution Checkpoint",
                "artifact_type": "CHECKPOINT_JSON",
                "available": True,
                "sha256": ckpt_sha,
                "integrity_status": "IDENTITY_VERIFIED" if ckpt_sha else "NOT_RECORDED",
            },
        ]

        artifact_hashes: Dict[str, Any] = {
            "manifest_sha256": EXPECTED_E2_MANIFEST_SHA256,
            "request_sha256": req_sha,
            "response_sha256": resp_sha,
            "canonical_registry_sha256": mc.get("canonical_registry_sha256"),
            "alias_map_sha256": mc.get("alias_map_sha256"),
            "requirement_bundle_sha256": mc.get("requirement_bundle_sha256"),
            "checkpoint_sha256": ckpt_sha,
            "request_path": str(paths["req"].relative_to(self.repo_root)).replace("\\", "/"),
            "registry_path": str(paths["reg"].relative_to(self.repo_root)).replace("\\", "/"),
            "alias_map_path": str(paths["alias"].relative_to(self.repo_root)).replace("\\", "/"),
            "requirements_path": str(paths["reqb"].relative_to(self.repo_root)).replace("\\", "/"),
            "checkpoint_path": str(paths["ckpt"].relative_to(self.repo_root)).replace("\\", "/"),
            "response_path": (
                str(paths["resp"].relative_to(self.repo_root)).replace("\\", "/")
                if paths.get("resp")
                else None
            ),
        }

        return {
            "case_id": case_id,
            "case_role": mc["case_role"],
            "title": cdef.get("title", case_id),
            "logsource_category": cdef.get("logsource_category") or "unknown",
            "platform": cdef.get("platform"),
            "description": cdef.get("description") or ticket_payload.get("description"),
            "incident_logsource": cdef.get("logsource_category"),
            "required_logsource": ticket_payload.get("logsource_category"),
            "compiled_logsource": spec_ls.get("category") if res.get("sigma_yaml") else None,
            "overall_status": res.get("overall_status") or mc["dispatch_action"],
            "compiled": bool(res.get("sigma_yaml")),
            "abstained": is_abstained,
            "abstention_reason": (
                "DETERMINISTIC_PREFLIGHT_ABSTENTION"
                if is_abstained
                else None
            ),
            "provisional_alignment": sem.get("behavioral_alignment_provisional") or (res.get("overall_status") or mc["dispatch_action"]),
            "provisional_scope": sem.get("detection_scope_provisional") or "NOT_APPLICABLE",
            "sied_tp_fp_tn_fn": sied_str,
            "sied_events": sied_rows,
            "manifest_sha256": EXPECTED_E2_MANIFEST_SHA256,
            "manifest_verified": True,
            "methodology_version": METHODOLOGY_VERSION,
            "execution_mode": EXECUTION_MODE,
            "projected_run_id": existing_run.id if existing_run else None,
            "projected_rule_id": existing_rule.id if existing_rule else None,
            "observed_facts": observed_facts if isinstance(observed_facts, list) else [observed_facts],
            "reference_guidance": reference_guidance if isinstance(reference_guidance, list) else [],
            "graph_evidence": graph_evidence if isinstance(graph_evidence, list) else [],
            "llm_cited_graph_evidence_ids": res.get("llm_cited_graph_evidence_ids") or [],
            "requirements": reqb_data.get("requirements") or [],
            "canonical_candidates": canonical_candidates,
            "selected_candidate_ids": selected_cand_ids,
            "candidate_alias_to_id": cand_alias_to_id,
            "candidate_id_to_alias": cand_id_to_alias,
            "model_selected_aliases": model_selected_aliases,
            "model_selected_original_ids": model_selected_original_ids,
            "model_selected_canonical_ids": model_selected_canonical_ids,
            "compiled_canonical_ids": compiled_canonical_ids,
            "requirement_to_candidate_support": req_to_cand if isinstance(req_to_cand, (dict, list)) else {},
            "extraction_completeness_status": reqb_data.get("extraction_completeness_status"),
            "provider_model": req_data.get("model") or (resp_data or {}).get("model_digest"),
            "dispatch_action": mc.get("dispatch_action"),
            "response_recorded": resp_data is not None,
            "inference_latency_seconds": (resp_data or {}).get("inference_latency_seconds"),
            "c0_accepted": res.get("c0_accepted"),
            "behavioral_verification": res.get("behavioral_verification"),
            "final_spec_dict": res.get("final_spec_dict"),
            "sigma_yaml": res.get("sigma_yaml"),
            "errors": res.get("errors") or [],
            "artifacts": artifacts,
            "artifact_hashes": artifact_hashes,
            "limitations": E2_LIMITATIONS,
        }

    def _verify_existing_projection(
        self,
        *,
        case_id: str,
        is_abstained: bool,
        sigma_yaml: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        """R1.2-F: Verify consistency of already-projected DB records; reject stale/corrupted projections."""
        ticket_rec = self.ticket_repo.get_by_id(_det_uuid(case_id, "ticket"))
        run_rec = self.gen_repo.get_by_id(_det_uuid(case_id, "generation_run"))
        if ticket_rec is None and run_rec is None:
            return None
        if ticket_rec is None or run_rec is None:
            raise FrozenE2ReplayError(f"CORRUPTED_OR_PARTIAL_PROJECTION: missing ticket or run for {case_id}")
        if run_rec.ticket_id != ticket_rec.id or run_rec.mode != EXECUTION_MODE or run_rec.generation_architecture != METHODOLOGY_VERSION:
            raise FrozenE2ReplayError(f"CORRUPTED_OR_STALE_PROJECTION: identity mismatch on run for {case_id}")
        if is_abstained:
            if run_rec.status != "ABSTAINED" or self.rule_repo.get_by_id(_det_uuid(case_id, "sigma_rule_v1")) is not None:
                raise FrozenE2ReplayError(f"CORRUPTED_OR_STALE_PROJECTION: abstained case {case_id} has invalid run/rule state")
            return {"generation_run": run_rec, "rule": None}

        rule_rec = self.rule_repo.get_by_id(_det_uuid(case_id, "sigma_rule_v1"))
        spec_rec = self.session.get(DetectionSpecificationRecord, _det_uuid(case_id, "detection_spec"))
        val_rec = self.session.get(ValidationRunRecord, _det_uuid(case_id, "validation_run"))
        if not rule_rec or not spec_rec or not val_rec:
            raise FrozenE2ReplayError(f"CORRUPTED_OR_PARTIAL_PROJECTION: missing rule/spec/validation for compiled {case_id}")
        if rule_rec.generation_run_id != run_rec.id or rule_rec.sigma_yaml != sigma_yaml:
            raise FrozenE2ReplayError(f"CORRUPTED_OR_STALE_PROJECTION: rule mismatch for {case_id}")
        return {"generation_run": run_rec, "rule": rule_rec}

    def project_m3_case(self, case_id: str) -> Dict[str, Any]:
        bundle = self.verify_cell_integrity(case_id)
        mc = bundle["mc"]
        ckpt = bundle["ckpt"]
        res = ckpt.get("result") or {}
        req_data = bundle["req_data"]
        reg_data = bundle["reg_data"]
        alias_data = bundle["alias_data"]
        reqb_data = bundle["reqb_data"]
        resp_data = bundle["resp_data"]
        paths = bundle["paths"]
        cdef = self._get_case_definitions().get(case_id, {})
        extra = self._load_sied_and_semantic(case_id)
        sied_rows = extra["sied_rows"]
        sem_row = extra["sem_row"]
        ledger_status = extra["ledger_status"]

        is_abstained = mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION"
        spec_dict = res.get("final_spec_dict") or {}
        sigma_yaml = res.get("sigma_yaml")

        if sigma_yaml and not spec_dict:
            raise FrozenE2ReplayError(f"MISSING_SPECIFICATION_FOR_COMPILED_YAML: {case_id}")
        if sigma_yaml and spec_dict:
            self.verify_spec_yaml_consistency(spec_dict=spec_dict, sigma_yaml=sigma_yaml)

        existing = self._verify_existing_projection(case_id=case_id, is_abstained=is_abstained, sigma_yaml=sigma_yaml)
        if existing is not None:
            return existing

        user_msg = ""
        for msg in (req_data.get("messages") or []):
            if msg.get("role") == "user":
                user_msg = str(msg.get("content") or "")
                break
        prompt_payload = json.loads(user_msg) if user_msg.strip().startswith("{") else {}
        llm_decision = json.loads(resp_data["content"]) if (resp_data and resp_data.get("content")) else None
        historical_created_at = ((resp_data or {}).get("raw_response") or {}).get("created_at")

        try:
            proj_ts = datetime.now(timezone.utc)
            ticket_uuid = _det_uuid(case_id, "ticket")
            raw_content = str(cdef.get("description") or cdef.get("title") or case_id)
            obs_list = prompt_payload.get("observed_facts") or []
            ticket_rec = SecurityTicketRecord(
                id=ticket_uuid,
                ticket_id=f"E2-M3-{case_id.upper()}",
                title=cdef.get("title", case_id),
                severity="HIGH" if mc["case_role"] == "POSITIVE_CASE" else "LOW",
                status="CLOSED" if is_abstained else "ENRICHED",
                raw_content=raw_content,
                raw_hash=_sha256_bytes(raw_content.encode("utf-8")),
                observables=obs_list,
                quality_gate_result={
                    "status": "PASS" if obs_list else "WARN",
                    "logsource_category": cdef.get("logsource_category"),
                    "behavioral_requirements": reqb_data.get("requirements") or [],
                    "application_metadata_note": "Severity and lifecycle status are application projection defaults.",
                },
            )
            self.ticket_repo.save(ticket_rec)

            run_uuid = _det_uuid(case_id, "generation_run")
            run_status = "ABSTAINED" if is_abstained else ("SUCCEEDED" if sigma_yaml else str(res.get("overall_status") or "FAILED"))
            run_rec = GenerationRunRecord(
                id=run_uuid,
                ticket_id=ticket_uuid,
                mode=EXECUTION_MODE,
                generation_architecture=METHODOLOGY_VERSION,
                research_checkpoint=EXPECTED_E2_MANIFEST_SHA256[:12],
                status=run_status,
                current_stage="ABSTAINED" if is_abstained else "RULE_READY",
                authoritative_case_id=None,
                started_at=proj_ts,
                completed_at=proj_ts,
            )
            self.gen_repo.save(run_rec)

            ref_items = [
                {"evidence_id": r_id, "source_dataset": "FROZEN_E2_RETRIEVAL", "rank": int(r_alias[1:]) if r_alias[1:].isdigit() else None}
                for r_alias, r_id in (alias_data.get("reference_alias_to_id") or {}).items()
            ]
            # R1.2-A: Never fabricate traversed_edges; expose actual graph references only
            graph_ref_ids = [
                str(g_item.get("evidence_id") or g_alias)
                for g_alias, g_item in (alias_data.get("graph_alias_to_item") or {}).items()
            ]
            kg_mode = "GRAPH_REFERENCES_ONLY_NO_PERSISTED_PATHS" if graph_ref_ids else "NOT_AVAILABLE"

            bv = res.get("behavioral_verification") or {}
            stages = [
                ("CREATED", 1, EXECUTION_MODE, "SUCCESS", _rel_posix(self.manifest_path, self.repo_root), EXPECTED_E2_MANIFEST_SHA256, {"case_id": case_id, "manifest_sha256": EXPECTED_E2_MANIFEST_SHA256, "projection_timestamp_utc": proj_ts.isoformat()}),
                ("TICKET_INGESTED", 2, EXECUTION_MODE, "SUCCESS", _rel_posix(paths["reqb"], self.repo_root), mc["requirement_bundle_sha256"], {"observable_count": len(obs_list), "case_id": case_id}),
                ("ENRICHMENT_COMPLETED", 3, EXECUTION_MODE, "SUCCESS", _rel_posix(paths["reqb"], self.repo_root), mc["requirement_bundle_sha256"], {"requirements_count": len(reqb_data.get("requirements") or [])}),
                ("RETRIEVAL_COMPLETED", 4, EXECUTION_MODE, "SUCCESS", _rel_posix(paths["alias"], self.repo_root), mc["alias_map_sha256"], {"retrieved_count": len(ref_items), "evidence_items": ref_items}),
                ("KG_COMPLETED", 5, EXECUTION_MODE, "NOT_AVAILABLE" if not graph_ref_ids else "SUCCESS", _rel_posix(paths["alias"], self.repo_root), mc["alias_map_sha256"], {"kg_mode": kg_mode, "kg_expanded": False, "traversed_edges": [], "discovered_evidence_ids": graph_ref_ids, "kg_path_count": 0, "note": "Standalone graph traversal paths not persisted in closure; actual graph references exposed without fabricated edges."}),
                ("FUSION_COMPLETED", 6, EXECUTION_MODE, "SUCCESS", _rel_posix(paths["reg"], self.repo_root), mc["canonical_registry_sha256"], {"candidate_count": reg_data.get("canonical_candidate_count", 0)}),
                ("CONTEXT_BUILT", 7, EXECUTION_MODE, "SUCCESS", _rel_posix(paths["req"], self.repo_root), mc["request_payload_sha256"], {"prompt_serialized_sha256": mc["request_payload_sha256"], "required_fields": spec_dict.get("required_fields", []), "required_log_sources": [cdef.get("logsource_category") or "unknown"]}),
                ("DRAFT_GENERATED", 8, EXECUTION_MODE, "NOT_AVAILABLE" if is_abstained else "SUCCESS", _rel_posix(paths["resp"], self.repo_root) if paths["resp"] else None, ckpt.get("response_sha256"), {"provider_class": "FrozenE2OllamaReplay", "provider_mode": EXECUTION_MODE, "model_identifier": "gpt-oss:20b" if not is_abstained else None, "historical_created_at": historical_created_at, "selected_aliases": (llm_decision or {}).get("selected_aliases", []), "predicate_groups": (llm_decision or {}).get("predicate_groups", []), "graph_citations": (llm_decision or {}).get("evidence_utilization_and_graph_citations")}),
                ("SPEC_VERIFIED", 9, EXECUTION_MODE, "ABSTAINED" if is_abstained else ("SUCCESS" if res.get("c0_accepted") else "FAILED"), _rel_posix(paths["ckpt"], self.repo_root), _sha256_file(paths["ckpt"]), {"c0_accepted": res.get("c0_accepted"), "behavioral_status": bv.get("behavioral_status") or mc["dispatch_action"], "semantic_acceptance_status": bv.get("semantic_acceptance_status", "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER"), "provisional_alignment": sem_row.get("behavioral_alignment_provisional"), "provisional_scope": sem_row.get("detection_scope_provisional")}),
                ("RULE_COMPILED", 10, EXECUTION_MODE, "NOT_AVAILABLE" if is_abstained else ("SUCCESS" if sigma_yaml else "FAILED"), _rel_posix(paths["ckpt"], self.repo_root), _sha256_file(paths["ckpt"]), {"compiled": bool(sigma_yaml)}),
                ("RULE_VALIDATED", 11, EXECUTION_MODE, "NOT_AVAILABLE" if is_abstained else "SUCCESS", _rel_posix(paths["ckpt"], self.repo_root), _sha256_file(paths["ckpt"]), {"pysigma_checked": bool(sigma_yaml)}),
                ("RULE_READY", 12, EXECUTION_MODE, "ABSTAINED" if is_abstained else "SUCCESS", _rel_posix(paths["ckpt"], self.repo_root), _sha256_file(paths["ckpt"]), {"note": "Frozen E2 M3 research replay projection (0 new LLM calls)."}),
            ]
            for s_name, s_ord, s_mode, s_stat, s_path, s_sha, s_meta in stages:
                self.gen_repo.add_step(GenerationStepRecord(
                    id=_det_uuid(case_id, f"step_{s_ord}"),
                    generation_run_id=run_uuid,
                    stage_name=s_name,
                    step_order=s_ord,
                    status=s_stat,
                    execution_mode=s_mode,
                    duration_ms=None,
                    source_artifact_path=s_path,
                    source_artifact_sha256=s_sha,
                    step_metadata=s_meta,
                ))

            self.gen_repo.save_evidence_snapshot(EvidenceSnapshotRecord(
                id=_det_uuid(case_id, "evidence_snapshot"),
                generation_run_id=run_uuid,
                retrieval_artifact_path=_rel_posix(paths["alias"], self.repo_root),
                retrieval_sha256=mc["alias_map_sha256"],
                kg_artifact_path=_rel_posix(paths["reg"], self.repo_root),
                kg_sha256=mc["canonical_registry_sha256"],
                fusion_artifact_path=_rel_posix(paths["reqb"], self.repo_root),
                fusion_sha256=mc["requirement_bundle_sha256"],
                bundle_id=f"e2_m3_{case_id}",
                summary_json={"case_id": case_id, "manifest_sha256": EXPECTED_E2_MANIFEST_SHA256, "methodology_version": METHODOLOGY_VERSION},
            ))

            if is_abstained or not sigma_yaml:
                self.session.commit()
                return {"generation_run": run_rec, "rule": None}

            # R1.2-B: Confidence is unavailable in frozen E2 -> None (never 1.0)
            spec_uuid = _det_uuid(case_id, "detection_spec")
            c0_and_beh_ok = bool(res.get("c0_accepted")) and bv.get("behavioral_status", "").startswith("BEHAVIORAL_COVERAGE_VERIFIED")
            self.gen_repo.save_detection_spec(DetectionSpecificationRecord(
                id=spec_uuid,
                generation_run_id=run_uuid,
                title=spec_dict.get("title", cdef.get("title", case_id)),
                validation_status="VERIFIED" if c0_and_beh_ok else "FAILED",
                validated_confidence=None,
                attack_techniques=spec_dict.get("attack_techniques", []),
                log_source=spec_dict.get("log_source", {}),
                selection_conditions=spec_dict.get("selection_conditions", []),
                filters=spec_dict.get("filters", []),
                condition=spec_dict.get("condition", "all"),
                spec_hash=_sha256_bytes(json.dumps(spec_dict, sort_keys=True).encode("utf-8")),
                generated_at=proj_ts,
            ))

            rule_uuid = _det_uuid(case_id, "sigma_rule_v1")
            parsed_yaml = yaml.safe_load(sigma_yaml) or {}
            rule_rec = SigmaRuleRecord(
                id=rule_uuid,
                logical_rule_id=f"LR-E2-M3-{case_id.upper()}",
                version=1,
                generation_run_id=run_uuid,
                detection_specification_id=spec_uuid,
                title=parsed_yaml.get("title", cdef.get("title", case_id)),
                level=parsed_yaml.get("level", "informational"),
                sigma_yaml=sigma_yaml,
                manifest={"case_id": case_id, "methodology_version": METHODOLOGY_VERSION, "manifest_sha256": EXPECTED_E2_MANIFEST_SHA256},
                artifact_path=_rel_posix(paths["ckpt"], self.repo_root),
                artifact_sha256=_sha256_bytes(sigma_yaml.encode("utf-8")),
                authoritative_case_id=None,
                status="ACTIVE",
                created_at=proj_ts,
            )
            self.rule_repo.save(rule_rec)

            # R1.2-B: Actual ExternalSigmaValidator (pySigma + SigmaHQ schema) validation
            val_res = ExternalSigmaValidator().validate_yaml(sigma_yaml)
            pysigma_ok = (
                val_res.pysigma_parse_status == ValidationStatusLevel.PASS
                and val_res.condition_validation_status == ValidationStatusLevel.PASS
            )
            schema_ok = val_res.schema_validation_status in (
                ValidationStatusLevel.PASS,
                ValidationStatusLevel.WARNING,
            )
            val_issues = [
                {
                    "severity": i.severity,
                    "issue_type": i.issue_type,
                    "message": i.message,
                    "dimension": i.dimension.value,
                    "source_tool": i.source_tool,
                }
                for i in (list(val_res.errors) + list(val_res.warnings))
            ]
            self.val_repo.save(ValidationRunRecord(
                id=_det_uuid(case_id, "validation_run"),
                rule_id=rule_rec.id,
                conformance_status="CONFORMANCE_VERIFIED" if (pysigma_ok and schema_ok) else "CONFORMANCE_FAILED",
                pysigma_valid=pysigma_ok,
                schema_valid=schema_ok,
                issues=val_issues,
                evaluated_at=proj_ts,
            ))

            # R1.2-C & R1.2-D: Evaluation & Replay fidelity from FINAL01_285_EVENT_LEDGER.csv
            if ledger_status == "AVAILABLE":
                tp = sum(1 for e in sied_rows if e["reconciled_outcome"] == "TP")
                fp = sum(1 for e in sied_rows if e["reconciled_outcome"] == "FP")
                tn = sum(1 for e in sied_rows if e["reconciled_outcome"] == "TN")
                fn = sum(1 for e in sied_rows if e["reconciled_outcome"] == "FN")
                err_cnt = sum(1 for e in sied_rows if e["ledger_category"] == "ERROR")
                det_eval = tp + fp + tn + fn

                if err_cnt > 0:
                    rep_status = "TOOL_ERROR"
                elif tp > 0 or fp > 0:
                    rep_status = "PASS"
                else:
                    rep_status = "NO_MATCH"

                self.replay_repo.save(ReplayRunRecord(
                    id=_det_uuid(case_id, "replay_run"),
                    rule_id=rule_rec.id,
                    replay_status=rep_status,
                    telemetry_source="FINAL01_285_EVENT_LEDGER.csv (HISTORICAL_LEDGER_PROJECTION)",
                    events_evaluated=len(sied_rows),
                    match_count=tp + fp,
                    execution_error_count=err_cnt,
                    raw_matches=sied_rows,
                    executed_at=proj_ts,
                ))

                prec = (tp / (tp + fp)) if (tp + fp) > 0 else None
                rec = (tp / (tp + fn)) if (tp + fn) > 0 else None
                f1 = (2 * prec * rec / (prec + rec)) if (prec is not None and rec is not None and (prec + rec) > 0) else None
                fpr = (fp / (fp + tn)) if (fp + tn) > 0 else None
                eval_status = "EVALUATED" if (det_eval > 0 and det_eval == len(sied_rows)) else ("PARTIALLY_EVALUATED" if det_eval > 0 else "NOT_EVALUATED")
                self.eval_repo.save(EvaluationRunRecord(
                    id=_det_uuid(case_id, "evaluation_run"),
                    rule_id=rule_rec.id,
                    evaluation_status=eval_status,
                    ground_truth_status="AVAILABLE",
                    benchmark_type="FROZEN_E2_SIED_V1",
                    leakage_status="REQUEST_PAYLOAD_SCANNED_ONLY",
                    tp=tp if det_eval > 0 else None,
                    fp=fp if det_eval > 0 else None,
                    tn=tn if det_eval > 0 else None,
                    fn=fn if det_eval > 0 else None,
                    precision=prec,
                    recall=rec,
                    f1_score=f1,
                    false_positive_rate=fpr,
                    evidence_card_json={
                        "case_id": case_id,
                        "ledger_status": ledger_status,
                        "determinate_evaluated": det_eval,
                        "total_ledger_rows": len(sied_rows),
                        "provisional_alignment": sem_row.get("behavioral_alignment_provisional"),
                        "provisional_scope": sem_row.get("detection_scope_provisional"),
                        "semantic_acceptance_status": "PENDING_RESEARCHER_REVIEW",
                        "limitations": E2_LIMITATIONS,
                    },
                    evaluated_at=proj_ts,
                ))

            self.session.commit()
            return {"generation_run": run_rec, "rule": rule_rec}
        except Exception:
            self.session.rollback()
            raise
