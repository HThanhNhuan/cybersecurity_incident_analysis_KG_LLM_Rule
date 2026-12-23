"""Task 03 Integrated Experimental Runner (Protocols A & B + Task 01/02 Refinements).

Defaults to --mode preflight (zero LLM inference).
Live execution is strictly blocked unless explicitly authorized with:
  --mode execute --authorize-live-task03 --expected-manifest-sha256 <sha256>
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.gsel_v2 import (
    ALLOWED_LOGSOURCE_FIELDS,
    count_unique_normalized_predicates,
    materialize_gsel_v2_candidates,
)
from backend.detection_spec.task01_semantic_refinement import (
    audit_narrative_claims,
    audit_objective_predicate_consistency,
    canonicalize_verified_dnf_spec,
)
from backend.detection_spec.typed_predicate_grounding_c0_v2 import (
    _ast_to_dnf,
    verify_gsel_v2_spec_with_c0_v2,
)
from backend.rule_evaluation.app44d_metrics_adapter import aggregate_replay_traces
from backend.rule_execution.app44d_pipeline import replay_events
from backend.rule_execution.execution_models import (
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    PredicateOperator,
)
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.shared_retrieval_v2 import SharedDetectionRetrieverV2, fuse_v2_research
from backend.services.task02_kg_refinement import (
    attribute_task02_predicates,
    build_task02_candidates,
    enrich_st2_task02,
    retrieve_with_kg_task02,
)
from backend.tickets.st1_v2 import ingest_st1_v2

ROOT = Path(r"c:\CT502H\thesis-cti")
CASES_DIR = ROOT / "datasets/sigmagen_sied_v1/cases"
KG_DIR = ROOT / "outputs/kg_v2_runtime"
GATE2_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case"
CAT_PATH = GATE2_DIR / "shared_detection_catalog_v2_gate2.json"
BAL_GT_PATH = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_balanced_eval/SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json"
OUT_DIR = ROOT / "docs/research_refinement"
BENIGN_EVENTS_PATH = OUT_DIR / "task03_benign_robustness_events.jsonl"
GATE5_FREEZE_ZIP = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_final_scientific_freeze/SIGMAGEN_FINAL_SCIENTIFIC_FREEZE.zip"
GATE5_FREEZE_SHA256 = "cd71857ca67bd15e21cf51092f4fda51f5d5c7e8e8a9885be96b98d708b203f7"
PREP_MANIFEST_PATH = OUT_DIR / "TASK03_EXECUTION_MANIFEST.json"
FINAL_MANIFEST_PATH = OUT_DIR / "TASK03_FINAL_EXECUTION_MANIFEST.json"

LIVE_RUN_DIR = OUT_DIR / "task03_live_run"
REQUESTS_DIR = LIVE_RUN_DIR / "requests"
RESPONSES_DIR = LIVE_RUN_DIR / "responses"
SPECS_DIR = LIVE_RUN_DIR / "specs"
YAMLS_DIR = LIVE_RUN_DIR / "sigma_yamls"
TRACES_DIR = LIVE_RUN_DIR / "traces"

DEV_CASES = [
    "pub_05_splunk_schtasks",
    "syn_01_certutil_decode",
    "syn_06_dns_dga_beacon",
]

CONFIGS = ("M2_A", "M3", "M2_B")
MAX_UNIQUE_LIVE_REQUESTS = 7

RUNTIME_CONFIG: Dict[str, Any] = {
    "provider": "ollama_local",
    "endpoint": "http://127.0.0.1:11434/api/chat",
    "tags_endpoint": "http://127.0.0.1:11434/api/tags",
    "model": "gpt-oss:20b",
    "pinned_model_digest": "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe",
    "quantization": "MXFP4",
    "temperature": 0.0,
    "num_gpu": 0,
    "num_ctx": 16384,
    "num_predict": 6144,
    "http_timeout_seconds": 1800.0,
    "retries": 0,
    "fallback": False,
    "automatic_repair": False,
}

SYSTEM_PROMPT = (
    "You are a grounded Sigma detection engineering assistant. "
    "Return a single JSON object containing ALL 12 required fields: "
    "incident_analysis_summary, detection_objective, required_detection_claims, contextual_notes, "
    "predicate_groups, reference_knowledge_utilization, graph_evidence_used, graph_evidence_aliases, "
    "graph_evidence_utilization, rationale, limitations_or_abstention, and abstain.\n"
    "Contract:\n"
    "1) predicate_groups is bounded DNF over prompt-local candidate aliases (AND within each inner group, OR between groups).\n"
    "2) Do NOT write raw hash IDs or Boolean strings; use ONLY the exact Cxx aliases from candidate_registry.\n"
    "3) If candidate_registry is empty, you MUST set abstain=true, predicate_groups=[], and required_detection_claims=[].\n"
    "4) If abstain is false: predicate_groups must have >=1 non-empty group, and required_detection_claims must list ONLY the executable conditions required by your selected predicate_groups.\n"
    "5) Separate executable claims (required_detection_claims) from background/optional context (contextual_notes).\n"
    "6) graph_evidence_used & graph_evidence_aliases: set graph_evidence_used=true and cite Gxx aliases ONLY if graph_evidence is present and used; otherwise set graph_evidence_used=false, graph_evidence_aliases=[].\n"
    "7) rationale & limitations_or_abstention: concise, evidence-based, honest; do NOT claim rule validity or detection effectiveness is guaranteed."
)


class Task03LLMDecision(BaseModel):
    """Task 03 structured decision schema extending V3 with structured executable claims."""

    model_config = ConfigDict(extra="forbid")

    incident_analysis_summary: str = Field(..., min_length=1)
    detection_objective: str = Field(..., min_length=1)
    required_detection_claims: List[str] = Field(...)
    contextual_notes: List[str] = Field(...)
    predicate_groups: List[List[str]] = Field(...)
    reference_knowledge_utilization: str = Field(..., min_length=1)
    graph_evidence_used: bool = Field(...)
    graph_evidence_aliases: List[str] = Field(...)
    graph_evidence_utilization: str = Field(..., min_length=1)
    rationale: str = Field(..., min_length=1)
    limitations_or_abstention: str = Field(..., min_length=1)
    abstain: bool = Field(...)


REQUIRED_TASK03_FIELDS: Tuple[str, ...] = tuple(Task03LLMDecision.model_fields.keys())


def build_task03_response_schema(candidate_aliases: List[str], graph_aliases: List[str]) -> Dict[str, Any]:
    """Build JSON schema; enforces abstention-only contract when candidate_aliases is empty."""
    schema = Task03LLMDecision.model_json_schema()
    if candidate_aliases:
        schema["properties"]["predicate_groups"]["items"] = {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "enum": candidate_aliases},
        }
    else:
        schema["properties"]["predicate_groups"]["maxItems"] = 0
        schema["properties"]["required_detection_claims"]["maxItems"] = 0
        schema["properties"]["abstain"] = {"type": "boolean", "const": True}

    if graph_aliases:
        schema["properties"]["graph_evidence_aliases"]["items"] = {"type": "string", "enum": graph_aliases}
    else:
        schema["properties"]["graph_evidence_aliases"]["maxItems"] = 0
    return schema


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _sha256_file(p: Path) -> str:
    return _sha256_bytes(p.read_bytes())


def _estimate_tokens(text: str) -> Dict[str, Any]:
    try:
        import tiktoken

        enc = tiktoken.get_encoding("cl100k_base")
        return {"tokenizer": "tiktoken:cl100k_base", "tokens": len(enc.encode(text))}
    except Exception:
        return {"tokenizer": "char_div_4_approx", "tokens": max(1, len(text) // 4)}


def enforce_context_budget(
    system_prompt: str, user_prompt: str, schema_dict: Dict[str, Any], *, num_ctx: int, num_predict: int
) -> Dict[str, Any]:
    sys_tok = _estimate_tokens(system_prompt)
    usr_tok = _estimate_tokens(user_prompt)
    schema_tok = _estimate_tokens(json.dumps(schema_dict))
    raw_in = sys_tok["tokens"] + usr_tok["tokens"] + schema_tok["tokens"] + 128
    buffered_in = int(raw_in * 1.15)
    budget_safe = (buffered_in + num_predict) <= num_ctx
    if not budget_safe:
        raise RuntimeError(f"Context budget exceeded: {buffered_in} + {num_predict} > {num_ctx}")
    return {
        "tokenizer": usr_tok["tokenizer"],
        "system_tokens": sys_tok["tokens"],
        "user_tokens": usr_tok["tokens"],
        "schema_tokens": schema_tok["tokens"],
        "raw_estimated_input_tokens": raw_in,
        "buffered_input_tokens_1_15x": buffered_in,
        "budget_safe": budget_safe,
    }


def _extract_generic_span_terms(ticket: Dict[str, Any], s1_out: Any) -> List[str]:
    terms: List[str] = []
    for obs in s1_out.structured_observations:
        nf = obs.normalized_fields or {}
        if nf.get("Image"):
            terms.append(str(nf["Image"]).replace("/", "\\").split("\\")[-1])
        if nf.get("CommandLine"):
            terms.extend(re.findall(r"(?:--?[A-Za-z0-9_]{2,}|/[A-Za-z0-9_]{2,})", str(nf["CommandLine"])))
        if nf.get("QueryName"):
            terms.append(str(nf["QueryName"]))
        if nf.get("TargetObject"):
            terms.append(str(nf["TargetObject"]).split("\\")[-1])
    for w in re.findall(r"[A-Za-z0-9_.-]{4,}", f"{ticket.get('title', '')} {ticket.get('description', '')}"):
        terms.append(w)
    return list(dict.fromkeys(t for t in terms if t))


def _extract_supporting_span(canonical_text: str, terms: List[str], *, max_chars: int = 260) -> str:
    txt = str(canonical_text or "")
    if len(txt) <= max_chars:
        return txt
    low = txt.lower()
    hit_pos = None
    for t in terms:
        t_clean = str(t or "").lstrip("\\/").lower().strip()
        if t_clean:
            pos = low.find(t_clean)
            if pos >= 0:
                hit_pos = pos
                break
    if hit_pos is None:
        return txt[:max_chars] + "..."
    start = max(0, hit_pos - 120)
    end = min(len(txt), start + max_chars)
    return ("..." if start > 0 else "") + txt[start:end] + ("..." if end < len(txt) else "")


def build_alias_maps(gb: Any, fus: Dict[str, Any]) -> Dict[str, Any]:
    cands_sorted = sorted(
        gb.behavioral_hypotheses,
        key=lambda h: (h.observed_source_ref, h.field, h.operator, h.value, h.candidate_id),
    )
    cand_alias_to_id: Dict[str, str] = {}
    cand_id_to_alias: Dict[str, str] = {}
    for i, h in enumerate(cands_sorted, start=1):
        alias = f"C{i:02d}"
        cand_alias_to_id[alias] = h.candidate_id
        cand_id_to_alias[h.candidate_id] = alias

    graph_refs = [r for r in fus["reference_guidance"] if r.get("retrieval_origin") == "GRAPH_DISCOVERED"]
    graph_alias_to_item: Dict[str, Dict[str, Any]] = {}
    for i, r in enumerate(graph_refs, start=1):
        alias = f"G{i:02d}"
        graph_alias_to_item[alias] = {"evidence_id": r["evidence_id"], "record_kind": r["record_kind"]}

    return {
        "candidate_alias_to_id": cand_alias_to_id,
        "candidate_id_to_alias": cand_id_to_alias,
        "graph_alias_to_item": graph_alias_to_item,
    }


def build_task03_user_prompt(
    *,
    ticket: Dict[str, Any],
    s1_out: Any,
    fus: Dict[str, Any],
    gb: Any,
    alias_maps: Dict[str, Any],
) -> str:
    """Build LLM-visible user prompt WITHOUT experimental arm/configuration labels."""
    terms = _extract_generic_span_terms(ticket, s1_out)
    cands_sorted = sorted(
        gb.behavioral_hypotheses,
        key=lambda h: (h.observed_source_ref, h.field, h.operator, h.value, h.candidate_id),
    )
    cand_registry = [
        {
            "alias": alias_maps["candidate_id_to_alias"][h.candidate_id],
            "observation_id": h.observed_source_ref,
            "logsource_category": h.logsource_category,
            "field": h.field,
            "operator": h.operator,
            "value": h.value,
            "support_strength": h.support_strength,
            "verification_requirements": h.verification_requirements,
        }
        for h in cands_sorted
    ]
    ref_guidance = [
        {
            "rank": r.get("rank"),
            "record_kind": r.get("record_kind"),
            "retrieval_origin": r.get("retrieval_origin"),
            "supporting_span": _extract_supporting_span(r.get("canonical_text", ""), terms),
        }
        for r in fus["reference_guidance"]
    ]
    graph_evidence = [
        {
            "alias": alias,
            "record_kind": item["record_kind"],
            "node_id": item["evidence_id"],
            "supporting_span": next(
                (
                    _extract_supporting_span(r.get("canonical_text", ""), terms)
                    for r in fus["reference_guidance"]
                    if r.get("evidence_id") == item["evidence_id"]
                ),
                "",
            ),
        }
        for alias, item in alias_maps["graph_alias_to_item"].items()
    ]
    payload = {
        "ticket": {
            "case_id": ticket.get("case_id"),
            "title": ticket.get("title"),
            "description": ticket.get("description"),
            "platform": ticket.get("platform"),
            "logsource_category": ticket.get("logsource_category"),
        },
        "observed_facts": [
            {
                "observation_id": o.get("evidence_id"),
                "platform": o.get("platform"),
                "logsource_category": o.get("logsource_category"),
                "normalized_fields": o.get("normalized_fields"),
            }
            for o in fus["observed_facts"]
        ],
        "reference_guidance": ref_guidance,
        "graph_evidence": graph_evidence,
        "candidate_registry": cand_registry,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def build_ollama_chat_payload(user_prompt: str, schema_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Construct the exact serialized Ollama /api/chat request payload."""
    return {
        "model": RUNTIME_CONFIG["model"],
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "format": schema_dict,
        "options": {
            "temperature": RUNTIME_CONFIG["temperature"],
            "num_gpu": RUNTIME_CONFIG["num_gpu"],
            "num_ctx": RUNTIME_CONFIG["num_ctx"],
            "num_predict": RUNTIME_CONFIG["num_predict"],
        },
    }


def verify_ollama_model_digest(*, tags_endpoint: str, model: str, pinned_digest: str) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(tags_endpoint, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    for m in data.get("models", []):
        if m.get("name") == model:
            actual = str(m.get("digest") or "")
            if actual == pinned_digest:
                return actual
            raise RuntimeError(f"Model digest mismatch for '{model}': actual='{actual}' != pinned='{pinned_digest}'")
    raise RuntimeError(f"Model '{model}' not found at {tags_endpoint}")


def validate_and_resolve_task03_decision(*, content_str: str, alias_maps: Dict[str, Any]) -> Dict[str, Any]:
    try:
        raw_obj = json.loads(content_str)
    except Exception as exc:
        return {"ok": False, "failure_category": "INVALID_JSON", "errors": [str(exc)], "parsed": None, "raw_obj": None}

    if not isinstance(raw_obj, dict):
        return {"ok": False, "failure_category": "SCHEMA_VALIDATION_FAILED", "errors": ["Top-level JSON must be an object."], "parsed": None, "raw_obj": None}

    missing = [k for k in REQUIRED_TASK03_FIELDS if k not in raw_obj]
    if missing:
        return {"ok": False, "failure_category": "MISSING_REQUIRED_FIELDS", "errors": [f"Missing fields: {missing}"], "parsed": None, "raw_obj": raw_obj}

    try:
        parsed = Task03LLMDecision.model_validate(raw_obj)
    except Exception as exc:
        return {"ok": False, "failure_category": "SCHEMA_VALIDATION_FAILED", "errors": [str(exc)], "parsed": None, "raw_obj": raw_obj}

    cand_map: Dict[str, str] = alias_maps["candidate_alias_to_id"]
    graph_map: Dict[str, Dict[str, Any]] = alias_maps["graph_alias_to_item"]

    if parsed.graph_evidence_used:
        if not parsed.graph_evidence_aliases:
            return {"ok": False, "failure_category": "INVALID_GRAPH_CITATIONS", "errors": ["graph_evidence_used=True requires non-empty graph_evidence_aliases."], "parsed": parsed, "raw_obj": raw_obj}
        bad_g = sorted(set(parsed.graph_evidence_aliases) - set(graph_map.keys()))
        if bad_g:
            return {"ok": False, "failure_category": "INVALID_GRAPH_CITATIONS", "errors": [f"Unknown graph aliases: {bad_g}"], "parsed": parsed, "raw_obj": raw_obj}
    elif parsed.graph_evidence_aliases:
        return {"ok": False, "failure_category": "INVALID_GRAPH_CITATIONS", "errors": ["graph_evidence_used=False requires empty graph_evidence_aliases."], "parsed": parsed, "raw_obj": raw_obj}

    if not cand_map and not parsed.abstain:
        return {"ok": False, "failure_category": "EMPTY_REGISTRY_REQUIRES_ABSTENTION", "errors": ["Empty candidate registry requires abstain=True."], "parsed": parsed, "raw_obj": raw_obj}

    if parsed.abstain:
        if parsed.predicate_groups or parsed.required_detection_claims:
            return {"ok": False, "failure_category": "INCONSISTENT_ABSTENTION", "errors": ["abstain=True requires empty predicate_groups and required_detection_claims."], "parsed": parsed, "raw_obj": raw_obj}
        return {
            "ok": True,
            "failure_category": None,
            "errors": [],
            "parsed": parsed,
            "raw_obj": raw_obj,
            "resolved_groups": [],
            "resolved_candidate_ids": [],
            "serialized_condition": "",
            "resolved_graph_evidence_ids": [graph_map[a]["evidence_id"] for a in parsed.graph_evidence_aliases],
        }

    if not parsed.predicate_groups or any(not grp for grp in parsed.predicate_groups):
        return {"ok": False, "failure_category": "EMPTY_OR_MALFORMED_PREDICATE_GROUPS", "errors": ["Non-abstaining decision requires >=1 non-empty predicate group."], "parsed": parsed, "raw_obj": raw_obj}

    resolved_groups: List[List[str]] = []
    flat_ids: List[str] = []
    unknown_aliases: List[str] = []
    dup_in_group: List[str] = []
    for grp in parsed.predicate_groups:
        if len(grp) != len(set(grp)):
            dup_in_group.extend([a for a in grp if grp.count(a) > 1])
        rgrp: List[str] = []
        for alias in grp:
            cid = cand_map.get(alias)
            if not cid:
                unknown_aliases.append(alias)
            else:
                rgrp.append(cid)
                if cid not in flat_ids:
                    flat_ids.append(cid)
        resolved_groups.append(rgrp)

    if unknown_aliases:
        return {"ok": False, "failure_category": "UNKNOWN_CANDIDATE_ALIASES", "errors": [f"Unknown aliases: {sorted(set(unknown_aliases))}"], "parsed": parsed, "raw_obj": raw_obj}
    if dup_in_group:
        return {"ok": False, "failure_category": "DUPLICATE_ALIAS_IN_GROUP", "errors": [f"Duplicate aliases in group: {sorted(set(dup_in_group))}"], "parsed": parsed, "raw_obj": raw_obj}

    group_exprs = []
    for rgrp in resolved_groups:
        if len(rgrp) == 1:
            group_exprs.append(rgrp[0])
        else:
            inner = " and ".join(rgrp)
            group_exprs.append(f"({inner})" if len(resolved_groups) > 1 else inner)

    return {
        "ok": True,
        "failure_category": None,
        "errors": [],
        "parsed": parsed,
        "raw_obj": raw_obj,
        "resolved_groups": resolved_groups,
        "resolved_candidate_ids": flat_ids,
        "serialized_condition": " or ".join(group_exprs),
        "resolved_graph_evidence_ids": [graph_map[a]["evidence_id"] for a in parsed.graph_evidence_aliases],
    }


def verify_and_compile_task03_decision(
    *,
    ticket: Dict[str, Any],
    s1_out: Any,
    fus: Dict[str, Any],
    gb: Any,
    alias_maps: Dict[str, Any],
    decision_content_str: str,
    attrs: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Stages 5-10: Materialize, C0 V2, Task 01 Screening/Canonicalization, Validator, Sigma, pySigma.

    All statuses initialize independently (NOT_RUN / False) and never inherit SUCCEEDED.
    """
    result: Dict[str, Any] = {
        "overall_status": "FAILED",
        "decision_valid": False,
        "abstained": False,
        "failure_category": None,
        "materialization_status": "NOT_RUN",
        "c0_v2_accepted": False,
        "objective_screening_status": "NOT_RUN",
        "narrative_audit_status": "NOT_RUN",
        "canonicalization_status": "NOT_RUN",
        "validator_status": "NOT_RUN",
        "compilation_status": "NOT_RUN",
        "pysigma_status": "NOT_RUN",
        "orig_predicate_count": 0,
        "orig_branch_count": 0,
        "canonical_predicate_count": 0,
        "canonical_branch_count": 0,
        "selected_predicates": [],
        "graph_supported_selected_predicates": 0,
        "graph_supported_compiled_predicates": 0,
        "observation_witnesses": [],
        "sigma_yaml": None,
        "final_spec_dict": None,
        "errors": [],
    }
    dec = validate_and_resolve_task03_decision(content_str=decision_content_str, alias_maps=alias_maps)
    parsed_or_raw = dec["parsed"].model_dump() if dec.get("parsed") else dec.get("raw_obj")
    if isinstance(parsed_or_raw, dict):
        narr_res = audit_narrative_claims(
            llm_decision=parsed_or_raw,
            observed_records=fus["observed_facts"],
            reference_records=fus["reference_guidance"],
        )
        result["narrative_audit_status"] = "AUDITED"
        result["narrative_audit"] = narr_res

    if not dec["ok"]:
        result["errors"] = dec["errors"]
        result["failure_category"] = dec["failure_category"]
        result["overall_status"] = str(dec["failure_category"] or "SCHEMA_VALIDATION_FAILED")
        return result

    result["decision_valid"] = True
    parsed: Task03LLMDecision = dec["parsed"]
    result["llm_decision"] = parsed.model_dump()
    result["llm_cited_graph_evidence_ids"] = dec["resolved_graph_evidence_ids"]

    if parsed.abstain:
        result["abstained"] = True
        result["overall_status"] = "ABSTAINED"
        result["materialization_status"] = "ABSTAINED"
        result["compilation_status"] = "ABSTAINED"
        return result

    # Independent predicate-level provenance & graph-support accounting
    cand_by_id = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    origin_by_ref = {str(r.get("evidence_id") or ""): str(r.get("retrieval_origin") or "FLAT") for r in fus["reference_guidance"]}
    attr_by_canon = {a["canonical_predicate_identity"]: a["attribution_class"] for a in (attrs or [])}
    selected_preds_info: List[Dict[str, Any]] = []
    obs_witnesses: List[str] = []
    graph_selected_count = 0
    for cid in dec["resolved_candidate_ids"]:
        h = cand_by_id[cid]
        ckey = f"{h.logsource_category}:{h.field}:{h.operator}:{h.value.lower()}"
        attr_cls = attr_by_canon.get(ckey, "GRAPH_ONLY" if origin_by_ref.get(h.reference_knowledge_id) == "GRAPH_DISCOVERED" else "FLAT_ONLY")
        if attr_cls in ("GRAPH_ONLY", "BOTH"):
            graph_selected_count += 1
        if h.observed_source_ref not in obs_witnesses:
            obs_witnesses.append(h.observed_source_ref)
        selected_preds_info.append({
            "candidate_id": cid,
            "observation_id": h.observed_source_ref,
            "field": h.field,
            "operator": h.operator,
            "value": h.value,
            "reference_knowledge_id": h.reference_knowledge_id,
            "retrieval_origin": origin_by_ref.get(h.reference_knowledge_id, "FLAT"),
            "support_strength": h.support_strength,
            "attribution_class": attr_cls,
        })
    result["selected_predicates"] = selected_preds_info
    result["observation_witnesses"] = obs_witnesses
    result["graph_supported_selected_predicates"] = graph_selected_count

    mat = materialize_gsel_v2_candidates(
        ticket_id=ticket["case_id"],
        evidence_bundle_id=f"task03_{ticket['case_id']}",
        title=ticket["title"],
        detection_objective=parsed.detection_objective,
        logsource_category=ticket["logsource_category"],
        selected_candidate_ids=dec["resolved_candidate_ids"],
        condition=dec["serialized_condition"],
        gsel_bundle=gb,
    )
    result["materialization_status"] = mat["status"]
    if mat["status"] != "MATERIALIZED" or not mat.get("spec_dict"):
        result["errors"] = mat.get("errors") or ["Materialization failed."]
        result["failure_category"] = "MATERIALIZATION_FAILED"
        result["overall_status"] = "MATERIALIZATION_FAILED"
        return result

    spec_dict = mat["spec_dict"]
    result["orig_predicate_count"] = len(spec_dict.get("selection_conditions") or [])
    try:
        result["orig_branch_count"] = len(_ast_to_dnf(parse_condition(spec_dict["condition"])))
    except Exception:
        result["orig_branch_count"] = 0

    c0_res = verify_gsel_v2_spec_with_c0_v2(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gb)
    result["c0_v2_accepted"] = bool(c0_res.get("c0_accepted"))
    result["c0_v2_result"] = c0_res
    if not result["c0_v2_accepted"]:
        result["errors"] = [str(v) for v in (c0_res.get("c0_violations") or [])]
        result["failure_category"] = "C0_V2_REJECTED"
        result["overall_status"] = "C0_V2_REJECTED"
        return result

    obj_res = audit_objective_predicate_consistency(
        detection_objective=parsed.detection_objective,
        selection_conditions=spec_dict.get("selection_conditions") or [],
        condition=spec_dict.get("condition") or "",
        structured_claims={
            "required_detection_claims": parsed.required_detection_claims,
            "contextual_notes": parsed.contextual_notes,
        },
    )
    result["objective_screening_status"] = obj_res.get("status", "UNKNOWN")
    result["objective_screening"] = obj_res
    if obj_res.get("status") == "PENDING_REVIEW":
        result["errors"] = ["OBJECTIVE_CONSISTENCY_PENDING_REVIEW"]
        result["failure_category"] = "OBJECTIVE_CONSISTENCY_PENDING_REVIEW"
        result["overall_status"] = "OBJECTIVE_CONSISTENCY_PENDING_REVIEW"
        return result

    ls_cat = ticket["logsource_category"]
    allowed_fields = sorted(ALLOWED_LOGSOURCE_FIELDS.get(ls_cat, set()))
    ev_items: List[ContextEvidenceItem] = []
    for obs in fus["observed_facts"]:
        nf = obs.get("normalized_fields") or {}
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=obs["evidence_id"],
                evidence_role="observation",
                evidence_type="observation",
                source="structured_telemetry",
                normalized_value=str(nf.get("CommandLine") or nf.get("QueryName") or nf.get("Image") or ""),
                raw_value=json.dumps(nf, ensure_ascii=False)[:480],
                context=f"logsource={obs.get('logsource_category')}",
            )
        )
    for r in fus["reference_guidance"]:
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=r["evidence_id"],
                evidence_role="reference_knowledge",
                evidence_type=r["record_kind"],
                source=r.get("source") or "shared_catalog_v2",
                normalized_value=str(r.get("canonical_text") or "")[:480],
                raw_value=str(r.get("canonical_text") or "")[:480],
                context=f"origin={r.get('retrieval_origin')}",
                candidate_origin="GRAPH_DISCOVERED" if r.get("retrieval_origin") == "GRAPH_DISCOVERED" else "FLAT",
            )
        )
    ctx = DetectionGenerationContext(
        ticket=ContextTicketSummary(
            ticket_id=ticket["case_id"],
            title=ticket["title"],
            description=ticket["description"],
            source="alert_replay",
        ),
        evidence_bundle_summary={"evidence_bundle_id": f"task03-{ticket['case_id']}"},
        evidence_items=ev_items,
        detection_context={
            "required_log_sources": [ls_cat],
            "platforms": [ticket.get("platform", "windows")],
            "required_fields": allowed_fields,
            "category_allowed_fields": {ls_cat: allowed_fields},
        },
    )

    canon_res = canonicalize_verified_dnf_spec(
        ticket=ticket,
        spec_dict=spec_dict,
        gsel_bundle=gb,
        validator_context=ctx,
    )
    result["canonicalization_status"] = canon_res.get("status", "FAILED")
    result["canonicalization"] = {k: v for k, v in canon_res.items() if k != "canonical_spec_dict"}
    final_spec_dict = canon_res.get("canonical_spec_dict")
    if not canon_res.get("equivalence_verified") or not canon_res.get("revalidated") or not final_spec_dict:
        result["errors"] = ["CANONICALIZATION_EQUIVALENCE_OR_REVALIDATION_FAILED"]
        result["failure_category"] = "CANONICALIZATION_FAILED"
        result["overall_status"] = "CANONICALIZATION_FAILED"
        return result

    result["canonical_predicate_count"] = len(final_spec_dict.get("selection_conditions") or [])
    try:
        result["canonical_branch_count"] = len(_ast_to_dnf(parse_condition(final_spec_dict["condition"])))
    except Exception:
        result["canonical_branch_count"] = 0

    spec_obj = DetectionSpecification.model_validate(final_spec_dict)
    v_st, val_msgs, val_conf, _ = DetectionSpecValidator().validate_detailed(spec_obj, ctx)
    spec_obj.validation_status = v_st
    spec_obj.validation_messages = val_msgs
    spec_obj.validated_confidence = val_conf
    result["validator_status"] = str(v_st.value)
    if v_st != ValidationStatus.VERIFIED:
        result["errors"] = list(val_msgs)
        result["failure_category"] = "VALIDATOR_NOT_VERIFIED"
        result["overall_status"] = "VALIDATOR_NOT_VERIFIED"
        return result

    comp = DeterministicSigmaCompiler().compile(spec_obj, ctx)
    result["compilation_status"] = str(comp.status.value)
    if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
        result["errors"] = [e.message for e in comp.errors]
        result["failure_category"] = "SIGMA_COMPILATION_FAILED"
        result["overall_status"] = "SIGMA_COMPILATION_FAILED"
        return result

    result["sigma_yaml"] = comp.yaml_rule
    result["final_spec_dict"] = final_spec_dict

    pysig = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
    ps_valid = len(pysig.errors) == 0
    result["pysigma_status"] = "VALID" if ps_valid else "INVALID"
    if not ps_valid:
        result["errors"] = list(pysig.errors)
        result["failure_category"] = "PYSIGMA_INVALID"
        result["overall_status"] = "PYSIGMA_INVALID"
        return result

    # Measure graph-supported compiled predicates from final compiled selection_conditions
    compiled_graph_count = 0
    for sc in final_spec_dict.get("selection_conditions") or []:
        ckey = f"{ls_cat}:{sc['field']}:{sc['operator']}:{str(sc['value']).lower()}"
        if attr_by_canon.get(ckey) in ("GRAPH_ONLY", "BOTH"):
            compiled_graph_count += 1
    result["graph_supported_compiled_predicates"] = compiled_graph_count
    result["overall_status"] = "SUCCEEDED"
    return result


class _EvalEvent:
    def __init__(self, event_id: str, label: str, case_id: str, fields: Dict[str, Any]):
        self.benchmark_event_id = event_id
        self.ground_truth_label = label
        self.target_case_ids = [case_id]
        self.normalized_fields = fields


def _logsource_getter(ev: _EvalEvent) -> Dict[str, Any]:
    return {"category": ev.normalized_fields.get("logsource_category", "unknown"), "product": ev.normalized_fields.get("platform", "windows")}


def replay_task03_rule(
    *,
    case_id: str,
    spec_dict: Dict[str, Any],
    include_benign_robustness: bool = True,
) -> Dict[str, Any]:
    """Stage 11: Replay compiled & pySigma-valid rule against SIED V1 GT and benign robustness events."""
    gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
    raw_by_uid: Dict[str, Dict[str, Any]] = {}
    for l in (CASES_DIR / case_id / "evaluation_events.jsonl").read_text(encoding="utf-8").splitlines():
        if l.strip():
            r = json.loads(l)
            raw_by_uid[r["event_uid"]] = r

    events: List[_EvalEvent] = []
    variant_by_uid: Dict[str, str] = {}
    for c in gt["cases"]:
        if c["case_id"] == case_id:
            for ge in c["events"]:
                uid = ge["event_uid"]
                variant_by_uid[uid] = str(ge.get("final_variant_kind") or "")
                events.append(_EvalEvent(uid, str(ge.get("final_label") or "unknown").lower(), case_id, raw_by_uid.get(uid, {})))

    benign_events: List[_EvalEvent] = []
    if include_benign_robustness and BENIGN_EVENTS_PATH.exists():
        for l in BENIGN_EVENTS_PATH.read_text(encoding="utf-8").splitlines():
            if not l.strip():
                continue
            be = json.loads(l)
            if case_id in (be.get("target_case_ids") or []):
                benign_events.append(_EvalEvent(be["benchmark_event_id"], be["ground_truth_label"], case_id, be["normalized_fields"]))

    preds = [
        ExecutablePredicate(
            selection_id=s["selection_id"],
            field=s["field"],
            operator=PredicateOperator(str(s["operator"]).lower()),
            expected_value=s["value"],
            evidence_ids=list(s.get("evidence_ids") or []),
        )
        for s in (spec_dict.get("selection_conditions") or [])
    ]
    exec_rule = ExecutableRule(
        rule_id=spec_dict.get("rule_id", f"task03-{case_id}"),
        case_id=case_id,
        title=spec_dict.get("title", case_id),
        logsource=spec_dict.get("log_source") or {"category": "process_creation", "product": "windows"},
        predicates=preds,
        condition=ExecutableCondition(
            condition_raw=spec_dict["condition"],
            ast_node=parse_condition(spec_dict["condition"]),
            required_selection_ids=[p.selection_id for p in preds],
        ),
    )

    sied_traces = replay_events(exec_rule, events, _logsource_getter)
    sied_metrics = aggregate_replay_traces(sied_traces)
    exact_hits = [tr["status"] == "MATCH" for tr in sied_traces if variant_by_uid.get(tr["event_id"]) == "EXACT_REPEAT_POSITIVE"]
    unseen_hits = [tr["status"] == "MATCH" for tr in sied_traces if variant_by_uid.get(tr["event_id"]) == "UNSEEN_POSITIVE_VARIANT"]
    sied_metrics["exact_repeat_recall"] = f"{sum(1 for x in exact_hits if x)}/{len(exact_hits)}" if exact_hits else "N/A"
    sied_metrics["unseen_variant_recall"] = f"{sum(1 for x in unseen_hits if x)}/{len(unseen_hits)}" if unseen_hits else "N/A"

    benign_metrics = None
    benign_traces = []
    if benign_events:
        benign_traces = replay_events(exec_rule, benign_events, _logsource_getter)
        benign_metrics = aggregate_replay_traces(benign_traces)

    return {
        "sied_v1_metrics": sied_metrics,
        "sied_v1_traces": sied_traces,
        "benign_robustness_metrics": benign_metrics,
        "benign_robustness_traces": benign_traces,
    }


def _build_pipeline_contexts() -> List[Dict[str, Any]]:
    """Run Stages 1-3 deterministically across all 9 matrix cells (zero LLM calls)."""
    kg_nodes_by_id: Dict[str, Dict[str, Any]] = {}
    for l in (KG_DIR / "runtime_nodes.jsonl").read_text(encoding="utf-8").splitlines():
        if l.strip():
            n = json.loads(l)
            kg_nodes_by_id[n.get("node_id") or n.get("id")] = n

    retriever = SharedDetectionRetrieverV2(CAT_PATH, KG_DIR / "runtime_edges.jsonl")
    contexts: List[Dict[str, Any]] = []

    for cid in DEV_CASES:
        cdir = CASES_DIR / cid
        ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
        gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
        raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])

        s1 = ingest_st1_v2(ticket_id=cid, title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
        s2 = enrich_st2_task02(s1, canonical_entities_path=ROOT / "outputs/canonical_entities.json", kg_nodes_path=KG_DIR / "runtime_nodes.jsonl", kg_edges_path=KG_DIR / "runtime_edges.jsonl")
        q = f"{ticket['title']} {ticket['description']} " + " ".join(
            f"{o.normalized_fields.get('Image', '')} {o.normalized_fields.get('CommandLine', '')} {o.normalized_fields.get('QueryName', '')}"
            for o in s1.structured_observations
        )

        t0 = time.monotonic()
        flat_12 = retriever.retrieve_flat_m2_hybrid(q, top_k=12, require_real_dense=True)
        dt_m2a = round(time.monotonic() - t0, 4)

        m3_res = retrieve_with_kg_task02(retriever=retriever, query_text=q, st2_t02=s2, kg_nodes_by_id=kg_nodes_by_id, flat_top_k=12, max_kg_expand=4, require_real_dense=True)
        k_kg = len(m3_res["kg_discovered"])

        t1 = time.monotonic()
        flat_12_plus_k = retriever.retrieve_flat_m2_hybrid(q, top_k=12 + k_kg, require_real_dense=True)
        dt_m2b = round(time.monotonic() - t1, 4)

        fus_m2a = fuse_v2_research(st1_out=s1, flat_results=flat_12, max_reference_guidance=12)
        fus_m3 = fuse_v2_research(st1_out=s1, flat_results=m3_res["flat_results"], kg_results=m3_res["kg_discovered"], graph_paths=m3_res["graph_paths"], max_reference_guidance=12 + k_kg)
        fus_m2b = fuse_v2_research(st1_out=s1, flat_results=flat_12_plus_k, max_reference_guidance=12 + k_kg)

        assert [r["evidence_id"] for r in fus_m3["reference_guidance"][:12]] == [r["evidence_id"] for r in fus_m2a["reference_guidance"]]
        assert len(fus_m3["reference_guidance"]) == len(fus_m2b["reference_guidance"]) == 12 + k_kg

        for cfg_name, fus_obj, ret_sec in (
            ("M2_A", fus_m2a, dt_m2a),
            ("M3", fus_m3, m3_res["elapsed_seconds"]),
            ("M2_B", fus_m2b, dt_m2b),
        ):
            gb = build_task02_candidates(
                logsource_category=ticket["logsource_category"],
                detection_objective=ticket["description"],
                observed_records=fus_obj["observed_facts"],
                reference_records=fus_obj["reference_guidance"],
            )
            amaps = build_alias_maps(gb, fus_obj)
            c_aliases = list(amaps["candidate_alias_to_id"].keys())
            g_aliases = list(amaps["graph_alias_to_item"].keys())
            schema_dict = build_task03_response_schema(c_aliases, g_aliases)
            user_prompt = build_task03_user_prompt(ticket=ticket, s1_out=s1, fus=fus_obj, gb=gb, alias_maps=amaps)
            req_payload = build_ollama_chat_payload(user_prompt, schema_dict)
            req_bytes = (json.dumps(req_payload, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
            req_sha = _sha256_bytes(req_bytes)
            budget = enforce_context_budget(SYSTEM_PROMPT, user_prompt, schema_dict, num_ctx=RUNTIME_CONFIG["num_ctx"], num_predict=RUNTIME_CONFIG["num_predict"])
            attrs = attribute_task02_predicates(
                gsel_bundle=gb,
                reference_records=fus_obj["reference_guidance"],
                graph_paths=m3_res["graph_paths"] if cfg_name == "M3" else [],
            )
            contexts.append({
                "case_id": cid,
                "config": cfg_name,
                "ticket": ticket,
                "s1": s1,
                "s2": s2,
                "m3_res": m3_res,
                "k_kg": k_kg,
                "fus": fus_obj,
                "gb": gb,
                "amaps": amaps,
                "attrs": attrs,
                "retrieval_seconds": ret_sec,
                "request_payload": req_payload,
                "request_bytes": req_bytes,
                "request_sha256": req_sha,
                "budget": budget,
                "abstention_enforced_by_schema": len(c_aliases) == 0,
            })
    return contexts


def _collect_input_hashes() -> Dict[str, Any]:
    case_hashes: Dict[str, Dict[str, str]] = {}
    for cid in DEV_CASES:
        cdir = CASES_DIR / cid
        case_hashes[cid] = {
            f: _sha256_file(cdir / f)
            for f in ("security_ticket.json", "generation_events.jsonl", "evidence_sources.json", "evaluation_events.jsonl")
        }
    return {
        "catalog_sha256": _sha256_file(CAT_PATH),
        "kg_nodes_sha256": _sha256_file(KG_DIR / "runtime_nodes.jsonl"),
        "kg_edges_sha256": _sha256_file(KG_DIR / "runtime_edges.jsonl"),
        "canonical_entities_sha256": _sha256_file(ROOT / "outputs/canonical_entities.json"),
        "approved_gt_sha256": _sha256_file(BAL_GT_PATH),
        "benign_robustness_cohort_sha256": _sha256_file(BENIGN_EVENTS_PATH),
        "task01_module_sha256": _sha256_file(ROOT / "backend/detection_spec/task01_semantic_refinement.py"),
        "task02_module_sha256": _sha256_file(ROOT / "backend/services/task02_kg_refinement.py"),
        "runner_sha256": _sha256_file(Path(__file__)),
        "tests_sha256": _sha256_file(ROOT / "tests/unit/test_task03_pipeline.py"),
        "gate5_freeze_sha256": _sha256_file(GATE5_FREEZE_ZIP),
        "task01_closure_sha256": _sha256_file(OUT_DIR / "TASK01_CLOSURE_REPORT.md"),
        "task02_acceptance_sha256": _sha256_file(OUT_DIR / "TASK02_FINAL_ACCEPTANCE_REPORT.md"),
        "prep_manifest_sha256": _sha256_file(PREP_MANIFEST_PATH) if PREP_MANIFEST_PATH.exists() else None,
        "cases": case_hashes,
    }


def prepare_final_manifest() -> Dict[str, Any]:
    """Run preflight, persist serialized request payloads, verify <=7 unique requests, and freeze manifest."""
    assert GATE5_FREEZE_ZIP.exists() and _sha256_file(GATE5_FREEZE_ZIP) == GATE5_FREEZE_SHA256, "Gate 5 freeze integrity failed!"
    assert (OUT_DIR / "TASK01_CLOSURE_REPORT.md").exists(), "Task 01 closure missing!"
    assert (OUT_DIR / "TASK02_FINAL_ACCEPTANCE_REPORT.md").exists(), "Task 02 acceptance missing!"

    benign_rows = [json.loads(l) for l in BENIGN_EVENTS_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(benign_rows) == 10, f"Expected 10 benign robustness events, got {len(benign_rows)}"

    REQUESTS_DIR.mkdir(parents=True, exist_ok=True)
    contexts = _build_pipeline_contexts()
    seen_req: Dict[str, str] = {}
    unique_count = 0
    cells_meta: List[Dict[str, Any]] = []

    for c in contexts:
        rsha = c["request_sha256"]
        reused_from = seen_req.get(rsha)
        if reused_from is None:
            seen_req[rsha] = f"{c['case_id']}:{c['config']}"
            unique_count += 1
            (REQUESTS_DIR / f"{rsha}.json").write_bytes(c["request_bytes"])

        cells_meta.append({
            "case_id": c["case_id"],
            "config": c["config"],
            "flat_count": 12 if c["config"] != "M2_B" else 12 + c["k_kg"],
            "kg_admitted_count": c["k_kg"] if c["config"] == "M3" else 0,
            "total_ref_count": len(c["fus"]["reference_guidance"]),
            "candidate_records": len(c["gb"].behavioral_hypotheses),
            "unique_predicates": count_unique_normalized_predicates(c["gb"].behavioral_hypotheses),
            "graph_only_predicates": sum(1 for a in c["attrs"] if a["attribution_class"] == "GRAPH_ONLY"),
            "abstention_enforced_by_schema": c["abstention_enforced_by_schema"],
            "budget": c["budget"],
            "retrieval_seconds": c["retrieval_seconds"],
            "request_payload_sha256": rsha,
            "reuses_identical_input_from": reused_from,
        })

    if unique_count > MAX_UNIQUE_LIVE_REQUESTS:
        raise RuntimeError(f"Unique request count {unique_count} exceeds authorized maximum {MAX_UNIQUE_LIVE_REQUESTS}!")

    syn06_hashes = {c["request_payload_sha256"] for c in cells_meta if c["case_id"] == "syn_06_dns_dga_beacon"}
    assert len(syn06_hashes) == 1, f"SYN06 request payloads are not identical across configs: {syn06_hashes}"

    manifest = {
        "task": "TASK03_FINAL_EXECUTION_MANIFEST",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "llm_inference_executed": 0,
        "runtime_config": RUNTIME_CONFIG,
        "total_matrix_cells": len(cells_meta),
        "unique_live_requests_required": unique_count,
        "deduplicated_cells": len(cells_meta) - unique_count,
        "syn06_identical_payload_verified": True,
        "benign_robustness_event_count": len(benign_rows),
        "input_hashes": _collect_input_hashes(),
        "request_payload_hashes": {v: k for k, v in seen_req.items()},
        "cells": cells_meta,
    }
    FINAL_MANIFEST_PATH.write_bytes((json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
    return manifest


def _call_ollama_once(req_bytes: bytes) -> Dict[str, Any]:
    req = urllib.request.Request(
        RUNTIME_CONFIG["endpoint"],
        data=req_bytes,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=RUNTIME_CONFIG["http_timeout_seconds"]) as resp:
            raw_body = resp.read().decode("utf-8")
        dt = round(time.monotonic() - t0, 3)
        parsed_resp = json.loads(raw_body)
        return {
            "transport_status": "OK",
            "inference_latency_seconds": dt,
            "prompt_eval_count": parsed_resp.get("prompt_eval_count"),
            "eval_count": parsed_resp.get("eval_count"),
            "done_reason": parsed_resp.get("done_reason"),
            "content": (parsed_resp.get("message") or {}).get("content", ""),
            "raw_response": parsed_resp,
        }
    except (TimeoutError, socket.timeout) as exc:
        return {"transport_status": "TIMEOUT", "inference_latency_seconds": round(time.monotonic() - t0, 3), "error": str(exc), "content": ""}
    except urllib.error.URLError as exc:
        status = "TIMEOUT" if isinstance(exc.reason, (TimeoutError, socket.timeout)) else "TRANSPORT_ERROR"
        return {"transport_status": status, "inference_latency_seconds": round(time.monotonic() - t0, 3), "error": str(exc), "content": ""}
    except Exception as exc:
        return {"transport_status": "TRANSPORT_ERROR", "inference_latency_seconds": round(time.monotonic() - t0, 3), "error": str(exc), "content": ""}


def execute_authorized_live_batch(expected_manifest_sha256: str) -> None:
    if not FINAL_MANIFEST_PATH.exists():
        raise SystemExit("LIVE EXECUTION BLOCKED: TASK03_FINAL_EXECUTION_MANIFEST.json missing.")
    actual_sha = _sha256_file(FINAL_MANIFEST_PATH)
    if actual_sha != expected_manifest_sha256:
        raise SystemExit(f"LIVE EXECUTION BLOCKED: Manifest SHA-256 mismatch: {actual_sha} != {expected_manifest_sha256}")

    frozen = json.loads(FINAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    if frozen.get("unique_live_requests_required", 99) > MAX_UNIQUE_LIVE_REQUESTS:
        raise SystemExit("LIVE EXECUTION BLOCKED: Unique request count exceeds 7.")
    if frozen.get("input_hashes") != _collect_input_hashes():
        raise SystemExit("LIVE EXECUTION BLOCKED: Input file hashes changed since manifest freeze.")

    verify_ollama_model_digest(
        tags_endpoint=RUNTIME_CONFIG["tags_endpoint"],
        model=RUNTIME_CONFIG["model"],
        pinned_digest=RUNTIME_CONFIG["pinned_model_digest"],
    )

    RESPONSES_DIR.mkdir(parents=True, exist_ok=True)
    SPECS_DIR.mkdir(parents=True, exist_ok=True)
    YAMLS_DIR.mkdir(parents=True, exist_ok=True)
    TRACES_DIR.mkdir(parents=True, exist_ok=True)

    contexts = _build_pipeline_contexts()
    # Verify regenerated request hashes match frozen manifest
    for c, fc in zip(contexts, frozen["cells"]):
        assert c["request_sha256"] == fc["request_payload_sha256"], f"Payload drift on {c['case_id']}:{c['config']}"

    live_cells: List[Dict[str, Any]] = []
    event_replay_doc: Dict[str, Any] = {}
    kg_contrib_rows: List[Dict[str, Any]] = []
    benign_rows_out: List[Dict[str, Any]] = []
    paired_rows: List[Dict[str, Any]] = []

    seen_live_sha: Dict[str, str] = {}
    for c in contexts:
        cid, cfg, rsha = c["case_id"], c["config"], c["request_sha256"]
        cell_key = f"{cid}__{cfg}"
        resp_file = RESPONSES_DIR / f"{rsha}.json"

        is_reused_cell = rsha in seen_live_sha
        if not is_reused_cell:
            seen_live_sha[rsha] = cell_key

        if resp_file.exists():
            resp_rec = json.loads(resp_file.read_text(encoding="utf-8"))
            response_origin = f"REUSED_FROM:{seen_live_sha[rsha]}" if is_reused_cell else "CACHED_COMPLETED_REQUEST"
        else:
            print(f"[TASK03 LIVE] Calling Ollama for {cell_key} (sha={rsha[:12]})...", flush=True)
            resp_rec = _call_ollama_once(c["request_bytes"])
            resp_file.write_text(json.dumps(resp_rec, indent=2, ensure_ascii=False), encoding="utf-8", newline="\n")
            response_origin = "LIVE_CALL"

        if resp_rec["transport_status"] != "OK":
            pipe_res = {
                "overall_status": resp_rec["transport_status"],
                "decision_valid": False,
                "abstained": False,
                "failure_category": resp_rec["transport_status"],
                "materialization_status": "NOT_RUN",
                "c0_v2_accepted": False,
                "objective_screening_status": "NOT_RUN",
                "narrative_audit_status": "NOT_RUN",
                "canonicalization_status": "NOT_RUN",
                "validator_status": "NOT_RUN",
                "compilation_status": "NOT_RUN",
                "pysigma_status": "NOT_RUN",
                "orig_predicate_count": 0,
                "orig_branch_count": 0,
                "canonical_predicate_count": 0,
                "canonical_branch_count": 0,
                "selected_predicates": [],
                "graph_supported_selected_predicates": 0,
                "graph_supported_compiled_predicates": 0,
                "errors": [resp_rec.get("error", resp_rec["transport_status"])],
            }
        else:
            pipe_res = verify_and_compile_task03_decision(
                ticket=c["ticket"],
                s1_out=c["s1"],
                fus=c["fus"],
                gb=c["gb"],
                alias_maps=c["amaps"],
                decision_content_str=resp_rec["content"],
                attrs=c["attrs"],
            )

        replay_res = None
        if pipe_res["overall_status"] == "SUCCEEDED" and pipe_res["final_spec_dict"] and pipe_res["sigma_yaml"]:
            (SPECS_DIR / f"{cell_key}.json").write_text(json.dumps(pipe_res["final_spec_dict"], indent=2), encoding="utf-8", newline="\n")
            (YAMLS_DIR / f"{cell_key}.yml").write_text(pipe_res["sigma_yaml"], encoding="utf-8", newline="\n")
            replay_res = replay_task03_rule(case_id=cid, spec_dict=pipe_res["final_spec_dict"], include_benign_robustness=True)
            event_replay_doc[cell_key] = replay_res

        (TRACES_DIR / f"{cell_key}_trace.json").write_text(json.dumps({"response": resp_rec, "pipeline": pipe_res}, indent=2, default=str), encoding="utf-8", newline="\n")

        sied_cm = replay_res["sied_v1_metrics"]["confusion_matrix"] if replay_res else None
        sied_m = replay_res["sied_v1_metrics"]["metrics"] if replay_res else None
        ben_cm = replay_res["benign_robustness_metrics"]["confusion_matrix"] if (replay_res and replay_res.get("benign_robustness_metrics")) else None

        paired_rows.append({
            "case_id": cid,
            "config": cfg,
            "response_origin": response_origin,
            "request_sha256": rsha,
            "candidate_records": len(c["gb"].behavioral_hypotheses),
            "decision_valid": pipe_res["decision_valid"],
            "abstained": pipe_res["abstained"],
            "overall_status": pipe_res["overall_status"],
            "failure_category": pipe_res.get("failure_category") or "NONE",
            "objective_screening_status": pipe_res["objective_screening_status"],
            "narrative_audit_status": pipe_res["narrative_audit_status"],
            "orig_pred_branch": f"{pipe_res['orig_predicate_count']}/{pipe_res['orig_branch_count']}",
            "canon_pred_branch": f"{pipe_res['canonical_predicate_count']}/{pipe_res['canonical_branch_count']}",
            "c0_v2_accepted": pipe_res["c0_v2_accepted"],
            "validator_status": pipe_res["validator_status"],
            "compilation_status": pipe_res["compilation_status"],
            "pysigma_status": pipe_res["pysigma_status"],
            "tp": sied_cm["tp"] if sied_cm else "N/A",
            "fp": sied_cm["fp"] if sied_cm else "N/A",
            "tn": sied_cm["tn"] if sied_cm else "N/A",
            "fn": sied_cm["fn"] if sied_cm else "N/A",
            "precision": round(sied_m["precision"], 4) if (sied_m and sied_m.get("precision") is not None) else "N/A",
            "recall": round(sied_m["recall"], 4) if (sied_m and sied_m.get("recall") is not None) else "N/A",
            "f1": round(sied_m["f1"], 4) if (sied_m and sied_m.get("f1") is not None) else "N/A",
            "exact_repeat_recall": replay_res["sied_v1_metrics"]["exact_repeat_recall"] if replay_res else "N/A",
            "unseen_variant_recall": replay_res["sied_v1_metrics"]["unseen_variant_recall"] if replay_res else "N/A",
            "prompt_eval_tokens": resp_rec.get("prompt_eval_count"),
            "output_tokens": resp_rec.get("eval_count"),
            "done_reason": resp_rec.get("done_reason"),
            "retrieval_seconds": c["retrieval_seconds"],
            "inference_latency_seconds": resp_rec.get("inference_latency_seconds"),
        })

        kg_contrib_rows.append({
            "case_id": cid,
            "config": cfg,
            "flat_count": 12 if cfg != "M2_B" else 12 + c["k_kg"],
            "graph_discovered_compatible_analytics": c["k_kg"] if cfg == "M3" else 0,
            "graph_only_candidate_predicates": sum(1 for a in c["attrs"] if a["attribution_class"] == "GRAPH_ONLY"),
            "both_flat_and_graph_candidate_predicates": sum(1 for a in c["attrs"] if a["attribution_class"] == "BOTH"),
            "graph_evidence_cited_count": len(pipe_res.get("llm_cited_graph_evidence_ids") or []),
            "graph_supported_selected_predicates": pipe_res["graph_supported_selected_predicates"],
            "graph_supported_compiled_predicates": pipe_res["graph_supported_compiled_predicates"],
            "overall_status": pipe_res["overall_status"],
        })

        benign_rows_out.append({
            "case_id": cid,
            "config": cfg,
            "overall_status": pipe_res["overall_status"],
            "benign_events_evaluated": replay_res["benign_robustness_metrics"]["evaluated_events"] if (replay_res and replay_res.get("benign_robustness_metrics")) else 0,
            "benign_fp": ben_cm["fp"] if ben_cm else "N/A",
            "benign_tn": ben_cm["tn"] if ben_cm else "N/A",
        })

        live_cells.append({
            "case_id": cid,
            "config": cfg,
            "response_origin": response_origin,
            "request_sha256": rsha,
            "response_summary": {k: v for k, v in resp_rec.items() if k != "raw_response"},
            "pipeline_result": pipe_res,
            "replay_summary": {
                "sied_v1_metrics": replay_res["sied_v1_metrics"] if replay_res else None,
                "benign_robustness_metrics": replay_res["benign_robustness_metrics"] if replay_res else None,
            },
        })

    for fname, rows in (
        ("TASK03_PAIRED_EXPERIMENT_RESULTS.csv", paired_rows),
        ("TASK03_KG_CONTRIBUTION_MATRIX.csv", kg_contrib_rows),
        ("TASK03_BENIGN_ROBUSTNESS_RESULTS.csv", benign_rows_out),
    ):
        with (OUT_DIR / fname).open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    (OUT_DIR / "TASK03_EVENT_LEVEL_REPLAY.json").write_text(json.dumps(event_replay_doc, indent=2), encoding="utf-8", newline="\n")
    (OUT_DIR / "TASK03_LIVE_RESULTS.json").write_text(
        json.dumps({"manifest_sha256": actual_sha, "runtime_config": RUNTIME_CONFIG, "cells": live_cells}, indent=2, default=str),
        encoding="utf-8",
        newline="\n",
    )
    print("TASK03_LIVE_EXECUTION_OK", "cells=" + str(len(live_cells)), "unique_requests=" + str(len(seen_live_sha)))


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 03 Integrated Experimental Runner")
    parser.add_argument("--mode", choices=["preflight", "execute"], default="preflight")
    parser.add_argument("--authorize-live-task03", action="store_true")
    parser.add_argument("--expected-manifest-sha256", default="")
    args = parser.parse_args()

    if args.mode == "execute":
        if not args.authorize_live_task03 or not args.expected_manifest_sha256:
            raise SystemExit("LIVE EXECUTION BLOCKED: Explicit authorization and manifest SHA-256 required.")
        execute_authorized_live_batch(args.expected_manifest_sha256)
        return

    manifest = prepare_final_manifest()
    print(
        "TASK03_FINAL_PREFLIGHT_OK",
        "manifest_sha256=" + _sha256_file(FINAL_MANIFEST_PATH),
        "unique_requests=" + str(manifest["unique_live_requests_required"]),
    )


if __name__ == "__main__":
    main()
