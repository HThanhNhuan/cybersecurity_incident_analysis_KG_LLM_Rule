"""Task 03I-A P16-R & P17-R: Behavioral Requirement Coverage & Branch Analysis.

Derives behavioral requirements strictly from permitted generation inputs
(ticket description, authorized observations, and grounded candidate registry).
Never accesses evaluation labels/events and never uses case-ID-specific rules.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from backend.detection_spec.gsel_v2 import GselV2GroundingBundle
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.services.task03e_recovery import extract_task03e_tokens

TASK03I_BEHAVIORAL_VERSION = "task03i_behavioral_coverage_v1"

_EXE_RE = re.compile(r"\b[a-z0-9_-]+\.exe\b", re.IGNORECASE)
_FLAG_RE = re.compile(r"(?:^|\s)([/-][a-z0-9_-]{1,20})\b", re.IGNORECASE)
_EXT_RE = re.compile(r"\.(?:dll|sct|hta|dmp|bat|vbs|ps1|lnk)\b", re.IGNORECASE)
_PATH_RE = re.compile(r"(?:\\\\|\\[A-Za-z0-9_.\- ]+)+\\?")


def _classify_token_dimension(tok: str) -> str:
    tl = tok.lower()
    if tl.endswith(".exe") and tl not in {"lsass.exe"}:
        return "ACTOR_PROCESS"
    if tl.startswith(("/", "-")) or tl in {"download", "transfer", "add rule", "advfirewall", "firewall", "shadowcopy delete"}:
        return "ACTION_MECHANISM"
    if "\\" in tl or tl.startswith(".") or tl.endswith((".dll", ".sct", ".hta", ".dmp", ".bat", ".exe")):
        return "TARGET_OBJECT"
    return "ARGUMENTS_MARKERS"


def _token_in_observed_telemetry(tok: str, observed_facts: List[Dict[str, Any]]) -> Optional[str]:
    tl = tok.lower().strip("\\")
    for obs in observed_facts:
        nf = obs.get("normalized_fields") or {}
        blob = " ".join(str(v) for v in nf.values()).lower()
        if tl and tl in blob:
            return str(obs.get("evidence_id") or "")
    return None


def extract_behavioral_requirements(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
) -> Dict[str, Any]:
    """Derive behavioral requirements strictly from permitted generation inputs."""
    desc = str(ticket.get("description") or "")
    ls_cat = str(ticket.get("logsource_category") or "")
    obs_facts = fus.get("observed_facts") or []
    hyps = gsel_bundle.behavioral_hypotheses

    tokens = extract_task03e_tokens(desc)
    # Also capture explicit .exe or flag tokens if missed by 2-gram extractor
    for pat in (_EXE_RE, _FLAG_RE, _EXT_RE):
        for m in pat.finditer(desc):
            val = m.group(1) if pat is _FLAG_RE else m.group(0)
            if val.lower() not in {t.lower() for t in tokens}:
                tokens.append(val)

    requirements: List[Dict[str, Any]] = [
        {
            "requirement_id": "req_logsource",
            "dimension": "LOGSOURCE_SEMANTICS",
            "token": ls_cat,
            "source_ref": "ticket.logsource_category",
            "evidence_span": ls_cat,
            "required": True,
            "observed_evidence_id": obs_facts[0].get("evidence_id") if obs_facts else None,
            "compatible_candidate_ids": [h.candidate_id for h in hyps if h.logsource_category == ls_cat],
            "uncertainty_status": "RESOLVED" if obs_facts else "UNRESOLVED",
            "evidence_limitations": None if obs_facts else "No authorized observations for logsource.",
        }
    ]

    for idx, tok in enumerate(tokens, start=1):
        dim = _classify_token_dimension(tok)
        obs_ev_id = _token_in_observed_telemetry(tok, obs_facts)
        tl = tok.lower().strip("\\")
        compat_cids = [
            h.candidate_id
            for h in hyps
            if tl in h.value.lower() or (tl.endswith(".exe") and h.field.lower() == "image" and tl in h.value.lower())
        ]
        if obs_ev_id is None:
            uncertainty = "UNRESOLVED_NOT_IN_OBSERVED_TELEMETRY"
            lim = f"Token '{tok}' appears in incident description but not in normalized observed telemetry."
        elif not compat_cids:
            uncertainty = "UNRESOLVED_NO_GROUNDED_CANDIDATE"
            lim = f"Token '{tok}' observed in '{obs_ev_id}' but has no grounded candidate in canonical registry."
        else:
            uncertainty = "RESOLVED"
            lim = None

        requirements.append({
            "requirement_id": f"req_{idx:02d}",
            "dimension": dim,
            "token": tok,
            "source_ref": "ticket.description",
            "evidence_span": tok,
            "required": True,
            "observed_evidence_id": obs_ev_id,
            "compatible_candidate_ids": compat_cids,
            "uncertainty_status": uncertainty,
            "evidence_limitations": lim,
        })

    resolved_reqs = [r for r in requirements if r["uncertainty_status"] == "RESOLVED"]
    unresolved_reqs = [r for r in requirements if r["uncertainty_status"] != "RESOLVED"]
    return {
        "module_version": TASK03I_BEHAVIORAL_VERSION,
        "case_id": ticket.get("case_id"),
        "requirements": requirements,
        "resolved_count": len(resolved_reqs),
        "unresolved_count": len(unresolved_reqs),
        "all_core_requirements_candidate_supported": len(unresolved_reqs) == 0 and len(hyps) > 0,
    }


def evaluate_spec_branch_coverage(
    *,
    req_bundle: Dict[str, Any],
    spec_dict: Dict[str, Any],
) -> Dict[str, Any]:
    """Evaluate behavioral requirement coverage for every parsed DNF branch of a compiled spec."""
    sel_by_id = {str(s.get("selection_id") or ""): s for s in (spec_dict.get("selection_conditions") or [])}
    ls_cat = str((spec_dict.get("log_source") or {}).get("category") or "")
    cond = str(spec_dict.get("condition") or "")
    try:
        dnf_branches = _ast_to_dnf(parse_condition(cond))
    except Exception:
        dnf_branches = []

    reqs = req_bundle.get("requirements") or []
    branch_results: List[Dict[str, Any]] = []

    for b_idx, branch in enumerate(dnf_branches):
        covered: List[str] = []
        missing: List[str] = []
        unresolved: List[str] = []
        branch_preds = [sel_by_id[sid] for sid in branch if sid in sel_by_id]

        for r in reqs:
            rid = r["requirement_id"]
            if r["dimension"] == "LOGSOURCE_SEMANTICS":
                if ls_cat == r["token"]:
                    covered.append(rid)
                else:
                    missing.append(rid)
                continue

            tok_l = str(r["token"] or "").lower().strip("\\")
            matched = any(tok_l in str(p.get("value") or "").lower() for p in branch_preds)
            if matched:
                covered.append(rid)
            elif r["uncertainty_status"] != "RESOLVED":
                unresolved.append(f"{rid}:{r['token']}({r['uncertainty_status']})")
            else:
                missing.append(f"{rid}:{r['token']}")

        branch_results.append({
            "branch_index": b_idx,
            "selection_ids": list(branch),
            "predicates": [f"{p['field']} {p['operator']} {p['value']}" for p in branch_preds],
            "covered_requirements": covered,
            "missing_resolved_requirements": missing,
            "unresolved_requirements": unresolved,
            "all_resolved_requirements_covered": len(missing) == 0,
            "all_requirements_covered_including_unresolved": len(missing) == 0 and len(unresolved) == 0,
        })

    return {
        "branch_count": len(branch_results),
        "branches": branch_results,
        "any_branch_covers_all_resolved": any(b["all_resolved_requirements_covered"] for b in branch_results),
        "all_branches_cover_all_resolved": bool(branch_results) and all(b["all_resolved_requirements_covered"] for b in branch_results),
        "all_branches_cover_all_including_unresolved": bool(branch_results) and all(b["all_requirements_covered_including_unresolved"] for b in branch_results),
    }
