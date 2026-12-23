"""FINAL-02 Researcher Review Closure Preparation (Additive, 0 LLM calls).

Preserves all existing FINAL-01, FINAL-02, E2, and Task 04A-04B artifacts.
Generates:
- FINAL02_INSTANCE_GROUNDING_AND_OBJECTIVE_REVIEW.csv
- FINAL02_BEHAVIORAL_INFORMATION_LOSS_MATRIX.csv
- FINAL02_RESEARCHER_DECISION_SHEET.csv
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.run_task03j_e1_benchmark import build_all_48_task03j_e1_cells

FINAL01_DIR = ROOT / "docs" / "research_finalization" / "final01_comparative_evaluation"
FINAL02_DIR = ROOT / "docs" / "research_finalization" / "final02_semantic_review"
TASK04A_DIR = ROOT / "docs" / "research_refinement" / "task04a_deterministic_baseline"
E2_CKPT_DIR = ROOT / "docs" / "research_refinement" / "task03j_e2_closure_runs" / "e944ef14ed95" / "checkpoints"

# Missing mandatory/context qualifiers to trace across pipeline stages
QUALIFIERS_TO_TRACE: List[Tuple[str, str, List[str]]] = [
    ("pub_01_otrf_bitsadmin_download", "remote URL (https://) and Temp/.ps1 destination", ["https", "temp", ".ps1", "bitsadmin1_flag"]),
    ("pub_02_otrf_netsh_firewall", "rule modification verb (add/allow) and port 450", ["add", "allow", "450", "localport"]),
    ("pub_03_otrf_esentutl_sam_copy", "/vss shadow copy switch and SAM hive target", ["vss", "sam"]),
    ("pub_05_splunk_schtasks", "malicious persistence intent (task payload/TR/SC)", ["weber0.js", "minute", "/tr", "/sc"]),
    ("pub_06_otrf_registry_run_key", "exact HKLM hive and \\Updater key/value name", ["updater", "hklm"]),
    ("pub_08_splunk_rundll32_temp_dll", "AppData\\Local\\Temp directory qualifier", ["temp", "appdata"]),
    ("syn_02_mshta_remote_hta", "remote URL scheme (http:// / https://)", ["http://", "https://", "http"]),
    ("syn_03_regsvr32_squiblydoo", "scrobj.dll and /i:http(s) .sct scriptlet indicators", ["scrobj", ".sct", "/i:", "http"]),
    ("syn_04_lsass_procdump", "procdump64.exe binary variant (obs-syn04_gen_02)", ["procdump64"]),
    ("syn_07_startup_folder_drop", "wscript.exe script-engine branch (obs-syn07_gen_01)", ["wscript"]),
]


def _earliest_loss_stage(
    *,
    cell: Dict[str, Any],
    tokens: List[str],
    compiled_pred_values: List[str],
    selected_pred_values: List[str],
) -> Tuple[str, str]:
    """Trace earliest stage where a qualifier is lost using actual frozen artifacts."""
    all_vals_comp = " ".join(v.lower() for v in compiled_pred_values)
    if any(t in all_vals_comp for t in tokens):
        return "NOT_LOST", "Present in compiled Sigma predicates."

    # 1. Check Ticket + Authorized Observations
    obs_text = json.dumps(cell["fus"].get("observed_facts") or [], ensure_ascii=False).lower()
    tkt_text = (str(cell["ticket"].get("title") or "") + " " + str(cell["ticket"].get("description") or "")).lower()
    in_obs = any(t in obs_text or t in tkt_text for t in tokens)
    if not in_obs:
        return "TICKET_AND_OBSERVATIONS", "Qualifier not observable in ticket or authorized observations."

    # 2. Check Deterministic Requirement Extraction (req_bundle)
    reqs_text = " ".join(str(r.source_text_span or "").lower() for r in cell["req_bundle"].requirements)
    in_reqs = any(t in reqs_text for t in tokens)

    # 3. Check Candidate Construction (gb.behavioral_hypotheses)
    cands = cell["gb"].behavioral_hypotheses
    matching_cands = [h for h in cands if any(t in str(h.value or "").lower() for t in tokens)]
    in_cands = bool(matching_cands)

    # 4. Check Requirement Mapping
    mapped_cids = {
        mc.get("candidate_id") or mc.get("alias")
        for mp in (cell["req_map"].get("mappings") or [])
        for mc in (mp.get("matched_candidates") or [])
    }
    in_mapping = any(
        (h.candidate_id in mapped_cids or any(t in str(h.value or "").lower() for t in tokens))
        for h in matching_cands
    ) if (in_reqs and in_cands) else False

    # 5. Check Selection
    all_vals_sel = " ".join(v.lower() for v in selected_pred_values)
    in_sel = any(t in all_vals_sel for t in tokens)

    if not in_reqs and not in_cands:
        return "DETERMINISTIC_REQUIREMENT_EXTRACTION_AND_CANDIDATE_CONSTRUCTION", "Present in ticket/observations, but neither extracted into req_bundle nor built as a candidate."
    if not in_reqs and in_cands:
        return "DETERMINISTIC_REQUIREMENT_EXTRACTION", f"Candidate exists ({[(h.field, h.value) for h in matching_cands]}), but qualifier was omitted by deterministic requirement extraction (and not selected)."
    if in_reqs and not in_cands:
        return "CANDIDATE_CONSTRUCTION", "Extracted as requirement, but no matching candidate exists in GselV2 bundle."
    if in_cands and not in_sel:
        return "SELECTION", f"Candidate available ({[(h.field, h.value) for h in matching_cands]}), but omitted during selection."
    if in_sel:
        return "VERIFICATION_OR_COMPILATION", "Selected initially, but dropped/rejected prior to final compilation."
    if not in_mapping:
        return "REQUIREMENT_MAPPING", "Extracted and candidate present, but unmapped."
    return "UNRESOLVED", "Could not determine stage."


def main() -> None:
    all_48 = build_all_48_task03j_e1_cells()
    cell_by_key = {f"{c['case_id']}__{c['config']}": c for c in all_48}

    sem_57 = list(csv.DictReader((FINAL01_DIR / "FINAL01_SEMANTIC_REVIEW_REGISTER.csv").open("r", encoding="utf-8")))
    ass_57 = {
        (r["config"], r["case_id"]): r
        for r in csv.DictReader((FINAL02_DIR / "FINAL02_57_RULE_SEMANTIC_ASSESSMENTS.csv").open("r", encoding="utf-8"))
    }
    grps = list(csv.DictReader((FINAL02_DIR / "FINAL02_DISTINCT_RULE_GROUPS.csv").open("r", encoding="utf-8")))
    reg_80 = list(csv.DictReader((FINAL02_DIR / "FINAL02_80_CELL_SEMANTIC_OUTCOME_REGISTER.csv").open("r", encoding="utf-8")))

    # 1. Instance-level Grounding & Objective Review for all 57 compiled rules
    inst_rows: List[Dict[str, Any]] = []
    sel_vals_by_cell: Dict[Tuple[str, str], List[str]] = {}
    comp_vals_by_cell: Dict[Tuple[str, str], List[str]] = {}

    for r in sem_57:
        cfg = r["config"]
        cid = r["case_id"]
        src_cfg = "M2_A" if cfg == "D-A" else ("M3" if cfg == "D-G" else cfg)
        cell = cell_by_key[f"{cid}__{src_cfg}"]
        spec = json.loads(r["final_spec_json"])
        dec = json.loads(r["selection_decision_json"])
        obs_ids = {str(o.get("evidence_id") or "") for o in (cell["fus"].get("observed_facts") or [])}
        ref_ids = {str(rf.get("evidence_id") or "") for rf in (cell["fus"].get("reference_guidance") or [])}
        auth_ids = obs_ids | ref_ids

        if cfg in ("D-A", "D-G"):
            fdec = json.loads((TASK04A_DIR / "frozen_decisions" / f"{cfg}__{cid}.json").read_text(encoding="utf-8"))
            ev = fdec["downstream_eval"]
        else:
            ev = json.loads((E2_CKPT_DIR / f"{cid}__{cfg}.json").read_text(encoding="utf-8"))["result"]

        c0_ok = bool(ev.get("c0_accepted"))
        beh = ev.get("behavioral_verification") or {}
        obj_cons = str(beh.get("generated_objective_consistency") or "UNRESOLVED")
        det_obj = str(spec.get("detection_objective") or dec.get("detection_objective") or "")

        conds = spec.get("selection_conditions") or []
        comp_vals_by_cell[(cfg, cid)] = [str(sc.get("value") or "") for sc in conds]
        alias_to_cid = cell["alias_maps"].get("candidate_alias_to_id") or {}
        cand_by_id = {h.candidate_id: h for h in cell["gb"].behavioral_hypotheses}
        sel_vals_by_cell[(cfg, cid)] = [
            str(cand_by_id[alias_to_cid[al]].value)
            for al in (dec.get("selected_aliases") or [])
            if al in alias_to_cid and alias_to_cid[al] in cand_by_id
        ]

        ungrounded_eids: List[str] = []
        obs_cited = 0
        ref_cited = 0
        for sc in conds:
            for eid in (sc.get("evidence_ids") or []):
                if eid in obs_ids:
                    obs_cited += 1
                elif eid in ref_ids:
                    ref_cited += 1
                else:
                    ungrounded_eids.append(eid)

        inst_grounding_status = (
            "SATISFIED" if (c0_ok and not ungrounded_eids and obs_cited > 0)
            else "PARTIALLY_SATISFIED" if (c0_ok and not ungrounded_eids)
            else "NOT_SATISFIED"
        )
        inst_obj_status = (
            "SATISFIED" if obj_cons == "CONSISTENT"
            else "UNRESOLVED" if obj_cons == "UNRESOLVED"
            else "PARTIALLY_SATISFIED"
        )
        a57 = ass_57[(cfg, cid)]
        inst_rows.append({
            "config": cfg,
            "case_id": cid,
            "group_id": a57["group_id"],
            "c0_accepted": c0_ok,
            "generated_objective_consistency": obj_cons,
            "detection_objective_text": det_obj,
            "compiled_predicate_count": len(conds),
            "observed_evidence_citations": obs_cited,
            "reference_evidence_citations": ref_cited,
            "ungrounded_evidence_ids": " | ".join(ungrounded_eids) if ungrounded_eids else "NONE",
            "instance_evidence_grounding": inst_grounding_status,
            "instance_objective_consistency": inst_obj_status,
            "sel_flat_only": a57["sel_flat_only"],
            "sel_both": a57["sel_both"],
            "comp_flat_only": a57["comp_flat_only"],
            "comp_both": a57["comp_both"],
            "researcher_acceptance": "PENDING_RESEARCHER_REVIEW",
        })

    # 2. Behavioral Information Loss Matrix across all 5 configs for the 10 qualifier targets
    loss_rows: List[Dict[str, Any]] = []
    for cid, qdesc, tokens in QUALIFIERS_TO_TRACE:
        for cfg in ("D-A", "D-G", "M2_A", "M3", "M2_B"):
            src_cfg = "M2_A" if cfg == "D-A" else ("M3" if cfg == "D-G" else cfg)
            cell = cell_by_key[f"{cid}__{src_cfg}"]
            comp_vals = comp_vals_by_cell.get((cfg, cid), [])
            sel_vals = sel_vals_by_cell.get((cfg, cid), [])
            if not comp_vals:
                stage, detail = "NOT_COMPILED_REJECTED_OR_ABSTAINED", "Cell did not compile a final Sigma rule."
            else:
                stage, detail = _earliest_loss_stage(
                    cell=cell, tokens=tokens, compiled_pred_values=comp_vals, selected_pred_values=sel_vals
                )
            loss_rows.append({
                "case_id": cid,
                "config": cfg,
                "missing_qualifier": qdesc,
                "earliest_loss_stage": stage,
                "evidence_detail": detail,
            })

    # 3. Researcher Decision Sheet (all 15 groups + corrected non-compiled cell status summary)
    # Apply Section 1 ambiguity resolutions transparently as PROPOSED values (researcher acceptance still PENDING)
    ambiguity_notes = {
        "G05": ("PARTIAL", "OVERLY_BROAD", "Both /d and /y co-occur in a single command (obs-pub03_gen_01) rather than distinct incidents; M3's (/d OR /y) expansion still omits /vss and SAM."),
        "G07": ("PARTIAL", "OVERLY_BROAD", "registry_event telemetry implies modification, but omits \\Updater value name and HKLM hive."),
        "G08": ("FULL", "APPROPRIATE", "Faithfully matches ticket's -Exec bypass -enc syntax; does not generalize to -EncodedCommand variants."),
        "G10": ("FULL", "APPROPRIATE", "Faithfully captures observable certutil -decode action; malicious intent is not directly observable in process CLI."),
        "G11": ("PARTIAL", "MIXED_SCOPE", "Broadened by omitting http:// (matches local .hta) AND narrowed/missed against remote non-.hta URLs -> MIXED_SCOPE warranted."),
        "G13": ("PARTIAL", "OVERLY_NARROW", "Restrictive on procdump.exe (omits procdump64.exe from obs-syn04_gen_02); no broadening beyond ticket."),
        "G15": ("PARTIAL", "OVERLY_NARROW", "file_event implies drop, but omits wscript.exe branch (obs-syn07_gen_01)."),
    }
    decision_rows: List[Dict[str, Any]] = []
    for g in grps:
        gid = g["group_id"]
        if gid in ambiguity_notes:
            p_align, p_scope, unc = ambiguity_notes[gid]
        else:
            p_align = g["behavioral_alignment_provisional"]
            p_scope = g["detection_scope_provisional"]
            unc = "Pending researcher verification of source evidence vs. compiled YAML."
        decision_rows.append({
            "item_type": "SEMANTIC_GROUP",
            "group_or_status_id": gid,
            "case_id": g["case_id"],
            "configurations": g["configurations_sharing_logic"],
            "proposed_behavioral_alignment": p_align,
            "proposed_detection_scope": p_scope,
            "supporting_evidence": g["normalized_dnf"],
            "remaining_uncertainty": unc,
            "researcher_decision": "PENDING_RESEARCHER_REVIEW",
            "researcher_correction": "",
            "acceptance_status": "PENDING_RESEARCHER_REVIEW",
        })

    # Non-compiled cell statuses (corrected per Section 3: never mark rejected/abstained as UNSUPPORTED)
    non_comp = [r for r in reg_80 if r["compiled_sigma"] != "True"]
    for r in non_comp:
        sem_status = (
            "NOT_APPLICABLE_NEGATIVE_CONTROL"
            if r["case_role"] != "POSITIVE_CASE"
            else "NOT_EVALUATED_NO_RULE"
        )
        decision_rows.append({
            "item_type": "NON_COMPILED_CELL",
            "group_or_status_id": f"{r['config']}__{r['case_id']}",
            "case_id": r["case_id"],
            "configurations": r["config"],
            "proposed_behavioral_alignment": sem_status,
            "proposed_detection_scope": sem_status,
            "supporting_evidence": f"terminal_outcome={r['terminal_outcome']}; overall_status={r['overall_status']}",
            "remaining_uncertainty": "No compiled Sigma rule produced; preserved original terminal outcome.",
            "researcher_decision": "PENDING_RESEARCHER_REVIEW",
            "researcher_correction": "",
            "acceptance_status": sem_status,
        })

    def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    _write_csv(FINAL02_DIR / "FINAL02_INSTANCE_GROUNDING_AND_OBJECTIVE_REVIEW.csv", inst_rows)
    _write_csv(FINAL02_DIR / "FINAL02_BEHAVIORAL_INFORMATION_LOSS_MATRIX.csv", loss_rows)
    _write_csv(FINAL02_DIR / "FINAL02_RESEARCHER_DECISION_SHEET.csv", decision_rows)
    print("Generated 3 closure CSVs:", len(inst_rows), "instances,", len(loss_rows), "loss rows,", len(decision_rows), "decision rows")


if __name__ == "__main__":
    main()
