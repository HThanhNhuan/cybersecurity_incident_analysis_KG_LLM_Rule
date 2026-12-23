"""E3-04-R2 Offline Evaluation & Corrected Ten-Qualifier Feasibility Runner (ZERO LLM calls)."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

E3_ROOT = Path(r"C:\CT502H\sigmagen-e3-research")
ORIG_REPO = Path(r"C:\CT502H\thesis-cti")
if str(E3_ROOT) not in sys.path:
    sys.path.insert(0, str(E3_ROOT))

from backend.detection_spec.gsel_v2 import build_gsel_v2_behavioral_bundle
from backend.research_extension.e3_mech01 import TASK03K_E3_M1_REVISION, TASK03K_E3_M1_VERSION
from backend.research_extension.e3_mech01.contracts import CompositeCandidateRecord, RepresentationType
from backend.research_extension.e3_mech01.preservation_engine import (
    classify_reference_support,
    evaluate_semantic_satisfaction,
    extract_mech01_requirements,
    synthesize_mech01_composite_candidates,
    verify_and_compile_mech01_offline,
)

OUT_DIR = Path(__file__).resolve().parent
CASE_ART_DIR = OUT_DIR / "case_artifacts"
REQ_DIR = ORIG_REPO / "docs/research_refinement/task03j_e2_execution_closure/requests"
LOSS_CSV = ORIG_REPO / "docs/research_finalization/final02_semantic_review/FINAL02_BEHAVIORAL_INFORMATION_LOSS_MATRIX.csv"
REG_CSV = ORIG_REPO / "docs/research_finalization/final01_comparative_evaluation/FINAL01_80_CELL_EXPERIMENTAL_REGISTRY.csv"

PROTECTED_TARGETS: Dict[str, str] = {
    "backend/detection_spec/gsel_v2.py": "23e3c993d071ffd6ac8969a142d9ccfe10436cc167b01f38396a988205dd6b30",
    "backend/services/task03j_e_brgdg.py": "ad092e010fdb74539a50f8a74d7371997d08e5a9385707de14c04f0ebd0a907a",
    "backend/services/task03e_recovery.py": "43c0f07063bae1ee0e095726fe1b0ecb675e6532cdd2a58ed58d59cf0b238155",
    "backend/services/task03j_e2_brgdg.py": "9f2049ed79a2e0bda69bba20311569f1133c6315f6dced0fbe6417e5f75dfd83",
    "backend/rule_generation/sigma_compiler.py": "15299650c8e4daf7dd0042ea53fbc3b319039111c016d84aa0c353d865b187ab",
    "backend/application/e2_methodology/e2_adapter.py": "52efb5412be30d93c227c713f4d1dec14b5ea260ebb19e56e5faf84f92407c79",
    "backend/application/e2_methodology/e2_pipeline.py": "8c49ba25e410a7f47d4efaf63911db49e0ac8071d13cbb215158472c19b8f66b",
    "docs/research_refinement/task03j_e2_execution_closure/TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json": "e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127",
    "datasets/sigmagen_sied_v1/SIED_V1_MANIFEST.json": "1ac8b413f98e1c002bd4646e0e69963342df113cf4d9d25d2ea38fb1f69fd225",
    "data/app_ollama_smoke.db": "b5df85f1c22efe6c907d4dd706e01ad71b8642f8081b68ac9282c7cdeacaf1d5",
    "data/app_final07c_verify.db": "14d42a913c64a8dddc9ada6208de049ce98e0bef96eb05b4ef4183da4f34f230",
    "backend/rule_execution/app44d_mde_mapping.py": "b19948273b4b84a56513b7ac3256c33b278df5fdb5788b1b18a4fdd08fa481ed",
}

QUALIFIER_PHRASES: Dict[str, List[str]] = {
    "pub_01_otrf_bitsadmin_download": ["https://", "bitsadmin1_flag.ps1"],
    "pub_02_otrf_netsh_firewall": ["add", "450"],
    "pub_03_otrf_esentutl_sam_copy": ["/vss", "sam"],
    "pub_05_splunk_schtasks": ["/tr", "/sc"],
    "pub_06_otrf_registry_run_key": ["hklm", "updater"],
    "pub_08_splunk_rundll32_temp_dll": ["appdata\\local\\temp"],
    "syn_02_mshta_remote_hta": ["http://", "https://"],
    "syn_03_regsvr32_squiblydoo": ["scrobj.dll", ".sct"],
    "syn_04_lsass_procdump": ["procdump64.exe"],
    "syn_07_startup_folder_drop": ["wscript.exe"],
}


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _write_csv(path: Path, fieldnames: List[str], rows: List[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fieldnames})


def main() -> None:
    CASE_ART_DIR.mkdir(parents=True, exist_ok=True)
    pre_orig_hashes = {rel: _sha256(ORIG_REPO / rel) for rel in PROTECTED_TARGETS}

    # 1. Run pytest in isolated workspace (R2 6/6 + R1 8/8 functional)
    iso_env = dict(os.environ)
    iso_env["PYTHONPATH"] = str(E3_ROOT)
    iso_env["PYTHONDONTWRITEBYTECODE"] = "1"
    iso_env["APP_DATABASE_URL"] = f"sqlite:///{(E3_ROOT / 'data/app_e3_research.db').as_posix()}"

    p_r2 = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/unit/test_e3_04_r2_mech01.py", "tests/unit/test_e3_04_r1_mech01.py", "-k", "not test_r1_protected_e2_artifacts_unchanged", "-v"],
        cwd=str(E3_ROOT),
        capture_output=True,
        text=True,
        env=iso_env,
    )
    test_rows: List[Dict[str, Any]] = []
    for line in p_r2.stdout.splitlines():
        if "::test_" in line and (" PASSED" in line or " FAILED" in line):
            parts = line.strip().split()
            suite, tname = parts[0].split("::")[0], parts[0].split("::")[-1]
            test_rows.append({
                "suite": suite,
                "test_id": tname,
                "status": "PASSED" if "PASSED" in parts else "FAILED",
                "llm_calls": 0,
            })
    _write_csv(OUT_DIR / "E3_04_R2_TEST_RESULTS.csv", ["suite", "test_id", "status", "llm_calls"], test_rows)

    # 2. Load Loss Matrix
    m3_loss: Dict[str, Dict[str, str]] = {}
    with LOSS_CSV.open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("config") == "M3":
                m3_loss[row["case_id"]] = row

    m3_reg: Dict[str, Dict[str, str]] = {}
    with REG_CSV.open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("config") == "M3":
                m3_reg[row["case_id"]] = row

    # 3. Evaluate 16 cases under BOTH raw M3 provenance (strict) and documented adapter replay
    feas_rows: List[Dict[str, Any]] = []
    compiled_count = 0
    raw_prov_rejected_count = 0
    control_abstained = 0
    recovered_count = 0

    for rf in sorted(REQ_DIR.glob("*__M3.json")):
        msg = json.loads(json.loads(rf.read_text(encoding="utf-8"))["messages"][1]["content"])
        t_dict = msg["ticket"]
        cid = t_dict["case_id"]
        logcat = t_dict.get("logsource_category") or "process_creation"
        platform = t_dict.get("platform") or "unknown"
        case_role = m3_reg.get(cid, {}).get("case_role", "UNKNOWN")

        raw_obs = msg.get("observed_facts") or []
        refs = [
            {**r, "evidence_id": r.get("evidence_id") or r.get("reference_alias") or "", "canonical_text": r.get("canonical_text") or r.get("supporting_span") or ""}
            for r in (msg.get("reference_guidance") or [])
        ]

        # Strict check: without provenance promotion, raw M3 prompt lacks source_kind/origin
        raw_has_prov = all(o.get("source_kind") or o.get("origin") for o in raw_obs) if raw_obs else True
        if not raw_has_prov:
            raw_prov_rejected_count += 1

        # Controlled frozen M3 adapter replay (explicitly documented assumption)
        obs = []
        for o in raw_obs:
            o2 = dict(o)
            oid = str(o2.get("observation_id") or "")
            nf = o2.get("normalized_fields") or {}
            o2["evidence_id"] = oid or o2.get("evidence_id") or ""
            if oid.startswith("obs-") and isinstance(nf, dict) and nf:
                o2["source_kind"] = o2.get("source_kind") or "STRUCTURED_TELEMETRY"
                o2["origin"] = o2.get("origin") or "ST1_RAW_TELEMETRY"
            obs.append(o2)

        gsel = build_gsel_v2_behavioral_bundle(
            logsource_category=logcat,
            detection_objective=t_dict.get("title") or cid,
            observed_records=obs,
            reference_records=refs,
        )
        inv, reqs = extract_mech01_requirements(
            ticket_dict=t_dict,
            observed_records=obs,
            reference_records=refs,
            gsel_bundle=gsel,
        )
        cands = synthesize_mech01_composite_candidates(
            observed_records=obs,
            reference_records=refs,
            gsel_bundle=gsel,
            mech01_reqs=reqs,
        )

        obs_by_id = {str(o.get("evidence_id") or ""): o for o in obs if o.get("evidence_id")}
        ref_by_id = {str(r.get("evidence_id") or ""): r for r in refs if r.get("evidence_id")}
        selected_ids: List[str] = []
        for rq in reqs:
            if rq.extraction_status == "LOST_AT_EXTRACTION":
                continue
            for c in cands:
                ok, _, _ = evaluate_semantic_satisfaction(req=rq, cand=c, observed_by_id=obs_by_id, reference_by_id=ref_by_id)
                if ok:
                    if c.candidate_id not in selected_ids:
                        selected_ids.append(c.candidate_id)
                    break

        ver_res = verify_and_compile_mech01_offline(
            case_id=cid,
            title=t_dict.get("title") or cid,
            logsource_category=logcat,
            platform=platform,
            observed_records=obs,
            reference_records=refs,
            mech01_reqs=reqs,
            candidates=cands,
            selected_candidate_ids=selected_ids,
        )

        if case_role == "POSITIVE_CASE" and ver_res["status"] == "COMPILED":
            compiled_count += 1
            (CASE_ART_DIR / f"{cid}.json").write_text(
                json.dumps({
                    "case_id": cid,
                    "ticket": t_dict,
                    "raw_m3_provenance_present": raw_has_prov,
                    "inventory": inv.model_dump(mode="json"),
                    "requirements": [r.model_dump(mode="json") for r in reqs],
                    "candidates": [c.model_dump(mode="json") for c in cands],
                    "selected_candidate_ids": selected_ids,
                    "verification_result": ver_res,
                }, indent=2),
                encoding="utf-8",
            )
        elif case_role == "CONTROL_CASE" and ver_res["status"] == "ABSTAINED_OR_REJECTED":
            control_abstained += 1

        if cid in m3_loss:
            mq = m3_loss[cid]["missing_qualifier"]
            toks = QUALIFIER_PHRASES.get(cid, [])
            obs_text = " ".join(json.dumps(o.get("normalized_fields", {})) for o in obs).lower()
            obs_has = all(t in obs_text for t in toks) if toks else False

            # Actual MECH-01 R2 extraction check (NOT historical hints!)
            ext_reqs = [r for r in reqs if r.extraction_status == "EXTRACTED"]
            r2_ext_has = any(
                all(t in (str(r.source_span) + " " + str(r.expected_phrase or "")).lower() for t in toks)
                for r in ext_reqs
            ) if toks else False

            # Compatible candidate check
            cand_has = any(
                all(t in str(c.value).lower() for t in toks) and c.evidence_supported
                for c in cands
            ) if toks else False

            # Substantive reference support check (flat vs KG)
            flat_refs = [r for r in refs if r.get("retrieval_origin") == "FLAT_SHARED_BM25_DENSE_RRF"]
            kg_refs = [r for r in refs if r.get("retrieval_origin") == "GRAPH_DISCOVERED"]
            probe_cand = CompositeCandidateRecord(
                candidate_id="probe", field="CommandLine", operator="contains",
                value=" ".join(toks), representation_type=RepresentationType.ORDERED_PHRASE,
                constituent_tokens=toks,
            )
            flat_sup = any(
                all(t in str(r.get("canonical_text") or "").lower() for t in toks)
                for r in flat_refs
            ) if toks else False
            kg_sup = any(
                all(t in str(r.get("canonical_text") or "").lower() for t in toks)
                for r in kg_refs
            ) if toks else False

            # Earliest demonstrable blocker
            if not obs_has:
                blocker = "OBSERVATION_UNAVAILABLE"
                mech02_plaus = "NO_MISSING_OBSERVATION"
            elif not r2_ext_has:
                blocker = "EXTRACTION_GAP"
                mech02_plaus = "NO_EXTRACTION_OR_REPRESENTATION_GAP"
            elif not flat_sup and not kg_sup:
                blocker = "EVIDENCE_SUPPORT_GAP"
                mech02_plaus = "PLAUSIBLE_IF_CORPUS_HAS_EVIDENCE"
            elif not cand_has:
                blocker = "CANDIDATE_CONSTRUCTION_GAP"
                mech02_plaus = "PLAUSIBLE_BEHAVIOR_AWARE_GROUNDING"
            elif ver_res["status"] != "COMPILED":
                blocker = "SELECTOR_OR_VERIFIER_GAP"
                mech02_plaus = "NO_SELECTOR_OR_VERIFIER_GAP"
            else:
                blocker = "RECOVERED_AND_VERIFIED"
                mech02_plaus = "ALREADY_RECOVERED"
                recovered_count += 1

            feas_rows.append({
                "case_id": cid,
                "source_obligation": mq,
                "core_or_optional": "CORE_MANDATORY",
                "authorized_telemetry_exists": str(obs_has),
                "inventory_status": inv.inventory_completeness_status,
                "mech01_r2_extracts_req": str(r2_ext_has),
                "relation_representable": "ORDERED_PHRASE_OR_ATOMIC",
                "compatible_candidate_exists": str(cand_has),
                "flat_substantive_support": str(flat_sup),
                "kg_substantive_support": str(kg_sup),
                "r2_verification_status": ver_res["status"],
                "earliest_demonstrable_blocker": blocker,
                "mech02_plausibility": mech02_plaus,
            })

    _write_csv(
        OUT_DIR / "E3_04_R2_TEN_QUALIFIER_FEASIBILITY.csv",
        [
            "case_id", "source_obligation", "core_or_optional", "authorized_telemetry_exists",
            "inventory_status", "mech01_r2_extracts_req", "relation_representable",
            "compatible_candidate_exists", "flat_substantive_support", "kg_substantive_support",
            "r2_verification_status", "earliest_demonstrable_blocker", "mech02_plausibility",
        ],
        feas_rows,
    )

    # 4. Invariance verification on original repo AND isolated workspace
    post_orig_hashes = {rel: _sha256(ORIG_REPO / rel) for rel in PROTECTED_TARGETS}
    inv_targets = [
        {
            "artifact_path": rel,
            "expected_sha256": exp,
            "pre_sha256": pre_orig_hashes[rel],
            "post_sha256": post_orig_hashes[rel],
            "pre_post_match": (pre_orig_hashes[rel] == exp and post_orig_hashes[rel] == exp),
        }
        for rel, exp in PROTECTED_TARGETS.items()
    ]
    e3_diff = subprocess.run(["git", "diff", "--name-only", "HEAD"], cwd=str(E3_ROOT), capture_output=True, text=True).stdout.splitlines()
    inv_report = {
        "milestone": "E3-04-R2",
        "methodology": f"{TASK03K_E3_M1_VERSION} ({TASK03K_E3_M1_REVISION})",
        "isolated_workspace": str(E3_ROOT),
        "isolated_branch": subprocess.run(["git", "branch", "--show-current"], cwd=str(E3_ROOT), capture_output=True, text=True).stdout.strip(),
        "e2_snapshot_base_commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(E3_ROOT), capture_output=True, text=True).stdout.strip(),
        "isolated_tracked_e2_files_modified": e3_diff,
        "original_repo_protected_match": all(x["pre_post_match"] for x in inv_targets),
        "original_repo_protected_targets": inv_targets,
        "raw_m3_provenance_absent_cases": raw_prov_rejected_count,
        "compiled_positives_under_adapter_replay": compiled_count,
        "control_abstained": control_abstained,
        "recovered_qualifiers": recovered_count,
        "llm_inference_calls": 0,
    }
    (OUT_DIR / "E3_04_R2_INVARIANCE_REPORT.json").write_text(json.dumps(inv_report, indent=2), encoding="utf-8")
    print(f"R2 eval complete: tests={len(test_rows)}, compiled_pos={compiled_count}/15, ctrl_abstained={control_abstained}/1, recovered={recovered_count}/10, orig_protected={inv_report['original_repo_protected_match']}")


if __name__ == "__main__":
    main()
