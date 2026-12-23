"""FINAL-02: Source-Grounded Security Ticket-to-Sigma Semantic Review (0 LLM calls).

Retrospective semantic assessment of all 57 compiled rule instances (15 distinct
semantic review groups) and complete 80-cell outcome register. Preserves FINAL-01,
E2, and Task 04A-04B artifacts unmodified. Keeps researcher acceptance pending.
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

FINAL01_DIR = ROOT / "docs" / "research_finalization" / "final01_comparative_evaluation"
OUT_DIR = ROOT / "docs" / "research_finalization" / "final02_semantic_review"

# Source-grounded retrospective assessment per distinct semantic group (case_id, logsource, normalized_dnf)
# Prepared strictly from Ticket + Authorized Observations + Requirements + Spec + Sigma YAML
# BEFORE cross-checking against replay outcomes.
GROUP_ASSESSMENTS: Dict[Tuple[str, str, str], Dict[str, Any]] = {
    (
        "pub_01_otrf_bitsadmin_download",
        "process_creation",
        r"process_creation|commandline|contains|transfer & process_creation|image|endswith|\bitsadmin.exe",
    ): {
        "group_id": "G01",
        "observable_actor": "bitsadmin.exe (C:\\Windows\\System32\\bitsadmin.exe)",
        "observable_action": "transfer /Download",
        "observable_target": "remote script URL (https://.../bitsadmin1_flag.ps1) to Temp",
        "behavioral_qualifiers": "remote script download to Temp (/priority Foreground)",
        "actor_alignment": "SATISFIED",
        "action_alignment": "SATISFIED",
        "target_alignment": "PARTIALLY_SATISFIED",
        "context_alignment": "NOT_SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_BROAD",
        "missing_or_unsupported": "Omits remote URL (http/https) and Temp/.ps1 destination context; matches any bitsadmin transfer.",
        "rationale": "Core actor+action (bitsadmin.exe + transfer) matches ticket, but lacks remote script/Temp destination qualifiers.",
    },
    (
        "pub_02_otrf_netsh_firewall",
        "process_creation",
        r"process_creation|commandline|contains|advfirewall firewall & process_creation|image|endswith|\netsh.exe",
    ): {
        "group_id": "G02",
        "observable_actor": "netsh.exe (C:\\Windows\\System32\\netsh.exe)",
        "observable_action": "advfirewall firewall add rule",
        "observable_target": "Windows Defender Firewall rule (port 450, action=allow, dir=in)",
        "behavioral_qualifiers": "modifying rules for port 450",
        "actor_alignment": "SATISFIED",
        "action_alignment": "PARTIALLY_SATISFIED",
        "target_alignment": "PARTIALLY_SATISFIED",
        "context_alignment": "NOT_SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_BROAD",
        "missing_or_unsupported": "Omits rule modification verb (add/allow) and port 450 qualifier; matches read-only advfirewall firewall queries.",
        "rationale": "Captures netsh advfirewall firewall context, but omits modification action and port target.",
    },
    (
        "pub_02_otrf_netsh_firewall",
        "process_creation",
        r"process_creation|commandline|contains|advfirewall firewall & process_creation|image|endswith|\netsh.exe OR process_creation|commandline|contains|firewall & process_creation|image|endswith|\netsh.exe OR process_creation|commandline|contains|firewall add & process_creation|image|endswith|\netsh.exe",
    ): {
        "group_id": "G03",
        "observable_actor": "netsh.exe",
        "observable_action": "advfirewall firewall add rule",
        "observable_target": "Windows Defender Firewall rule (port 450)",
        "behavioral_qualifiers": "modifying rules for port 450",
        "actor_alignment": "SATISFIED",
        "action_alignment": "PARTIALLY_SATISFIED",
        "target_alignment": "PARTIALLY_SATISFIED",
        "context_alignment": "NOT_SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "PARTIALLY_SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_BROAD",
        "missing_or_unsupported": "Redundant OR branches collapse logically to (netsh.exe AND 'firewall'), broadening past advfirewall and omitting add/port 450.",
        "rationale": "Subsumed by weakest disjunct 'firewall'; adds redundancy and broadens scope rather than covering new behavior.",
    },
    (
        "pub_03_otrf_esentutl_sam_copy",
        "process_creation",
        r"process_creation|commandline|contains|/d & process_creation|image|endswith|\esentutl.exe",
    ): {
        "group_id": "G04",
        "observable_actor": "esentutl.exe",
        "observable_action": "copying (/y /vss ... /d)",
        "observable_target": "SAM hive from VSS shadow copy",
        "behavioral_qualifiers": "/y /vss and SAM hive target",
        "actor_alignment": "SATISFIED",
        "action_alignment": "PARTIALLY_SATISFIED",
        "target_alignment": "NOT_SATISFIED",
        "context_alignment": "NOT_SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_BROAD",
        "missing_or_unsupported": "Omits /vss, /y, and SAM hive target; matches any esentutl /d invocation.",
        "rationale": "Actor and single copy switch (/d) matched, omitting VSS and SAM hive target.",
    },
    (
        "pub_03_otrf_esentutl_sam_copy",
        "process_creation",
        r"process_creation|commandline|contains|/d & process_creation|image|endswith|\esentutl.exe OR process_creation|commandline|contains|/y & process_creation|image|endswith|\esentutl.exe",
    ): {
        "group_id": "G05",
        "observable_actor": "esentutl.exe",
        "observable_action": "copying (/y /vss ... /d)",
        "observable_target": "SAM hive from VSS shadow copy",
        "behavioral_qualifiers": "/vss and SAM hive target",
        "actor_alignment": "SATISFIED",
        "action_alignment": "SATISFIED",
        "target_alignment": "NOT_SATISFIED",
        "context_alignment": "NOT_SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_BROAD",
        "missing_or_unsupported": "Expands valid /d or /y alternatives, but still omits /vss and SAM hive target.",
        "rationale": "Alternative branch expansion (/d OR /y) is grounded in obs-pub03_gen_01, yet target SAM/VSS remains missing.",
    },
    (
        "pub_05_splunk_schtasks",
        "process_creation",
        r"process_creation|commandline|contains|/create & process_creation|image|endswith|\schtasks.exe",
    ): {
        "group_id": "G06",
        "observable_actor": "schtasks.exe",
        "observable_action": "/Create scheduled task",
        "observable_target": "Scheduled task (/TN /TR /SC)",
        "behavioral_qualifiers": "persistence intent (unobservable in process_creation alone)",
        "actor_alignment": "SATISFIED",
        "action_alignment": "SATISFIED",
        "target_alignment": "PARTIALLY_SATISFIED",
        "context_alignment": "NOT_APPLICABLE",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_BROAD",
        "missing_or_unsupported": "Malicious persistence intent cannot be distinguished from benign schtasks /Create without task-payload context.",
        "rationale": "Faithfully captures schtasks.exe /Create telemetry, which is inherently broad against benign admin task creation.",
    },
    (
        "pub_06_otrf_registry_run_key",
        "registry_event",
        r"registry_event|image|endswith|\powershell.exe & registry_event|targetobject|contains|\currentversion\run",
    ): {
        "group_id": "G07",
        "observable_actor": "powershell.exe",
        "observable_action": "registry value set (implicit in registry_event)",
        "observable_target": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
        "behavioral_qualifiers": "exact Run key value \\Updater and HKLM hive",
        "actor_alignment": "SATISFIED",
        "action_alignment": "SATISFIED",
        "target_alignment": "PARTIALLY_SATISFIED",
        "context_alignment": "PARTIALLY_SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_BROAD",
        "missing_or_unsupported": "Parent-path prefix (\\currentversion\\run) omits HKLM hive and \\Updater value name.",
        "rationale": "Explicitly reduced parent-path scope; matches any Run/RunOnce subkey modified by powershell.exe.",
    },
    (
        "pub_07_splunk_encoded_powershell",
        "process_creation",
        r"process_creation|commandline|contains|-enc & process_creation|commandline|contains|-exec & process_creation|commandline|contains|exec bypass & process_creation|image|endswith|\powershell.exe",
    ): {
        "group_id": "G08",
        "observable_actor": "powershell.exe",
        "observable_action": "encoded command execution (-Exec bypass -enc)",
        "observable_target": "encoded PowerShell command",
        "behavioral_qualifiers": "-Exec bypass and -enc flags",
        "actor_alignment": "SATISFIED",
        "action_alignment": "SATISFIED",
        "target_alignment": "SATISFIED",
        "context_alignment": "SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "FULL",
        "detection_scope": "APPROPRIATE",
        "missing_or_unsupported": "None for observed ticket flags (minor redundancy between -exec and exec bypass; misses -EncodedCommand variants if generalized).",
        "rationale": "Actor and all ticket-specified flags (-Exec bypass, -enc) are faithfully represented in conjunction.",
    },
    (
        "pub_08_splunk_rundll32_temp_dll",
        "process_creation",
        r"process_creation|commandline|contains|.dll & process_creation|image|endswith|\rundll32.exe",
    ): {
        "group_id": "G09",
        "observable_actor": "rundll32.exe",
        "observable_action": "loading DLL",
        "observable_target": "tmp12345.dll in AppData\\Local\\Temp",
        "behavioral_qualifiers": "user Temp directory (AppData\\Local\\Temp)",
        "actor_alignment": "SATISFIED",
        "action_alignment": "SATISFIED",
        "target_alignment": "PARTIALLY_SATISFIED",
        "context_alignment": "NOT_SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_BROAD",
        "missing_or_unsupported": "Omits AppData\\Local\\Temp directory qualifier; matches any rundll32.exe .dll execution.",
        "rationale": "Actor+extension matched, but temporary-directory context required by ticket is absent.",
    },
    (
        "syn_01_certutil_decode",
        "process_creation",
        r"process_creation|commandline|contains|-decode & process_creation|image|endswith|\certutil.exe",
    ): {
        "group_id": "G10",
        "observable_actor": "certutil.exe",
        "observable_action": "-decode",
        "observable_target": "encoded payload on disk",
        "behavioral_qualifiers": "-decode flag",
        "actor_alignment": "SATISFIED",
        "action_alignment": "SATISFIED",
        "target_alignment": "SATISFIED",
        "context_alignment": "SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "FULL",
        "detection_scope": "APPROPRIATE",
        "missing_or_unsupported": "None in observable CLI behavior (note benign certutil -decode usage is indistinguishable without payload inspection).",
        "rationale": "Actor and -decode action align directly with ticket and both authorized observations.",
    },
    (
        "syn_02_mshta_remote_hta",
        "process_creation",
        r"process_creation|commandline|contains|.hta & process_creation|image|endswith|\mshta.exe",
    ): {
        "group_id": "G11",
        "observable_actor": "mshta.exe",
        "observable_action": "fetching and executing remote HTA",
        "observable_target": "remote HTA script (http:// / https:// .../*.hta)",
        "behavioral_qualifiers": "remote URL scheme (http:// / https://)",
        "actor_alignment": "SATISFIED",
        "action_alignment": "PARTIALLY_SATISFIED",
        "target_alignment": "PARTIALLY_SATISFIED",
        "context_alignment": "NOT_SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_BROAD",
        "missing_or_unsupported": "Omits remote http/https URL qualifier; matches local .hta execution and misses remote non-.hta URLs.",
        "rationale": "Generic .hta match captures extension but drops remote-fetch context.",
    },
    (
        "syn_03_regsvr32_squiblydoo",
        "process_creation",
        r"process_creation|commandline|contains|.dll & process_creation|image|endswith|\regsvr32.exe",
    ): {
        "group_id": "G12",
        "observable_actor": "regsvr32.exe",
        "observable_action": "loading remote scriptlet (/s /u /i:http...)",
        "observable_target": "remote .sct scriptlet via scrobj.dll",
        "behavioral_qualifiers": "scrobj.dll, /i:http(s), /u, .sct",
        "actor_alignment": "SATISFIED",
        "action_alignment": "NOT_SATISFIED",
        "target_alignment": "PARTIALLY_SATISFIED",
        "context_alignment": "NOT_SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_BROAD",
        "missing_or_unsupported": "Replaces scrobj.dll + /i:http + .sct squiblydoo indicators with generic .dll substring.",
        "rationale": "Matches any regsvr32.exe .dll registration; fails to capture scriptlet proxy behavior specifically.",
    },
    (
        "syn_04_lsass_procdump",
        "process_creation",
        r"process_creation|commandline|contains|lsass.exe & process_creation|image|endswith|\procdump.exe",
    ): {
        "group_id": "G13",
        "observable_actor": "procdump.exe (and procdump64.exe in obs-syn04_gen_02)",
        "observable_action": "memory dump (-ma)",
        "observable_target": "lsass.exe",
        "behavioral_qualifiers": "procdump64.exe variant and -ma flag",
        "actor_alignment": "PARTIALLY_SATISFIED",
        "action_alignment": "PARTIALLY_SATISFIED",
        "target_alignment": "SATISFIED",
        "context_alignment": "PARTIALLY_SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_NARROW",
        "missing_or_unsupported": "Omits procdump64.exe from obs-syn04_gen_02; also misses PID-based lsass dumping without 'lsass.exe' in CommandLine.",
        "rationale": "Correctly pairs procdump.exe + lsass.exe, but narrows out observed 64-bit binary procdump64.exe.",
    },
    (
        "syn_05_wmic_shadowcopy_delete",
        "process_creation",
        r"process_creation|commandline|contains|shadowcopy delete & process_creation|image|endswith|\wmic.exe",
    ): {
        "group_id": "G14",
        "observable_actor": "wmic.exe (WMIC.exe)",
        "observable_action": "delete",
        "observable_target": "Volume Shadow Copies (shadowcopy)",
        "behavioral_qualifiers": "shadowcopy delete command",
        "actor_alignment": "SATISFIED",
        "action_alignment": "SATISFIED",
        "target_alignment": "SATISFIED",
        "context_alignment": "SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "FULL",
        "detection_scope": "APPROPRIATE",
        "missing_or_unsupported": "None for ticket and both authorized observations.",
        "rationale": "Actor, action, target, and telemetry align cleanly with both authorized observations.",
    },
    (
        "syn_07_startup_folder_drop",
        "file_event",
        "file_event|image|endswith|\\powershell.exe & file_event|targetfilename|contains|\\start menu\\programs\\startup\\",
    ): {
        "group_id": "G15",
        "observable_actor": "script engine (wscript.exe in obs-1, powershell.exe in obs-2)",
        "observable_action": "file drop (implicit in file_event)",
        "observable_target": "Windows Startup folder (\\Start Menu\\Programs\\Startup\\)",
        "behavioral_qualifiers": "wscript.exe observation branch omitted",
        "actor_alignment": "PARTIALLY_SATISFIED",
        "action_alignment": "SATISFIED",
        "target_alignment": "SATISFIED",
        "context_alignment": "PARTIALLY_SATISFIED",
        "telemetry_compatibility": "SATISFIED",
        "boolean_consistency": "PARTIALLY_SATISFIED",
        "evidence_grounding": "SATISFIED",
        "objective_consistency": "SATISFIED",
        "behavioral_alignment": "PARTIAL",
        "detection_scope": "OVERLY_NARROW",
        "missing_or_unsupported": "Omits obs-syn07_gen_01 actor wscript.exe (only matches powershell.exe dropping into Startup folder).",
        "rationale": "Startup folder target is accurate, but dropping the wscript.exe branch narrows detection away from half the authorized observations.",
    },
}


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    reg_80 = list(csv.DictReader((FINAL01_DIR / "FINAL01_80_CELL_EXPERIMENTAL_REGISTRY.csv").open("r", encoding="utf-8")))
    sem_57 = list(csv.DictReader((FINAL01_DIR / "FINAL01_SEMANTIC_REVIEW_REGISTER.csv").open("r", encoding="utf-8")))
    lin_80 = {
        (r["config"], r["case_id"]): r
        for r in csv.DictReader((FINAL01_DIR / "FINAL01_PREDICATE_LINEAGE_AUDIT.csv").open("r", encoding="utf-8"))
    }
    sied_285 = list(csv.DictReader((FINAL01_DIR / "FINAL01_285_EVENT_LEDGER.csv").open("r", encoding="utf-8")))
    benign_rows = list(csv.DictReader((FINAL01_DIR / "FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv").open("r", encoding="utf-8")))

    # Index replay metrics per (config, case_id) strictly for SEPARATE cross-check AFTER assessment
    replay_by_cell: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for row in sied_285:
        k = (row["config"], row["case_id"])
        d = replay_by_cell.setdefault(k, {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "exact_tp": 0, "exact_fn": 0, "unseen_tp": 0, "unseen_fn": 0})
        outc = row["reconciled_outcome"]
        if outc in ("TP", "FP", "TN", "FN"):
            d[outc.lower()] += 1
        if row["final_variant_kind"] == "EXACT_REPEAT_POSITIVE":
            if outc == "TP":
                d["exact_tp"] += 1
            elif outc == "FN":
                d["exact_fn"] += 1
        elif row["final_variant_kind"] == "UNSEEN_POSITIVE_VARIANT":
            if outc == "TP":
                d["unseen_tp"] += 1
            elif outc == "FN":
                d["unseen_fn"] += 1
    for br in benign_rows:
        k = (br["config"], br["case_id"])
        d = replay_by_cell.setdefault(k, {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "exact_tp": 0, "exact_fn": 0, "unseen_tp": 0, "unseen_fn": 0})
        if br["outcome"] == "FP":
            d["benign_fp"] = d.get("benign_fp", 0) + 1
        else:
            d["benign_tn"] = d.get("benign_tn", 0) + 1

    # 1. Group all 57 compiled rules
    sem_by_cell = {(r["config"], r["case_id"]): r for r in sem_57}
    groups_map: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for r in sem_57:
        gk = (r["case_id"], r["logsource_category"], r["normalized_dnf"])
        if gk not in GROUP_ASSESSMENTS:
            raise KeyError(f"Missing semantic group definition for {gk}")
        groups_map.setdefault(gk, []).append(r)

    group_rows: List[Dict[str, Any]] = []
    assessments_57_rows: List[Dict[str, Any]] = []
    claim_matrix_rows: List[Dict[str, Any]] = []
    crosscheck_rows: List[Dict[str, Any]] = []

    for gk, members in sorted(groups_map.items(), key=lambda kv: GROUP_ASSESSMENTS[kv[0]]["group_id"]):
        ga = GROUP_ASSESSMENTS[gk]
        cfgs = [m["config"] for m in members]
        rep_m = members[0]
        group_rows.append({
            "group_id": ga["group_id"],
            "case_id": gk[0],
            "logsource_category": gk[1],
            "configurations_sharing_logic": " | ".join(cfgs),
            "instance_count": len(members),
            "normalized_dnf": gk[2],
            "behavioral_alignment_provisional": ga["behavioral_alignment"],
            "detection_scope_provisional": ga["detection_scope"],
            "researcher_acceptance": "PENDING_RESEARCHER_REVIEW",
        })
        claim_matrix_rows.append({
            "group_id": ga["group_id"],
            "case_id": gk[0],
            "ticket_title": rep_m["ticket_title"],
            "ticket_description": rep_m["ticket_description"],
            "observable_actor": ga["observable_actor"],
            "observable_action": ga["observable_action"],
            "observable_target": ga["observable_target"],
            "behavioral_qualifiers": ga["behavioral_qualifiers"],
            "actor_alignment": ga["actor_alignment"],
            "action_alignment": ga["action_alignment"],
            "target_alignment": ga["target_alignment"],
            "context_alignment": ga["context_alignment"],
            "telemetry_compatibility": ga["telemetry_compatibility"],
            "boolean_consistency": ga["boolean_consistency"],
            "evidence_grounding": ga["evidence_grounding"],
            "objective_consistency": ga["objective_consistency"],
            "missing_or_unsupported_claims": ga["missing_or_unsupported"],
        })

        for m in members:
            lin = lin_80[(m["config"], m["case_id"])]
            assessments_57_rows.append({
                "config": m["config"],
                "case_id": m["case_id"],
                "group_id": ga["group_id"],
                "logsource_category": m["logsource_category"],
                "normalized_dnf": m["normalized_dnf"],
                "sel_flat_only": lin["sel_flat_only"],
                "sel_both": lin["sel_both"],
                "sel_graph_only": lin["sel_graph_only"],
                "comp_flat_only": lin["comp_flat_only"],
                "comp_both": lin["comp_both"],
                "comp_graph_only": lin["comp_graph_only"],
                "behavioral_alignment_provisional": ga["behavioral_alignment"],
                "detection_scope_provisional": ga["detection_scope"],
                "assessment_mode": "RETROSPECTIVE_SOURCE_GROUNDED_REVIEW",
                "researcher_acceptance": "PENDING_RESEARCHER_REVIEW",
                "rationale": ga["rationale"],
            })

            rp = replay_by_cell.get((m["config"], m["case_id"]), {})
            crosscheck_rows.append({
                "config": m["config"],
                "case_id": m["case_id"],
                "group_id": ga["group_id"],
                "behavioral_alignment_provisional": ga["behavioral_alignment"],
                "detection_scope_provisional": ga["detection_scope"],
                "sied_tp": rp.get("tp", 0),
                "sied_fp": rp.get("fp", 0),
                "sied_tn": rp.get("tn", 0),
                "sied_fn": rp.get("fn", 0),
                "exact_repeat_tp": rp.get("exact_tp", 0),
                "exact_repeat_fn": rp.get("exact_fn", 0),
                "unseen_variant_tp": rp.get("unseen_tp", 0),
                "unseen_variant_fn": rp.get("unseen_fn", 0),
                "benign_fp": rp.get("benign_fp", "N/A"),
                "benign_tn": rp.get("benign_tn", "N/A"),
                "crosscheck_note": (
                    "Broad scope aligns with benign/SIED FPs"
                    if ga["detection_scope"] == "OVERLY_BROAD" and (rp.get("fp", 0) > 0 or rp.get("benign_fp", 0) > 0)
                    else "Narrow scope aligns with SIED FNs"
                    if ga["detection_scope"] == "OVERLY_NARROW" and rp.get("fn", 0) > 0
                    else "Broad rule had 0 FP in small SIED sample"
                    if ga["detection_scope"] == "OVERLY_BROAD"
                    else "Full/Appropriate aligns with TP/TN"
                ),
            })

    # 2. Complete 80-cell outcome register
    reg_80_out: List[Dict[str, Any]] = []
    for r in reg_80:
        k = (r["config"], r["case_id"])
        if r["compiled_sigma"] == "True":
            m = sem_by_cell[k]
            ga = GROUP_ASSESSMENTS[(m["case_id"], m["logsource_category"], m["normalized_dnf"])]
            gid = ga["group_id"]
            b_al = ga["behavioral_alignment"]
            d_sc = ga["detection_scope"]
        elif r["terminal_outcome"] == "VALID_ABSTENTION":
            gid = "NONE_ABSTAINED"
            b_al = "UNRESOLVED"
            d_sc = "UNRESOLVED"
        else:
            gid = "NONE_REJECTED"
            b_al = "UNSUPPORTED"
            d_sc = "UNRESOLVED"
        reg_80_out.append({
            "config": r["config"],
            "case_id": r["case_id"],
            "case_role": r["case_role"],
            "batch_id": r["batch_id"],
            "overall_status": r["overall_status"],
            "terminal_outcome": r["terminal_outcome"],
            "compiled_sigma": r["compiled_sigma"],
            "group_id": gid,
            "behavioral_alignment_provisional": b_al,
            "detection_scope_provisional": d_sc,
            "researcher_acceptance": "PENDING_RESEARCHER_REVIEW",
        })

    # 3. Paired logic reconciliation (Section 9)
    paired_rows = [
        {
            "pair": "D-A_vs_M2_A",
            "case_id": "pub_02_otrf_netsh_firewall",
            "final01_label": "ADDITIONAL_SUPPORTED_COVERAGE",
            "final02_reclassified_label": "REDUNDANCY_AND_BROADENING",
            "det_group": "G02",
            "llm_group": "G03",
            "explanation": "M2_A added 'firewall' and 'firewall add' OR-branches alongside 'advfirewall firewall'. Since 'advfirewall firewall' and 'firewall add' both contain 'firewall', G03 is logically equivalent to (netsh.exe AND 'firewall'), broadening scope rather than adding distinct supported coverage.",
        },
        {
            "pair": "D-G_vs_M3",
            "case_id": "pub_02_otrf_netsh_firewall",
            "final01_label": "ADDITIONAL_SUPPORTED_COVERAGE",
            "final02_reclassified_label": "REDUNDANCY_AND_BROADENING",
            "det_group": "G02",
            "llm_group": "G03",
            "explanation": "Identical to D-A vs M2_A on PUB02: M3's 3-branch disjunction collapses logically to (netsh.exe AND 'firewall').",
        },
        {
            "pair": "D-G_vs_M3",
            "case_id": "pub_03_otrf_esentutl_sam_copy",
            "final01_label": "ADDITIONAL_SUPPORTED_COVERAGE",
            "final02_reclassified_label": "ALTERNATIVE_BRANCH_EXPANSION",
            "det_group": "G04",
            "llm_group": "G05",
            "explanation": "M3 expanded D-G's single (/d) branch into (/d OR /y), both observed in obs-pub03_gen_01; genuine alternative branch expansion, though SAM/VSS target remains omitted in both.",
        },
    ]

    # 4. Provisional semantic metrics JSON
    prov_metrics: Dict[str, Any] = {
        "assessment_mode": "RETROSPECTIVE_SOURCE_GROUNDED_REVIEW",
        "researcher_acceptance": "PENDING_RESEARCHER_REVIEW",
        "distinct_semantic_review_groups": len(group_rows),
        "compiled_instances_total": len(assessments_57_rows),
        "by_config": {},
    }
    for cfg in ("D-A", "D-G", "M2_A", "M3", "M2_B"):
        sub = [a for a in assessments_57_rows if a["config"] == cfg]
        prov_metrics["by_config"][cfg] = {
            "compiled_rules": len(sub),
            "positive_denominator": 15,
            "provisional_full_among_compiled": sum(1 for a in sub if a["behavioral_alignment_provisional"] == "FULL"),
            "provisional_partial_among_compiled": sum(1 for a in sub if a["behavioral_alignment_provisional"] == "PARTIAL"),
            "provisional_unsupported_among_compiled": sum(1 for a in sub if a["behavioral_alignment_provisional"] == "UNSUPPORTED"),
            "provisional_unresolved_among_compiled": sum(1 for a in sub if a["behavioral_alignment_provisional"] == "UNRESOLVED"),
            "provisional_appropriate_scope": sum(1 for a in sub if a["detection_scope_provisional"] == "APPROPRIATE"),
            "provisional_overly_broad_scope": sum(1 for a in sub if a["detection_scope_provisional"] == "OVERLY_BROAD"),
            "provisional_overly_narrow_scope": sum(1 for a in sub if a["detection_scope_provisional"] == "OVERLY_NARROW"),
            "provisional_mixed_scope": sum(1 for a in sub if a["detection_scope_provisional"] == "MIXED_SCOPE"),
            "pending_researcher_review": len(sub),
        }

    def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    _write_csv(OUT_DIR / "FINAL02_80_CELL_SEMANTIC_OUTCOME_REGISTER.csv", reg_80_out)
    _write_csv(OUT_DIR / "FINAL02_DISTINCT_RULE_GROUPS.csv", group_rows)
    _write_csv(OUT_DIR / "FINAL02_57_RULE_SEMANTIC_ASSESSMENTS.csv", assessments_57_rows)
    _write_csv(OUT_DIR / "FINAL02_BEHAVIORAL_CLAIM_EVIDENCE_MATRIX.csv", claim_matrix_rows)
    _write_csv(OUT_DIR / "FINAL02_PAIRED_LOGIC_RECONCILIATION.csv", paired_rows)
    _write_csv(OUT_DIR / "FINAL02_SEMANTIC_REPLAY_CROSSCHECK.csv", crosscheck_rows)
    (OUT_DIR / "FINAL02_PROVISIONAL_SEMANTIC_METRICS.json").write_text(
        json.dumps(prov_metrics, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # 5. Generate 15 concise human-readable researcher review dossiers
    ass_by_cell = {(a["config"], a["case_id"]): a for a in assessments_57_rows}
    xc_by_cell = {(x["config"], x["case_id"]): x for x in crosscheck_rows}
    cl_by_gid = {c["group_id"]: c for c in claim_matrix_rows}
    d_lines = [
        "# FINAL-02 Researcher Review Dossiers (15 Distinct Rule Groups)",
        "",
        "> Retrospective source-grounded semantic review. All classifications remain **PENDING_RESEARCHER_REVIEW**.",
        "",
    ]
    for g in group_rows:
        gid = g["group_id"]
        cid = g["case_id"]
        cfgs = [c.strip() for c in g["configurations_sharing_logic"].split("|")]
        rep = sem_by_cell[(cfgs[0], cid)]
        cl = cl_by_gid[gid]
        obs = json.loads(rep["authorized_observations_json"])
        reqs = json.loads(rep["behavioral_requirements_json"])
        d_lines.extend([
            f"## {gid} — `{cid}` ({g['logsource_category']})",
            "",
            f"- **Configurations Sharing Logic ({g['instance_count']}):** `{g['configurations_sharing_logic']}`",
            f"- **Original Security Ticket:** **{rep['ticket_title']}** — {rep['ticket_description']}",
            f"- **Authorized Observations:** `{json.dumps([{k: o.get(k) for k in ('evidence_id', 'normalized_fields')} for o in obs], ensure_ascii=False)}`",
            f"- **Behavioral Requirements:** `{json.dumps([(r['requirement_id'], r['modality'], r['source_text_span']) for r in reqs], ensure_ascii=False)}`",
            f"- **Normalized DNF:** `{g['normalized_dnf']}`",
            "",
            "```yaml",
            rep["sigma_yaml"].strip(),
            "```",
            "",
            f"- **Claim-by-Claim Assessment:** Actor=`{cl['actor_alignment']}`, Action=`{cl['action_alignment']}`, Target=`{cl['target_alignment']}`, Context=`{cl['context_alignment']}`, Telemetry=`{cl['telemetry_compatibility']}`, Boolean=`{cl['boolean_consistency']}`, Grounding=`{cl['evidence_grounding']}`, Objective=`{cl['objective_consistency']}`",
            f"- **Provisional Classification:** Behavioral Alignment = **`{g['behavioral_alignment_provisional']}`**, Detection Scope = **`{g['detection_scope_provisional']}`**",
            f"- **Missing / Unsupported Behavioral Information:** {cl['missing_or_unsupported_claims']}",
            "- **Provenance by Configuration:**",
        ])
        for c in cfgs:
            a = ass_by_cell[(c, cid)]
            d_lines.append(
                f"  - `{c}`: selected FLAT={a['sel_flat_only']}, BOTH={a['sel_both']}, GRAPH={a['sel_graph_only']}; compiled FLAT={a['comp_flat_only']}, BOTH={a['comp_both']}, GRAPH={a['comp_graph_only']}"
            )
        d_lines.append("- **Separate Replay Cross-Check:**")
        for c in cfgs:
            x = xc_by_cell[(c, cid)]
            d_lines.append(
                f"  - `{c}`: SIED TP={x['sied_tp']} FP={x['sied_fp']} TN={x['sied_tn']} FN={x['sied_fn']} | Benign FP={x['benign_fp']}/{x['benign_tn']} ({x['crosscheck_note']})"
            )
        d_lines.extend([
            "- **Researcher Decision:** `[ ] ACCEPT  [ ] REJECT  [ ] REVISE` (`PENDING_RESEARCHER_REVIEW`)",
            "",
        ])
    (OUT_DIR / "FINAL02_RESEARCHER_REVIEW_DOSSIERS.md").write_text("\n".join(d_lines), encoding="utf-8")
    print(json.dumps(prov_metrics, indent=2))


if __name__ == "__main__":
    main()
