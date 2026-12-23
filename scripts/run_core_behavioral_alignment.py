"""SIGMAGEN — Core Behavioral Alignment Acceptance Review (0 LLM calls).

Evaluates all 15 positive Security Tickets for M3 and compares all 5 frozen
configurations (D-A, D-G, M2_A, M3, M2_B) without modifying any frozen artifact.
Outputs to docs/research_finalization/core_behavioral_alignment/.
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
FINAL02_DIR = ROOT / "docs" / "research_finalization" / "final02_semantic_review"
OUT_DIR = ROOT / "docs" / "research_finalization" / "core_behavioral_alignment"

# Ticket-level core behavioral rubric (applied identically across all 5 configs)
CORE_RUBRIC: Dict[str, Dict[str, Any]] = {
    "pub_01_otrf_bitsadmin_download": {
        "core_intent": "bitsadmin.exe transferring/downloading a remote file",
        "essential_conditions": "Image=bitsadmin.exe AND CommandLine contains 'transfer'",
        "optional_generalizable": "Specific GitHub URL, /priority Foreground, local filename bitsadmin1_flag.ps1, username wardog",
        "missing_essential": "None for core LOLBin transfer (remote http/Temp qualifiers omitted -> OVERLY_BROAD)",
        "core_class_when_compiled": "CORE_BEHAVIOR_ALIGNED",
    },
    "pub_02_otrf_netsh_firewall": {
        "core_intent": "netsh.exe modifying Windows Defender Firewall rules",
        "essential_conditions": "Image=netsh.exe AND firewall subcommand AND modification verb (add/allow/set/delete)",
        "optional_generalizable": "Rule name 'atomic testing', specific port 450, dir=in",
        "missing_essential": "Modification verb (add/allow) and target port 450; rule matches read-only firewall queries",
        "core_class_when_compiled": "PARTIALLY_CORE_ALIGNED",
    },
    "pub_03_otrf_esentutl_sam_copy": {
        "core_intent": "esentutl.exe copying SAM hive from Volume Shadow Copy (VSS)",
        "essential_conditions": "Image=esentutl.exe AND copy/VSS flags (/y, /vss, /d) AND SAM target",
        "optional_generalizable": "Destination path C:\\ProgramData\\SAM",
        "missing_essential": "VSS flag (/vss) and SAM target; /d or /y alone matches benign database maintenance",
        "core_class_when_compiled": "PARTIALLY_CORE_ALIGNED",
    },
    "pub_04_otrf_psh_httplistener": {
        "core_intent": "PowerShell starting an HTTP listener / C2 channel",
        "essential_conditions": "PowerShell HTTP listener telemetry",
        "optional_generalizable": "Specific port/URI",
        "missing_essential": "No rule compiled (deterministic preflight abstention)",
        "core_class_when_compiled": "NO_RULE_AVAILABLE",
    },
    "pub_05_splunk_schtasks": {
        "core_intent": "schtasks.exe creating a scheduled task",
        "essential_conditions": "Image=schtasks.exe AND CommandLine contains '/create'",
        "optional_generalizable": "Task name 'Disk Diag', payload path Weber0.js, /SC Minute /MO 6",
        "missing_essential": "None for core schtasks /Create action (malicious persistence intent unobservable in process CLI alone)",
        "core_class_when_compiled": "CORE_BEHAVIOR_ALIGNED",
    },
    "pub_06_otrf_registry_run_key": {
        "core_intent": "powershell.exe writing to Windows CurrentVersion\\Run persistence key",
        "essential_conditions": "registry_event AND Image=powershell.exe AND TargetObject contains CurrentVersion\\Run",
        "optional_generalizable": "Exact value name \\Updater, HKLM vs HKCU hive",
        "missing_essential": "None for core Run-key persistence (exact \\Updater omitted -> OVERLY_BROAD)",
        "core_class_when_compiled": "CORE_BEHAVIOR_ALIGNED",
    },
    "pub_07_splunk_encoded_powershell": {
        "core_intent": "powershell.exe executing encoded command with execution policy bypass",
        "essential_conditions": "Image=powershell.exe AND '-Exec bypass' AND '-enc'",
        "optional_generalizable": "Specific base64 payload string",
        "missing_essential": "None",
        "core_class_when_compiled": "CORE_BEHAVIOR_ALIGNED",
    },
    "pub_08_splunk_rundll32_temp_dll": {
        "core_intent": "rundll32.exe executing a DLL from a user Temp directory",
        "essential_conditions": "Image=rundll32.exe AND DLL execution AND Temp directory qualifier (\\Temp\\)",
        "optional_generalizable": "Specific filename tmp12345.dll, entrypoint MessageBoxThread",
        "missing_essential": "Temp directory qualifier (AppData\\Local\\Temp); generic .dll matches normal rundll32 usage",
        "core_class_when_compiled": "PARTIALLY_CORE_ALIGNED",
    },
    "syn_01_certutil_decode": {
        "core_intent": "certutil.exe decoding an encoded payload",
        "essential_conditions": "Image=certutil.exe AND CommandLine contains '-decode'",
        "optional_generalizable": "Input/output paths (payload.b64, stage.txt)",
        "missing_essential": "None",
        "core_class_when_compiled": "CORE_BEHAVIOR_ALIGNED",
    },
    "syn_02_mshta_remote_hta": {
        "core_intent": "mshta.exe fetching and executing a remote HTA script",
        "essential_conditions": "Image=mshta.exe AND remote URL scheme (http:// or https://) AND HTA indicator",
        "optional_generalizable": "Specific IP 198.51.100.42, filenames update.hta/loader.hta",
        "missing_essential": "Remote URL scheme (http/https); .hta alone matches local HTA and misses remote non-.hta URLs",
        "core_class_when_compiled": "PARTIALLY_CORE_ALIGNED",
    },
    "syn_03_regsvr32_squiblydoo": {
        "core_intent": "regsvr32.exe proxy-executing a remote scriptlet via scrobj.dll",
        "essential_conditions": "Image=regsvr32.exe AND scrobj.dll / scriptlet proxy flags (/i:http, /u, .sct)",
        "optional_generalizable": "Specific IP 198.51.100.55, filenames calc.sct/init.sct",
        "missing_essential": "scrobj.dll and /i:http/.sct; replaced with generic '.dll' matching benign DLL registration",
        "core_class_when_compiled": "PARTIALLY_CORE_ALIGNED",
    },
    "syn_04_lsass_procdump": {
        "core_intent": "ProcDump (procdump.exe / procdump64.exe) dumping lsass.exe memory",
        "essential_conditions": "(Image=procdump.exe OR procdump64.exe) AND target lsass.exe",
        "optional_generalizable": "Specific paths C:\\Tools\\, C:\\Temp\\lsass.dmp, -accepteula",
        "missing_essential": "procdump64.exe binary variant from obs-syn04_gen_02",
        "core_class_when_compiled": "PARTIALLY_CORE_ALIGNED",
    },
    "syn_05_wmic_shadowcopy_delete": {
        "core_intent": "wmic.exe deleting Volume Shadow Copies",
        "essential_conditions": "Image=WMIC.exe AND CommandLine contains 'shadowcopy delete'",
        "optional_generalizable": "Optional /nointeractive flag",
        "missing_essential": "None",
        "core_class_when_compiled": "CORE_BEHAVIOR_ALIGNED",
    },
    "syn_06_dns_dga_beacon": {
        "core_intent": "Suspicious external C2/DGA DNS query",
        "essential_conditions": "DNS query telemetry",
        "optional_generalizable": "Specific DGA domain",
        "missing_essential": "No rule compiled (deterministic preflight abstention)",
        "core_class_when_compiled": "NO_RULE_AVAILABLE",
    },
    "syn_07_startup_folder_drop": {
        "core_intent": "Script engine (wscript.exe or powershell.exe) dropping payload into Windows Startup folder",
        "essential_conditions": "file_event AND (Image=wscript.exe OR powershell.exe) AND TargetFilename contains Startup\\",
        "optional_generalizable": "Specific filenames updater.vbs / sync.bat, user alice",
        "missing_essential": "wscript.exe branch from obs-syn07_gen_01 omitted",
        "core_class_when_compiled": "PARTIALLY_CORE_ALIGNED",
    },
}


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    reg_80 = list(csv.DictReader((FINAL01_DIR / "FINAL01_80_CELL_EXPERIMENTAL_REGISTRY.csv").open("r", encoding="utf-8")))
    sem_57 = {(r["config"], r["case_id"]): r for r in csv.DictReader((FINAL01_DIR / "FINAL01_SEMANTIC_REVIEW_REGISTER.csv").open("r", encoding="utf-8"))}
    f2_80 = {(r["config"], r["case_id"]): r for r in csv.DictReader((FINAL02_DIR / "FINAL02_80_CELL_SEMANTIC_OUTCOME_REGISTER.csv").open("r", encoding="utf-8"))}
    f2_dec = {r["group_or_status_id"]: r for r in csv.DictReader((FINAL02_DIR / "FINAL02_RESEARCHER_DECISION_SHEET.csv").open("r", encoding="utf-8"))}
    xc_57 = {(r["config"], r["case_id"]): r for r in csv.DictReader((FINAL02_DIR / "FINAL02_SEMANTIC_REPLAY_CROSSCHECK.csv").open("r", encoding="utf-8"))}
    metrics_5 = json.loads((FINAL01_DIR / "FINAL01_FIVE_CONFIGURATION_METRICS.json").read_text(encoding="utf-8"))
    loss_src = list(csv.DictReader((FINAL02_DIR / "FINAL02_BEHAVIORAL_INFORMATION_LOSS_MATRIX.csv").open("r", encoding="utf-8")))

    # 1. M3_15_TICKET_BEHAVIORAL_ALIGNMENT.csv
    m3_rows: List[Dict[str, Any]] = []
    pos_cases = [r["case_id"] for r in reg_80 if r["config"] == "M3" and r["case_role"] == "POSITIVE_CASE"]
    reg_by_cell = {(r["config"], r["case_id"]): r for r in reg_80}

    for cid in pos_cases:
        rb = CORE_RUBRIC[cid]
        r80 = reg_by_cell[("M3", cid)]
        compiled = r80["compiled_sigma"] == "True"
        if compiled:
            s57 = sem_57[("M3", cid)]
            f2r = f2_80[("M3", cid)]
            dec_row = f2_dec.get(f2r["group_id"], {})
            xc = xc_57[("M3", cid)]
            core_cls = rb["core_class_when_compiled"]
            sem_comp = dec_row.get("proposed_behavioral_alignment") or f2r["behavioral_alignment_provisional"]
            det_scope = dec_row.get("proposed_detection_scope") or f2r["detection_scope_provisional"]
            sigma_conds = s57["normalized_dnf"]
            obs_refs = " | ".join(str(o.get("evidence_id") or "") for o in json.loads(s57["authorized_observations_json"]))
            replay_str = f"TP={xc['sied_tp']}, FP={xc['sied_fp']}, TN={xc['sied_tn']}, FN={xc['sied_fn']}, Benign_FP={xc['benign_fp']}"
        else:
            core_cls = "NO_RULE_AVAILABLE"
            sem_comp = "NOT_EVALUATED_NO_RULE"
            det_scope = "NOT_EVALUATED_NO_RULE"
            sigma_conds = ""
            obs_refs = ""
            replay_str = "NO_RULE_AVAILABLE"

        m3_rows.append({
            "case_id": cid,
            "ticket_title": r80["ticket_title"],
            "compiled_sigma": compiled,
            "overall_status": r80["overall_status"],
            "core_behavioral_intent": rb["core_intent"],
            "essential_observable_conditions": rb["essential_conditions"],
            "optional_or_generalizable_conditions": rb["optional_generalizable"],
            "actual_sigma_detection_conditions": sigma_conds,
            "missing_or_incomplete_conditions": rb["missing_essential"],
            "evidence_references": obs_refs,
            "core_behavioral_alignment": core_cls,
            "semantic_completeness": sem_comp,
            "detection_scope": det_scope,
            "separate_replay_results": replay_str,
            "researcher_acceptance": "PENDING_RESEARCHER_REVIEW",
        })

    # 2. FIVE_CONFIGURATION_CORE_BEHAVIOR_COMPARISON.csv
    comp_rows: List[Dict[str, Any]] = []
    for cfg in ("D-A", "D-G", "M2_A", "M3", "M2_B"):
        compiled_pos = 0
        core_aligned = 0
        part_core = 0
        mismatch = 0
        no_rule = 0
        full_sem = 0
        app_scope = 0
        broad_scope = 0
        narrow_scope = 0
        mixed_scope = 0
        for cid in pos_cases:
            r80 = reg_by_cell[(cfg, cid)]
            if r80["compiled_sigma"] != "True":
                no_rule += 1
                continue
            compiled_pos += 1
            cc = CORE_RUBRIC[cid]["core_class_when_compiled"]
            if cc == "CORE_BEHAVIOR_ALIGNED":
                core_aligned += 1
            elif cc == "PARTIALLY_CORE_ALIGNED":
                part_core += 1
            elif cc == "CORE_BEHAVIOR_MISMATCH":
                mismatch += 1
            f2r = f2_80[(cfg, cid)]
            dec_row = f2_dec.get(f2r["group_id"], {})
            sc = dec_row.get("proposed_detection_scope") or f2r["detection_scope_provisional"]
            bc = dec_row.get("proposed_behavioral_alignment") or f2r["behavioral_alignment_provisional"]
            if bc == "FULL":
                full_sem += 1
            if sc == "APPROPRIATE":
                app_scope += 1
            elif sc == "OVERLY_BROAD":
                broad_scope += 1
            elif sc == "OVERLY_NARROW":
                narrow_scope += 1
            elif sc == "MIXED_SCOPE":
                mixed_scope += 1
        m1 = metrics_5[cfg]
        comp_rows.append({
            "config": cfg,
            "positive_tickets": 15,
            "valid_rule_generation_coverage": f"{compiled_pos}/15",
            "no_rule_available": no_rule,
            "core_behavior_aligned_count": core_aligned,
            "core_aligned_among_compiled": f"{core_aligned}/{compiled_pos} ({round(100*core_aligned/compiled_pos, 2)}%)",
            "core_aligned_across_15_positive": f"{core_aligned}/15 ({round(100*core_aligned/15, 2)}%)",
            "partially_core_aligned_count": part_core,
            "core_behavior_mismatch_count": mismatch,
            "full_semantic_completeness_count": full_sem,
            "scope_appropriate": app_scope,
            "scope_overly_broad": broad_scope,
            "scope_overly_narrow": narrow_scope,
            "scope_mixed": mixed_scope,
            "end_to_end_attack_recall": f"{m1['tp']}/{m1['positive_attack_events_total']} ({round(100*float(m1['end_to_end_attack_recall']), 2)}%)",
            "researcher_acceptance": "PENDING_RESEARCHER_REVIEW",
        })

    def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    _write_csv(OUT_DIR / "M3_15_TICKET_BEHAVIORAL_ALIGNMENT.csv", m3_rows)
    _write_csv(OUT_DIR / "FIVE_CONFIGURATION_CORE_BEHAVIOR_COMPARISON.csv", comp_rows)
    _write_csv(OUT_DIR / "BEHAVIORAL_INFORMATION_LOSS_MATRIX.csv", loss_src)
    print(json.dumps(comp_rows, indent=2))


if __name__ == "__main__":
    main()
