"""Task 02 Isolated Experimental Implementation: Logsource-Aware ST-2, Analytic KG Expansion, Contextual CLI Extraction, Fair Paired Protocols, and Explicit Predicate Attribution.

Preserves st2_v2.py, shared_retrieval_v2.py, gsel_v2.py, Task 01, Gate 5, and production defaults untouched.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.gsel_v2 import (
    ALLOWED_LOGSOURCE_FIELDS,
    GENERIC_FORBIDDEN_TOKENS,
    BehavioralHypothesisCandidate,
    GselV2GroundingBundle,
    _extract_reference_tokens,
    _has_substantive_behavioral_context,
    _sanitize_reference_text_for_tokens,
    _stable_id,
)
from backend.services.shared_retrieval_v2 import SharedDetectionRetrieverV2, fuse_v2_research
from backend.tickets.st1_v2 import St1V2TicketOutput

TASK02_VERSION = "task02_kg_refinement_v1"

# Source-backed mapping from telemetry logsource_category to explicit telemetry metadata / event IDs
# Generic terms such as "sysmon", "process", or "domain" are intentionally excluded.
_LOGSOURCE_COMPAT_INDICATORS: Dict[str, Tuple[str, ...]] = {
    "process_creation": ("eventcode=1", "eventcode=4688", "process_creation", "process creation", "process launch", "execve"),
    "dns_query": ("eventcode=22", "dns_query", "dns query", "queryname", "dns lookup", "dns resolution"),
    "registry_event": ("eventcode=12", "eventcode=13", "eventcode=14", "registry_event", "targetobject", "registry key"),
    "file_event": ("eventcode=11", "file_event", "file create", "targetfilename"),
    "network_connection": ("eventcode=3", "network_connection", "vpcflowlogs", "destinationip", "destinationport"),
}

_LOGSOURCE_INCOMPAT_MARKERS: Dict[str, Tuple[str, ...]] = {
    "dns_query": ("eventcode=1", "eventcode=12", "eventcode=13", "eventcode=4688", "process creation", "browser", "code signature", "registry", "process hollowing", "scheduled task", "crontab", "credential"),
    "process_creation": ("eventcode=22", "dns_query", "dns query", "vpcflowlogs", "kubernetes:apiserver", "esxi:hostd", "esxi:cron"),
}


def _marker_in_blob(marker: str, blob: str) -> bool:
    """Match telemetry markers with numeric/token boundary safety (prevents EventCode=1 matching EventCode=11)."""
    m = marker.lower().strip()
    if not m:
        return False
    if m.startswith("eventcode=") or m[-1].isdigit():
        return bool(re.search(rf"(?<![a-z0-9_]){re.escape(m)}(?![0-9])", blob))
    return m in blob


def check_analytic_telemetry_compatibility(
    *,
    obs_platform: str,
    obs_logsource: str,
    analytic_node: Dict[str, Any],
) -> Tuple[str, str]:
    """Classify analytic compatibility as COMPATIBLE, INCOMPATIBLE, or UNKNOWN using source metadata."""
    meta = analytic_node.get("metadata") or {}
    an_platforms = [str(p).lower().strip() for p in (meta.get("platforms") or []) if p]
    log_sources = analytic_node.get("log_sources") or []
    ls_blob = " ".join(
        f"{ls.get('name', '')} {ls.get('channel', '')}"
        for ls in log_sources
        if isinstance(ls, dict)
    ).lower()
    desc_blob = f"{analytic_node.get('name', '')} {analytic_node.get('description', '')} {ls_blob}".lower()

    obs_p = str(obs_platform or "").lower().strip()
    obs_ls = str(obs_logsource or "").lower().strip()

    if an_platforms and obs_p and obs_p not in an_platforms:
        return "INCOMPATIBLE", f"Platform mismatch: analytic={an_platforms} != observed={obs_p}"

    if obs_p == "windows" and any(os_tok in ls_blob for os_tok in ("macos:", "esxi:", "linux:", "auditd:", "kubernetes:")):
        if "wineventlog" not in ls_blob and "windows" not in ls_blob:
            return "INCOMPATIBLE", f"Non-Windows log_sources ({ls_blob[:80]}) incompatible with windows telemetry"

    compat_markers = _LOGSOURCE_COMPAT_INDICATORS.get(obs_ls, ())
    incompat_markers = _LOGSOURCE_INCOMPAT_MARKERS.get(obs_ls, ())
    has_compat = any(_marker_in_blob(m, desc_blob) for m in compat_markers)
    has_incompat = any(_marker_in_blob(m, desc_blob) for m in incompat_markers)

    # Conflicting telemetry metadata / event IDs must remain UNKNOWN rather than being promoted or silently accepted
    if has_compat and has_incompat:
        return "UNKNOWN", f"Conflicting telemetry indicators for {obs_ls} in analytic metadata"

    if has_incompat and not has_compat:
        return "INCOMPATIBLE", f"Analytic domain incompatible with logsource_category={obs_ls}"

    if log_sources and has_compat:
        return "COMPATIBLE", f"Matched source-backed telemetry indicators for {obs_ls}"

    if not log_sources and not an_platforms:
        return "UNKNOWN", "Analytic node lacks log_sources and platforms metadata"

    return "UNKNOWN", f"No explicit {obs_ls} telemetry match in analytic log_sources"


def check_analytic_compatibility_for_contexts(
    *,
    obs_contexts: List[Tuple[str, str]],
    analytic_node: Dict[str, Any],
) -> Tuple[str, str]:
    """Evaluate analytic compatibility across all observation (platform, logsource_category) pairs."""
    if not obs_contexts:
        return check_analytic_telemetry_compatibility(obs_platform="", obs_logsource="", analytic_node=analytic_node)
    statuses: List[Tuple[str, str]] = []
    for obs_p, obs_ls in obs_contexts:
        statuses.append(check_analytic_telemetry_compatibility(obs_platform=obs_p, obs_logsource=obs_ls, analytic_node=analytic_node))
    for st, reason in statuses:
        if st == "COMPATIBLE":
            return st, reason
    for st, reason in statuses:
        if st == "UNKNOWN":
            return st, reason
    return statuses[0]


def enrich_st2_task02(
    st1_out: St1V2TicketOutput,
    *,
    canonical_entities_path: Path,
    kg_nodes_path: Path,
    kg_edges_path: Path,
) -> Dict[str, Any]:
    """Logsource-aware ST-2 association separating exact entities from COMPATIBLE/INCOMPATIBLE/UNKNOWN hypotheses."""
    canon_raw = json.loads(canonical_entities_path.read_text(encoding="utf-8"))
    canon_list = canon_raw.get("entities", canon_raw) if isinstance(canon_raw, dict) else canon_raw
    canon_by_name: Dict[str, Dict[str, Any]] = {}
    for e in canon_list:
        if not isinstance(e, dict):
            continue
        for k in [e.get("canonical_value"), e.get("display_name"), e.get("canonical_name"), e.get("name"), *(e.get("aliases") or [])]:
            ks = str(k or "").lower().strip()
            if ks and ks not in canon_by_name:
                canon_by_name[ks] = e

    kg_nodes: Dict[str, Dict[str, Any]] = {}
    for l in kg_nodes_path.read_text(encoding="utf-8").splitlines():
        if not l.strip():
            continue
        n = json.loads(l)
        nid = n.get("node_id") or n.get("id")
        kg_nodes[nid] = n

    kg_edges = [json.loads(l) for l in kg_edges_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    strat_to_tech = {
        e["source_id"]: e["target_id"]
        for e in kg_edges
        if e.get("relation_type") == "DETECTS" and str(e.get("target_id", "")).startswith("entity:attack_technique:")
    }
    an_to_strat = {e["target_id"]: e["source_id"] for e in kg_edges if e.get("relation_type") == "HAS_ANALYTIC"}

    obs_contexts = list(dict.fromkeys(
        (str(o.platform or ""), str(o.logsource_category or ""))
        for o in st1_out.structured_observations
    ))
    obs_platform = obs_contexts[0][0] if obs_contexts else ""
    obs_logsource = obs_contexts[0][1] if obs_contexts else ""

    exe_terms: List[str] = []
    ioc_terms: List[str] = []
    for obs in st1_out.structured_observations:
        img = obs.normalized_fields.get("Image")
        if img:
            exe_terms.append(str(img).replace("/", "\\").split("\\")[-1].lower())
    for tobs in st1_out.text_observables:
        if tobs["type"] in ("ipv4", "domain", "url", "md5", "sha1", "sha256", "cve"):
            ioc_terms.append(str(tobs["normalized_value"]).lower())
        elif tobs["type"] == "executable_name":
            exe_terms.append(str(tobs["normalized_value"]).lower())

    exe_terms = list(dict.fromkeys(t for t in exe_terms if t))
    ioc_terms = list(dict.fromkeys(t for t in ioc_terms if t))

    exact_res: List[Dict[str, Any]] = []
    for term in ioc_terms + exe_terms:
        ent = canon_by_name.get(term)
        if ent:
            exact_res.append({
                "matched_term": term,
                "target_id": str(ent.get("canonical_entity_id") or ent.get("canonical_id") or term),
                "target_name": str(ent.get("canonical_value") or ent.get("display_name") or term),
                "epistemic_status": "CONFIRMED_EXACT_MATCH",
                "source_provenance": "outputs/canonical_entities.json",
            })

    accepted_seeds: List[Dict[str, Any]] = []
    rejected_seeds: List[Dict[str, Any]] = []
    unknown_assoc: List[Dict[str, Any]] = []

    for term in exe_terms:
        stem = term.replace(".exe", "")
        if len(stem) < 4:
            continue
        pat = re.compile(rf"\b{re.escape(stem)}(?:\.exe)?\b", re.IGNORECASE)
        for nid, n in kg_nodes.items():
            if n.get("node_type") != "analytic":
                continue
            ls_text = " ".join(f"{ls.get('name', '')} {ls.get('channel', '')}" for ls in (n.get("log_sources") or []) if isinstance(ls, dict))
            desc = f"{n.get('name') or ''} {n.get('description') or ''} {ls_text}"
            if not pat.search(desc):
                continue
            compat, reason = check_analytic_compatibility_for_contexts(obs_contexts=obs_contexts, analytic_node=n)
            strat_id = an_to_strat.get(nid)
            tech_id = strat_to_tech.get(strat_id) if strat_id else None
            rec = {
                "matched_term": term,
                "analytic_id": nid,
                "strategy_id": strat_id,
                "technique_id": tech_id,
                "compatibility": compat,
                "reason": reason,
                "source_provenance": "outputs/kg_v2_runtime/runtime_nodes.jsonl",
            }
            if compat == "COMPATIBLE":
                accepted_seeds.append(rec)
            elif compat == "INCOMPATIBLE":
                rejected_seeds.append(rec)
            else:
                unknown_assoc.append(rec)

    return {
        "task02_version": TASK02_VERSION,
        "ticket_id": st1_out.ticket_id,
        "obs_platform": obs_platform,
        "obs_logsource": obs_logsource,
        "obs_contexts": [{"platform": p, "logsource_category": l} for p, l in obs_contexts],
        "exact_entity_resolutions": exact_res,
        "accepted_graph_seeds": accepted_seeds[:6],
        "rejected_graph_seeds": rejected_seeds,
        "unknown_associations": unknown_assoc,
    }


def retrieve_with_kg_task02(
    *,
    retriever: SharedDetectionRetrieverV2,
    query_text: str,
    st2_t02: Dict[str, Any],
    kg_nodes_by_id: Dict[str, Dict[str, Any]],
    flat_top_k: int = 12,
    max_kg_expand: int = 4,
    require_real_dense: bool = True,
) -> Dict[str, Any]:
    """Protocol A/B retrieval: identical flat base + analytic-prioritized compatible KG traversal."""
    t0 = time.monotonic()
    flat = retriever.retrieve_flat_m2_hybrid(query_text, top_k=flat_top_k, require_real_dense=require_real_dense)
    flat_ids = {r["evidence_id"] for r in flat}

    obs_contexts = [
        (str(c.get("platform") or ""), str(c.get("logsource_category") or ""))
        for c in (st2_t02.get("obs_contexts") or [])
    ]
    if not obs_contexts:
        obs_contexts = [(str(st2_t02.get("obs_platform") or ""), str(st2_t02.get("obs_logsource") or ""))]

    # Collect seed techniques from compatible ST-2 seeds + flat-retrieved attack_procedure target_technique_id
    seed_techs: List[Tuple[str, str]] = []
    for s in st2_t02.get("accepted_graph_seeds") or []:
        if s.get("technique_id"):
            seed_techs.append((s["technique_id"], f"ST2_COMPATIBLE:{s['analytic_id']}"))
    for r in flat:
        if r["record_kind"] == "attack_procedure":
            tid = (r.get("provenance") or {}).get("target_technique_id")
            if tid and str(tid).startswith("T"):
                seed_techs.append((f"entity:attack_technique:{tid}", f"FLAT_PROCEDURE:{r['evidence_id']}"))
        elif r["record_kind"] == "attack_technique":
            seed_techs.append((r["evidence_id"], f"FLAT_TECHNIQUE:{r['evidence_id']}"))

    # Deduplicate seed techniques preserving order
    seen_t: Set[str] = set()
    uniq_techs: List[Tuple[str, str]] = []
    for tid, why in seed_techs:
        if tid not in seen_t:
            seen_t.add(tid)
            uniq_techs.append((tid, why))

    # Build adjacency: technique <-[DETECTS]- strategy -[HAS_ANALYTIC]-> analytic
    tech_to_strats: Dict[str, List[str]] = {}
    strat_to_ans: Dict[str, List[str]] = {}
    for e in retriever.kg_edges:
        rt = e.get("relation_type")
        if rt == "DETECTS":
            tech_to_strats.setdefault(e["target_id"], []).append(e["source_id"])
        elif rt == "HAS_ANALYTIC":
            strat_to_ans.setdefault(e["source_id"], []).append(e["target_id"])

    kg_discovered: List[Dict[str, Any]] = []
    graph_paths: List[List[Dict[str, Any]]] = []
    admission_log: List[Dict[str, Any]] = []
    seen_kg_ids: Set[str] = set()

    # Pass 1: Prioritize compatible actionable analytic nodes (Technique <- Strategy -> Analytic)
    for tech_id, seed_reason in uniq_techs:
        for strat_id in tech_to_strats.get(tech_id, []):
            for an_id in strat_to_ans.get(strat_id, []):
                if an_id in flat_ids or an_id in seen_kg_ids:
                    admission_log.append({"node_id": an_id, "decision": "EXCLUDED", "reason": "DUPLICATE_OF_FLAT"})
                    continue
                an_node = kg_nodes_by_id.get(an_id, {})
                compat, c_reason = check_analytic_compatibility_for_contexts(obs_contexts=obs_contexts, analytic_node=an_node)
                if compat != "COMPATIBLE":
                    admission_log.append({"node_id": an_id, "strategy_id": strat_id, "technique_id": tech_id, "decision": "EXCLUDED", "compatibility": compat, "reason": c_reason})
                    continue
                if len(kg_discovered) >= max_kg_expand:
                    admission_log.append({"node_id": an_id, "decision": "EXCLUDED", "reason": "KG_BUDGET_CAP"})
                    continue
                rec = retriever.by_id.get(an_id)
                if not rec:
                    continue
                seen_kg_ids.add(an_id)
                kg_discovered.append({
                    "evidence_id": rec["evidence_id"],
                    "record_kind": rec["record_kind"],
                    "source": rec["source"],
                    "canonical_text": rec["canonical_text"],
                    "provenance": rec["provenance"],
                    "retrieval_origin": "GRAPH_DISCOVERED",
                    "rank": len(flat) + len(kg_discovered) + 1,
                    "score": None,
                    "uncalibrated_graph_hop_rank": 2,
                    "score_interpretation": "UNCALIBRATED_GRAPH_HOP_ONLY",
                })
                graph_paths.append([
                    {"source_id": strat_id, "relation_type": "DETECTS", "target_id": tech_id, "seed_trigger": seed_reason},
                    {"source_id": strat_id, "relation_type": "HAS_ANALYTIC", "target_id": an_id},
                ])
                admission_log.append({"node_id": an_id, "strategy_id": strat_id, "technique_id": tech_id, "decision": "ADMITTED", "compatibility": compat, "reason": c_reason})

    return {
        "flat_results": flat,
        "kg_discovered": kg_discovered,
        "graph_paths": graph_paths,
        "admission_log": admission_log,
        "elapsed_seconds": round(time.monotonic() - t0, 4),
    }


def extract_cli_tokens_contextual(ref_text: str) -> List[str]:
    """Contextual boundary CLI & file token extraction (avoids prose hyphens like DNS-based without blacklists)."""
    clean = _sanitize_reference_text_for_tokens(ref_text)
    tokens: List[str] = []
    # Require start-of-string, whitespace, backtick, or quote before -flag or /flag, and non-hyphen/non-slash after
    cli_flags = re.findall(r"(?:(?<=^)|(?<=[\s`'\"(<]))(--?[A-Za-z0-9_]{2,}|/[A-Za-z0-9_]{2,})(?=$|[\s`'\",.;:)<])", clean, flags=re.IGNORECASE)
    file_markers = re.findall(r"[A-Za-z0-9_.-]+\.(?:dll|exe|hta|sct|vbs|ps1)|\\CurrentVersion\\Run|\\Start Menu\\Programs\\Startup\\|shadowcopy\s+delete", clean, flags=re.IGNORECASE)
    for tok in cli_flags + file_markers:
        t = tok.strip()
        if t.lower() not in GENERIC_FORBIDDEN_TOKENS and len(t) >= 3 and t not in tokens:
            tokens.append(t)
    return tokens


def build_task02_candidates(
    *,
    logsource_category: str,
    detection_objective: str,
    observed_records: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
) -> GselV2GroundingBundle:
    """Candidate construction using contextual boundary CLI extraction + standard GSEL V2 admission."""
    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(logsource_category, set())
    schema_constraints = {
        "logsource_category": logsource_category,
        "allowed_fields": sorted(allowed_fields),
        "allowed_behavioral_operators": ["endswith", "contains"],
        "requires_observed_entailment": True,
        "requires_reference_support": True,
    }
    hypotheses: List[BehavioralHypothesisCandidate] = []
    unverified_hypotheses: List[BehavioralHypothesisCandidate] = []
    rejected: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, ...]] = set()

    if not str(detection_objective or "").strip():
        return GselV2GroundingBundle(
            logsource_category=logsource_category,
            observed_facts=observed_records,
            schema_constraints=schema_constraints,
            reference_guidance=reference_records,
            rejected_candidates=[{"reason": "MISSING_DETECTION_OBJECTIVE"}],
        )

    ref_token_map: List[Tuple[str, str, str, bool, List[str]]] = []
    for ref in reference_records:
        rid = str(ref.get("evidence_id") or ref.get("node_id") or "")
        rkind = str(ref.get("record_kind") or "cti_reference")
        raw_rtxt = str(ref.get("canonical_text") or ref.get("description") or "")
        clean_rtxt = _sanitize_reference_text_for_tokens(raw_rtxt)
        is_substantive = _has_substantive_behavioral_context(clean_rtxt)
        toks = extract_cli_tokens_contextual(raw_rtxt)
        if rid and toks:
            ref_token_map.append((rid, rkind, clean_rtxt, is_substantive, toks))

    for obs in observed_records:
        ev_id = str(obs.get("evidence_id") or "")
        fields = obs.get("normalized_fields") or {}
        if not ev_id or not isinstance(fields, dict):
            continue
        for fld, raw_val in fields.items():
            if fld not in allowed_fields or raw_val is None:
                continue
            val_str = str(raw_val)
            val_low = val_str.lower()
            if fld == "Image":
                exe_name = val_str.replace("/", "\\").split("\\")[-1]
                exe_suffix = f"\\{exe_name}"
                supporting_refs = [
                    (
                        str(ref.get("evidence_id") or ref.get("node_id") or ""),
                        _has_substantive_behavioral_context(_sanitize_reference_text_for_tokens(str(ref.get("canonical_text") or ref.get("description") or ""))),
                    )
                    for ref in reference_records
                    if str(ref.get("evidence_id") or ref.get("node_id") or "")
                    and exe_name.lower() in _sanitize_reference_text_for_tokens(str(ref.get("canonical_text") or ref.get("description") or "")).lower()
                ]
                if not supporting_refs:
                    rejected.append({"field": fld, "value": exe_suffix, "observed_source_ref": ev_id, "reason": "NO_REFERENCE_SUPPORT_FOR_IMAGE_SUFFIX"})
                    continue
                for ref_id, is_sub in supporting_refs:
                    key = (fld, "endswith", exe_suffix.lower(), ev_id, ref_id)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        supp = "LITERAL_REFERENCE_SUPPORT" if is_sub else "LEXICAL_REFERENCE_MENTION_ONLY"
                        hypotheses.append(BehavioralHypothesisCandidate(
                            candidate_id=_stable_id("beh", {"f": fld, "o": "endswith", "v": exe_suffix, "e": ev_id, "r": ref_id}),
                            logsource_category=logsource_category,
                            field=fld,
                            operator="endswith",
                            value=exe_suffix,
                            observed_source_ref=ev_id,
                            observed_source_span=f'{fld} = "{val_str}"',
                            reference_knowledge_id=ref_id,
                            support_strength=supp,
                            verification_status="ELIGIBLE",
                            semantic_justification=f"Executable suffix '{exe_suffix}' entailed by '{ev_id}' and corroborated by '{ref_id}' ({supp}).",
                            verification_requirements=["MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE"],
                            scope_and_limitations="Matches executable basename; requires behavioral/target predicate.",
                        ))
                continue

            obs_exe = str(fields.get("Image") or "").replace("/", "\\").split("\\")[-1].lower()
            for rid, _, _, is_sub, ref_toks in ref_token_map:
                for tok in ref_toks:
                    if fld == "CommandLine" and obs_exe and tok.lower() == obs_exe:
                        continue
                    if tok.lower() not in val_low:
                        rejected.append({"field": fld, "value": tok, "observed_source_ref": ev_id, "reference_knowledge_id": rid, "reason": "NOT_ENTAILED_BY_OBSERVED_EVENT"})
                        continue
                    key = (fld, "contains", tok.lower(), ev_id, rid)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        supp = "LITERAL_REFERENCE_SUPPORT" if is_sub else "LEXICAL_REFERENCE_MENTION_ONLY"
                        hypotheses.append(BehavioralHypothesisCandidate(
                            candidate_id=_stable_id("beh", {"f": fld, "o": "contains", "v": tok, "e": ev_id, "r": rid}),
                            logsource_category=logsource_category,
                            field=fld,
                            operator="contains",
                            value=tok,
                            observed_source_ref=ev_id,
                            observed_source_span=f'{fld} = "{val_str}"',
                            reference_knowledge_id=rid,
                            support_strength=supp,
                            verification_status="ELIGIBLE",
                            semantic_justification=f"Token '{tok}' in {fld} entailed by '{ev_id}' and corroborated by '{rid}' ({supp}).",
                            verification_requirements=["MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION"],
                            scope_and_limitations="Substring match; requires Image pairing.",
                        ))

            # 3. Preserve GSEL V2 semantic reference support (PENDING_REVIEW) when observed CLI flag lacks literal reference match
            if fld == "CommandLine" and not any(h.field == "CommandLine" and h.observed_source_ref == ev_id for h in hypotheses):
                obs_cli_toks = _extract_reference_tokens(val_str)
                obs_cli_toks = [t for t in obs_cli_toks if t.lower() != obs_exe and t.lower() not in GENERIC_FORBIDDEN_TOKENS]
                sem_refs = [
                    (
                        str(ref.get("evidence_id") or ref.get("node_id") or ""),
                        _sanitize_reference_text_for_tokens(str(ref.get("canonical_text") or ref.get("description") or "")),
                    )
                    for ref in reference_records
                    if str(ref.get("evidence_id") or ref.get("node_id") or "")
                    and _has_substantive_behavioral_context(_sanitize_reference_text_for_tokens(str(ref.get("canonical_text") or ref.get("description") or "")))
                    and (not obs_exe or obs_exe.replace(".exe", "") in _sanitize_reference_text_for_tokens(str(ref.get("canonical_text") or ref.get("description") or "")).lower())
                ]
                if obs_cli_toks and sem_refs:
                    sem_rid = sem_refs[0][0]
                    tok = obs_cli_toks[0]
                    key = (fld, "contains", tok.lower(), ev_id, sem_rid)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        unverified_hypotheses.append(
                            BehavioralHypothesisCandidate(
                                candidate_id=_stable_id("beh", {"f": fld, "o": "contains", "v": tok, "e": ev_id, "r": sem_rid}),
                                logsource_category=logsource_category,
                                field=fld,
                                operator="contains",
                                value=tok,
                                observed_source_ref=ev_id,
                                observed_source_span=f'{fld} = "{val_str}"',
                                reference_knowledge_id=sem_rid,
                                support_strength="UNVERIFIED_BEHAVIORAL_HYPOTHESIS",
                                verification_status="PENDING_REVIEW",
                                semantic_justification=f"Observed flag '{tok}' lacks literal reference repetition; semantically associated with '{sem_rid}' and held PENDING_REVIEW.",
                                verification_requirements=["REQUIRES_HUMAN_OR_LITERAL_VERIFICATION", "MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION"],
                                scope_and_limitations="Unverified semantic association; cannot be accepted by C0 V2 or DetectionSpecValidator without independent verification.",
                            )
                        )

    return GselV2GroundingBundle(
        logsource_category=logsource_category,
        observed_facts=observed_records,
        schema_constraints=schema_constraints,
        reference_guidance=reference_records,
        behavioral_hypotheses=hypotheses,
        unverified_semantic_hypotheses=unverified_hypotheses,
        rejected_candidates=rejected,
    )


def attribute_task02_predicates(
    *,
    gsel_bundle: GselV2GroundingBundle,
    reference_records: List[Dict[str, Any]],
    graph_paths: List[List[Dict[str, Any]]],
) -> List[Dict[str, Any]]:
    """Record explicit FLAT_ONLY / GRAPH_ONLY / BOTH / NO_ADMISSIBLE_SUPPORT attribution per canonical predicate."""
    origin_by_ref = {str(r.get("evidence_id") or ""): str(r.get("retrieval_origin") or "FLAT") for r in reference_records}
    path_by_node: Dict[str, Any] = {}
    for gp in graph_paths:
        if gp:
            leaf = gp[-1].get("target_id")
            if leaf:
                path_by_node[leaf] = gp

    grouped: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
    for h in gsel_bundle.behavioral_hypotheses:
        ckey = (h.logsource_category, h.field.lower(), h.operator, h.value.lower())
        if ckey not in grouped:
            grouped[ckey] = {
                "canonical_predicate_identity": f"{h.logsource_category}:{h.field}:{h.operator}:{h.value.lower()}",
                "observation_ids": set(),
                "flat_supporting_ref_ids": set(),
                "graph_supporting_ref_ids": set(),
                "graph_relationship_paths": [],
                "candidate_ids": [],
            }
        g = grouped[ckey]
        g["observation_ids"].add(h.observed_source_ref)
        g["candidate_ids"].append(h.candidate_id)
        if origin_by_ref.get(h.reference_knowledge_id) == "GRAPH_DISCOVERED":
            g["graph_supporting_ref_ids"].add(h.reference_knowledge_id)
            if h.reference_knowledge_id in path_by_node:
                g["graph_relationship_paths"].append(path_by_node[h.reference_knowledge_id])
        else:
            g["flat_supporting_ref_ids"].add(h.reference_knowledge_id)

    out: List[Dict[str, Any]] = []
    for g in grouped.values():
        has_f = bool(g["flat_supporting_ref_ids"])
        has_g = bool(g["graph_supporting_ref_ids"])
        attr = "BOTH" if (has_f and has_g) else ("GRAPH_ONLY" if has_g else ("FLAT_ONLY" if has_f else "NO_ADMISSIBLE_SUPPORT"))
        out.append({
            "canonical_predicate_identity": g["canonical_predicate_identity"],
            "attribution_class": attr,
            "observation_ids": sorted(g["observation_ids"]),
            "flat_supporting_ref_ids": sorted(g["flat_supporting_ref_ids"]),
            "graph_supporting_ref_ids": sorted(g["graph_supporting_ref_ids"]),
            "graph_relationship_paths": g["graph_relationship_paths"],
            "candidate_record_count": len(g["candidate_ids"]),
            "llm_selection_outcome": "NOT_EVALUATED",
        })
    return out
