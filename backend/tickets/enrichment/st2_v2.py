"""Separately versioned ST-2 V2 Incident Knowledge Association (Blind-Safe).

Preserves backend/tickets/enrichment/ticket_enrichment_service.py untouched.
Separates exact entity resolution, reference-based behavioral associations, and
candidate technique hypotheses without injecting ground-truth scenario answers.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from backend.tickets.st1_v2 import St1V2TicketOutput

ST2_V2_VERSION = "st2_v2"


class KnowledgeAssociationItem(BaseModel):
    """Explicitly typed ST-2 V2 association separating confirmed resolution from candidate hypotheses."""
    model_config = ConfigDict(extra="forbid")

    association_kind: str  # EXACT_ENTITY_RESOLUTION | REFERENCE_BEHAVIORAL_ASSOCIATION | CANDIDATE_TECHNIQUE_HYPOTHESIS
    epistemic_status: str  # CONFIRMED_EXACT_MATCH | CANDIDATE_HYPOTHESIS
    matched_term: str
    target_id: str
    target_name: str
    source_provenance: str
    match_basis: str = "LEXICAL_TOOL_MATCH_ONLY"
    ambiguity_note: Optional[str] = None


class St2V2EnrichmentOutput(BaseModel):
    """ST-2 V2 blind enrichment output."""
    model_config = ConfigDict(extra="forbid")

    st2_version: str = ST2_V2_VERSION
    ticket_id: str
    exact_entity_resolutions: List[KnowledgeAssociationItem] = Field(default_factory=list)
    behavioral_associations: List[KnowledgeAssociationItem] = Field(default_factory=list)
    candidate_technique_hypotheses: List[KnowledgeAssociationItem] = Field(default_factory=list)
    unmatched_inputs: List[str] = Field(default_factory=list)


def enrich_st2_v2(
    st1_out: St1V2TicketOutput,
    *,
    canonical_entities_path: Path,
    kg_nodes_path: Path,
    kg_edges_path: Path,
) -> St2V2EnrichmentOutput:
    """Run blind-safe ST-2 V2 association using only ST-1 V2 observables and description (never ground truth)."""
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
    tech_nodes: Dict[str, Dict[str, Any]] = {}
    for l in kg_nodes_path.read_text(encoding="utf-8").splitlines():
        if not l.strip():
            continue
        n = json.loads(l)
        nid = n.get("node_id") or n.get("id")
        kg_nodes[nid] = n
        if nid.startswith("entity:attack_technique:"):
            tech_nodes[nid] = n

    kg_edges = [json.loads(l) for l in kg_edges_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    strat_to_tech: Dict[str, str] = {
        e["source_id"]: e["target_id"]
        for e in kg_edges
        if e.get("relation_type") == "DETECTS" and str(e.get("target_id", "")).startswith("entity:attack_technique:")
    }
    an_to_strat: Dict[str, str] = {
        e["target_id"]: e["source_id"]
        for e in kg_edges
        if e.get("relation_type") == "HAS_ANALYTIC"
    }

    # Collect observable terms from ST-1 V2 structured observations + text observables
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

    exact_res: List[KnowledgeAssociationItem] = []
    beh_assoc: List[KnowledgeAssociationItem] = []
    cand_hyps: List[KnowledgeAssociationItem] = []
    unmatched: List[str] = []

    # 1. Exact entity resolution against canonical_entities.json
    for term in ioc_terms + exe_terms:
        ent = canon_by_name.get(term)
        if ent:
            exact_res.append(
                KnowledgeAssociationItem(
                    association_kind="EXACT_ENTITY_RESOLUTION",
                    epistemic_status="CONFIRMED_EXACT_MATCH",
                    matched_term=term,
                    target_id=str(ent.get("canonical_entity_id") or ent.get("canonical_id") or ent.get("entity_id") or term),
                    target_name=str(ent.get("canonical_value") or ent.get("display_name") or ent.get("canonical_name") or ent.get("name") or term),
                    source_provenance="outputs/canonical_entities.json",
                    match_basis="CONFIRMED_EXACT_MATCH",
                )
            )
        else:
            unmatched.append(term)

    # 2. Reference-based behavioral associations against KG V2 analytic nodes (blind: executable/tool match)
    seen_hyps = set()
    for term in exe_terms:
        stem = term.replace(".exe", "")
        if len(stem) < 4:
            continue
        pat = re.compile(rf"\b{re.escape(stem)}(?:\.exe)?\b", re.IGNORECASE)
        matched_analytics = 0
        for nid, n in kg_nodes.items():
            if n.get("node_type") != "analytic":
                continue
            ls_text = " ".join(f"{ls.get('name', '')} {ls.get('channel', '')}" for ls in (n.get("log_sources") or []) if isinstance(ls, dict))
            desc = f"{n.get('name') or ''} {n.get('description') or ''} {ls_text}"
            if pat.search(desc):
                matched_analytics += 1
                if matched_analytics <= 3:
                    beh_assoc.append(
                        KnowledgeAssociationItem(
                            association_kind="REFERENCE_BEHAVIORAL_ASSOCIATION",
                            epistemic_status="CANDIDATE_HYPOTHESIS",
                            matched_term=term,
                            target_id=nid,
                            target_name=str(n.get("analytic_id") or nid),
                            source_provenance="outputs/kg_v2_runtime/runtime_nodes.jsonl",
                            ambiguity_note="Lexical tool/executable match in analytic description; dual-use binary requires command-line context.",
                        )
                    )
                strat_id = an_to_strat.get(nid)
                tech_id = strat_to_tech.get(strat_id) if strat_id else None
                if tech_id and (term, tech_id) not in seen_hyps and len(seen_hyps) < 5:
                    seen_hyps.add((term, tech_id))
                    tname = str((tech_nodes.get(tech_id) or {}).get("name") or tech_id)
                    cand_hyps.append(
                        KnowledgeAssociationItem(
                            association_kind="CANDIDATE_TECHNIQUE_HYPOTHESIS",
                            epistemic_status="CANDIDATE_HYPOTHESIS",
                            matched_term=term,
                            target_id=tech_id.replace("entity:attack_technique:", ""),
                            target_name=tname,
                            source_provenance="outputs/kg_v2_runtime/runtime_edges.jsonl (HAS_ANALYTIC + DETECTS)",
                            ambiguity_note="Unconfirmed candidate hypothesis derived solely from blind executable-to-analytic association.",
                        )
                    )

    return St2V2EnrichmentOutput(
        ticket_id=st1_out.ticket_id,
        exact_entity_resolutions=exact_res,
        behavioral_associations=beh_assoc,
        candidate_technique_hypotheses=cand_hyps,
        unmatched_inputs=unmatched,
    )
