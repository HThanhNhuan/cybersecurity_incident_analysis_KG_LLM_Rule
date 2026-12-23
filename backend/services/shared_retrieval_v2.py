"""Separately versioned Shared Detection Knowledge Catalog, Paired Retrieval V2, and Fusion V2.

Makes CTI records, ATT&CK techniques, detection_strategy, analytic, and telemetry_source text
available to BOTH M2 (flat BM25) and M3 (identical flat BM25 + native KG graph discovery),
keeping observed facts strictly separate from reference guidance.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from math import log
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.services.hybrid_retrieval_service import is_prohibited_runtime_evidence
from backend.tickets.enrichment.st2_v2 import St2V2EnrichmentOutput
from backend.tickets.st1_v2 import St1V2TicketOutput


def _tokenize(text: str) -> List[str]:
    return re.findall(r"[a-z0-9_.\-\\/:]+", (text or "").lower())


def build_shared_detection_catalog_v2(
    *,
    cti_catalog_path: Path,
    kg_nodes_path: Path,
    out_catalog_path: Path,
    stix_attack_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Build and persist the separately versioned shared detection knowledge catalog."""
    raw_cti = json.loads(cti_catalog_path.read_text(encoding="utf-8"))
    cti_list = raw_cti.get("records", raw_cti) if isinstance(raw_cti, dict) else raw_cti

    stix_desc_by_id: Dict[str, str] = {}
    stix_uses_records: List[Dict[str, Any]] = []
    if stix_attack_path and stix_attack_path.exists():
        stix_objs = json.loads(stix_attack_path.read_text(encoding="utf-8")).get("objects", [])
        for o in stix_objs:
            if o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            desc = str(o.get("description") or "").strip()
            if not desc:
                continue
            if o.get("type") == "relationship" and o.get("relationship_type") == "uses":
                tgt_ref = str(o.get("target_ref") or "")
                stix_uses_records.append({
                    "evidence_id": str(o.get("id")),
                    "record_kind": "attack_procedure",
                    "source": "enterprise-attack.json",
                    "canonical_text": desc,
                    "provenance": {
                        "source_record_id": o.get("id"),
                        "source_file": "enterprise-attack.json",
                        "relationship_type": "uses",
                        "source_ref": o.get("source_ref"),
                        "target_ref": tgt_ref,
                        "target_technique_id": stix_desc_by_id.get(f"__stix_id_to_ext__:{tgt_ref}"),
                    },
                })
            for ref in o.get("external_references") or []:
                ext_id = str(ref.get("external_id") or "").strip()
                if ext_id:
                    stix_desc_by_id[ext_id] = desc
                    if o.get("id"):
                        stix_desc_by_id[f"__stix_id_to_ext__:{o.get('id')}"] = ext_id
                    break

        for rec in stix_uses_records:
            prov = rec["provenance"]
            if not prov.get("target_technique_id") and prov.get("target_ref"):
                prov["target_technique_id"] = stix_desc_by_id.get(f"__stix_id_to_ext__:{prov['target_ref']}")

    raw_records: List[Dict[str, Any]] = []

    for l in kg_nodes_path.read_text(encoding="utf-8").splitlines():
        if not l.strip():
            continue
        n = json.loads(l)
        nid = str(n.get("node_id") or n.get("id") or "")
        nt = str(n.get("node_type") or "")
        if nt in ("detection_strategy", "analytic", "telemetry_source") or nid.startswith("entity:attack_technique:"):
            rkind = "attack_technique" if nid.startswith("entity:attack_technique:") else nt
            ext_key = str(n.get("analytic_id") or n.get("strategy_id") or nid.split(":")[-1] or "")
            stix_desc = stix_desc_by_id.get(ext_key)
            txt = " | ".join(
                str(x) for x in (
                    n.get("analytic_id"),
                    n.get("name"),
                    n.get("description") or stix_desc,
                    json.dumps(n.get("log_sources")) if n.get("log_sources") else None,
                    n.get("source_name"),
                ) if x
            ).strip()
            if not nid or not txt:
                continue
            raw_records.append({
                "evidence_id": nid,
                "record_kind": rkind,
                "source": "kg_v2_runtime",
                "canonical_text": txt,
                "provenance": n.get("provenance") or {"node_id": nid, "node_type": nt},
            })

    raw_records.extend(stix_uses_records)

    for r in cti_list:
        if not isinstance(r, dict) or is_prohibited_runtime_evidence(r):
            continue
        eid = str(r.get("evidence_id") or "")
        parts = [
            str(r.get("canonical_text") or "").strip(),
            str(r.get("raw_value") or "").strip(),
            str(r.get("normalized_value") or "").strip(),
            str(r.get("context") or "").strip(),
        ]
        txt = " | ".join(dict.fromkeys(p for p in parts if p)).strip()
        if not eid or not txt:
            continue
        raw_records.append({
            "evidence_id": eid,
            "record_kind": "cti_reference",
            "source": str(r.get("source") or "cti_catalog"),
            "canonical_text": txt,
            "provenance": r.get("provenance") or {},
        })

    # Deduplicate using source identity, record hash, and normalized content (not evidence_id alone)
    records: List[Dict[str, Any]] = []
    counts_by_type: Dict[str, int] = {}
    seen_rec_keys = set()
    seen_hashes = set()
    seen_norm_texts = set()
    dedup_dropped = 0

    for rec in raw_records:
        prov = rec.get("provenance") or {}
        s_rec_id = prov.get("source_record_id")
        s_hash = prov.get("source_record_hash") or prov.get("record_hash")
        norm_txt = re.sub(r"\s+", " ", rec["canonical_text"].lower()).strip()

        if s_rec_id and (rec["source"], s_rec_id) in seen_rec_keys:
            dedup_dropped += 1
            continue
        if s_hash and s_hash in seen_hashes:
            dedup_dropped += 1
            continue
        if norm_txt in seen_norm_texts:
            dedup_dropped += 1
            continue

        if s_rec_id:
            seen_rec_keys.add((rec["source"], s_rec_id))
        if s_hash:
            seen_hashes.add(s_hash)
        seen_norm_texts.add(norm_txt)
        records.append(rec)
        rkind = rec["record_kind"]
        counts_by_type[rkind] = counts_by_type.get(rkind, 0) + 1

    payload = {
        "catalog_version": "shared_detection_catalog_v2",
        "total_records": len(records),
        "dedup_dropped": dedup_dropped,
        "counts_by_kind": counts_by_type,
        "records": records,
    }
    out_catalog_path.parent.mkdir(parents=True, exist_ok=True)
    out_catalog_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return {"total_records": len(records), "dedup_dropped": dedup_dropped, "counts_by_kind": counts_by_type}


class SharedDetectionRetrieverV2:
    """Flat BM25 over shared catalog (M2) + identical BM25 with native KG graph expansion (M3)."""

    def __init__(self, catalog_path: Path, kg_edges_path: Path) -> None:
        self._catalog_path = catalog_path
        data = json.loads(catalog_path.read_text(encoding="utf-8"))
        self.records: List[Dict[str, Any]] = data["records"]
        self.by_id: Dict[str, Dict[str, Any]] = {r["evidence_id"]: r for r in self.records}
        self.kg_edges: List[Dict[str, Any]] = [
            json.loads(l) for l in kg_edges_path.read_text(encoding="utf-8").splitlines() if l.strip()
        ]
        # Build lightweight BM25 inverted index
        self.doc_tokens: List[Counter] = [Counter(_tokenize(r["canonical_text"])) for r in self.records]
        self.doc_lens: List[int] = [sum(c.values()) for c in self.doc_tokens]
        self.avgdl: float = (sum(self.doc_lens) / len(self.doc_lens)) if self.doc_lens else 1.0
        self.df: Counter = Counter()
        for c in self.doc_tokens:
            for tok in c:
                self.df[tok] += 1
        self.N = len(self.records)

    def retrieve_flat_m2(self, query_text: str, *, top_k: int = 10) -> List[Dict[str, Any]]:
        q_toks = _tokenize(query_text)
        if not q_toks:
            return []
        k1, b = 1.5, 0.75
        scores: List[Tuple[float, int]] = []
        for idx, tf_map in enumerate(self.doc_tokens):
            dl = self.doc_lens[idx] or 1
            s = 0.0
            for qt in q_toks:
                tf = tf_map.get(qt, 0)
                if tf == 0:
                    continue
                df = self.df.get(qt, 0)
                idf = log((self.N - df + 0.5) / (df + 0.5) + 1.0)
                s += idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * dl / self.avgdl))
            if s > 0.0:
                scores.append((s, idx))
        scores.sort(key=lambda x: -x[0])
        out: List[Dict[str, Any]] = []
        for rank, (sc, idx) in enumerate(scores[:top_k], start=1):
            rec = self.records[idx]
            out.append({
                "evidence_id": rec["evidence_id"],
                "record_kind": rec["record_kind"],
                "source": rec["source"],
                "canonical_text": rec["canonical_text"],
                "provenance": rec["provenance"],
                "retrieval_origin": "FLAT_SHARED_BM25",
                "rank": rank,
                "score": round(sc, 4),
            })
        return out

    def retrieve_flat_m2_hybrid(
        self,
        query_text: str,
        *,
        top_k: int = 10,
        rrf_k: int = 60,
        w_bm25: float = 0.7,
        w_dense: float = 0.3,
        require_real_dense: bool = True,
    ) -> List[Dict[str, Any]]:
        """BM25 + Dense + Reciprocal Rank Fusion (RRF) over the shared catalog (equal across M2/M3)."""
        bm25_all = self.retrieve_flat_m2(query_text, top_k=min(200, len(self.records)))
        bm25_rank_by_id = {r["evidence_id"]: (r["rank"], r["score"]) for r in bm25_all}

        # Lazy-init dense index (require real SentenceTransformer unless explicitly disabled)
        if not hasattr(self, "_dense_encoder"):
            import hashlib
            import numpy as np
            from backend.services.dense_retriever import MockDenseEncoder, SentenceTransformerEncoder
            try:
                self._dense_encoder = SentenceTransformerEncoder()
            except Exception as exc:
                if require_real_dense:
                    raise RuntimeError(f"Real dense encoder required but unavailable: {exc}") from exc
                self._dense_encoder = MockDenseEncoder()
            cache_key = hashlib.sha256(
                f"{self._dense_encoder.model_name}:{len(self.records)}:{self.records[0]['evidence_id'] if self.records else ''}:{self.records[-1]['evidence_id'] if self.records else ''}".encode("utf-8")
            ).hexdigest()[:16]
            cache_file = getattr(self, "_catalog_path", None)
            npz_path = cache_file.with_suffix(f".{cache_key}.npz") if cache_file else None
            if npz_path and npz_path.exists():
                self._dense_matrix = np.load(npz_path)["matrix"]
            else:
                texts = [r["canonical_text"] for r in self.records]
                self._dense_matrix = self._dense_encoder.encode(texts, batch_size=128)
                if npz_path and len(self.records) > 100:
                    np.savez_compressed(npz_path, matrix=self._dense_matrix)

        q_vec = self._dense_encoder.encode([query_text], batch_size=1)[0]
        sims = self._dense_matrix @ q_vec
        top_dense_idx = sims.argsort()[::-1][: min(200, len(self.records))]
        dense_rank_by_id: Dict[str, Tuple[int, float]] = {}
        for dr, idx in enumerate(top_dense_idx, start=1):
            dense_rank_by_id[self.records[int(idx)]["evidence_id"]] = (dr, float(sims[int(idx)]))

        cand_ids = set(bm25_rank_by_id.keys()) | set(dense_rank_by_id.keys())
        fused: List[Tuple[float, str]] = []
        for eid in cand_ids:
            rrf = 0.0
            if eid in bm25_rank_by_id:
                rrf += w_bm25 / (rrf_k + bm25_rank_by_id[eid][0])
            if eid in dense_rank_by_id:
                rrf += w_dense / (rrf_k + dense_rank_by_id[eid][0])
            fused.append((rrf, eid))
        fused.sort(key=lambda x: -x[0])

        out: List[Dict[str, Any]] = []
        for rank, (rrf_sc, eid) in enumerate(fused[:top_k], start=1):
            rec = self.by_id[eid]
            b_rank, b_sc = bm25_rank_by_id.get(eid, (None, None))
            d_rank, d_sc = dense_rank_by_id.get(eid, (None, None))
            out.append({
                "evidence_id": rec["evidence_id"],
                "record_kind": rec["record_kind"],
                "source": rec["source"],
                "canonical_text": rec["canonical_text"],
                "provenance": rec["provenance"],
                "retrieval_origin": "FLAT_SHARED_BM25_DENSE_RRF",
                "rank": rank,
                "score": round(rrf_sc, 6),
                "bm25_rank": b_rank,
                "bm25_score": b_sc,
                "dense_rank": d_rank,
                "dense_score": round(d_sc, 4) if d_sc is not None else None,
                "dense_encoder": self._dense_encoder.model_name,
            })
        return out

    def retrieve_with_kg_m3(
        self,
        query_text: str,
        st2_out: St2V2EnrichmentOutput,
        *,
        top_k: int = 10,
        max_kg_expand: int = 6,
        use_hybrid_rrf: bool = False,
        require_real_dense: bool = True,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Run identical M2 flat retrieval + blind-safe native KG graph discovery from ST-2 V2 & retrieved procedure seeds."""
        flat = (
            self.retrieve_flat_m2_hybrid(query_text, top_k=top_k, require_real_dense=require_real_dense)
            if use_hybrid_rrf
            else self.retrieve_flat_m2(query_text, top_k=top_k)
        )
        flat_ids = {r["evidence_id"] for r in flat}
        kg_discovered: List[Dict[str, Any]] = []
        graph_paths: List[Dict[str, Any]] = []

        # Seed graph expansion from ST-2 V2 blind hypotheses, flat analytics/strategies, and attack_procedure target_ref
        seed_tech_ids = {f"entity:attack_technique:{h.target_id}" for h in st2_out.candidate_technique_hypotheses}
        seed_an_ids = {b.target_id for b in st2_out.behavioral_associations}
        for r in flat:
            if r["record_kind"] in ("analytic", "detection_strategy", "attack_technique"):
                seed_an_ids.add(r["evidence_id"])
            elif r["record_kind"] == "attack_procedure":
                tid = (r.get("provenance") or {}).get("target_technique_id")
                if tid and str(tid).startswith("T"):
                    seed_tech_ids.add(f"entity:attack_technique:{tid}")

        for e in self.kg_edges:
            if len(kg_discovered) >= max_kg_expand:
                break
            src, rt, dst = e.get("source_id", ""), e.get("relation_type", ""), e.get("target_id", "")
            cand_id = None
            if rt == "DETECTS" and dst in seed_tech_ids and src not in flat_ids:
                cand_id = src
            elif rt == "HAS_ANALYTIC" and src in seed_an_ids and dst not in flat_ids:
                cand_id = dst
            elif rt == "HAS_ANALYTIC" and dst in seed_an_ids and src not in flat_ids:
                cand_id = src
            if cand_id and cand_id in self.by_id and all(x["evidence_id"] != cand_id for x in kg_discovered):
                rec = self.by_id[cand_id]
                kg_discovered.append({
                    "evidence_id": rec["evidence_id"],
                    "record_kind": rec["record_kind"],
                    "source": rec["source"],
                    "canonical_text": rec["canonical_text"],
                    "provenance": rec["provenance"],
                    "retrieval_origin": "GRAPH_DISCOVERED",
                    "rank": len(flat) + len(kg_discovered) + 1,
                    "score": None,
                    "uncalibrated_graph_hop_rank": 1,
                    "score_interpretation": "UNCALIBRATED_GRAPH_HOP_ONLY",
                })
                graph_paths.append({"source_id": src, "relation_type": rt, "target_id": dst, "confidence_tier": e.get("confidence_tier", "DETERMINISTIC")})

        return flat, kg_discovered, graph_paths


def fuse_v2_research(
    *,
    st1_out: St1V2TicketOutput,
    flat_results: List[Dict[str, Any]],
    kg_results: Optional[List[Dict[str, Any]]] = None,
    graph_paths: Optional[List[Dict[str, Any]]] = None,
    max_reference_guidance: Optional[int] = None,
) -> Dict[str, Any]:
    """Fuse ST-1 V2 observed facts with M2/M3 reference guidance, strictly separating epistemic roles."""
    observed_facts = [
        {
            "evidence_id": f"obs-{obs.event_uid.lower()}",
            "event_uid": obs.event_uid,
            "logsource_category": obs.logsource_category,
            "normalized_fields": obs.normalized_fields,
            "provenance": obs.provenance,
            "authority": "AUTHORITATIVE_OBSERVED_TELEMETRY",
        }
        for obs in st1_out.structured_observations
    ]

    seen_ref_ids = set()
    retained_refs: List[Dict[str, Any]] = []
    dedup_excluded: List[Dict[str, Any]] = []

    for r in list(flat_results) + list(kg_results or []):
        if max_reference_guidance is not None and len(retained_refs) >= max_reference_guidance:
            dedup_excluded.append({"evidence_id": r["evidence_id"], "reason": "REFERENCE_BUDGET_CAP"})
            continue
        rid = r["evidence_id"]
        if rid in seen_ref_ids:
            dedup_excluded.append({"evidence_id": rid, "reason": "DUPLICATE_REFERENCE_ID"})
            continue
        seen_ref_ids.add(rid)
        retained_refs.append({
            "evidence_id": rid,
            "record_kind": r["record_kind"],
            "retrieval_origin": r["retrieval_origin"],
            "rank": r["rank"],
            "score": r["score"],
            "canonical_text": r["canonical_text"],
            "provenance": r["provenance"],
            "authority": "REFERENCE_DETECTION_GUIDANCE",
        })

    return {
        "fusion_version": "evidence_fusion_v2_research",
        "ticket_id": st1_out.ticket_id,
        "observed_facts": observed_facts,
        "reference_guidance": retained_refs,
        "graph_paths": list(graph_paths or []),
        "excluded_duplicates": dedup_excluded,
        "counts": {
            "observed_facts": len(observed_facts),
            "retained_reference_guidance": len(retained_refs),
            "excluded_duplicates": len(dedup_excluded),
        },
    }
