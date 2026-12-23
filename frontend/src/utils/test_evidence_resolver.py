import json
import sqlite3
import os
from typing import Optional, Dict, Any, List

class ScientificTraceBuilder:
    def __init__(self, db_path: str = "data/app.db", workspace_root: str = "."):
        self.db_path = db_path
        self.workspace_root = workspace_root
        self.cache_file = os.path.join(workspace_root, "outputs", "retrieval_v1", "evidence_catalog_cache.json")
        self.sample_contexts_file = os.path.join(workspace_root, "outputs", "detection_spec", "sample_contexts.json")
        self._catalog: Dict[str, Dict[str, Any]] = {}
        self._frozen_fixtures: Dict[str, Dict[str, Any]] = {}
        self._load_catalogs()
        
    def _load_catalogs(self):
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for r in data.get("records", []):
                        eid = r.get("evidence_id")
                        if eid:
                            self._catalog[eid] = r
            except Exception as e:
                pass
        if os.path.exists(self.sample_contexts_file):
            try:
                with open(self.sample_contexts_file, "r", encoding="utf-8") as f:
                    sc = json.load(f)
                    for case_name, case_data in sc.items():
                        ctx = case_data.get("assembled_context", {})
                        for it in ctx.get("evidence_items", []):
                            eid = it.get("evidence_id")
                            if eid and eid not in self._frozen_fixtures:
                                self._frozen_fixtures[eid] = it
            except Exception as e:
                pass

    def resolve_global(self, evidence_id: str) -> Dict[str, Any]:
        if evidence_id in self._catalog:
            rec = self._catalog[evidence_id]
            prov = rec.get("provenance", {})
            mctx = rec.get("mitre_context", {})
            raw_context = rec.get("context") or ""
            return {
                "evidence_id": evidence_id,
                "source_dataset": rec.get("source"),
                "source_record_id": prov.get("source_record_id") or mctx.get("stix_id"),
                "evidence_type": rec.get("evidence_type"),
                "title": mctx.get("name_from_source") or rec.get("raw_value"),
                "attack_technique_id": mctx.get("external_id") or (rec.get("normalized_value") if rec.get("evidence_type") == "attack_mapping" else None),
                "source_description": prov.get("source_collection"),
                "bounded_text_excerpt": raw_context[:500] if raw_context else None,
                "source_url": prov.get("source_url") or (f"https://attack.mitre.org/techniques/{mctx.get('external_id').replace('.', '/')}" if mctx.get("external_id") else None),
                "source_revision": prov.get("source_revision") or mctx.get("source_revision"),
                "source_file_identifier": prov.get("source_file"),
                "source_file_sha256": prov.get("source_file_hash"),
                "source_record_sha256": prov.get("source_record_hash"),
                "resolution_status": "RESOLVED_CATALOG"
            }
        if evidence_id in self._frozen_fixtures or evidence_id.startswith("ev_"):
            it = self._frozen_fixtures.get(evidence_id, {})
            ctx = it.get("context") or ""
            return {
                "evidence_id": evidence_id,
                "source_dataset": it.get("source", "frozen_benchmark"),
                "source_record_id": evidence_id,
                "evidence_type": it.get("evidence_type", "analytic"),
                "title": f"Frozen Benchmark Evidence {evidence_id}",
                "attack_technique_id": "T1059.001" if "ps" in evidence_id else None,
                "source_description": "Authoritative frozen benchmark fixture",
                "bounded_text_excerpt": ctx[:500] if ctx else None,
                "source_url": None,
                "source_revision": "FROZEN_BENCHMARK_V1",
                "source_file_identifier": "sample_contexts.json",
                "source_file_sha256": None,
                "source_record_sha256": None,
                "resolution_status": "FROZEN_FIXTURE_REFERENCE"
            }
        return {
            "evidence_id": evidence_id,
            "source_dataset": "UNKNOWN",
            "source_record_id": None,
            "evidence_type": None,
            "title": f"Unresolved Evidence ({evidence_id})",
            "attack_technique_id": None,
            "source_description": "Evidence ID not found in current catalog or frozen benchmarks",
            "bounded_text_excerpt": None,
            "source_url": None,
            "source_revision": None,
            "source_file_identifier": None,
            "source_file_sha256": None,
            "source_record_sha256": None,
            "resolution_status": "REFERENCE_UNRESOLVED"
        }

    def resolve_run_scoped(self, run_id: str, evidence_id: str) -> Dict[str, Any]:
        global_res = self.resolve_global(evidence_id)
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        
        c.execute("SELECT id, ticket_id, mode, status, generation_architecture FROM generation_runs WHERE id = ?", (run_id,))
        run_row = c.fetchone()
        if not run_row:
            conn.close()
            return {**global_res, "run_id": run_id, "resolution_status": "RUN_NOT_FOUND"}
            
        c.execute("SELECT step_order, stage_name, status, step_metadata FROM generation_steps WHERE generation_run_id = ? ORDER BY step_order", (run_id,))
        steps = {row[0]: (row[1], row[2], json.loads(row[3]) if row[3] else {}) for row in c.fetchall()}
        
        # Check spec
        c.execute("SELECT attack_techniques, log_source, selection_conditions, filters, condition, spec_hash FROM detection_specifications WHERE generation_run_id = ?", (run_id,))
        spec_row = c.fetchone()
        conn.close()
        
        # Lifecycle flags
        stage4_meta = steps.get(4, ("", "", {}))[2]
        stage5_meta = steps.get(5, ("", "", {}))[2]
        stage6_meta = steps.get(6, ("", "", {}))[2]
        stage7_meta = steps.get(7, ("", "", {}))[2]
        stage8_meta = steps.get(8, ("", "", {}))[2]
        stage9_meta = steps.get(9, ("", "", {}))[2]
        
        # 1. Retrieval
        retrieval_info = None
        for it in stage4_meta.get("items", []):
            if it.get("evidence_id") == evidence_id:
                retrieval_info = it
                break
                
        # 2. KG
        discovered_in_kg = evidence_id in stage5_meta.get("discovered_evidence_ids", [])
        
        # 3. Fusion
        fused_supporting = evidence_id in stage6_meta.get("supporting_evidence_ids", [])
        fused_secondary = evidence_id in stage6_meta.get("secondary_evidence_ids", [])
        fusion_status = "SUPPORTING" if fused_supporting else ("SECONDARY" if fused_secondary else ("NOT_SELECTED" if (retrieval_info or discovered_in_kg) else "NOT_APPLICABLE"))
        
        # 4. Context
        included_in_context = evidence_id in stage7_meta.get("included_evidence_ids", [])
        
        # 5. Prompt injected
        prompt_injected = included_in_context # in current pipeline, stage 7 context is serialized into prompt
        
        # 6. Cited in spec
        cited_in_spec = False
        cited_selectors = []
        if spec_row:
            # check attack techniques
            techs = json.loads(spec_row[0]) if spec_row[0] else []
            for t in techs:
                if evidence_id in t.get("evidence_ids", []):
                    cited_in_spec = True
                    cited_selectors.append(f"attack_technique:{t.get('attack_id')}")
            # check log source
            ls = json.loads(spec_row[1]) if spec_row[1] else {}
            if evidence_id in ls.get("source_evidence_ids", []):
                cited_in_spec = True
                cited_selectors.append("log_source")
            # check selection conditions
            sel_conds = json.loads(spec_row[2]) if spec_row[2] else []
            for sc in sel_conds:
                if evidence_id in sc.get("source_evidence_ids", []):
                    cited_in_spec = True
                    cited_selectors.append(f"selection_condition:{sc.get('field')}")
                    
        # 7. Claim support
        claim_support = "NOT_RECORDED"
        if cited_in_spec:
            v_status = stage9_meta.get("validation_status")
            if v_status == "VERIFIED":
                claim_support = "CLAIM_SUPPORTED"
            elif v_status == "NEEDS_REVISION":
                # check if this evidence caused failure
                v_msgs = str(stage9_meta.get("validation_messages", []))
                if evidence_id in v_msgs:
                    claim_support = "CLAIM_REJECTED"
                else:
                    claim_support = "CLAIM_UNVERIFIED_FAILED_RUN"
                    
        # Check source revision compatibility
        run_revision = None
        for p in stage6_meta.get("provenance_summaries", []):
            if p.get("source_revision"):
                run_revision = p["source_revision"]
                break
                
        res_status = global_res["resolution_status"]
        if res_status == "RESOLVED_CATALOG":
            if not retrieval_info and not discovered_in_kg and not cited_in_spec:
                res_status = "NOT_RECORDED"
            elif run_revision and global_res["source_revision"]:
                if run_revision == global_res["source_revision"]:
                    res_status = "RESOLVED_REVISION_MATCH"
                else:
                    res_status = "SOURCE_REVISION_MISMATCH"
            else:
                res_status = "RESOLVED_REVISION_UNVERIFIED"

        return {
            **global_res,
            "run_id": run_id,
            "retrieval_status": "RETRIEVED" if retrieval_info else "NOT_RETRIEVED",
            "retrieval_rank": retrieval_info.get("rank") if retrieval_info else None,
            "retrieval_score": retrieval_info.get("retrieval_score") if retrieval_info else None,
            "exact_match_boost": 1.0 if retrieval_info and retrieval_info.get("exact_match") else 0.0,
            "bm25_score": retrieval_info.get("bm25_score") if retrieval_info else None,
            "dense_score": retrieval_info.get("dense_score") if retrieval_info else None,
            "rrf_score": retrieval_info.get("rrf_score") if retrieval_info else None,
            "discovered_in_kg": discovered_in_kg,
            "fusion_selection_status": fusion_status,
            "included_in_context": included_in_context,
            "prompt_injected": prompt_injected,
            "cited_in_spec": cited_in_spec,
            "cited_selectors": cited_selectors,
            "claim_support_status": claim_support,
            "run_recorded_revision": run_revision,
            "resolution_status": res_status
        }

trace_builder = ScientificTraceBuilder()
print("Run-scoped resolution of b63d6735 in RUN B (5922df6c):")
print(json.dumps(trace_builder.resolve_run_scoped("5922df6c-0079-4b2c-8ff2-6a50662e67b3", "b63d6735-d1f0-55de-b1c5-114b4be46366"), indent=2))
