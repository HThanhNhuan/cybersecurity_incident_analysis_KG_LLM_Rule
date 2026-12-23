"""Context Builder Service.

Constructs compact, grounded threat intelligence context for a SecurityTicket
by orchestrating query synthesis, hybrid retrieval, entity resolution mapping,
and deterministic provenance-preserving formatting.

Invariants:
- Preserves source names, evidence IDs, and provenance on every retrieved item.
- Incorporates canonical entity IDs and MITRE ATT&CK technique mappings.
- Avoids duplicate evidence text via deterministic lexical deduplication.
- Configurable top_k and max_context_size (character/token budget).
- Strictly NO LLM summarization (pure deterministic synthesis).
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.models.context_bundle import ContextBundle
from backend.models.retrieval_result import RetrievalResult
from backend.models.security_ticket import SecurityTicket
from backend.services.hybrid_retrieval_service import HybridRetrievalService


class ContextBuilderService:
    """Builds context bundles and formatted prompt representations for SecurityTickets."""

    DEFAULT_TOP_K = 10
    DEFAULT_MAX_CONTEXT_CHARS = 4000

    def __init__(
        self,
        hybrid_retriever: HybridRetrievalService,
        canonical_entities_map: Optional[Dict[str, Dict[str, Any]]] = None,
    ):
        self.hybrid_retriever = hybrid_retriever
        self.canonical_entities_map = canonical_entities_map or {}

    def extract_ticket_query_components(
        self, ticket: SecurityTicket
    ) -> Tuple[str, List[Tuple[str, str]], List[str], List[Dict[str, Any]]]:
        """Extract lexical query string, exact IOCs, ATT&CK IDs, and structured entity descriptors."""
        text_parts: List[str] = []
        iocs: List[Tuple[str, str]] = []
        attack_ids: List[str] = []
        extracted_entities: List[Dict[str, Any]] = []

        # 1. Telemetry fields
        telem = ticket.telemetry
        if telem.page_title:
            text_parts.append(telem.page_title)
        if telem.page_context:
            text_parts.append(telem.page_context)
        if telem.domain:
            iocs.append(("domain", telem.domain))
            text_parts.append(telem.domain)
            extracted_entities.append({"type": "domain", "value": telem.domain, "source": "telemetry"})
        if telem.url:
            iocs.append(("url", telem.url))
            text_parts.append(telem.url)
            extracted_entities.append({"type": "url", "value": telem.url, "source": "telemetry"})

        # 2. Observables / IOC items
        for ioc in ticket.iocs:
            ioc_type = str(ioc.type).lower()
            iocs.append((ioc_type, ioc.value))
            text_parts.append(ioc.value)
            for tag in ioc.tags:
                text_parts.append(tag)
            extracted_entities.append({
                "type": ioc_type,
                "value": ioc.value,
                "confidence": ioc.confidence,
                "tags": ioc.tags,
                "source": "ticket_ioc",
            })

        # 3. MITRE ATT&CK hints
        for mapping in ticket.mitre_mapping:
            if mapping.technique_id:
                attack_ids.append(mapping.technique_id.upper())
                text_parts.append(mapping.technique_id)
            if mapping.technique_name:
                text_parts.append(mapping.technique_name)
            if mapping.tactic_name:
                text_parts.append(mapping.tactic_name)

        # 4. Recommendation & CTI matches
        if ticket.recommendation:
            text_parts.append(ticket.recommendation)
        for match in ticket.cti_matches:
            if match.title:
                text_parts.append(match.title)
            for ind in match.matched_indicators:
                text_parts.append(ind)

        query_text = " ".join(p for p in text_parts if p.strip())
        return query_text, iocs, attack_ids, extracted_entities

    def build_context(
        self,
        ticket: SecurityTicket,
        top_k: int = DEFAULT_TOP_K,
        max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
        retrieval_mode: str = "hybrid_rrf",
        w_bm25: Optional[float] = None,
        w_dense: Optional[float] = None,
    ) -> ContextBundle:
        """Execute retrieval and assemble compact context bundle for the ticket."""
        query_text, iocs, attack_ids, extracted_entities = self.extract_ticket_query_components(ticket)

        # 1. Retrieve evidence
        retrieved_raw, global_trace = self.hybrid_retriever.retrieve(
            query_text=query_text,
            iocs=iocs,
            attack_ids=attack_ids,
            top_k=top_k * 2,  # Oversample to account for text-level deduplication
            mode=retrieval_mode,
            w_bm25=w_bm25,
            w_dense=w_dense,
        )

        # 2. Text-level deduplication to avoid redundant context text
        retrieved_deduped: List[RetrievalResult] = []
        seen_texts: Set[str] = set()

        for res in retrieved_raw:
            # Fingerprint on value + context snippet
            norm_key = (res.normalized_value or res.raw_value or "").strip().lower()
            ctx_key = (res.context or "")[:100].strip().lower()
            combo_key = f"{norm_key}:::{ctx_key}"

            if combo_key not in seen_texts:
                seen_texts.add(combo_key)
                retrieved_deduped.append(res)
                if len(retrieved_deduped) >= top_k:
                    break

        # Re-index ranks 1..N
        for idx, res in enumerate(retrieved_deduped, start=1):
            res.rank = idx

        # 3. Associate Canonical Entities
        canonical_entities: List[Dict[str, Any]] = []
        seen_cids: Set[str] = set()
        for res in retrieved_deduped:
            for cid in res.canonical_entity_ids:
                if cid not in seen_cids and cid in self.canonical_entities_map:
                    seen_cids.add(cid)
                    canonical_entities.append(self.canonical_entities_map[cid])

        # 4. Synthesize ATT&CK mappings
        attack_mappings: List[Dict[str, Any]] = []
        seen_tids: Set[str] = set()

        for mapping in ticket.mitre_mapping:
            tid = mapping.technique_id.upper()
            if tid not in seen_tids:
                seen_tids.add(tid)
                attack_mappings.append(mapping.model_dump())

        for res in retrieved_deduped:
            tid = res.metadata.get("technique_id") or res.metadata.get("attack_id")
            if tid and isinstance(tid, str) and tid.upper() not in seen_tids:
                seen_tids.add(tid.upper())
                attack_mappings.append({
                    "technique_id": tid.upper(),
                    "source": "retrieved_evidence",
                    "evidence_id": res.evidence_id,
                })

        # 5. Source distribution
        source_counts = dict(Counter(res.source for res in retrieved_deduped))

        # 6. Format deterministic compact context text
        context_text = self._format_compact_context(
            ticket=ticket,
            retrieved=retrieved_deduped,
            attack_mappings=attack_mappings,
            max_chars=max_context_chars,
        )

        return ContextBundle(
            ticket_id=ticket.ticket_id,
            query_text=query_text,
            extracted_query_entities=extracted_entities,
            retrieved_evidence=retrieved_deduped,
            canonical_entities=canonical_entities,
            attack_mappings=attack_mappings,
            retrieval_trace={
                **global_trace,
                "initial_retrieved": len(retrieved_raw),
                "after_text_dedup": len(retrieved_deduped),
            },
            source_distribution=source_counts,
            context_text=context_text,
        )

    # Alias for API compatibility
    build_context_bundle = build_context

    def _format_compact_context(
        self,
        ticket: SecurityTicket,
        retrieved: List[RetrievalResult],
        attack_mappings: List[Dict[str, Any]],
        max_chars: int,
    ) -> str:
        """Format structured evidence and ticket observables into a compact Markdown context."""
        sections: List[str] = []

        # Header & Incident Summary
        sections.append(f"### SECURITY INCIDENT CONTEXT: {ticket.ticket_id}")
        sections.append(f"- Severity: {ticket.severity.upper()} | Initial Verdict: {ticket.verdict.upper()}")

        # Observables
        if ticket.iocs:
            ioc_strs = [f"{ioc.type.value}:{ioc.value}" for ioc in ticket.iocs[:8]]
            sections.append(f"- Extracted Observables: {', '.join(ioc_strs)}")

        # ATT&CK Techniques
        if attack_mappings:
            tech_strs = [m.get("technique_id", "") for m in attack_mappings if m.get("technique_id")]
            sections.append(f"- Grounded ATT&CK Techniques: {', '.join(tech_strs)}")

        sections.append("\n#### RETRIEVED THREAT INTELLIGENCE EVIDENCE:")

        # Add evidence entries
        for res in retrieved:
            entry_lines = [
                f"[{res.rank}] Evidence ID: {res.evidence_id} (Source: {res.source}, Type: {res.evidence_type})",
                f"    Value:   {res.raw_value}",
            ]
            if res.context:
                ctx_summary = res.context[:240].strip()
                if len(res.context) > 240:
                    ctx_summary += "..."
                entry_lines.append(f"    Context: {ctx_summary}")

            if res.provenance and isinstance(res.provenance, dict):
                src_path = res.provenance.get("source_path") or res.provenance.get("source_file")
                if src_path:
                    entry_lines.append(f"    Origin:  {src_path}")

            entry_lines.append(f"    Score:   {res.fused_score if res.fused_score is not None else res.raw_score} ({res.retrieval_method})")
            sections.append("\n".join(entry_lines))

        full_text = "\n".join(sections)

        # Enforce max character budget cleanly
        if len(full_text) > max_chars:
            truncated = full_text[: max_chars - 60].rsplit("\n", 1)[0]
            full_text = truncated + "\n\n[... Context truncated to satisfy size budget ...]"

        return full_text
