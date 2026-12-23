"""Separately versioned ST-1 V2 Ticket Ingestion & Structured Telemetry Extraction.

Preserves backend/tickets/observable_extractor.py and production ST-1 defaults untouched.
Fixes escaped-quote truncation in CommandLine extraction and prefers structured telemetry parsing
when structured event records are provided, preserving strict observation boundaries.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from backend.tickets.ticket_ingestion_service import TicketIngestionService
from backend.tickets.ticket_models import RawSecurityTicketInput

ST1_V2_VERSION = "st1_v2"

ESCAPED_CMD_PATTERN = re.compile(
    r'\b(?:ProcessCommandLine|CommandLine)\s*[:=]\s*(?:"((?:\\.|[^"\r\n])+)"|\'([^\r\n\']+)\'|([^\r\n;]+))',
    re.IGNORECASE,
)

STRUCTURED_TELEMETRY_FIELDS = (
    "Image", "CommandLine", "ParentImage", "ParentCommandLine",
    "TargetObject", "TargetFilename", "QueryName", "DestinationIp", "DestinationPort",
)


class StructuredObservationRecord(BaseModel):
    """Single isolated telemetry observation preserved by ST-1 V2."""
    model_config = ConfigDict(extra="forbid")

    event_uid: str
    logsource_category: str
    platform: str = "windows"
    original_fields: Dict[str, Any] = Field(default_factory=dict)
    normalized_fields: Dict[str, Any] = Field(default_factory=dict)
    provenance: Dict[str, Any] = Field(default_factory=dict)


class St1V2TicketOutput(BaseModel):
    """ST-1 V2 output separating structured observations from text-extracted observables."""
    model_config = ConfigDict(extra="forbid")

    st1_version: str = ST1_V2_VERSION
    ticket_id: str
    title: str
    description: str
    quality_status: str
    extraction_mode: str
    structured_observations: List[StructuredObservationRecord] = Field(default_factory=list)
    text_observables: List[Dict[str, Any]] = Field(default_factory=list)
    repaired_command_lines: List[str] = Field(default_factory=list)


def extract_command_lines_v2(text: str) -> List[str]:
    """Extract full CommandLine values without truncating at escaped quotes (\\\")."""
    out: List[str] = []
    for m in ESCAPED_CMD_PATTERN.finditer(text or ""):
        raw = m.group(1) or m.group(2) or m.group(3) or ""
        cleaned = raw.replace('\\"', '"').strip()
        if cleaned:
            out.append(cleaned)
    return out


def ingest_st1_v2(
    *,
    ticket_id: str,
    title: str,
    description: str,
    raw_text: str = "",
    structured_events: Optional[List[Dict[str, Any]]] = None,
) -> St1V2TicketOutput:
    """Execute ST-1 V2: prefer structured telemetry parsing, fall back/augment with fixed text extraction."""
    base_svc = TicketIngestionService()
    norm_ticket = base_svc.ingest(
        RawSecurityTicketInput(
            source="alert_replay",
            page_title=title,
            raw_text=description + ("\n" + raw_text if raw_text else ""),
        )
    )

    combined_text = description + ("\n" + raw_text if raw_text else "")
    repaired_cmds = extract_command_lines_v2(combined_text)
    used_cmd_indices = set()

    text_obs: List[Dict[str, Any]] = []
    for o in norm_ticket.observables:
        val = o.normalized_value
        if o.type == "command_line" and repaired_cmds:
            raw_low = (o.raw_value or "").lower().strip()
            norm_low = (o.normalized_value or "").lower().strip()
            matched_idx = None
            for idx, rcmd in enumerate(repaired_cmds):
                if idx in used_cmd_indices:
                    continue
                rcmd_low = rcmd.lower()
                if (norm_low and norm_low in rcmd_low) or (raw_low and raw_low in rcmd_low):
                    matched_idx = idx
                    break
            if matched_idx is None:
                for idx in range(len(repaired_cmds)):
                    if idx not in used_cmd_indices:
                        matched_idx = idx
                        break
            if matched_idx is not None:
                used_cmd_indices.add(matched_idx)
                val = repaired_cmds[matched_idx]
        text_obs.append({
            "type": o.type,
            "raw_value": o.raw_value,
            "normalized_value": val,
        })
    struct_obs: List[StructuredObservationRecord] = []
    if structured_events:
        for idx, ev in enumerate(structured_events):
            uid = str(ev.get("event_uid") or f"{ticket_id}_obs_{idx}")
            ls_cat = str(ev.get("logsource_category") or "unknown")
            orig_fields = {k: v for k, v in ev.items() if k in STRUCTURED_TELEMETRY_FIELDS and v is not None}
            norm_fields = {k: (str(v).strip() if isinstance(v, str) else v) for k, v in orig_fields.items()}
            struct_obs.append(
                StructuredObservationRecord(
                    event_uid=uid,
                    logsource_category=ls_cat,
                    platform=str(ev.get("platform") or "windows"),
                    original_fields=orig_fields,
                    normalized_fields=norm_fields,
                    provenance={"source": "structured_telemetry", "event_uid": uid, "boundary_preserved": True},
                )
            )

    return St1V2TicketOutput(
        ticket_id=ticket_id,
        title=title,
        description=description,
        quality_status=str(norm_ticket.quality.status),
        extraction_mode="STRUCTURED_TELEMETRY_PRIMARY" if struct_obs else "TEXT_EXTRACTION_ONLY",
        structured_observations=struct_obs,
        text_observables=text_obs,
        repaired_command_lines=repaired_cmds,
    )
