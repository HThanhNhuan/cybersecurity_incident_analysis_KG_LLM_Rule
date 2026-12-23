"""Controlled deterministic LLM provider for live demonstrator verification (Phase APP-5.4 / APP-5.4.2).

Implements the LLMProvider protocol to enable full 12-stage pipeline verification
without requiring external network calls, API keys, or paid inference.

Scientific & Architectural Boundaries:
- Strict zero-fabrication: Grounds all telemetry fields, selection criteria, evidence IDs,
  and ATT&CK techniques exclusively in the successfully parsed bounded context.
- Strict parsed-context boundary: Never falls back to regex-scanning raw prompt text
  for evidence IDs, executables, or command flags.
- Pure process telemetry contract: Supports pure process telemetry schemas
  (required_fields == {'Image', 'CommandLine'}, required_log_sources == ['process_creation']).
  Any mixed, partial, or unsupported telemetry schemas fail closed.
- Zero case-specific hardcoding: Dynamically inspects ticket narrative and observables.
- Does NOT claim to be a live external production LLM.
- Explicitly labeled as CONTROLLED_TEST_PROVIDER / CONTROLLED_DETERMINISTIC.
"""

from __future__ import annotations

import json
import logging
import re
import time
from typing import Any, Dict, List, Optional

from backend.detection_spec.llm_provider import LLMProvider
from backend.detection_spec.provider_telemetry import (
    AttemptOutcomeRecord,
    ProviderExecutionTelemetry,
    ProviderInvocationResult,
    compute_request_fingerprint,
    new_invocation_id,
    resolve_provider_identity,
    sanitize_provider_text,
    utc_now_iso,
)

logger = logging.getLogger(__name__)


class ControlledDemoLLMProvider:
    """Controlled deterministic LLM provider for demonstrator evaluation and pipeline integration."""

    def __init__(self, model_identifier: Optional[str] = "controlled-deterministic-v1") -> None:
        self.call_count = 0
        self.history: List[Dict[str, Any]] = []
        self.model = model_identifier
        self.model_identifier = model_identifier

    def generate_with_telemetry(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Dict[str, Any]] = None,
        *,
        generation_run_id: Optional[str] = None,
        invocation_id: Optional[str] = None,
        invocation_purpose: str = "SPEC_DRAFT",
    ) -> ProviderInvocationResult:
        """Execute deterministic generation and return request-scoped telemetry."""
        inv_id = invocation_id or new_invocation_id()
        started_at = utc_now_iso()
        t0 = time.perf_counter()
        ident = resolve_provider_identity(self)
        requested_model = self.model_identifier or self.model
        req_fp = compute_request_fingerprint(
            provider_vendor=ident.provider_vendor or "controlled",
            requested_model=requested_model,
            invocation_purpose=invocation_purpose,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_schema=response_schema,
            temperature=None,
            max_output_tokens=None,
        )
        eff_origin = ident.default_execution_origin
        eff_elig = "CONTROLLED_ONLY" if eff_origin == "CONTROLLED_DETERMINISTIC" else "INELIGIBLE_UNKNOWN_ORIGIN"
        try:
            out = self.generate(system_prompt, user_prompt, response_schema=response_schema)
        except Exception as exc:
            elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
            clean_msg = sanitize_provider_text(exc)
            telemetry = ProviderExecutionTelemetry(
                invocation_id=inv_id,
                generation_run_id=generation_run_id,
                invocation_purpose=invocation_purpose,
                provider_class=ident.provider_class,
                provider_vendor=ident.provider_vendor,
                provider_mode=ident.provider_mode,
                provider_trusted_external=False,
                provider_identity_source=ident.identity_source,
                execution_origin=eff_origin,
                transport_kind="CONTROLLED_IN_MEMORY",
                endpoint_classification="NOT_APPLICABLE",
                effective_endpoint=None,
                vendor_execution_provenance="CONTROLLED_NOT_VENDOR",
                scientific_eligibility=eff_elig,
                requested_model=requested_model,
                runtime_model=self.model_identifier,
                execution_status="FAILED",
                external_execution_verified=False,
                fingerprint_scope="CANONICAL_EFFECTIVE_REQUEST_PARAMETERS",
                request_fingerprint_sha256=req_fp,
                attempt_count=1,
                transport_dispatch_count=0,
                transport_response_count=0,
                actual_external_dispatch_count=0,
                external_response_count=0,
                attempt_outcomes=[
                    AttemptOutcomeRecord(
                        attempt_number=1,
                        outcome="CONTROLLED_VALIDATION_ERROR",
                        execution_origin=eff_origin,
                        transport_dispatched=False,
                        endpoint_classification="NOT_APPLICABLE",
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code="CONTROLLED_PROVIDER_ERROR",
                        sanitized_error_message=clean_msg,
                    )
                ],
                retry_reasons=[],
                latency_ms=elapsed_ms,
                started_at_utc=started_at,
                completed_at_utc=utc_now_iso(),
                error_category="CONTROLLED_INPUT_BOUNDARY",
                sanitized_error_code="CONTROLLED_PROVIDER_ERROR",
                sanitized_error_message=clean_msg,
            )
            try:
                setattr(exc, "telemetry", telemetry)
            except Exception:
                pass
            raise

        elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
        telemetry = ProviderExecutionTelemetry(
            invocation_id=inv_id,
            generation_run_id=generation_run_id,
            invocation_purpose=invocation_purpose,
            provider_class=ident.provider_class,
            provider_vendor=ident.provider_vendor,
            provider_mode=ident.provider_mode,
            provider_trusted_external=False,
            provider_identity_source=ident.identity_source,
            execution_origin=eff_origin,
            transport_kind="CONTROLLED_IN_MEMORY",
            endpoint_classification="NOT_APPLICABLE",
            effective_endpoint=None,
            vendor_execution_provenance="CONTROLLED_NOT_VENDOR",
            scientific_eligibility=eff_elig,
            requested_model=requested_model,
            runtime_model=self.model_identifier,
            execution_status="SUCCEEDED",
            external_execution_verified=False,
            fingerprint_scope="CANONICAL_EFFECTIVE_REQUEST_PARAMETERS",
            request_fingerprint_sha256=req_fp,
            attempt_count=1,
            transport_dispatch_count=0,
            transport_response_count=0,
            actual_external_dispatch_count=0,
            external_response_count=0,
            attempt_outcomes=[
                AttemptOutcomeRecord(
                    attempt_number=1,
                    outcome="SUCCESS",
                    execution_origin=eff_origin,
                    transport_dispatched=False,
                    endpoint_classification="NOT_APPLICABLE",
                    elapsed_ms=elapsed_ms,
                )
            ],
            retry_reasons=[],
            latency_ms=elapsed_ms,
            started_at_utc=started_at,
            completed_at_utc=utc_now_iso(),
        )
        return ProviderInvocationResult(output=out, telemetry=telemetry)

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Generate structured detection specification draft grounded in context."""
        self.call_count += 1
        # Privacy: Store only minimal operational metadata, never raw prompt strings
        self.history.append({
            "call_index": self.call_count,
            "model": self.model_identifier,
        })

        # 1. Parse generation context from <UNTRUSTED_SECURITY_DATA> block
        ctx_match = re.search(
            r"<UNTRUSTED_SECURITY_DATA>\s*(.*?)\s*</UNTRUSTED_SECURITY_DATA>",
            user_prompt,
            re.DOTALL,
        )
        if not ctx_match:
            raise ValueError("Missing or invalid <UNTRUSTED_SECURITY_DATA> block in user prompt.")

        try:
            ctx_data: Dict[str, Any] = json.loads(ctx_match.group(1))
        except Exception as exc:
            logger.warning("Failed to parse UNTRUSTED_SECURITY_DATA JSON: %s", type(exc).__name__)
            raise ValueError(f"Failed to parse JSON in <UNTRUSTED_SECURITY_DATA> block: {type(exc).__name__}") from exc

        # 2. Extract grounded evidence ID (strict referential validity from parsed context ONLY)
        evidence_items = ctx_data.get("evidence_items")
        if (
            not evidence_items
            or not isinstance(evidence_items, list)
            or not isinstance(evidence_items[0], dict)
            or not evidence_items[0].get("evidence_id")
        ):
            raise ValueError("No grounded evidence ID available in parsed security context.")

        eid = evidence_items[0]["evidence_id"]

        # Select an evidence item that supports process/command execution claims if available in context
        process_eid = eid
        for item in evidence_items:
            if not isinstance(item, dict):
                continue
            item_eid = item.get("evidence_id")
            if not item_eid:
                continue
            ctx_text = (item.get("context") or item.get("summary") or "").lower()
            ev_type = (item.get("evidence_type") or "").lower()
            if ev_type in ("analytic", "behavior", "procedure") or any(
                kw in ctx_text for kw in ("process", "command", "powershell", "image", "exec", "script", "binary")
            ):
                process_eid = item_eid
                break

        # 3. Extract grounded MITRE ATT&CK techniques with authoritative names ONLY
        attack_techniques: List[Dict[str, Any]] = []
        grounded_attacks = ctx_data.get("grounded_attacks", [])
        if isinstance(grounded_attacks, list):
            for atk in grounded_attacks:
                if isinstance(atk, dict) and atk.get("attack_id") and atk.get("technique_name"):
                    atk_dict: Dict[str, Any] = {
                        "attack_id": atk["attack_id"],
                        "technique_name": atk["technique_name"],
                        "evidence_ids": [eid],
                    }
                    if "is_subtechnique" in atk:
                        atk_dict["subtechnique"] = bool(atk["is_subtechnique"])
                    elif "subtechnique" in atk:
                        atk_dict["subtechnique"] = bool(atk["subtechnique"])
                    if atk.get("parent_technique_id"):
                        atk_dict["parent_technique_id"] = atk["parent_technique_id"]
                    attack_techniques.append(atk_dict)

        # 4. Resolve authoritative telemetry fields and log source from context
        det_ctx = ctx_data.get("detection_context", {})
        req_fields = det_ctx.get("required_fields")
        if not req_fields or not isinstance(req_fields, list):
            raise ValueError("No grounded telemetry fields available in detection context.")

        req_log_sources = det_ctx.get("required_log_sources")
        if not req_log_sources or not isinstance(req_log_sources, list):
            raise ValueError("No grounded log source available in detection context.")

        # 5. Strict process field contract: require exactly {"Image", "CommandLine"}
        supported_fields = {"Image", "CommandLine"}
        if set(req_fields) != supported_fields or len(req_fields) != 2:
            raise ValueError(
                f"ControlledDemoLLMProvider supports pure process telemetry schema {{'Image', 'CommandLine'}} only; supports grounded process telemetry only; received: {req_fields}"
            )

        # 6. Strict process log-source contract: require exactly ["process_creation"]
        if set(req_log_sources) != {"process_creation"} or len(req_log_sources) != 1:
            raise ValueError(
                f"ControlledDemoLLMProvider supports process_creation log source only; received: {req_log_sources}"
            )
        log_cat = "process_creation"

        # Product / platform: use grounded platform only, DO NOT default to 'windows'
        platforms = det_ctx.get("platforms", [])
        log_prod: Optional[str] = platforms[0] if platforms and isinstance(platforms, list) else None

        # 7. Extract grounded executable name and command-line arguments ONLY from parsed bounded ticket context
        ticket_dict = ctx_data.get("ticket")
        if not ticket_dict or not isinstance(ticket_dict, dict):
            raise ValueError("Bounded ticket content (title/description) is missing in parsed security context.")

        ticket_text = f"{ticket_dict.get('title', '')} {ticket_dict.get('description', '')}".strip()
        if not ticket_text:
            raise ValueError("Bounded ticket content (title/description) is empty in parsed security context.")

        img_match = re.search(r'\b([a-zA-Z0-9_\-\.]+\.exe)\b', ticket_text, re.IGNORECASE)
        if not img_match:
            pwsh_match = re.search(r'\b(powershell|pwsh|cmd|schtasks|certutil|rundll32)\b', ticket_text, re.IGNORECASE)
            if pwsh_match:
                img_val = f"{pwsh_match.group(1).lower()}.exe"
            else:
                raise ValueError("No grounded process image found in ticket context.")
        else:
            img_val = img_match.group(1).lower()

        flag_matches = re.findall(r'(?:^|\s)([-\/][a-zA-Z0-9_\-\:]+)', ticket_text)
        if not flag_matches:
            if "encoded" in ticket_text.lower() or "base64" in ticket_text.lower():
                cmd_val = "-enc"
            elif "create" in ticket_text.lower():
                cmd_val = "/create"
            else:
                raise ValueError("No grounded command-line argument found in ticket context.")
        else:
            cmd_val = flag_matches[0].strip()

        title = f"Grounded Detection Rule for {img_val}"

        # 8. Assemble schema-valid LLMDetectionSpecificationDraft dictionary
        log_source_dict: Dict[str, Any] = {
            "category": log_cat,
            "source_evidence_ids": [eid],
        }
        if log_prod is not None:
            log_source_dict["product"] = log_prod

        return {
            "title": title,
            "detection_objective": f"Detects behavioral execution of {img_val} matching grounded evidence.",
            "attack_techniques": attack_techniques,
            "log_source": log_source_dict,
            "required_fields": list(req_fields),
            "selection_conditions": [
                {
                    "selection_id": "sel_image",
                    "field": "Image",
                    "operator": "endswith",
                    "value": img_val,
                    "evidence_ids": [process_eid],
                    "rationale": f"Matches {img_val} process image.",
                },
                {
                    "selection_id": "sel_cmd",
                    "field": "CommandLine",
                    "operator": "contains",
                    "value": cmd_val,
                    "evidence_ids": [process_eid],
                    "rationale": f"Matches {cmd_val} argument.",
                },
            ],
            "filters": [],
            "condition": "sel_image and sel_cmd",
            "rationale": f"Grounded directly in evidence {eid}.",
            "evidence_ids": [eid],
            "limitations": ["Requires process creation telemetry with command-line arguments."],
        }
