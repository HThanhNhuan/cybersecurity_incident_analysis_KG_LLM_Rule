"""Detection Specification Orchestration Service for Phase LLM-1."""

from copy import deepcopy
from datetime import datetime, timezone
import json
import re
from typing import Any, Dict, Optional, Set, Union
from pydantic import ValidationError

from backend.fusion.fusion_models import EvidenceBundle
from backend.tickets.enrichment.enrichment_models import EnrichedSecurityTicket
from backend.detection_spec.context_assembler import DetectionContextAssembler, FORBIDDEN_EVALUATION_KEYS
from backend.detection_spec.context_models import DetectionContextBudget, DetectionGenerationContext
from backend.detection_spec.detection_spec_models import (
    DetectionLogSource,
    DetectionSpecification,
    DetectionSpecificationResult,
    LLMDetectionSpecificationDraft,
    ValidationStatus,
)
from backend.detection_spec.detection_spec_serializer import compute_detection_spec_hash
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.llm_provider import (
    FakeLLMProvider,
    LLMProvider,
    invoke_provider_with_telemetry,
)
from backend.detection_spec.prompt_builder import (
    DetectionPromptBuilder,
    RepairPromptBuilder,
    resolve_prompt_version,
)
from backend.detection_spec.provider_telemetry import new_invocation_id


SYSTEM_OWNED_FIELDS: Set[str] = {
    "ticket_id",
    "evidence_bundle_id",
    "spec_version",
    "confidence",
    "validated_confidence",
    "validation_status",
    "validation_messages",
    "generated_at",
    "spec_hash",
}


class DetectionSpecificationService:
    """Orchestrates bounded context assembly, prompt dispatch, and grounding validation for DetectionSpecifications."""

    def __init__(
        self,
        provider: Optional[LLMProvider] = None,
        validator: Optional[DetectionSpecValidator] = None,
        assembler: Optional[DetectionContextAssembler] = None,
        prompt_builder: Optional[DetectionPromptBuilder] = None,
        repair_prompt_builder: Optional[RepairPromptBuilder] = None,
        prompt_version: Optional[str] = None,
    ) -> None:
        self.provider = provider or FakeLLMProvider()
        self.validator = validator or DetectionSpecValidator()
        self.assembler = assembler or DetectionContextAssembler()
        self.prompt_builder = prompt_builder or DetectionPromptBuilder()
        self.repair_prompt_builder = repair_prompt_builder or RepairPromptBuilder()
        self.prompt_version = resolve_prompt_version(prompt_version) if prompt_version is not None else None

    def generate_specification(
        self,
        ticket: EnrichedSecurityTicket,
        bundle: EvidenceBundle,
        budget: Optional[DetectionContextBudget] = None,
        max_repair_attempts: int = 0,
        *,
        generation_run_id: Optional[str] = None,
        invocation_purpose: str = "SPEC_DRAFT",
        invocation_id: Optional[str] = None,
        repair_invocation_id: Optional[str] = None,
        **kwargs: Any,
    ) -> DetectionSpecificationResult:
        # 0. Ticket <-> Bundle Identity Fail-Closed Invariant
        if bundle.ticket_id != ticket.ticket_id:
            raise ValueError(
                f"Identity mismatch: bundle.ticket_id '{bundle.ticket_id}' "
                f"does not match ticket.ticket_id '{ticket.ticket_id}'."
            )
        if (
            not hasattr(bundle, "ticket_summary")
            or bundle.ticket_summary is None
            or getattr(bundle.ticket_summary, "ticket_id", None) != ticket.ticket_id
        ):
            raise ValueError(
                f"Identity mismatch: bundle.ticket_summary is missing or its ticket_id "
                f"'{getattr(getattr(bundle, 'ticket_summary', None), 'ticket_id', None)}' "
                f"does not match ticket.ticket_id '{ticket.ticket_id}'."
            )

        # 1. Anti-leakage audit (fail-closed if forbidden keys or evaluation store present)
        self.assembler.audit_forbidden_evaluation_metadata(ticket, bundle, **kwargs)

        # 2. Immutability verification snapshots
        ticket_pre_dump = ticket.model_dump_json()
        bundle_pre_dump = bundle.model_dump_json()

        # 3. Assemble bounded context
        context = self.assembler.assemble(ticket, bundle, budget=budget, **kwargs)

        # 4. Build trust-bounded prompts (respecting explicit or provider-configured prompt_version)
        effective_prompt_version = resolve_prompt_version(
            self.prompt_version if self.prompt_version is not None else getattr(self.provider, "prompt_version", None)
        )
        system_prompt, user_prompt = self.prompt_builder.build_prompt(
            context, prompt_version=effective_prompt_version
        )

        # 5. Invoke injected LLM provider with explicit response schema & request-scoped telemetry
        response_schema = LLMDetectionSpecificationDraft.model_json_schema()
        try:
            inv_res = invoke_provider_with_telemetry(
                self.provider,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                response_schema=response_schema,
                generation_run_id=generation_run_id,
                invocation_id=invocation_id,
                invocation_purpose=invocation_purpose,
            )
        except Exception as exc:
            # Preserve exact serialized prompt evidence even when provider dispatch/parse fails (B0-F02)
            try:
                setattr(
                    exc,
                    "serialized_prompt_evidence",
                    {
                        "system_prompt": system_prompt,
                        "user_prompt": user_prompt,
                        "context": context,
                        "invocation_id": invocation_id,
                        "invocation_purpose": invocation_purpose,
                    },
                )
            except Exception:
                pass
            raise
        raw_output = inv_res.output
        provider_telemetry = inv_res.telemetry

        # 6. Parse JSON with defensive boundary
        parsed_dict: Optional[Dict[str, Any]] = None
        json_error_message: Optional[str] = None

        if isinstance(raw_output, dict):
            parsed_dict = raw_output
        elif isinstance(raw_output, str):
            clean_str = raw_output.strip()
            # Strip markdown fences if present
            if clean_str.startswith("```"):
                clean_str = re.sub(r"^```(?:json)?\s*", "", clean_str)
                clean_str = re.sub(r"\s*```$", "", clean_str)
                clean_str = clean_str.strip()
            try:
                parsed_dict = json.loads(clean_str)
            except json.JSONDecodeError as jde:
                json_error_message = f"Malformed JSON from LLM provider: {jde}"
        else:
            json_error_message = f"Unsupported provider response type: {type(raw_output)}"

        # 7. Model instantiation & draft schema validation
        spec: Optional[DetectionSpecification] = None
        now_iso = datetime.now(timezone.utc).isoformat()

        if not json_error_message and parsed_dict is not None:
            # Strict rejection on presence of any system-owned fields
            attempted_forbidden = sorted([f for f in SYSTEM_OWNED_FIELDS if f in parsed_dict])
            if attempted_forbidden:
                json_error_message = (
                    f"LLM output attempted to control forbidden system-owned field(s): {attempted_forbidden}"
                )

        if json_error_message:
            spec = DetectionSpecification(
                spec_version="1.0",
                ticket_id=ticket.ticket_id,
                evidence_bundle_id=bundle.bundle_id,
                title="Rejected: Validation / Schema Boundary Error",
                detection_objective="Failed schema or trust boundary check.",
                attack_techniques=[],
                log_source=DetectionLogSource(),
                required_fields=[],
                selection_conditions=[],
                filters=[],
                condition="none",
                rationale="Provider output violated schema or trust boundary requirements.",
                evidence_ids=[],
                confidence=0.0,
                model_confidence=0.0,
                validated_confidence=0.0,
                limitations=["Boundary violation in provider output."],
                validation_status=ValidationStatus.REJECTED,
                validation_messages=[json_error_message],
                generated_at=now_iso,
            )
        else:
            try:
                draft = LLMDetectionSpecificationDraft.model_validate(parsed_dict)
                spec = DetectionSpecification.from_draft(
                    draft=draft,
                    ticket_id=ticket.ticket_id,
                    evidence_bundle_id=bundle.bundle_id,
                    spec_version="1.0",
                    generated_at=now_iso,
                )
            except ValidationError as ve:
                spec = DetectionSpecification(
                    spec_version="1.0",
                    ticket_id=ticket.ticket_id,
                    evidence_bundle_id=bundle.bundle_id,
                    title="Rejected: Schema Validation Error",
                    detection_objective="Provider output violated schema requirements.",
                    attack_techniques=[],
                    log_source=DetectionLogSource(),
                    required_fields=[],
                    selection_conditions=[],
                    filters=[],
                    condition="none",
                    rationale="Provider output failed Pydantic schema validation.",
                    evidence_ids=[],
                    confidence=0.0,
                    model_confidence=0.0,
                    validated_confidence=0.0,
                    limitations=["Schema violation in provider output."],
                    validation_status=ValidationStatus.REJECTED,
                    validation_messages=[f"Schema validation error: {ve}"],
                    generated_at=now_iso,
                )

        # 8. Post-generation grounding validation (if not already rejected by parser/schema)
        if spec.validation_status != ValidationStatus.REJECTED:
            status, messages, val_conf = self.validator.validate(spec, context)
            spec.validation_status = status
            spec.validation_messages = messages
            spec.validated_confidence = val_conf
            spec.confidence = val_conf
            spec.generated_at = now_iso

        # 8b. Single-iteration repair path if validation requires revision
        repair_attempted = False
        repair_system_prompt: Optional[str] = None
        repair_user_prompt: Optional[str] = None
        raw_repair_output: Any = None
        repair_provider_telemetry: Any = None

        bounded_repairs = max(0, min(int(max_repair_attempts), 1))
        if bounded_repairs > 0 and spec.validation_status == ValidationStatus.NEEDS_REVISION and parsed_dict is not None:
            repair_attempted = True
            if isinstance(repair_invocation_id, str) and repair_invocation_id.strip():
                resolved_repair_inv_id = repair_invocation_id.strip()
            else:
                resolved_repair_inv_id = new_invocation_id()
            if invocation_id and resolved_repair_inv_id == invocation_id:
                resolved_repair_inv_id = new_invocation_id()
            repair_system_prompt, repair_user_prompt = self.repair_prompt_builder.build_repair_prompt(
                context=context,
                draft=parsed_dict,
                validation_messages=spec.validation_messages,
            )
            repair_exec_failed = False
            try:
                repair_inv_res = invoke_provider_with_telemetry(
                    self.provider,
                    system_prompt=repair_system_prompt,
                    user_prompt=repair_user_prompt,
                    response_schema=response_schema,
                    generation_run_id=generation_run_id,
                    invocation_id=resolved_repair_inv_id,
                    invocation_purpose="REPAIR_DRAFT",
                )
                raw_repair_output = repair_inv_res.output
                repair_provider_telemetry = repair_inv_res.telemetry
            except Exception as exc:
                repair_exec_failed = True
                repair_provider_telemetry = getattr(exc, "telemetry", None)
                spec.validation_messages.append(
                    f"Repair rejected: Repair invocation failed ({exc.__class__.__name__}): {exc}"
                )

            if not repair_exec_failed:
                # Defensive parsing of repair output
                repaired_parsed_dict: Optional[Dict[str, Any]] = None
                repair_json_error: Optional[str] = None

                if isinstance(raw_repair_output, dict):
                    repaired_parsed_dict = raw_repair_output
                elif isinstance(raw_repair_output, str):
                    clean_repair_str = raw_repair_output.strip()
                    if clean_repair_str.startswith("```"):
                        clean_repair_str = re.sub(r"^```(?:json)?\s*", "", clean_repair_str)
                        clean_repair_str = re.sub(r"\s*```$", "", clean_repair_str)
                        clean_repair_str = clean_repair_str.strip()
                    try:
                        repaired_parsed_dict = json.loads(clean_repair_str)
                    except json.JSONDecodeError as jde:
                        repair_json_error = f"Malformed JSON from repair generation: {jde}"
                else:
                    repair_json_error = f"Unsupported repair provider response type: {type(raw_repair_output)}"

                if not repair_json_error and repaired_parsed_dict is not None:
                    attempted_forbidden_repair = sorted([f for f in SYSTEM_OWNED_FIELDS if f in repaired_parsed_dict])
                    if attempted_forbidden_repair:
                        repair_json_error = (
                            f"Repair output attempted to control forbidden system-owned field(s): {attempted_forbidden_repair}"
                        )

                if repair_json_error:
                    spec.validation_messages.append(f"Repair rejected: {repair_json_error}")
                else:
                    try:
                        repaired_draft = LLMDetectionSpecificationDraft.model_validate(repaired_parsed_dict)
                        repaired_now_iso = datetime.now(timezone.utc).isoformat()
                        repaired_spec = DetectionSpecification.from_draft(
                            draft=repaired_draft,
                            ticket_id=ticket.ticket_id,
                            evidence_bundle_id=bundle.bundle_id,
                            spec_version="1.0",
                            generated_at=repaired_now_iso,
                        )
                        r_status, r_messages, r_conf = self.validator.validate(repaired_spec, context)
                        repaired_spec.validation_status = r_status
                        repaired_spec.validation_messages = r_messages
                        repaired_spec.validated_confidence = r_conf
                        repaired_spec.confidence = r_conf
                        if r_status == ValidationStatus.REJECTED:
                            # Preserve primary NEEDS_REVISION draft rather than degrading to a REJECTED repair
                            spec.validation_messages.append(
                                "Repair rejected: Repaired draft failed validation as REJECTED; preserving primary draft."
                            )
                        else:
                            spec = repaired_spec
                    except ValidationError as ve:
                        spec.validation_messages.append(f"Repair failed schema validation: {ve}")

        # 9. Compute deterministic canonical hash
        spec_hash = compute_detection_spec_hash(spec)

        # 10. Assert immutability of input ticket and evidence bundle
        assert ticket.model_dump_json() == ticket_pre_dump, "Input EnrichedSecurityTicket was mutated during generation."
        assert bundle.model_dump_json() == bundle_pre_dump, "Input EvidenceBundle was mutated during generation."

        return DetectionSpecificationResult(
            specification=spec,
            context=context,
            spec_hash=spec_hash,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            raw_provider_output=raw_output,
            repair_attempted=repair_attempted,
            repair_system_prompt=repair_system_prompt,
            repair_user_prompt=repair_user_prompt,
            raw_repair_output=raw_repair_output,
            provider_telemetry=provider_telemetry,
            repair_provider_telemetry=repair_provider_telemetry,
        )
