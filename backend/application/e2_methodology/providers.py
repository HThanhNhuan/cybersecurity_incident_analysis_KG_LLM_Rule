"""Provider boundary for Retained E2 (task03j_e2_brgdg_v1) selection.

Separates provider execution from the shared E2 methodology core:
- ControlledE2SelectionProvider (CONTROLLED_TEST_PROVIDER): deterministic in-memory
  alias-constrained selector operating strictly on the current run's request and
  canonical candidate registry. Never executes external LLM calls or reuses frozen
  experimental responses.
- OllamaE2SelectionProvider (OLLAMA_E2_LIVE): prepared HTTP adapter for Ollama
  /api/chat, strictly gated behind OLLAMA_LIVE_ENABLED=true.
"""

from __future__ import annotations

import json
import os
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

PINNED_OLLAMA_MODEL = "gpt-oss:20b"
PINNED_OLLAMA_MODEL_DIGEST = "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe"
PINNED_OLLAMA_QUANTIZATION = "MXFP4"
PINNED_OLLAMA_TIMEOUT_SECONDS = 1800
RETAINED_OLLAMA_OPTIONS: Dict[str, Any] = {
    "temperature": 0.0,
    "num_gpu": 0,
    "num_ctx": 16384,
    "num_predict": 6144,
}


class E2ProviderUnavailableError(RuntimeError):
    """Raised when a requested E2 provider is disabled, unconfigured, or unreachable."""

    def __init__(
        self,
        message: str,
        error_code: str = "PROVIDER_UNAVAILABLE",
        effective_request: Optional[Dict[str, Any]] = None,
        dispatch_count: int = 0,
        response_count: int = 0,
        duration_ms: Optional[int] = None,
    ):
        super().__init__(message)
        self.error_code = error_code
        self.effective_request = effective_request
        self.dispatch_count = dispatch_count
        self.response_count = response_count
        self.duration_ms = duration_ms


@dataclass
class E2ProviderResult:
    """Typed provider execution outcome with provenance and timing."""

    provider_mode: str
    model_identifier: str
    execution_origin: str
    transport_kind: str
    duration_ms: int
    content_str: str
    raw_request: Dict[str, Any]
    raw_response: Dict[str, Any]
    model_digest: Optional[str] = None
    response_model_identifier: Optional[str] = None
    quantization_identity: Optional[str] = None
    dispatch_count: int = 1
    response_count: int = 1
    provider_outcome: str = "RESPONSE_RECEIVED"
    metadata: Dict[str, Any] = field(default_factory=dict)


class ControlledE2SelectionProvider:
    """Controlled deterministic selector implementing the E2 BrgdgSelectionDecision contract."""

    provider_mode = "CONTROLLED_TEST_PROVIDER"
    model_identifier = "controlled-e2-deterministic-v1"
    execution_origin = "CONTROLLED_DETERMINISTIC"
    transport_kind = "CONTROLLED_IN_MEMORY"

    def select(
        self,
        *,
        chat_payload: Dict[str, Any],
        ticket: Dict[str, Any],
        req_bundle: Any,
        alias_maps: Dict[str, Any],
        gsel_bundle: Any,
        req_mapping: Optional[Dict[str, Any]] = None,
    ) -> E2ProviderResult:
        t0 = time.perf_counter()
        cand_map: Dict[str, str] = dict(alias_maps.get("candidate_alias_to_id") or {})
        ref_map: Dict[str, str] = dict(alias_maps.get("reference_alias_to_id") or {})
        graph_map: Dict[str, Any] = dict(alias_maps.get("graph_alias_to_item") or {})
        id_to_alias = {v: k for k, v in cand_map.items()}

        hyps_by_id = {h.candidate_id: h for h in (gsel_bundle.behavioral_hypotheses or [])}
        reqs = list(getattr(req_bundle, "requirements", []) or [])
        obs_ids = sorted({str(h.observed_source_ref) for h in hyps_by_id.values() if h.observed_source_ref})
        first_ref_id = next(iter(ref_map.values()), None)
        first_ref_alias = next(iter(ref_map.keys()), None)

        selected_by_obs: Dict[str, List[str]] = {}
        for h in gsel_bundle.behavioral_hypotheses or []:
            alias = id_to_alias.get(h.candidate_id)
            if not alias:
                continue
            obs = str(h.observed_source_ref or "OBS-1")
            selected_by_obs.setdefault(obs, [])
            if alias not in selected_by_obs[obs]:
                selected_by_obs[obs].append(alias)

        selected_aliases: List[str] = []
        predicate_groups: List[List[str]] = []
        for _obs, aliases in selected_by_obs.items():
            group_aliases = aliases[:4]
            selected_aliases.extend(group_aliases)
            predicate_groups.append(group_aliases)

        graph_aliases_used = list(graph_map.keys())[:2]
        ev_util = {
            "graph_evidence_aliases": graph_aliases_used,
            "reference_utilization_summary": (
                f"Controlled selection over {len(selected_aliases)} candidate(s) backed by {first_ref_alias or 'registry'}."
            ),
            "graph_evidence_used": bool(graph_aliases_used),
        }

        if not selected_aliases:
            decision = {
                "abstain": True,
                "identified_requirements": [],
                "requirement_to_candidate_mappings": [],
                "selected_aliases": [],
                "predicate_groups": [],
                "global_required_claims": [],
                "branch_local_required_claims": [],
                "alternative_claim_groups": [],
                "requirement_coverage_claims": [],
                "unsupported_or_unresolved_requirements": [str(r.requirement_id) for r in reqs],
                "reduced_scope_explicit": False,
                "detection_objective": str(ticket.get("title") or "Abstained"),
                "evidence_utilization_and_graph_citations": ev_util,
                "abstention_or_partial_scope_reason": "CONTROLLED_NO_ELIGIBLE_CANDIDATES",
            }
        else:
            map_by_req = {
                str(m.get("requirement_id")): m
                for m in ((req_mapping or {}).get("mappings") or [])
            }
            identified_reqs = []
            global_claims: List[str] = []
            cov_claims = []
            req_mappings = []
            unsupported_reqs: List[str] = []
            for r in reqs:
                rid = str(r.requirement_id)
                span = str(getattr(r, "source_text_span", "") or rid)
                obs_refs = list(getattr(r, "observed_evidence_refs", None) or obs_ids[:1])
                ref_ids = [first_ref_id] if first_ref_id else []
                m_entry = map_by_req.get(rid) or {}
                matched_aliases = [
                    str(mc.get("alias"))
                    for mc in (m_entry.get("matched_candidates") or [])
                    if mc.get("alias") in selected_aliases
                ]
                identified_reqs.append({
                    "requirement_id": rid,
                    "role": str(r.role),
                    "source_span": span,
                    "observed_refs": obs_refs,
                    "reference_ids": ref_ids,
                    "modality": str(r.modality),
                })
                if matched_aliases:
                    if str(r.modality) == "GLOBAL_REQUIRED":
                        for a in matched_aliases:
                            if a not in global_claims:
                                global_claims.append(a)
                    cov_claims.append({
                        "requirement_id": rid,
                        "candidate_aliases": matched_aliases,
                    })
                    req_mappings.append({
                        "requirement_id": rid,
                        "candidate_aliases": matched_aliases,
                        "mapping_rationale": "Controlled alias-bounded selection over current run registry.",
                    })
                else:
                    unsupported_reqs.append(rid)

            decision = {
                "abstain": False,
                "identified_requirements": identified_reqs,
                "requirement_to_candidate_mappings": req_mappings,
                "selected_aliases": selected_aliases,
                "predicate_groups": predicate_groups,
                "global_required_claims": global_claims,
                "branch_local_required_claims": [],
                "alternative_claim_groups": [],
                "requirement_coverage_claims": cov_claims,
                "unsupported_or_unresolved_requirements": unsupported_reqs,
                "reduced_scope_explicit": bool(unsupported_reqs),
                "detection_objective": f"{ticket.get('title', 'Detection')} ({ticket.get('logsource_category', 'process_creation')})",
                "evidence_utilization_and_graph_citations": ev_util,
                "abstention_or_partial_scope_reason": "Controlled reduced scope for unsupported requirements." if unsupported_reqs else "",
            }

        content_str = json.dumps(decision, ensure_ascii=False)
        elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
        return E2ProviderResult(
            provider_mode=self.provider_mode,
            model_identifier=self.model_identifier,
            execution_origin=self.execution_origin,
            transport_kind=self.transport_kind,
            duration_ms=elapsed_ms,
            content_str=content_str,
            raw_request=chat_payload,
            raw_response={"controlled": True, "content": content_str, "observed_ids": obs_ids},
            model_digest="controlled-deterministic-v1",
            response_model_identifier=self.model_identifier,
            quantization_identity="DETERMINISTIC_CONTROLLED",
            dispatch_count=1,
            response_count=1,
            provider_outcome="CONTROLLED_RESPONSE_RECEIVED",
            metadata={"scientific_eligibility": "CONTROLLED_ONLY"},
        )


class OllamaE2SelectionProvider:
    """Prepared Ollama /api/chat E2 selection adapter (gated behind OLLAMA_LIVE_ENABLED=true)."""

    provider_mode = "OLLAMA_E2_LIVE"
    execution_origin = "LIVE_LOCAL_OLLAMA"
    transport_kind = "HTTP_OLLAMA_API"

    def __init__(self) -> None:
        self.base_url = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
        self.model_identifier = os.getenv("OLLAMA_MODEL", PINNED_OLLAMA_MODEL).strip()
        self.expected_digest = os.getenv("OLLAMA_MODEL_DIGEST", PINNED_OLLAMA_MODEL_DIGEST).strip().removeprefix("sha256:")
        self.quantization_identity = os.getenv("OLLAMA_QUANTIZATION", PINNED_OLLAMA_QUANTIZATION).strip()
        try:
            self.timeout_seconds = int(float(os.getenv("OLLAMA_TIMEOUT_SECONDS", str(PINNED_OLLAMA_TIMEOUT_SECONDS))))
        except ValueError:
            self.timeout_seconds = PINNED_OLLAMA_TIMEOUT_SECONDS

    @staticmethod
    def is_live_enabled() -> bool:
        return os.getenv("OLLAMA_LIVE_ENABLED", "false").strip().lower() in ("true", "1", "yes")

    def _validate_pinned_config(self) -> None:
        if self.model_identifier != PINNED_OLLAMA_MODEL:
            raise E2ProviderUnavailableError(
                f"Ollama model mismatch: expected pinned '{PINNED_OLLAMA_MODEL}', got '{self.model_identifier}'.",
                error_code="MODEL_CONFIG_INVALID",
            )
        if self.expected_digest != PINNED_OLLAMA_MODEL_DIGEST:
            raise E2ProviderUnavailableError(
                f"Ollama pinned digest mismatch in config: expected '{PINNED_OLLAMA_MODEL_DIGEST}', got '{self.expected_digest}'.",
                error_code="MODEL_DIGEST_MISMATCH",
            )

    def _open_url(self, req: urllib.request.Request, timeout: int):
        is_loopback = any(h in self.base_url.lower() for h in ("127.0.0.1", "localhost", "[::1]"))
        has_proxy = any(os.environ.get(k) for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"))
        if is_loopback and has_proxy:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            return opener.open(req, timeout=timeout)
        return urllib.request.urlopen(req, timeout=timeout)

    def _fetch_and_verify_model_digest(self) -> str:
        req = urllib.request.Request(f"{self.base_url}/api/tags", method="GET")
        try:
            with self._open_url(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise E2ProviderUnavailableError(
                f"Ollama /api/tags HTTP error {exc.code}: {exc.reason}",
                error_code="PROVIDER_HTTP_ERROR",
            ) from exc
        except (TimeoutError, socket.timeout) as exc:
            raise E2ProviderUnavailableError(
                f"Ollama /api/tags timed out: {exc}",
                error_code="PROVIDER_TIMEOUT",
            ) from exc
        except urllib.error.URLError as exc:
            raise E2ProviderUnavailableError(
                f"Ollama unreachable at {self.base_url}/api/tags: {exc}",
                error_code="PROVIDER_UNAVAILABLE",
            ) from exc
        except Exception as exc:
            raise E2ProviderUnavailableError(
                f"Malformed /api/tags response from Ollama: {exc}",
                error_code="PROVIDER_MALFORMED_RESPONSE",
            ) from exc

        matched_digest: Optional[str] = None
        for m in data.get("models") or []:
            if isinstance(m, dict) and m.get("name") == self.model_identifier:
                matched_digest = str(m.get("digest") or "").strip().removeprefix("sha256:")
                break

        if not matched_digest:
            raise E2ProviderUnavailableError(
                f"Pinned model '{self.model_identifier}' not found or missing digest in Ollama /api/tags.",
                error_code="MODEL_DIGEST_MISMATCH",
            )
        if matched_digest != PINNED_OLLAMA_MODEL_DIGEST:
            raise E2ProviderUnavailableError(
                f"Ollama model digest mismatch for '{self.model_identifier}': expected '{PINNED_OLLAMA_MODEL_DIGEST}', got '{matched_digest}'.",
                error_code="MODEL_DIGEST_MISMATCH",
            )
        return matched_digest

    def select(
        self,
        *,
        chat_payload: Dict[str, Any],
        ticket: Dict[str, Any],
        req_bundle: Any,
        alias_maps: Dict[str, Any],
        gsel_bundle: Any,
        req_mapping: Optional[Dict[str, Any]] = None,
    ) -> E2ProviderResult:
        if not self.is_live_enabled():
            raise E2ProviderUnavailableError(
                "Ollama live inference is disabled (set OLLAMA_LIVE_ENABLED=true when authorized).",
                error_code="PROVIDER_DISABLED",
            )

        self._validate_pinned_config()
        digest = self._fetch_and_verify_model_digest()

        payload = dict(chat_payload)
        payload["model"] = self.model_identifier
        payload["stream"] = False
        opts = dict(payload.get("options") or {})
        for k, v in RETAINED_OLLAMA_OPTIONS.items():
            opts[k] = v
        payload["options"] = opts

        t0 = time.perf_counter()
        raw_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/chat",
            data=raw_bytes,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._open_url(req, timeout=self.timeout_seconds) as resp:
                raw_text = resp.read().decode("utf-8")
                resp_obj = json.loads(raw_text)
        except urllib.error.HTTPError as exc:
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            raise E2ProviderUnavailableError(
                f"Ollama /api/chat HTTP error {exc.code}: {exc.reason}",
                error_code="PROVIDER_HTTP_ERROR",
                effective_request=payload,
                dispatch_count=1,
                response_count=0,
                duration_ms=elapsed_ms,
            ) from exc
        except (TimeoutError, socket.timeout) as exc:
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            raise E2ProviderUnavailableError(
                f"Ollama /api/chat timed out after {self.timeout_seconds}s",
                error_code="PROVIDER_TIMEOUT",
                effective_request=payload,
                dispatch_count=1,
                response_count=0,
                duration_ms=elapsed_ms,
            ) from exc
        except urllib.error.URLError as exc:
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            if isinstance(getattr(exc, "reason", None), (TimeoutError, socket.timeout)):
                raise E2ProviderUnavailableError(
                    f"Ollama /api/chat timed out after {self.timeout_seconds}s",
                    error_code="PROVIDER_TIMEOUT",
                    effective_request=payload,
                    dispatch_count=1,
                    response_count=0,
                    duration_ms=elapsed_ms,
                ) from exc
            raise E2ProviderUnavailableError(
                f"Ollama unreachable at {self.base_url}: {exc}",
                error_code="PROVIDER_UNAVAILABLE",
                effective_request=payload,
                dispatch_count=1,
                response_count=0,
                duration_ms=elapsed_ms,
            ) from exc
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            raise E2ProviderUnavailableError(
                f"Malformed JSON response from Ollama /api/chat: {exc}",
                error_code="PROVIDER_MALFORMED_RESPONSE",
                effective_request=payload,
                dispatch_count=1,
                response_count=1,
                duration_ms=elapsed_ms,
            ) from exc

        elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
        if not isinstance(resp_obj, dict) or not isinstance(resp_obj.get("message"), dict):
            raise E2ProviderUnavailableError(
                "Ollama /api/chat response missing 'message' object.",
                error_code="PROVIDER_MALFORMED_RESPONSE",
                effective_request=payload,
                dispatch_count=1,
                response_count=1,
                duration_ms=elapsed_ms,
            )
        content_str = str(resp_obj["message"].get("content") or "")
        if not content_str.strip():
            raise E2ProviderUnavailableError(
                "Ollama /api/chat returned empty message content.",
                error_code="PROVIDER_MALFORMED_RESPONSE",
                effective_request=payload,
                dispatch_count=1,
                response_count=1,
                duration_ms=elapsed_ms,
            )

        resp_model = str(resp_obj.get("model") or self.model_identifier)
        return E2ProviderResult(
            provider_mode=self.provider_mode,
            model_identifier=self.model_identifier,
            execution_origin=self.execution_origin,
            transport_kind=self.transport_kind,
            duration_ms=elapsed_ms,
            content_str=content_str,
            raw_request=payload,
            raw_response=resp_obj,
            model_digest=digest,
            response_model_identifier=resp_model,
            quantization_identity=self.quantization_identity,
            dispatch_count=1,
            response_count=1,
            provider_outcome="OLLAMA_RESPONSE_RECEIVED",
            metadata={
                "base_url": self.base_url,
                "timeout_seconds": self.timeout_seconds,
                "quantization": self.quantization_identity,
            },
        )


def resolve_e2_provider(provider_mode: Optional[str] = None):
    """Resolve explicit or environment-configured E2 provider without silent fallback."""
    mode = (provider_mode or "").strip().lower()
    controlled_enabled = os.getenv("CONTROLLED_LLM_ENABLED", "false").strip().lower() in ("true", "1", "yes")
    if mode in ("ollama", "ollama_e2_live"):
        if not OllamaE2SelectionProvider.is_live_enabled():
            raise E2ProviderUnavailableError(
                "Requested 'ollama' provider, but OLLAMA_LIVE_ENABLED is not true.",
                error_code="PROVIDER_DISABLED",
            )
        return OllamaE2SelectionProvider()
    if mode in ("controlled", "controlled_test_provider"):
        if not controlled_enabled:
            raise E2ProviderUnavailableError(
                "Requested 'controlled' provider, but CONTROLLED_LLM_ENABLED is not true.",
                error_code="PROVIDER_DISABLED",
            )
        return ControlledE2SelectionProvider()
    if mode:
        raise E2ProviderUnavailableError(
            f"Unknown E2 provider mode '{provider_mode}'. Allowed: 'ollama', 'controlled'.",
            error_code="UNKNOWN_PROVIDER",
        )
    if OllamaE2SelectionProvider.is_live_enabled():
        return OllamaE2SelectionProvider()
    if controlled_enabled:
        return ControlledE2SelectionProvider()
    raise E2ProviderUnavailableError(
        "No E2 selection provider is enabled (enable CONTROLLED_LLM_ENABLED=true or OLLAMA_LIVE_ENABLED=true).",
        error_code="PROVIDER_DISABLED",
    )
