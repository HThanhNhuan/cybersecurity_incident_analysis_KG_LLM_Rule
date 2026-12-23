"""Shared Retained E2 (task03j_e2_brgdg_v1) Application Methodology Boundary."""

from backend.application.e2_methodology.artifact_resolver import (
    ArtifactResolutionError,
    load_e2_investigation_bundle,
    resolve_run_artifact_path,
)
from backend.application.e2_methodology.e2_adapter import adapt_application_to_e2_inputs
from backend.application.e2_methodology.e2_pipeline import (
    E2PipelineOutcome,
    run_retained_e2_pipeline,
)
from backend.application.e2_methodology.providers import (
    ControlledE2SelectionProvider,
    E2ProviderResult,
    E2ProviderUnavailableError,
    OllamaE2SelectionProvider,
    resolve_e2_provider,
)

__all__ = [
    "ArtifactResolutionError",
    "ControlledE2SelectionProvider",
    "E2PipelineOutcome",
    "E2ProviderResult",
    "E2ProviderUnavailableError",
    "OllamaE2SelectionProvider",
    "adapt_application_to_e2_inputs",
    "load_e2_investigation_bundle",
    "resolve_e2_provider",
    "resolve_run_artifact_path",
    "run_retained_e2_pipeline",
]
