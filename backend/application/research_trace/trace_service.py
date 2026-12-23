"""Application-layer service for Research Integration Tracing (Phase APP-3.6B).

Orchestrates trace building, evaluation boundary verification, and serialization
for completed or failed detection generation runs.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Tuple
from sqlalchemy.orm import Session

from backend.application.research_trace.trace_builder import ResearchTraceBuilder
from backend.application.research_trace.trace_models import ResearchIntegrationTrace
from backend.application.research_trace.trace_serializer import ResearchTraceSerializer


class ResearchTraceService:
    """Service to reconstruct and persist research integration traces."""

    def __init__(
        self,
        session: Session,
        output_dir: Optional[Path] = None,
        repo_root: Optional[Path] = None,
    ) -> None:
        self.session = session
        self.output_dir = output_dir
        self.repo_root = repo_root
        self.builder = ResearchTraceBuilder(session)

    def build_trace(self, generation_run_id: str) -> ResearchIntegrationTrace:
        """Build structured ResearchIntegrationTrace from database records without re-running algorithms."""
        return self.builder.build_trace(generation_run_id)

    def save_trace(self, trace: ResearchIntegrationTrace) -> Path:
        """Serialize and save trace JSON to disk."""
        return ResearchTraceSerializer.save_trace(
            trace=trace,
            output_dir=self.output_dir,
            repo_root=self.repo_root,
        )

    def build_and_save_trace(
        self, generation_run_id: str
    ) -> Tuple[ResearchIntegrationTrace, Path]:
        """Build trace from generation run and serialize to disk in one step."""
        trace = self.build_trace(generation_run_id)
        saved_path = self.save_trace(trace)
        return trace, saved_path

