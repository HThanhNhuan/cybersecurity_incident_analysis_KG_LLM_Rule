"""Trace Serializer for Research Integration Trace (Phase APP-3.6B).

Serializes ResearchIntegrationTrace objects into deterministic, formatted JSON
and saves them to the canonical artifact directory:
outputs/app/research_traces/<generation_run_id>.json
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

from backend.application.research_trace.trace_models import ResearchIntegrationTrace


DEFAULT_TRACE_DIR = Path("outputs") / "app" / "research_traces"


class ResearchTraceSerializer:
    """Handles deterministic serialization and persistence of research integration traces."""

    @classmethod
    def to_dict(cls, trace: ResearchIntegrationTrace) -> Dict[str, Any]:
        """Convert trace to a standard JSON-compatible Python dictionary."""
        return trace.model_dump()

    @classmethod
    def to_json(cls, trace: ResearchIntegrationTrace, indent: int = 2) -> str:
        """Serialize trace to a deterministic, human-readable JSON string."""
        trace_dict = cls.to_dict(trace)
        return json.dumps(trace_dict, indent=indent, sort_keys=True)

    @classmethod
    def save_trace(
        cls,
        trace: ResearchIntegrationTrace,
        output_dir: Optional[Path] = None,
        repo_root: Optional[Path] = None,
    ) -> Path:
        """Persist trace JSON to disk.

        Args:
            trace: The ResearchIntegrationTrace to save.
            output_dir: Custom directory path. If None, defaults to outputs/app/research_traces.
            repo_root: Optional repository root. Defaults to current working directory.

        Returns:
            Path of the saved JSON artifact.
        """
        root = repo_root or Path.cwd()
        target_dir = output_dir or (root / DEFAULT_TRACE_DIR)
        target_dir.mkdir(parents=True, exist_ok=True)

        filename = f"{trace.generation_run_id}.json"
        target_file = target_dir / filename

        json_content = cls.to_json(trace)
        with open(target_file, "w", encoding="utf-8") as f:
            f.write(json_content)

        return target_file

