"""Base Source Adapter Abstraction.

Provides:
- RawSourceRecord: Pure representation of a raw data item emitted by an adapter,
  carrying complete provenance and hash metadata so downstream extractors never
  re-read the filesystem. Contains NO semantic EvidenceRole or EvidenceType.
- BaseSourceAdapter: Abstract base class for all dataset adapters.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from abc import ABC, abstractmethod
from typing import Any, Dict, Iterator, Optional

from pydantic import BaseModel, ConfigDict, Field

from backend.models.evidence import (
    EvidenceSource,
    RecordHashBasis,
    compute_record_hash,
)


class RawSourceRecord(BaseModel):
    """Raw source data record emitted by an adapter.
    
    Contains NO semantic EvidenceRole or EvidenceType at this layer; those
    epistemological and ontological classifications are assigned by extractors.
    Carries complete provenance and hash metadata to avoid re-reading the filesystem.
    """
    source: EvidenceSource = Field(description="Originating source identifier")
    source_collection: str = Field(description="Collection name (e.g. 'cti_realm_reports', 'enterprise_attack_stix')")
    source_object_type: str = Field(description="Source object type (e.g. 'cti_report', 'benchmark_sample', 'attack-pattern', 'misp_attribute')")
    source_file: str = Field(description="File basename (e.g. 'reports.jsonl')")
    source_path: str = Field(description="Relative path from workspace root (e.g. 'datasets/inspect_evals/...')")
    source_revision: Optional[str] = Field(default=None, description="Git commit hash or dataset release version")
    source_file_hash: Optional[str] = Field(default=None, description="SHA-256 hash of the complete source file")
    source_record_hash: Optional[str] = Field(default=None, description="Deterministic SHA-256 hash of raw record/line")
    record_hash_basis: RecordHashBasis = Field(default=RecordHashBasis.CANONICAL_JSON, description="Basis used: raw_bytes, raw_jsonl_line, canonical_json")
    hash_algorithm: str = Field(default="sha256", description="Cryptographic hash algorithm")
    source_record_id: Optional[str] = Field(default=None, description="ID in source dataset if available (e.g. '1', 'aks_001', UUID)")
    source_url: Optional[str] = Field(default=None, description="Source origin URL if available")
    raw_record: Any = Field(description="Raw payload as provided by source (dict, list, or row)")
    raw_text: Optional[str] = Field(default=None, description="Full raw content text if record is unstructured text")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Adapter metadata including parent linkage (e.g. parent_event_uuid)")

    model_config = ConfigDict(extra="forbid")


class BaseSourceAdapter(ABC):
    """Abstract Base Class for authentic threat intelligence source adapters."""

    def __init__(self, workspace_root: Optional[str] = None):
        if workspace_root is None:
            # Default to workspace root (two levels up from backend/adapters)
            self.workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        else:
            self.workspace_root = os.path.abspath(workspace_root)
        self._file_hash_cache: Dict[str, str] = {}
        self._git_revision_cache: Dict[str, Optional[str]] = {}

    @abstractmethod
    def iter_records(self) -> Iterator[RawSourceRecord]:
        """Yield RawSourceRecord instances from authentic source files."""
        raise NotImplementedError

    @abstractmethod
    def count_records(self) -> int:
        """Return total count of raw records emitted by this adapter."""
        raise NotImplementedError

    @abstractmethod
    def validate_source(self) -> bool:
        """Verify that authentic source files exist on disk and are readable."""
        raise NotImplementedError

    @abstractmethod
    def get_source_revision(self) -> Optional[str]:
        """Return git commit SHA or version of the underlying dataset repository."""
        raise NotImplementedError

    def compute_file_sha256(self, rel_path: str) -> str:
        """Compute and cache SHA-256 hash of a file given its relative path."""
        if rel_path in self._file_hash_cache:
            return self._file_hash_cache[rel_path]
        abs_path = os.path.join(self.workspace_root, rel_path)
        if not os.path.isfile(abs_path):
            raise FileNotFoundError(f"Source file not found on disk: {abs_path}")
        h = hashlib.sha256()
        with open(abs_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        file_hash = h.hexdigest()
        self._file_hash_cache[rel_path] = file_hash
        return file_hash

    def get_git_commit(self, repo_rel_dir: str) -> Optional[str]:
        """Read git commit SHA from a submodule or repository directory."""
        if repo_rel_dir in self._git_revision_cache:
            return self._git_revision_cache[repo_rel_dir]
        abs_repo_dir = os.path.join(self.workspace_root, repo_rel_dir)
        try:
            res = subprocess.run(
                ["git", "-C", abs_repo_dir, "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
            )
            commit = res.stdout.strip()
            self._git_revision_cache[repo_rel_dir] = commit
            return commit
        except Exception:
            self._git_revision_cache[repo_rel_dir] = None
            return None

