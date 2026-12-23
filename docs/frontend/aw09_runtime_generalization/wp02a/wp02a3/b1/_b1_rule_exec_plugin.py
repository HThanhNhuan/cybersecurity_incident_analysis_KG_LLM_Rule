"""Ephemeral pytest plugin for B1-F07: redirects ReplayRunner output dirs to a disposable temp folder
while keeping B1-R1 write-protection active on outputs/**."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from backend.rule_execution.replay_runner import ReplayRunner

_ORIG_INIT = ReplayRunner.__init__
_DISPOSABLE_ROOT: Path | None = None


def pytest_configure(config):
    global _DISPOSABLE_ROOT
    _DISPOSABLE_ROOT = Path(tempfile.mkdtemp(prefix="sigmagen_b1_rule_exec_"))

    def _patched_init(self, repo_root=None, max_replay_records: int = 5000):
        _ORIG_INIT(self, repo_root=repo_root, max_replay_records=max_replay_records)
        if _DISPOSABLE_ROOT is not None:
            self.output_dir = _DISPOSABLE_ROOT / "rule_execution"
            self.cases_dir = self.output_dir / "cases"
            self.norm_dir = self.output_dir / "normalization"

    ReplayRunner.__init__ = _patched_init


def pytest_unconfigure(config):
    ReplayRunner.__init__ = _ORIG_INIT
    if _DISPOSABLE_ROOT is not None and _DISPOSABLE_ROOT.exists():
        shutil.rmtree(_DISPOSABLE_ROOT, ignore_errors=True)
