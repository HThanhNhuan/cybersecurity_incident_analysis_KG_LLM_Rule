# AW09-WP02A.5-A5.1 — Test Execution Evidence

- **Command Executed:**
  `.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a5_a51_kg_v2_projection.py backend/test_knowledge_graph.py -q`
- **Observed Result:** **`7 passed in 14.34s`** (`0` failed, `0` skipped)
  - `tests/unit/test_wp02a5_a51_kg_v2_projection.py`: `6/6` passed (`test_01`–`test_06`)
  - `backend/test_knowledge_graph.py`: `1/1` passed
- **Reproducible Offline Build Command:**
  `.\.venv\Scripts\python.exe backend/graph/build_kg_v2_runtime.py`
- **Reproducible Verification Command:**
  `.\.venv\Scripts\python.exe -c "from backend.application.integration.runtime_graph_loader import RuntimeGraphLoader; g=RuntimeGraphLoader.load_v2_runtime_graph(); print(len(g.nodes), len(g.edges), g.stats['raw_artifact_physically_isolated'])"`
