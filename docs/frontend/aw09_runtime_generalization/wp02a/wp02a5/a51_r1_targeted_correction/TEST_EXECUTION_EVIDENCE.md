# AW09-WP02A.5-A5.1-R1 — Test Execution Evidence

- **Command Executed (After Final Code/Test Edit):**
  `.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a5_a51_kg_v2_projection.py backend/test_knowledge_graph.py tests/test_kg_graph_validator.py tests/integration/test_runtime_graph_loader.py tests/integration/test_retrieval_runtime_loader.py -q`
- **Observed Outcome:** **`36 passed in 27.54s`** (`0` failed, `0` skipped)
  - `tests/unit/test_wp02a5_a51_kg_v2_projection.py`: `12/12` passed (`test_01`–`test_12`, covering F01–F06, V1 byte-identity, traversal, and determinism)
  - `backend/test_knowledge_graph.py` + `tests/test_kg_graph_validator.py` + `tests/integration/test_runtime_graph_loader.py` + `tests/integration/test_retrieval_runtime_loader.py`: `24/24` passed
- **Reproducible Build & Verification Commands:**
  - `.\.venv\Scripts\python.exe backend/graph/build_kg_v2_runtime.py`
  - `.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a5_a51_kg_v2_projection.py -q`
