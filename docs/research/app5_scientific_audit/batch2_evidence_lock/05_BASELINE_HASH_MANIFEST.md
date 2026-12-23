# SIGMAGEN — APP-5 BATCH 2: DELIVERABLE 5
# MASTER BASELINE HASH MANIFEST & EXPERIMENTAL INPUT FREEZE

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Baseline Freeze Timestamp:** `2026-11-15T10:11:00+07:00`  
**Git Commit Revision:** `3afef97b21304bdb9478dec7f29abaec42811894`  
**Integrity Purpose:** Cryptographic immutability lock for EXP-A, EXP-B, and historical empirical evidence  

---

## 1. PURPOSE & SCIENTIFIC SCOPE

This manifest establishes a bit-for-bit cryptographic baseline for all software code, machine learning / CTI datasets, runtime knowledge graph checkpoints, prompt assemblies, evaluation fixtures, and production database states.

### Core Scientific Guardrails:
1. **Zero Overwrite Rule:** No file recorded in this manifest may be modified, overwritten, or re-tuned in response to experimental evaluation results.
2. **Anti-Contamination Rule:** The production database (`data/app.db`) and historical labeled evaluation events (`outputs/rule_evaluation/benchmark/labeled_events.jsonl`) are strictly locked as read-only.
3. **Reproducibility Guarantee:** Any examiner or reviewer possessing this repository and commit revision can verify the exact state of the system by re-calculating the SHA-256 hashes listed below.

---

## 2. MASTER CRYPTOGRAPHIC CHECKSUM TABLE

All hashes calculated via standard SHA-256 (`hashlib.sha256`) on the exact binary content of each file.

### 2.1 Database & Core State Storage
| Relative File Path | Size (Bytes) | SHA-256 Cryptographic Checksum | Baseline Role |
| :--- | :---: | :--- | :--- |
| `data/app.db` | 1,429,504 | `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` | Production Application SQLite Database |

### 2.2 Frozen Benchmark & Evaluation Test Fixtures
| Relative File Path | Size (Bytes) | SHA-256 Cryptographic Checksum | Baseline Role |
| :--- | :---: | :--- | :--- |
| `outputs/rule_evaluation/benchmark/labeled_events.jsonl` | 14,698 | `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7` | Frozen 24-Event Detection Benchmark |
| `outputs/rule_evaluation/benchmark/label_provenance.json` | 481 | `68aad56bb86380440a6b88e39bbd0a90d0087efe339dc385c9c42ea11e90e8a9` | Telemetry Event Label Provenance Mapping |
| `outputs/rule_evaluation/summary.json` | 50,683 | `6da22801bf04f9c9afe0f8bfeaf5843722d8a23c48e489f558c5200571a27a59` | EXP-07 / EXP-08 Baseline Summary |
| `outputs/rule_evaluation/evidence_cards/case_01_powershell_encoded.json` | 5,733 | `04bf21d8973ac86162ad3ba275ffe7a14603b74d23d6d85b36aa238c95a12724` | Case 01 Seed Dossier (`T1059.001`) |
| `outputs/rule_evaluation/evidence_cards/case_02_scheduled_task.json` | 5,465 | `1c52c281ad97ad30b310833cee194cfd3e3ac58a83b7d86d394081608cc4a553` | Case 02 Seed Dossier (`T1053.005`) |
| `outputs/rule_evaluation/evidence_cards/case_03_c2_network_connection.json` | 5,186 | `70ebe7db5d8abf46a2e3a7bc85d5843f2dd3c08f01e0b41231180fa91c531f88` | Case 03 Seed Dossier (`T1071.001`) |

### 2.3 Knowledge Graph Checkpoints (KG v1)
| Relative File Path | Size (Bytes) | SHA-256 Cryptographic Checksum | Baseline Role |
| :--- | :---: | :--- | :--- |
| `outputs/kg_v1/kg_v1_nodes.jsonl` | 21,716,978 | `375a3e6473f773aca2fef7b8469d357ebfa51f3e7e7402c935a82003b724014b` | KG v1 Canonical Entity Nodes |
| `outputs/kg_v1/kg_v1_edges.jsonl` | 10,891,318 | `2a3217621b72bfa3a9075630c6161e6631852ae4677382f755b444495d31ce84` | KG v1 Canonical Relationship Edges |
| `outputs/kg_v1/kg_v1_manifest.json` | 1,515 | `ba5d016e40364f2e32d55a4f473898e35c52808322039c19e121ba8914988cec` | KG v1 Checksum Manifest & Metrics |

### 2.4 Original Empirical Research Artifacts (EXP-01 to EXP-09)
| Relative File Path | Size (Bytes) | SHA-256 Cryptographic Checksum | Historical Experiment Covered |
| :--- | :---: | :--- | :--- |
| `outputs/cti_extraction_recall_metrics.json` | 22,491 | `0af894c114705492012ac4374c46855feeab568cab204ffc24c95b86bfeb15a7` | EXP-01: CTI Extraction Recall |
| `outputs/entity_resolution_adjudication_metrics.json` | 1,788 | `27fc6160b1e8f0f9228ea8f2e32038054ba1523763f3c19a2fa9e39d2b4ecd8b` | EXP-02: Entity Resolution Precision |
| `outputs/retrieval_v1_1/retrieval_holdout_evaluation_metrics.json` | 44,079 | `e3d57f051b75c15d8cf17cd46fd37e27d3408a8e02c826e23d0fafa81f014dc6` | EXP-03: Hybrid Retrieval Quality |
| `outputs/kg_adaptive_eval/kg4a_metrics.json` | 1,811 | `514c81e95078c8a89f912e48c8cd1bf363526976306e9f7620b4fc2cf84e5c9f` | EXP-04: Adaptive KG Retrieval |
| `outputs/kg_adaptive_eval/kg4a_displacement_analysis.json` | 5,621 | `5d322657310d9b4e3814b952711043bba7872904fee0ce5405a1b3a25b5bf11d` | EXP-04: Method D Displacement Analysis |
| `outputs/grounding_evaluation/grounding_quality_report_controlled_test_provider.json` | 2,275 | `8cced76e7589e236fbeaddb95fc6e485866ce18a15681c341207cd065e5d9a88` | EXP-05: Grounding Quality Report |
| `outputs/llm_stability_gemini_final/llm_stability_summary.json` | 14,516 | `df03128bbc1c7b031f115410eba7ae0d0d3af4adf8062afca9d68a5fe8e92f66` | EXP-06: Live Gemini Pilot Summary |
| `outputs/llm_stability_gemini_final/llm_stability_trials.csv` | 17,386 | `a7ff2f0fc1ad339147c36ab7554126fc3b771306ac2125ec9036d38db8319c9c` | EXP-06: 15-Trial Detailed Log |
| `outputs/behavioral_robustness/robustness_summary.json` | 4,281 | `eeaa6de99593365b1d623e98fe11633d9225f00336720829dc4854d0f48c1937` | EXP-09: Behavioral Robustness Summary |
| `outputs/behavioral_robustness/robustness_results.csv` | 6,812 | `4082e3c85970a27789398d5570072ffecc7ee649dc63c0b02f3d55c6bcbf49ea` | EXP-09: 26-Variant Trial Log |
| `outputs/experiments/no_kg_ablation/hardened_smoke_test_run_01/hardened_smoke_test_summary.json` | 3,042 | `e5db1d06ab40f3dbc4ed5cbccb38a31b2fcd4dc67ac1da7ca5660741b0982ded` | EXP-A: Hardened Smoke Test Summary |
| `outputs/experiments/no_kg_ablation/hardened_smoke_test_run_01/HARDENED_SMOKE_TEST_REPORT.md` | 4,348 | `14f7d887468b359a85b2b9473313667ef7c2a240e05d5aeb4cff35b28a3b8535` | EXP-A: Hardened Smoke Test Report |

### 2.5 Core Pipeline Software & Harness Modules
| Relative File Path | Size (Bytes) | SHA-256 Cryptographic Checksum | Component Role |
| :--- | :---: | :--- | :--- |
| `backend/detection_spec/detection_spec_validator.py` | 33,071 | `f3e60d7a07cb6338a74bd5051d1101c8fcdffaded81ee375c95fadedee8ee4cf` | Grounding & Schema Validator v1.0 |
| `backend/rule_generation/sigma_compiler.py` | 27,535 | `e4842516b3084d5ff615a958882b5fc481da18cb36bab2525e3edcfd1adfbcf4` | Deterministic AST Sigma Compiler v1.0 |
| `backend/rule_generation/sigma_validator.py` | 14,739 | `153619ff3cfcefb81013e1587a7ed544f8c40fcd16d4c7d44bda7ae309f73eb0` | Sigma Specification Validator |
| `backend/rule_evaluation/evaluator.py` | 6,620 | `d5f0954e28ead1735d126bfd571e235f3b56a035c6f05ce3b137c14011410722` | Telemetry Event Rule Evaluator |
| `backend/rule_execution/predicate_evaluator.py` | 9,521 | `aafcccf6ad7ce6a4e9e39656b01e120a3ac8ac80e234b3dbcae875d93a564ec8` | AST Node Matching Engine |
| `backend/services/hybrid_retrieval_service.py` | 10,288 | `5893c58b7e32aba58c1f788d30ca927a90c2684e7a8c1d47e0381b35d0a50aba` | Hybrid BM25 + Dense RRF Retriever |
| `backend/services/knowledge_graph_service.py` | 14,472 | `4b147c6d6778418f2c2cc813e301e9e7a0bc1c8770ba5d1a6ec6ded3478c0b09` | Runtime Knowledge Graph Service |
| `backend/graph/expansion/graph_expansion_service.py` | 14,737 | `65b5d0c243426dba31565143d3e37c8c4356c86d83ec70ee5a42e43beb2130d4` | Graph Subgraph Expansion Service |
| `backend/application/services/generation_workflow_service.py` | 73,602 | `cb6e9e6a24d7a6627ddbb8871698a4e6748d0c0f5f2c2165d56d3a2e8f0bcb10` | 12-Stage Canonical Generation Pipeline |
| `backend/application/integration/controlled_demo_llm_provider.py` | 10,036 | `54949c4f862c343fdfdf75c51612542b2686ae614d9fcd38896b69d9abe64866` | Offline Deterministic Mock Provider |
| `scripts/run_no_kg_ablation_experiment.py` | 59,964 | `8e1fba2e5ce18f003492711a6643f0de96988a463a8fe6e058a25a297bc2bb90` | EXP-A Hardened Ablation Harness |

---

## 3. OPERATIONAL EXECUTION PARAMETERS & RANDOMNESS CONTROLS

### 3.1 Randomness & Determinism Controls
- **System PRNG Seed:** `42` (`random.seed(42)`)
- **NumPy PRNG Seed:** `42` (`numpy.random.seed(42)`)
- **Provider Temperature:** `0.0` (Strictly greedy deterministic sampling)
- **Top-P Sampling:** `1.0` (Disabled in greedy mode)
- **Top-K Retrieval Setting:** Fixed at $K = 50$ for flat candidate retrieval.

### 3.2 Context Budget & Prompt Construction
- **Maximum Character Allocation:** Fixed at `12,000` characters.
- **Evidence Card Prioritization:** Flat candidate evidence cards serialized first until character limit reached.
- **Graph Triples Placement:** Appended after evidence cards; truncated if character limit reached.

### 3.3 Fusion Scoring Parameters (Default Baseline)
- $w_{\text{retrieval}} = 0.40$
- $w_{\text{graph}} = 0.25$
- $w_{\text{source}} = 0.20$
- $w_{\text{ticket}} = 0.15$
- **A1 Re-normalization Scalar:** $\alpha = \frac{1.0}{1.0 - 0.25} = \frac{4}{3} \approx 1.333333$.

---

## 4. EXPECTED OUTPUT SCHEMAS

### 4.1 EXP-A Expected Output Schema (`summary.json`)
```json
{
  "experiment_id": "EXP-A_NO_KG_ABLATION",
  "execution_timestamp": "ISO-8601 UTC string",
  "overall_verdict": "string",
  "arms": {
    "A0_KG": {
      "expansion_status": "ACTIVE",
      "traversed_edges": "integer",
      "prompt_triples": "integer",
      "validator_status": "string",
      "compiler_status": "string",
      "is_valid_rule_yield": "integer (0 or 1)",
      "compiled_rule_sha256": "string"
    },
    "A1_NO_KG": {
      "expansion_status": "DISABLED",
      "traversed_edges": 0,
      "prompt_triples": 0,
      "validator_status": "string",
      "compiler_status": "string",
      "is_valid_rule_yield": "integer (0 or 1)",
      "compiled_rule_sha256": "string"
    }
  },
  "delta_metrics": {
    "rule_yaml_diff_bytes": 0,
    "precision_delta": 0.0,
    "recall_delta": 0.0,
    "f1_delta": 0.0
  }
}
```

### 4.2 EXP-B Expected Output Schema (`summary_v2.json`)
```json
{
  "experiment_id": "EXP-B_PROSPECTIVE_CASE04",
  "execution_timestamp": "ISO-8601 UTC string",
  "technique_evaluated": "T1003.001",
  "provider_mode": "string",
  "pipeline_traversal_status": "string",
  "validator_status": "string",
  "compiler_status": "string",
  "pysigma_conformance": "string",
  "telemetry_metrics": {
    "true_positives": "integer",
    "false_positives": "integer",
    "true_negatives": "integer",
    "false_negatives": "integer",
    "precision": "float",
    "recall": "float",
    "f1_score": "float",
    "false_positive_rate": "float"
  },
  "artifacts": {
    "ticket_path": "string",
    "benchmark_fixture_path": "string",
    "compiled_rule_path": "string"
  }
}
```

---

## 5. IMMUTABILITY CONFIRMATION

By virtue of this manifest, all inputs, weights, code modules, and ground-truth baselines are formally **LOCKED**.  
Any subsequent execution in future batches must reference and preserve these exact SHA-256 hashes.
