# SigmaGen — Datasets & Provenance Guide

This document distinguishes **bundled datasets** (included in this package for offline verification and demo execution) from **external source repositories** (documented for full knowledge-graph and corpus reconstruction).

---

## 1. Bundled Datasets (Included)

| Dataset | Purpose | Destination Path | Source / Version | License / Redistribution |
|---|---|---|---|---|
| **SIED V1 Benchmark** (`sigmagen_sied_v1`) | 16 benchmark tickets (`15` positive, `1` negative control `syn_08`) & `evaluation_events.jsonl` | `datasets/sigmagen_sied_v1/cases/*/evaluation_events.jsonl` | Constructed from OTRF Security-Datasets, Splunk Attack Data, & controlled synthetic fixtures | Bundled (`input_hashes` locked in `TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json`) |
| **SIED V1 Approved Ground Truth** | 57-event primary evaluation labels (`ATTACK` / `BENIGN`) | `docs/frontend/aw09_runtime_generalization/wp03/sied_v1_balanced_eval/SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json` | SHA-256 `dc5355ae75dfcb37561e127caf0ba4027b8139b0fee74eba27de866e40ad30c9` | Bundled (locked in E2 manifest) |
| **Benign Robustness Events** | Separate 8-event benign false-positive suite | `docs/research_refinement/task03_benign_robustness_events.jsonl` | SHA-256 `ab095f28aacc838458a1e7772d95e6a3b626c0ba70fd9f635b705065670fa40f` | Bundled (locked in E2 manifest) |
| **Runtime Retrieval & KG Assets** | 11,539-record flat CTI catalog, precomputed MiniLM embeddings, and runtime KG (`kg_v1_runtime`) | `outputs/retrieval_v1/` (`evidence_catalog_cache.json`, `dense_cache.npz`), `outputs/kg_v1_runtime/` | Built from MITRE ATT&CK STIX v19.2, CTI-REALM, & DigitalSide Threat-Intel | Bundled for immediate runtime & demo execution |
| **Application Evaluation Datasets** | `FINAL07D` / Smoke Run 003 regression dataset (`app_eval_smoke003_hidden_window_v1@1.0.0`) | `data/eval_env_final07d/`, `outputs/application_evaluations/` | Controlled regression fixture (8 events) | Bundled (`CORE_DEMO`) |

---

## 2. External Source Datasets (For Full Corpus / KG Reconstruction Only)

| Dataset | Purpose | Upstream URL & Revision | License | Expected Local Path (Reconstruction) | Notes |
|---|---|---|---|---|---|
| **MITRE ATT&CK (Enterprise)** | Technique taxonomy, STIX 2.1 validation (`C7`), and KG nodes/edges | `https://github.com/mitre-attack/attack-stix-data` (`enterprise-attack` v19.2) | Apache-2.0 | `datasets/attack-stix-data/` (canonical STIX JSON also used in runtime) | Do not substitute newer ATT&CK versions when reproducing E2 |
| **CTI-REALM** | CTI reports & technique-level corpus records | `https://github.com/center-for-threat-informed-defense/cti-realm` (or project CTI-REALM subset) | Apache-2.0 | `datasets/cti-realm/` | Used during corpus & KG construction; output catalog cached in `outputs/retrieval_v1/` |
| **DigitalSide Threat-Intel** | Threat intelligence indicators & IOCs | `https://github.com/davidonzo/Threat-Intel` (excluded `.git/` 7.57 GB from submission) | Open-source IOC feed | `datasets/Threat-Intel/` | Excluded from submission due to 7.57 GB `.git` history |
| **OTRF / Splunk Attack Data** | Public raw Windows telemetry logs (`T1053.005`, `T1059.001`, `T1218.011`) | OTRF Security-Datasets (`https://github.com/OTRF/Security-Datasets`) & Splunk Attack Data (`https://github.com/splunk/attack_data`) | Open-source (GPL-3.0 / Apache-2.0) | `datasets/sigmagen_sied_v1/public_raw/splunk/` | Raw logs excluded from submission; extracted `evaluation_events.jsonl` are bundled |
| **Sigma Reference Rules** | Reference Sigma rules for schema/compiler benchmarking | `https://github.com/SigmaHQ/sigma` | DRL 1.1 | `datasets/sigma/` | Used for reference rule comparison; `pySigma==1.5.1` bundled via pip |
