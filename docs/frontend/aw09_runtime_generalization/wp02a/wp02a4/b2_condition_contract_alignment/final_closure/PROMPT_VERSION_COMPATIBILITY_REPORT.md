# AW09-WP02A.4-B2 — Prompt Version Compatibility Report

## 1. Versioned Prompt Architecture

| Prompt Version | Selection Mechanism | System Prompt SHA-256 | Intended Scope |
|---|---|---|---|
| `historical_v1_v2_v3` | Explicit `prompt_version="historical_v1_v2_v3"` on `DetectionPromptBuilder.build_prompt`, `DetectionSpecificationService`, `GroqProvider`, or `SIGMAGEN_PROMPT_VERSION=historical_v1_v2_v3` | `53fb3406984473be9c0949ab490851bbac1e47e3c41cad2d81a7026578db0c9c` | Reproduces exact V1 / V2 / V3 historical request payloads and canonical fingerprints (`d5bfa091...`, `48d1e44d...`, `50e57449...`). |
| `condition_aligned_v1` (Default) | Default (`DEFAULT_PROMPT_VERSION`) or explicit `prompt_version="condition_aligned_v1"` | `e97271c936fca0f17acc61f52c186fc8f3633fa65a8fb0d96ca60368c4a8b04c` | Current runtime: adds Rule `7. Condition Expression Contract` and explicit `"condition"` schema placeholder. |

## 2. Fail-Closed Resolution

`resolve_prompt_version(prompt_version)` in `backend/detection_spec/prompt_builder.py` validates against `SUPPORTED_PROMPT_VERSIONS = {"historical_v1_v2_v3", "condition_aligned_v1"}`. Unknown or incompatible versions raise `ValueError` in `DetectionPromptBuilder`, `DetectionSpecificationService`, and `GroqProvider`.
