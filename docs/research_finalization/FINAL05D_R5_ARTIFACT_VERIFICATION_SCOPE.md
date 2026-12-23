# FINAL05D-R5 Artifact Verification Scope

| Artifact | Verification Performed by `verify_cell_integrity()` | Reported Integrity Status |
|---|---|---|
| E2 Closure Execution Manifest | Full file SHA-256 compared against `EXPECTED_E2_MANIFEST_SHA256` | `VERIFIED_SHA256` |
| Behavioral Requirement Bundle | Full file SHA-256 compared against `mc["requirement_bundle_sha256"]` | `VERIFIED_SHA256` |
| Canonical Candidate Registry | Full file SHA-256 compared against `mc["canonical_registry_sha256"]` | `VERIFIED_SHA256` |
| Deterministic Alias Map | Full file SHA-256 compared against `mc["alias_map_sha256"]` | `VERIFIED_SHA256` |
| Effective Model Request Payload | Full file SHA-256 compared against `mc["request_payload_sha256"]` | `VERIFIED_SHA256` |
| Recorded Model Response | `content` SHA-256 checked against `response_content_sha256` + `request_sha256` & `alias_map_sha256` binding | `RESPONSE_CONTENT_VERIFIED` (or `NOT_APPLICABLE_PREFLIGHT_ABSTENTION` / `NOT_RECORDED`) |
| M3 Execution Checkpoint | Verified `manifest_sha256`, `case_id`, `config == "M3"`, and computed current file SHA-256 (`ckpt_sha`) | `IDENTITY_VERIFIED` |
