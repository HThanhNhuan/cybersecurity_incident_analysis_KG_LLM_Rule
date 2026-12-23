# AW09-WP02A.3-B0 — Multi-Category Grounding, ST-1/Stage 7/Prompt/`C8`–`C10` Correction Design

**Scope:** Design specification for future reviewer-authorized `WP02A.3-B1` implementation (zero edits performed in `B0`).  
**Non-Negotiable Invariant:** Every fix strengthens or preserves `C1`–`C10` grounding discipline; zero fabricated indicators, zero relaxed citation rules.

---

## 1. `ST-1` Extraction, File-Extension & Multi-Category Observable Separation

### 1.1 Root Fix in `NormalizationService` (`backend/services/normalization_service.py`)

- Expand `NON_TLD_FILE_EXTENSIONS` beyond the current subset (`exe, dll, bin, msi, apk, bat, cmd, sh, ps1, ...`) to include common Windows/endpoint executable, script, shortcut, archive, and registry artifacts missing today: `.hta`, `.js`, `.jse`, `.vbs`, `.vbe`, `.wsf`, `.wsh`, `.scr`, `.cpl`, `.lnk`, `.reg`, `.ocx`, `.drv`, `.ps1xml`, `.psm1`, `.psd1`, `.zip`, `.rar`, `.7z`, `.tar`, `.gz`.
- **Anti-Regression Guard:** Keep ICANN/real gTLD collision exclusions strictly separated from `NON_TLD_FILE_EXTENSIONS` so real domains (`.com`, `.net`, `.org`, `.io`, `.ru`, `.cn`, `.example`, `.invalid`) continue normalizing as `domain`.

### 1.2 Typed Endpoint Observable Extraction (`ObservableExtractor` & `ObservableNormalizer`)

Instead of relying solely on `DOMAIN_PATTERN` (which scrapes `.exe`/script names as `domain` only for `ObservableNormalizer` to reject them as invalid domains):
1. **Classify file/executable tokens explicitly BEFORE `DOMAIN_PATTERN` or remap structural filename tokens:**
   - Tokens ending in `NON_TLD_FILE_EXTENSIONS` (without scheme/port and not matching URL path context) should be emitted as typed `executable_name` / `file_name` (or full `file_path` when preceded by `C:\...` or `/.../`) rather than rejected as invalid `domain`s. This eliminates artificial `invalid_observable_count` / `PASS_WITH_WARNINGS` noise on normal process-creation and file-drop tickets.
2. **Add deterministic, bounded extractors for:**
   - `registry_key`: Windows hive prefixes (`HKLM\`, `HKCU\`, `HKCR\`, `HKU\`, `HKCC\`, `HKEY_LOCAL_MACHINE\`, `HKEY_CURRENT_USER\`, etc.).
   - `file_path`: Windows drive/UNC/environment paths (`C:\...`, `%TEMP%\...`, `%APPDATA%\...`) and Unix sensitive paths (`/etc/...`, `/tmp/...`, `/var/log/...`, `/opt/...`).
   - `command_line` / process-access hints: explicit key=value or flag indicators (`GrantedAccess` hex masks `0x1[0-9a-fA-F]{2,4}`, `ProcessCommandLine`, `-enc` / `-EncodedCommand`) as metadata signals for schema routing (never hallucinating IOC values).

---

## 2. `Stage 7` Non-Exclusive Multi-Category `GroundingContractAdapter`

Replace the exclusive `if ... elif ... else` control flow in `backend/application/integration/grounding_contract_adapter.py:165-177` with additive union composition over verified observables, narrative structural cues, and grounded ATT&CK IDs:

| Telemetry Category | Trigger Signals (Generic Type / Structural Taxon Only — Never Case IDs) | Grounded `required_fields` Contract | Grounded Platform / Optional `compatible_services` |
|---|---|---|---|
| `process_creation` | Process/command observables (`command_line`, `process_name`, `binary_path`, `executable_name`, `parent_process_name`) or ATT&CK execution/scripting/LOLBin prefixes (`T1059`, `T1053`, `T1218`, `T1047`, `T1036`, `T1543`, `T1569`, `T1204`) | `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine` | `Windows`/`Linux`; `compatible_services=[]` (unless explicit service telemetry cited in evidence) |
| `network_connection` | IPv4/IPv6/URL/port observables or network/C2 ATT&CK prefixes (`T1071`, `T1090`, `T1095`, `T1041`, `T1048`) | `DestinationIp`, `DestinationPort`, `SourceIp`, `DestinationHostname` | Platform from ticket; `compatible_services=[]` |
| `dns_query` | `domain` indicator + DNS query structural indicators (`dns`, `nslookup`, `resolve`, `queryname`, `T1071.004`, `T1568`) | `QueryName`, `QueryStatus`, `QueryResults`, `Image` | `Windows`/`Linux`; `compatible_services=[]` |
| `file_event` | `file_path` / `file_name` / hash / file-action cue (`FileCreated`, `FileModified`, `FileRenamed`, dropped DLL/script, `T1105`, `T1547.001`) | `TargetFilename`, `Image`, `CreationUtcTime` | `Windows`/`Linux`; `compatible_services=[]` |
| `registry_event` | `registry_key` (`HKLM\`, `HKCU\`, `CurrentVersion\Run`, `T1547.001`, `T1112`) | `TargetObject`, `Details`, `EventType`, `Image` | `Windows`; `compatible_services=[]` |
| `process_access` | `lsass`, memory-access / `GrantedAccess` cue (`GrantedAccess`, `SourceImage`, `TargetImage`, `T1003.001`, `T1055`) | `SourceImage`, `TargetImage`, `GrantedAccess`, `CallTrace` | `Windows`; `compatible_services=[]` |

- **Additive Composition:** A multi-category ticket (`powershell.exe -enc ...` + `198.51.100.99:4444`) receives **both** `required_log_sources=["process_creation", "network_connection"]` and the deduplicated union of both field contracts (`["Image", "CommandLine", "ParentImage", "ParentCommandLine", "DestinationIp", "DestinationPort", "SourceIp", "DestinationHostname"]`), rather than silently dropping one category.
- **Additive `compatible_services` & `platforms`:** Explicitly populate `detection_context.platforms` (from OS evidence/paths/tags when unambiguous) and `detection_context.compatible_services` (empty `[]` by default unless explicit telemetry service such as `powershell` `ScriptBlockText` / `security` `EventCode` is both cited in evidence AND grounded).

---

## 3. `PromptBuilder`, `C8`, `C9`, and `C10` Alignment

### 3.1 `PromptBuilder` Template Repair (`backend/detection_spec/prompt_builder.py`)

- Replace line 75 (`"service": "<sysmon | powershell | ...>"`) with accurate contract guidance:
  - `"service": "<null by default; specify ONLY if explicitly listed in detection_context.compatible_services>"`
  - `"dataset": "<null by default; specify ONLY if explicitly listed in detection_context.supported_datasets>"`
  - Instruct explicitly: use generic Sigma `category` (`process_creation`, `file_event`, `registry_event`, `network_connection`, `dns_query`, `process_access`) from `detection_context.required_log_sources`, and only operators `equals`, `contains`, `startswith`, `endswith`, `regex`, `in` (removing `exists` from `USER_PROMPT_TEMPLATE` line 84 unless compiled, see Section 3.3).

### 3.2 `C8` Service & Dataset Grounding Extension (`detection_spec_validator.py`)

- Keep `C8` strict against hallucinated log sources:
  - Allow `spec.log_source.service` ONLY when `svc_norm` is in `detection_context["compatible_services"]` **OR** `svc_norm` matches an explicitly grounded evidence item `source` **OR** is explicitly listed in `required_log_sources` — AND validate `(category, service)` consistency (for generic Sigma categories like `process_creation`, `service` should normally be `None` unless `compatible_services` authorizes a sensor-specific service).
  - Never allow ungrounded `"service": "sysmon"` when `compatible_services` is empty (`[]`) — fix the prompt and deterministic repair rather than weakening `C8`.

### 3.3 `C9` vs. `DeterministicSigmaCompiler` Operator Reconciliation

Two safe, consistent choices exist; `B1` must pick **one** cleanly:
- **Recommended Choice (Strict Compile Guarantee):** Reject `SelectionOperator.EXISTS` in `C9` (or restrict `C9` and `PromptBuilder` to `{equals, contains, startswith, endswith, regex, in}`) so **every `VERIFIED` `DetectionSpecification` is compilable by `DeterministicSigmaCompiler` without unexpected `UNSUPPORTED_OPERATOR` failure**; OR implement deterministic Sigma `|exists` modifier emission in `DeterministicSigmaCompiler` (`Field|exists: true`) + test parity in `PySigmaAdapter` & `SplunkBackendAdapter`. Defer choice confirmation to `B1` gate; both options preserve full `C9` strictness.

### 3.4 `C10` Category-Specific Claim-Support Expansion (`evaluate_condition_evidence_grounding`)

- Preserve existing `C10` behavior for process (`commandline`, `image`, `parentimage`, `processname`) and network (`destinationip`, `sourceip`, `destinationhostname`, `destinationport`) verbatim.
- Add symmetric, fail-closed claim-support rules for:
  - `file_event`: `TargetFilename`, `Image` -> require cited evidence (`file_path`, `executable_name`, `hash`, narrative path/filename token) to contain literal basename/path tokens without `source_context` confusion.
  - `registry_event`: `TargetObject`, `Details`, `EventType` -> require cited evidence to establish the registry path/hive/value key.
  - `dns_query`: `QueryName`, `QueryResults` -> require cited `domain` / URL-derived host / DNS indicator in evidence (and never `source_context`).
  - `process_access`: `SourceImage`, `TargetImage`, `GrantedAccess` -> require literal binary token for `SourceImage`/`TargetImage` and explicit access-mask token match for `GrantedAccess` in cited evidence (with `GrantedAccess` validated as hex access mask / access constant, never freeform text).
- Keep the existing `source_context` anti-hijack guard active across ALL new categories (`_explicitly_negated_process_claim` generalized as explicit-negation safety check for non-process claims too).
