# SIGMAGEN — TASK 03H P13 SEMANTIC CORRECTNESS REVIEW RUBRIC (FROZEN)

## 1. Purpose

Distinguish **syntactic validity** (`pySigma VALID`), **evidence grounding** (`C0 + Validator VERIFIED`), **incident-objective semantic correctness**, and **behavioral effectiveness** (`controlled replay`) across all compiled rules without defaulting to `ALIGNED`.

## 2. Explicit Assessment Categories

1. **`ALIGNED_WITH_CORE_INCIDENT_BEHAVIOR`**: Selected predicates and DNF branches capture the core attack behavior in the original incident description and generated objective, without omitting essential behavioral discriminators or overclaiming unsupported actions. (Generalized patterns like `.dll` or `\powershell.exe` are acceptable when incidental filenames/hostnames are nonessential.)
2. **`PARTIAL_SCOPE_SUPPORTED`**: Captures a valid subset of the incident behavior, but omits a secondary behavioral constraint or covers only one of multiple relevant execution paths.
3. **`OVERLY_BROAD_OR_UNDERCONSTRAINED`**: Missing key behavioral constraints from the original incident objective (e.g., matching `netsh.exe` + `firewall` without rule-addition/port constraints, `powershell.exe` + `-enc` without `-exec`, or `mshta.exe` + `.hta` without remote URL indicators), creating false-positive risk.
4. **`OVERLY_NARROW_OR_OVERSPECIFIC`**: Includes incidental or overly restrictive flags/tokens (e.g., all 7 `schtasks.exe` CLI flags or `.bat`-only Startup drop) that miss legitimate variants of the core behavior.
5. **`OBJECTIVE_OVERCLAIM`**: Generated detection objective asserts behavior not supported by the selected predicates.
6. **`INSUFFICIENT_EVIDENCE_FOR_ASSESSMENT`**: Cannot be reliably classified automatically; requires researcher review.

## 3. Core vs. Incidental Indicators

- **Core Behavior:** Process/actor identity (`Image`), execution mechanism/flags (`-decode`, `-enc`, `-exec`, `/create`, `/d`, `/y`, `Shadowcopy Delete`, `advfirewall`, `add rule`), or persistence target (`\CurrentVersion\Run`, `\Start Menu\Programs\Startup\`).
- **Incidental Details:** Case-specific temporary filenames (`tmp12345.dll`), specific hostnames/IPs, or benign wrapper paths when generalized behavioral predicates capture the technique.

## 4. Researcher-Review Requirement

Any rule marked `OVERLY_BROAD_OR_UNDERCONSTRAINED`, `OVERLY_NARROW_OR_OVERSPECIFIC`, `PARTIAL_SCOPE_SUPPORTED`, or `NOT_EVALUATED` in replay is flagged `requires_human_review = True` in [TASK03H_RESEARCHER_REVIEW_WORKSHEET.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03h_b_revision_preflight/TASK03H_RESEARCHER_REVIEW_WORKSHEET.csv).
