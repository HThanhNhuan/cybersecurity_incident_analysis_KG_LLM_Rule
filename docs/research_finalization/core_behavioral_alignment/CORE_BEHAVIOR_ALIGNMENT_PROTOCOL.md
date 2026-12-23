# Core Behavioral Alignment Acceptance Protocol

## 1. Objective & Governance
Determines how many of the **15 positive Security Tickets** produce compiled Sigma rules that faithfully represent their **core observable cybersecurity behavior**, with primary focus on `M3` and comparative assessment across `D-A`, `D-G`, `M2_A`, and `M2_B`.
- **Zero LLM Inference:** `Additional LLM inference = 0`.
- **No Artifact Modification:** All frozen E2, Task 04A–04B, FINAL-01, FINAL-02, and ground-truth artifacts remain untouched.
- **No Target Inflation:** Results reflect strict evidence-supported criteria without lowering acceptance thresholds or combining `PARTIALLY_CORE_ALIGNED` with `CORE_BEHAVIOR_ALIGNED`.

## 2. Core Behavioral Alignment Criteria
A compiled rule is evaluated against the original Security Ticket and authorized observations across:
1. Observable security-relevant action
2. Actor or relevant entity
3. Essential targets
4. Behavioral qualifiers necessary to distinguish the intended action from benign usage
5. Boolean logic & authorized evidence support

Incidental details (specific hostnames, usernames, temp filenames, IPs, exact payload strings) may legitimately be generalized.

## 3. Classification Tiers (Provisional, Pending Researcher Review)
- **`CORE_BEHAVIOR_ALIGNED`:** Correct core observable behavior with sufficient essential conditions.
- **`PARTIALLY_CORE_ALIGNED`:** Related to the incident, but missing essential behavioral conditions (e.g. executable name matched while omitting Temp path, remote URL, `scrobj.dll`, `SAM`/`/vss`, modification verb, or second binary/script-engine observation).
- **`CORE_BEHAVIOR_MISMATCH`:** Detects a materially different behavior.
- **`UNRESOLVED`:** Insufficient evidence for a reliable judgment.
- **`NO_RULE_AVAILABLE`:** Non-compiled positive cases (tracked separately).
