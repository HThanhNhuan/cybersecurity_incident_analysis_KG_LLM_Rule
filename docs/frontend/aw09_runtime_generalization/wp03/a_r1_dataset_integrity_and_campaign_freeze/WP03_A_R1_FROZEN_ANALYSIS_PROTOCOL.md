# WP03-A-R1 Frozen Analysis Protocol

## 1. Mixed-Partition Exploratory Design

- **Full Cohort:** $N=16$ authentic incidents ($14$ positive, $2$ negative/insufficient controls).
- **Partition A (`VERIFIED_HELD_OUT`):** $N=8$ ($6$ positive, $2$ negative/insufficient controls).
- **Partition B (`RETROSPECTIVE_REEVALUATION_ELIGIBLE`):** $N=8$ ($8$ positive).
- Partition A and Partition B results MUST be reported separately alongside full-cohort totals.

## 2. Pre-Registered Paired Comparisons

- Compute per-incident paired differences ($\Delta_i = M3_i - M2_i$), win/tie/loss counts, mean/median paired differences, and bootstrap/exact confidence intervals where sample size permits.
- **Subgroup Analyses:**
  1. Full cohort ($N=16$).
  2. Changed-prompt subgroup ($N=12$ pairs where `M2.prompt_sha256 != M3.prompt_sha256`).
  3. Identical-prompt subgroup ($N=4$ pairs where `M2.prompt_sha256 == M3.prompt_sha256` — never excluded to inflate KG gains; differences on identical prompts are attributed to stochastic generation, not KG).
- Label all conclusions **exploratory**; report both eligible-incident denominators and conditional compiled-rule denominators.
