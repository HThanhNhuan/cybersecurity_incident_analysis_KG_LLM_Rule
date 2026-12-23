# WP03-B0 Frozen Scoring Protocol

$$\text{RawScore} = \text{clip}(0.20\,T + 0.15\,L + 0.30\,P + 0.15\,C + 0.20\,G - 0.10\,U,\; 0,\; 1)$$

- **One-to-one matching** for proposed vs. reference techniques ($T$: exact=$1.0$, hierarchical=$0.5$, optional alternatives credited without penalizing omission, unsupported extra techniques penalize precision).
- **Predicate F1 ($P$):** Precision and recall over required predicates and explicit valid alternatives.
- **Condition ($C$):** Semantic Boolean alignment; marked `NOT_EVALUATED` or `PARTIALLY_EVALUABLE` where reference GT is incomplete (never scored as $0$ for missing GT).
- **Evidence Grounding ($G$):** Separates citation ID validity, prompt availability, and semantic support.
- **Unsupported Penalty ($U$):** $(\text{unsupported} + \text{contradicted}) / \max(1, \text{total proposed assertions})$.
- **Replay:** Strictly `NOT_EVALUATED`.
- **Subgroup Reporting:** Full cohort ($N=16$), Partition A ($N=5$), Partition B ($N=11$), changed-prompt ($N=12$), identical-prompt ($N=4$), plus operational failure taxonomy.
