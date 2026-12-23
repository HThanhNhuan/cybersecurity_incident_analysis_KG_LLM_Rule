# KG-EVAL-1.1: Query-by-Query Traversal & Error Analysis (Leakage-Controlled)

Detailed investigation of evidence recovery mechanisms, transition paths, and budget trade-offs across all 10 staged queries.

---

## Query `HOLDOUT-Q01`: UNCHANGED

- **Ticket ID:** `TICKET-HOLD-001`
- **Query Type:** `ioc_ipv4`
- **Annotated Ground Truth Targets (4):** `['28f51588-3ec8-568a-83fa-228a59c57f20', '68adf69a-3441-5921-b2b6-2eadad866884', '30b554e5-3f90-5b32-8219-b9ba2dd0ef2e', '1859777f-86b0-5ada-944c-34b7f3b2f403']`
- **Flat Retrieval Hits:** 4/4 (Recall: 1.0000)
- **KG Expansion Hits:** 4/4 (Recall: 1.0000)
- **Target Gain:** +0 (ΔRecall: +0.0000)
- **Retrieval Seeds Passed (3):** `['28f51588-3ec8-568a-83fa-228a59c57f20', '68adf69a-3441-5921-b2b6-2eadad866884', '30b554e5-3f90-5b32-8219-b9ba2dd0ef2e']`
- **Discovered Evidence Nodes (1):** `['1859777f-86b0-5ada-944c-34b7f3b2f403']`
- **Blocked Stats:** `{'blocked_evaluation_only': 0, 'blocked_cross_scenario': 0, 'blocked_reverse_uses': 0, 'blocked_tier': 0, 'blocked_budget': 0, 'blocked_disallowed_relation': 0, 'blocked_direction': 0}`

### Transition Paths Reconstructed:
- `evidence:28f51588-3ec8-568a-83fa-228a59c57f20 -> EVIDENCE_REFERS_TO -> entity:ipv4:87.120.84.230`
- `evidence:28f51588-3ec8-568a-83fa-228a59c57f20 -> EVIDENCE_REFERS_TO -> entity:ipv4:87.120.84.230 <- EVIDENCE_REFERS_TO <- evidence:1859777f-86b0-5ada-944c-34b7f3b2f403`

### Analysis Summary:
- Graph expansion produced identical target hits to the flat baseline. Either seeds were already exhaustive, or missing target evidence was not reachable over traversable operational/reference edges without evaluation-only relations.

---

## Query `HOLDOUT-Q02`: UNCHANGED

- **Ticket ID:** `TICKET-HOLD-002`
- **Query Type:** `ioc_domain`
- **Annotated Ground Truth Targets (4):** `['43cc0f52-9a07-5c3a-8890-b324bb6562c1', '0bfed610-caa1-544b-80fd-83e24acbb2ae', '0630404f-63fd-5d33-8bb5-df282ef93dc3', '9775415f-55d7-53db-817d-03d7891c2959']`
- **Flat Retrieval Hits:** 4/4 (Recall: 1.0000)
- **KG Expansion Hits:** 4/4 (Recall: 1.0000)
- **Target Gain:** +0 (ΔRecall: +0.0000)
- **Retrieval Seeds Passed (3):** `['43cc0f52-9a07-5c3a-8890-b324bb6562c1', '9775415f-55d7-53db-817d-03d7891c2959', '0630404f-63fd-5d33-8bb5-df282ef93dc3']`
- **Discovered Evidence Nodes (1):** `['0bfed610-caa1-544b-80fd-83e24acbb2ae']`
- **Blocked Stats:** `{'blocked_evaluation_only': 0, 'blocked_cross_scenario': 0, 'blocked_reverse_uses': 0, 'blocked_tier': 0, 'blocked_budget': 0, 'blocked_disallowed_relation': 0, 'blocked_direction': 0}`

### Transition Paths Reconstructed:
- `evidence:0630404f-63fd-5d33-8bb5-df282ef93dc3 -> EVIDENCE_REFERS_TO -> entity:domain:conn.masjesu.zip`
- `evidence:0630404f-63fd-5d33-8bb5-df282ef93dc3 -> EVIDENCE_REFERS_TO -> entity:domain:conn.masjesu.zip <- EVIDENCE_REFERS_TO <- evidence:0bfed610-caa1-544b-80fd-83e24acbb2ae`

### Analysis Summary:
- Graph expansion produced identical target hits to the flat baseline. Either seeds were already exhaustive, or missing target evidence was not reachable over traversable operational/reference edges without evaluation-only relations.

---

## Query `HOLDOUT-Q03`: UNCHANGED

- **Ticket ID:** `TICKET-HOLD-003`
- **Query Type:** `ioc_sha256`
- **Annotated Ground Truth Targets (2):** `['29f9b93a-39ce-5fff-970b-7cbb8bd2b74e', 'ed3819c8-b5d6-5e12-8e03-9e439e8611d7']`
- **Flat Retrieval Hits:** 2/2 (Recall: 1.0000)
- **KG Expansion Hits:** 2/2 (Recall: 1.0000)
- **Target Gain:** +0 (ΔRecall: +0.0000)
- **Retrieval Seeds Passed (3):** `['29f9b93a-39ce-5fff-970b-7cbb8bd2b74e', 'ed3819c8-b5d6-5e12-8e03-9e439e8611d7', 'f7b2fd11-53b0-5cab-93ea-55e3fc70ae9a']`
- **Discovered Evidence Nodes (1):** `['2cad32c9-57ac-5451-9607-f25e3a425203']`
- **Blocked Stats:** `{'blocked_evaluation_only': 0, 'blocked_cross_scenario': 0, 'blocked_reverse_uses': 0, 'blocked_tier': 0, 'blocked_budget': 0, 'blocked_disallowed_relation': 0, 'blocked_direction': 0}`

### Transition Paths Reconstructed:
- `evidence:29f9b93a-39ce-5fff-970b-7cbb8bd2b74e -> EVIDENCE_REFERS_TO -> entity:sha256:c8a41ef8cdc1b8e375e06d52e411a98a531fa68cf65f4f66e381c747e36b0b03`
- `evidence:f7b2fd11-53b0-5cab-93ea-55e3fc70ae9a -> EVIDENCE_REFERS_TO -> entity:sha1:588a3222266ec37310b75a242eddcbdf3fcc73ef`
- `evidence:f7b2fd11-53b0-5cab-93ea-55e3fc70ae9a -> EVIDENCE_REFERS_TO -> entity:sha1:588a3222266ec37310b75a242eddcbdf3fcc73ef <- EVIDENCE_REFERS_TO <- evidence:2cad32c9-57ac-5451-9607-f25e3a425203`

### Analysis Summary:
- Graph expansion produced identical target hits to the flat baseline. Either seeds were already exhaustive, or missing target evidence was not reachable over traversable operational/reference edges without evaluation-only relations.

---

## Query `HOLDOUT-Q04`: UNCHANGED

- **Ticket ID:** `TICKET-HOLD-004`
- **Query Type:** `attack_subtechnique`
- **Annotated Ground Truth Targets (3):** `['bb6c8577-7a59-5e2a-b997-2e1d4d98a37e', 'fe30f4fa-ace9-50d7-bed0-7ac34bd3a8f3', 'deb9b2ba-b51e-5e24-ba0f-8b06aee39c2e']`
- **Flat Retrieval Hits:** 2/3 (Recall: 0.6667)
- **KG Expansion Hits:** 2/3 (Recall: 0.6667)
- **Target Gain:** +0 (ΔRecall: +0.0000)
- **Retrieval Seeds Passed (3):** `['bb6c8577-7a59-5e2a-b997-2e1d4d98a37e', 'e2e915ae-9247-5142-88e8-e3c256fd1a52', '9639b085-eddf-50d1-b493-7cad5788d2a6']`
- **Discovered Evidence Nodes (1):** `['4ebf48fa-4b8f-5db8-9af9-7ba9f5e1a1ad']`
- **Blocked Stats:** `{'blocked_evaluation_only': 0, 'blocked_cross_scenario': 0, 'blocked_reverse_uses': 1, 'blocked_tier': 0, 'blocked_budget': 0, 'blocked_disallowed_relation': 0, 'blocked_direction': 0}`

### Transition Paths Reconstructed:
- `evidence:bb6c8577-7a59-5e2a-b997-2e1d4d98a37e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1552`
- `evidence:bb6c8577-7a59-5e2a-b997-2e1d4d98a37e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1552 -> BELONGS_TO -> entity:attack_tactic:TA0006`
- `evidence:bb6c8577-7a59-5e2a-b997-2e1d4d98a37e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1552 <- EVIDENCE_REFERS_TO <- evidence:4ebf48fa-4b8f-5db8-9af9-7ba9f5e1a1ad`
- `evidence:bb6c8577-7a59-5e2a-b997-2e1d4d98a37e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1552 <- SUBTECHNIQUE_OF <- entity:attack_technique:T1552.005`
- `evidence:bb6c8577-7a59-5e2a-b997-2e1d4d98a37e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1552 <- DETECTS <- strategy:DET0412`
- `evidence:bb6c8577-7a59-5e2a-b997-2e1d4d98a37e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1552 <- SUBTECHNIQUE_OF <- entity:attack_technique:T1552.007`
- `evidence:bb6c8577-7a59-5e2a-b997-2e1d4d98a37e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1552 <- SUBTECHNIQUE_OF <- entity:attack_technique:T1552.001`

### Analysis Summary:
- Graph expansion produced identical target hits to the flat baseline. Either seeds were already exhaustive, or missing target evidence was not reachable over traversable operational/reference edges without evaluation-only relations.

---

## Query `HOLDOUT-Q05`: DEGRADED

- **Ticket ID:** `TICKET-HOLD-005`
- **Query Type:** `attack_subtechnique`
- **Annotated Ground Truth Targets (12):** `['99211af8-140c-5f11-9926-68c7b327b84e', '44270622-ecfc-5b5d-bfce-cee0eee17a4f', '59000120-f7d2-59df-9a17-b5d67ba27f7c', '31336fa0-658d-5538-8381-4e0f7f99192c', 'cb8fb241-33bb-5b91-be76-388b633f42d2', 'f1daead8-43cf-5e6f-931e-c3061c091b54', '711df78d-a8a0-59e0-9c66-209f7015e08d', '2b590e30-8ae5-5819-9007-d65b52e954fc', 'df0fc4bf-027e-5d94-bd0a-a00bc391a30b', 'aa698a5f-87d9-5b22-b18a-eea457f91066', 'd4838f2c-7f58-5d41-8962-cf39a11b55b5', '82a8ccc1-e195-51ea-b2ff-11b29ff02979']`
- **Flat Retrieval Hits:** 4/12 (Recall: 0.3333)
- **KG Expansion Hits:** 2/12 (Recall: 0.1667)
- **Target Gain:** -2 (ΔRecall: -0.1667)
- **Retrieval Seeds Passed (3):** `['bd904285-33fb-56a2-baea-43059bfe45bc', '3806857f-b2f8-58e5-ad1d-a16fd4e6380f', '99211af8-140c-5f11-9926-68c7b327b84e']`
- **Discovered Evidence Nodes (4):** `['665a8d09-64e4-5ea7-8a1c-c492f05e6488', '3bbbb026-1cc4-51cb-9192-be08eaa35342', '2b9422a5-cc91-571c-a93b-7ff102737752', '714df8ae-81c7-5a36-adad-f954f0eb333b']`
- **Blocked Stats:** `{'blocked_evaluation_only': 0, 'blocked_cross_scenario': 0, 'blocked_reverse_uses': 1, 'blocked_tier': 0, 'blocked_budget': 0, 'blocked_disallowed_relation': 0, 'blocked_direction': 0}`

### Transition Paths Reconstructed:
- `evidence:99211af8-140c-5f11-9926-68c7b327b84e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1548`
- `evidence:99211af8-140c-5f11-9926-68c7b327b84e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1548 -> BELONGS_TO -> entity:attack_tactic:TA0004`
- `evidence:99211af8-140c-5f11-9926-68c7b327b84e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1548 <- EVIDENCE_REFERS_TO <- evidence:665a8d09-64e4-5ea7-8a1c-c492f05e6488`
- `evidence:99211af8-140c-5f11-9926-68c7b327b84e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1548 <- EVIDENCE_REFERS_TO <- evidence:3bbbb026-1cc4-51cb-9192-be08eaa35342`
- `evidence:99211af8-140c-5f11-9926-68c7b327b84e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1548 <- EVIDENCE_REFERS_TO <- evidence:2b9422a5-cc91-571c-a93b-7ff102737752`
- `evidence:99211af8-140c-5f11-9926-68c7b327b84e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1548 <- EVIDENCE_REFERS_TO <- evidence:714df8ae-81c7-5a36-adad-f954f0eb333b`
- `evidence:99211af8-140c-5f11-9926-68c7b327b84e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1548 <- SUBTECHNIQUE_OF <- entity:attack_technique:T1548.002`
- `evidence:99211af8-140c-5f11-9926-68c7b327b84e -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1548 <- SUBTECHNIQUE_OF <- entity:attack_technique:T1548.003`
- *... and 2 more transition paths*

### Analysis Summary:
- Graph expansion displaced relevant flat retrieval candidates that appeared at ranks seed_k+1..10 with non-target expanded evidence, reducing net precision/recall.

---

## Query `HOLDOUT-Q06`: UNCHANGED

- **Ticket ID:** `TICKET-HOLD-006`
- **Query Type:** `threat_actor`
- **Annotated Ground Truth Targets (1):** `['7972a314-fdc2-5abf-87c7-37d9f57c6ad7']`
- **Flat Retrieval Hits:** 1/1 (Recall: 1.0000)
- **KG Expansion Hits:** 1/1 (Recall: 1.0000)
- **Target Gain:** +0 (ΔRecall: +0.0000)
- **Retrieval Seeds Passed (3):** `['7972a314-fdc2-5abf-87c7-37d9f57c6ad7', 'e9cba21d-87fd-5e26-ad3c-a3a81568424e', 'eda68dbb-098f-5182-ac02-c0a715063b1a']`
- **Discovered Evidence Nodes (5):** `['d7768e51-4053-5088-a416-8e97ac384ce4', 'f8a047b0-1902-5b6c-829d-1ae652b322f8', 'f0ac15db-ce12-5e69-8d36-9065fc4d6e3d', 'a6c71fd9-c9ca-5263-a56f-034b1a507813', '2e2179e8-cb47-5a9e-b3fa-37b7faf95e6b']`
- **Blocked Stats:** `{'blocked_evaluation_only': 0, 'blocked_cross_scenario': 0, 'blocked_reverse_uses': 0, 'blocked_tier': 0, 'blocked_budget': 0, 'blocked_disallowed_relation': 0, 'blocked_direction': 0}`

### Transition Paths Reconstructed:
- `evidence:7972a314-fdc2-5abf-87c7-37d9f57c6ad7 -> EVIDENCE_REFERS_TO -> entity:threat_actor:G0007`
- `evidence:eda68dbb-098f-5182-ac02-c0a715063b1a -> EVIDENCE_REFERS_TO -> entity:threat_actor:G0087`
- `evidence:7972a314-fdc2-5abf-87c7-37d9f57c6ad7 -> EVIDENCE_REFERS_TO -> entity:threat_actor:G0007 -> USES -> entity:attack_technique:T1583.001`
- `evidence:7972a314-fdc2-5abf-87c7-37d9f57c6ad7 -> EVIDENCE_REFERS_TO -> entity:threat_actor:G0007 -> USES -> entity:attack_technique:T1566.001`
- `evidence:7972a314-fdc2-5abf-87c7-37d9f57c6ad7 -> EVIDENCE_REFERS_TO -> entity:threat_actor:G0007 -> USES -> entity:attack_technique:T1059.001`
- `evidence:7972a314-fdc2-5abf-87c7-37d9f57c6ad7 -> EVIDENCE_REFERS_TO -> entity:threat_actor:G0007 -> USES -> entity:attack_technique:T1586.002`
- `evidence:7972a314-fdc2-5abf-87c7-37d9f57c6ad7 -> EVIDENCE_REFERS_TO -> entity:threat_actor:G0007 -> USES -> entity:attack_technique:T1505.003`
- `evidence:7972a314-fdc2-5abf-87c7-37d9f57c6ad7 -> EVIDENCE_REFERS_TO -> entity:threat_actor:G0007 -> USES -> entity:attack_technique:T1567`
- *... and 29 more transition paths*

### Analysis Summary:
- Graph expansion produced identical target hits to the flat baseline. Either seeds were already exhaustive, or missing target evidence was not reachable over traversable operational/reference edges without evaluation-only relations.

---

## Query `HOLDOUT-Q07`: UNCHANGED

- **Ticket ID:** `TICKET-HOLD-007`
- **Query Type:** `threat_campaign`
- **Annotated Ground Truth Targets (1):** `['8762f29a-11ab-52c8-a278-bb74cae275a4']`
- **Flat Retrieval Hits:** 1/1 (Recall: 1.0000)
- **KG Expansion Hits:** 1/1 (Recall: 1.0000)
- **Target Gain:** +0 (ΔRecall: +0.0000)
- **Retrieval Seeds Passed (3):** `['8762f29a-11ab-52c8-a278-bb74cae275a4', 'afe8d831-f931-5232-8646-5a0edfcb04d5', '262557bd-9031-5a5b-8ee2-10dab8f624eb']`
- **Discovered Evidence Nodes (0):** `[]`
- **Blocked Stats:** `{'blocked_evaluation_only': 0, 'blocked_cross_scenario': 0, 'blocked_reverse_uses': 0, 'blocked_tier': 0, 'blocked_budget': 0, 'blocked_disallowed_relation': 0, 'blocked_direction': 0}`

### Transition Paths Reconstructed:
- *(No external transitions discovered)*

### Analysis Summary:
- Graph expansion produced identical target hits to the flat baseline. Either seeds were already exhaustive, or missing target evidence was not reachable over traversable operational/reference edges without evaluation-only relations.

---

## Query `HOLDOUT-Q08`: UNCHANGED

- **Ticket ID:** `TICKET-HOLD-008`
- **Query Type:** `cloud_k8s_scenario`
- **Annotated Ground Truth Targets (3):** `['23779f1a-560a-5114-b7bd-77739cce08ae', '1c9b03c0-9a45-5a6c-ace3-e2fd376476f0', '08883a49-401d-5daa-94a1-ea2b66d9354e']`
- **Flat Retrieval Hits:** 1/3 (Recall: 0.3333)
- **KG Expansion Hits:** 1/3 (Recall: 0.3333)
- **Target Gain:** +0 (ΔRecall: +0.0000)
- **Retrieval Seeds Passed (3):** `['1c9b03c0-9a45-5a6c-ace3-e2fd376476f0', 'e32ca657-7758-5bf8-90fb-6de962e59f9c', '0add3f8b-ade1-5138-aa0f-999cc5c0fa88']`
- **Discovered Evidence Nodes (0):** `[]`
- **Blocked Stats:** `{'blocked_evaluation_only': 0, 'blocked_cross_scenario': 0, 'blocked_reverse_uses': 0, 'blocked_tier': 0, 'blocked_budget': 0, 'blocked_disallowed_relation': 0, 'blocked_direction': 0}`

### Transition Paths Reconstructed:
- *(No external transitions discovered)*

### Analysis Summary:
- Graph expansion produced identical target hits to the flat baseline. Either seeds were already exhaustive, or missing target evidence was not reachable over traversable operational/reference edges without evaluation-only relations.

---

## Query `HOLDOUT-Q09`: UNCHANGED

- **Ticket ID:** `TICKET-HOLD-009`
- **Query Type:** `mixed_alert`
- **Annotated Ground Truth Targets (2):** `['c0e6514b-ffae-5c9b-aa9b-0e8d94d7000a', '1e38e1b8-4a7d-52cc-ac45-911b52c3655d']`
- **Flat Retrieval Hits:** 2/2 (Recall: 1.0000)
- **KG Expansion Hits:** 2/2 (Recall: 1.0000)
- **Target Gain:** +0 (ΔRecall: +0.0000)
- **Retrieval Seeds Passed (3):** `['c0e6514b-ffae-5c9b-aa9b-0e8d94d7000a', '1e38e1b8-4a7d-52cc-ac45-911b52c3655d', '0d05490d-4263-5492-810d-53fd701aa6d5']`
- **Discovered Evidence Nodes (1):** `['df7a5ea2-ef98-519d-a4ae-c426eac6905c']`
- **Blocked Stats:** `{'blocked_evaluation_only': 0, 'blocked_cross_scenario': 0, 'blocked_reverse_uses': 0, 'blocked_tier': 0, 'blocked_budget': 0, 'blocked_disallowed_relation': 0, 'blocked_direction': 0}`

### Transition Paths Reconstructed:
- `evidence:0d05490d-4263-5492-810d-53fd701aa6d5 -> EVIDENCE_REFERS_TO -> entity:ipv4:211.51.88.118`
- `evidence:1e38e1b8-4a7d-52cc-ac45-911b52c3655d -> EVIDENCE_REFERS_TO -> entity:ipv4:5.206.227.215`
- `evidence:0d05490d-4263-5492-810d-53fd701aa6d5 -> EVIDENCE_REFERS_TO -> entity:ipv4:211.51.88.118 <- EVIDENCE_REFERS_TO <- evidence:df7a5ea2-ef98-519d-a4ae-c426eac6905c`

### Analysis Summary:
- Graph expansion produced identical target hits to the flat baseline. Either seeds were already exhaustive, or missing target evidence was not reachable over traversable operational/reference edges without evaluation-only relations.

---

## Query `HOLDOUT-Q10`: UNCHANGED

- **Ticket ID:** `TICKET-HOLD-010`
- **Query Type:** `narrative_semantic`
- **Annotated Ground Truth Targets (3):** `['3bc4ef2b-be18-57c5-a244-0db31e4a2ba8', 'ea722143-ac29-5545-ae07-25f1f2fcef96', 'b30a0830-e47a-5878-8a14-90d851889b50']`
- **Flat Retrieval Hits:** 2/3 (Recall: 0.6667)
- **KG Expansion Hits:** 2/3 (Recall: 0.6667)
- **Target Gain:** +0 (ΔRecall: +0.0000)
- **Retrieval Seeds Passed (3):** `['050e4363-a5c9-523d-9fd3-b2f830e5f0f2', '62e1a4b5-238a-5f0b-8be2-718e52d16f74', '8d4d1497-0abb-524f-9357-e72f8395ec33']`
- **Discovered Evidence Nodes (0):** `[]`
- **Blocked Stats:** `{'blocked_evaluation_only': 0, 'blocked_cross_scenario': 0, 'blocked_reverse_uses': 0, 'blocked_tier': 0, 'blocked_budget': 0, 'blocked_disallowed_relation': 0, 'blocked_direction': 0}`

### Transition Paths Reconstructed:
- *(No external transitions discovered)*

### Analysis Summary:
- Graph expansion produced identical target hits to the flat baseline. Either seeds were already exhaustive, or missing target evidence was not reachable over traversable operational/reference edges without evaluation-only relations.

---
