"""Compact offline preflight check before researcher-executed low-reasoning feasibility request."""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(ROOT))
from scripts.run_wp03_live_campaign import _load_wal_ledger_state, _resolve_and_validate_manifest_budgets, _sha256_json

man_p = Path(__file__).resolve().parent / "WP03_LOW_REASONING_PROTOCOL_MANIFEST.json"
man = json.loads(man_p.read_text(encoding="utf-8"))
actual_sha = _sha256_json({k: v for k, v in man.items() if k != "campaign_manifest_sha256"})
assert actual_sha == man["campaign_manifest_sha256"]
is_am, budgets = _resolve_and_validate_manifest_budgets(man)
assert is_am and len(budgets) == 32
led_p = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/campaign_state" / man["campaign_id"] / "campaign_ledger.jsonl"
res, _, _, att, _, _, _ = _load_wal_ledger_state(led_p, man["campaign_id"], actual_sha, set(budgets.keys()), allowed_manifest_sha256s={actual_sha, man["parent_manifest_sha256"]})
print(json.dumps({"manifest_sha256": actual_sha, "reserved_attempts": len(res), "remaining_logical_budget": 32 - len(res), "next_attempt_index": att + 1}, indent=2))
