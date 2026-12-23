"""Interactive CLI for Manual Adjudication of Pilot Retrieval Holdout Set.

Enables human-in-the-loop review and ground-truth relevance annotation of the
independent 10-query holdout set:
outputs/retrieval_v1_1/pilot_retrieval_holdout_set.json

Outputs annotations to:
outputs/retrieval_v1_1/pilot_retrieval_holdout_annotated.json

Invariants & Scientific Safeguards:
- Never modifies the original holdout set file (pilot_retrieval_holdout_set.json).
- Never auto-labels or prefills retrieval outputs from any retriever model.
- Human reviewer must manually adjudicate query validity and identify relevant evidence IDs.
- Preserves all existing annotations upon jump or edit.
- Atomic file replacement save after every completed review.
- Navigation commands supported at any prompt:
  * 's' / 'skip': Skip current query
  * 'p' / 'prev': Navigate to previous query
  * 'n' / 'next': Navigate to next query
  * 'j' / 'jump': Jump directly to query ID (e.g. HOLDOUT-Q03 or 3)
  * 'e' / 'edit': Edit current existing decision
  * 'q' / 'quit' or Ctrl+C: Safely save all progress and exit
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from backend.analysis.retrieval_holdout_review_status import (
    format_holdout_status_block,
    get_holdout_review_status,
)


def compute_sha256(filepath: str) -> str:
    """Compute SHA-256 digest of a file."""
    with open(filepath, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def prompt_boolean(prompt_msg: str) -> Any:
    """Prompt user for a yes/no boolean value, or navigation/edit command."""
    while True:
        try:
            val = input(f"  {prompt_msg} [y/n/s=skip/p=prev/n=next/j=jump/e=edit/q=quit]: ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print("\n  [!] Review interrupted.")
            return "QUIT"

        if val in ("y", "yes", "true", "t", "1"):
            return True
        if val in ("n", "no", "false", "f", "0"):
            return False
        if val in ("s", "skip"):
            return "SKIP"
        if val in ("p", "prev", "previous"):
            return "PREV"
        if val in ("n", "next"):
            return "NEXT"
        if val in ("j", "jump"):
            return "JUMP"
        if val in ("e", "edit"):
            return "EDIT"
        if val in ("q", "quit", "exit"):
            return "QUIT"
        print("    [!] Invalid response. Enter 'y', 'n', 's' to skip, 'p' for prev, 'n' for next, 'j' to jump, 'e' to edit, or 'q' to quit.")


def prompt_text(prompt_msg: str, default: str = "") -> Any:
    """Prompt user for free text or navigation command."""
    try:
        suffix = f" [default: {default}]" if default else " (Enter to leave blank, or s/p/n/j/e/q)"
        val = input(f"  {prompt_msg}{suffix}: ").strip()
    except (KeyboardInterrupt, EOFError):
        print("\n  [!] Review interrupted.")
        return "QUIT"

    val_lower = val.lower()
    if val_lower in ("j", "jump"):
        return "JUMP"
    if val_lower in ("e", "edit"):
        return "EDIT"
    if val_lower in ("p", "prev", "previous"):
        return "PREV"
    if val_lower in ("s", "skip"):
        return "SKIP"
    if val_lower in ("n", "next"):
        return "NEXT"
    if val_lower in ("q", "quit", "exit"):
        return "QUIT"
    if not val and default:
        return default
    return val


def prompt_evidence_ids(prompt_msg: str, current_ids: Optional[List[str]] = None) -> Any:
    """Prompt user for evidence IDs (comma or space separated) or navigation commands."""
    try:
        curr_str = f" [current: {', '.join(current_ids)}]" if current_ids else " (comma/space-separated UUIDs, 'none', or 'c' to search catalog)"
        val = input(f"  {prompt_msg}{curr_str}: ").strip()
    except (KeyboardInterrupt, EOFError):
        print("\n  [!] Review interrupted.")
        return "QUIT"

    val_lower = val.lower()
    if val_lower in ("j", "jump"):
        return "JUMP"
    if val_lower in ("e", "edit"):
        return "EDIT"
    if val_lower in ("p", "prev", "previous"):
        return "PREV"
    if val_lower in ("s", "skip"):
        return "SKIP"
    if val_lower in ("n", "next"):
        return "NEXT"
    if val_lower in ("q", "quit", "exit"):
        return "QUIT"
    if val_lower in ("c", "catalog", "search"):
        return "SEARCH_CATALOG"
    if val_lower in ("none", "empty", "[]", ""):
        if not val and current_ids is not None:
            return current_ids
        return []

    # Parse UUIDs split by comma, space, or newline
    tokens = [t.strip().strip("'\"[],") for t in val.replace(",", " ").split() if t.strip()]
    return tokens


def prompt_jump(query_id_to_idx: Dict[str, int], total_queries: int) -> Optional[int]:
    """Prompt user for target query ID or number and return 0-based index."""
    try:
        raw_input = input(f"  Enter query ID or number (1-{total_queries}, e.g. HOLDOUT-Q03 or 3, or Enter to cancel): ").strip()
    except (KeyboardInterrupt, EOFError):
        return None

    if not raw_input:
        print("  [Jump cancelled]")
        return None

    # Check exact query_id
    if raw_input in query_id_to_idx:
        target_idx = query_id_to_idx[raw_input]
        print(f"  [+] Jumping to query {raw_input} (Query {target_idx + 1}/{total_queries})")
        return target_idx

    # Check case-insensitive query_id
    for qid, idx in query_id_to_idx.items():
        if qid.lower() == raw_input.lower():
            print(f"  [+] Jumping to query {qid} (Query {idx + 1}/{total_queries})")
            return idx

    # Check 1-based query number
    if raw_input.isdigit():
        num = int(raw_input)
        if 1 <= num <= total_queries:
            target_idx = num - 1
            qid = list(query_id_to_idx.keys())[target_idx]
            print(f"  [+] Jumping to query {qid} (Query {num}/{total_queries})")
            return target_idx

    print(f"  [!] Invalid query identifier: '{raw_input}'. Target not found.")
    return None


def load_or_init_annotated_file(
    holdout_file_path: str,
    annotated_file_path: str,
    workspace_root: str,
) -> Tuple[Dict[str, Any], str]:
    """Load existing review progress or initialize a fresh annotated file from holdout set."""
    if not os.path.exists(holdout_file_path):
        raise FileNotFoundError(f"Holdout set file not found: {holdout_file_path}")

    holdout_sha = compute_sha256(holdout_file_path)

    with open(holdout_file_path, "r", encoding="utf-8") as f:
        holdout_doc = json.load(f)

    if os.path.exists(annotated_file_path):
        with open(annotated_file_path, "r", encoding="utf-8") as f:
            annotated_doc = json.load(f)

        existing_reviews = {}
        for q in annotated_doc.get("queries", []):
            mr = q.get("manual_review")
            if mr and mr.get("query_valid") is not None and mr.get("target_evidence_ids") is not None:
                existing_reviews[q["query_id"]] = mr

        reconciled_queries = copy.deepcopy(holdout_doc.get("queries", []))
        for q in reconciled_queries:
            if q["query_id"] in existing_reviews:
                q["manual_review"] = existing_reviews[q["query_id"]]
                # Also synchronize top-level target_evidence_ids with adjudicated list
                q["target_evidence_ids"] = existing_reviews[q["query_id"]].get("target_evidence_ids")

        reviewed_count = len(existing_reviews)
        annotated_doc["queries"] = reconciled_queries
        annotated_doc["metadata"]["reviewed_count"] = reviewed_count
        annotated_doc["metadata"]["original_holdout_sha256"] = holdout_sha
        if reviewed_count == len(reconciled_queries) and not annotated_doc["metadata"].get("annotation_completed_at"):
            annotated_doc["metadata"]["annotation_completed_at"] = datetime.now(timezone.utc).isoformat()

        return annotated_doc, holdout_sha

    # Fresh initialization
    total_queries = len(holdout_doc.get("queries", []))
    fresh_doc = {
        "metadata": {
            "version": "v1.1",
            "original_holdout_file": os.path.relpath(holdout_file_path, workspace_root).replace("\\", "/"),
            "original_holdout_sha256": holdout_sha,
            "annotation_started_at": datetime.now(timezone.utc).isoformat(),
            "annotation_completed_at": None,
            "reviewed_count": 0,
            "total_queries": total_queries,
            "reviewer_type": "human",
            "milestone": "RETRIEVAL_HOLDOUT_MANUAL_ADJUDICATION",
        },
        "queries": copy.deepcopy(holdout_doc.get("queries", [])),
    }
    return fresh_doc, holdout_sha


def save_annotated_file(annotated_file_path: str, doc: Dict[str, Any]) -> None:
    """Save review progress atomically to disk using temporary file replacement."""
    reviewed_count = sum(
        1
        for q in doc.get("queries", [])
        if q.get("manual_review", {}).get("query_valid") is not None
        and q.get("manual_review", {}).get("target_evidence_ids") is not None
    )
    doc["metadata"]["reviewed_count"] = reviewed_count
    total_queries = len(doc.get("queries", []))
    if reviewed_count == total_queries and total_queries > 0:
        if not doc["metadata"].get("annotation_completed_at"):
            doc["metadata"]["annotation_completed_at"] = datetime.now(timezone.utc).isoformat()

    temp_path = f"{annotated_file_path}.tmp"
    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
    os.replace(temp_path, annotated_file_path)


def display_query(idx: int, total: int, query: Dict[str, Any]) -> None:
    """Display comprehensive information about the holdout query to the reviewer."""
    qid = query.get("query_id", "unknown")
    tid = query.get("ticket_id", "unknown")
    qtype = query.get("query_type", "unknown")
    title = query.get("ticket_title", "")
    qtext = query.get("query_text", "")
    observables = query.get("observables", [])
    tags = query.get("tags", [])
    expected_entities = query.get("expected_target_entities", [])
    expected_attack = query.get("expected_attack_ids", [])
    criteria = query.get("ground_truth_relevance_criteria", "")
    rationale = query.get("rationale", "")

    print("\n" + "=" * 80)
    print(f"HOLDOUT QUERY [{idx + 1}/{total}] | ID: {qid} | Type: {qtype}")
    print("=" * 80)
    print(f"  ticket_id:          {tid}")
    print(f"  ticket_title:       {title}")
    print(f"  query_type:         {qtype}")
    print(f"  query_text:         \"{qtext}\"")
    print(f"  observables:        {observables}")
    print(f"  tags:               {tags}")
    if expected_entities:
        print(f"  expected_entities:  {expected_entities}")
    if expected_attack:
        print(f"  expected_attack:    {expected_attack}")
    if criteria:
        print(f"  relevance_criteria: {criteria}")
    if rationale:
        print(f"  design_rationale:   {rationale}")

    mr = query.get("manual_review")
    if mr and mr.get("query_valid") is not None and mr.get("target_evidence_ids") is not None:
        print("\n  " + "-" * 76)
        print("  [CURRENT ADJUDICATION RECORDED]:")
        print(f"    query_valid:          {mr.get('query_valid')}")
        print(f"    query_validity_notes: '{mr.get('query_validity_notes') or ''}'")
        print(f"    target_evidence_ids:  {mr.get('target_evidence_ids')}")
        print(f"    relevance_notes:      '{mr.get('relevance_notes') or ''}'")
        print(f"    adjudicated_at:       {mr.get('adjudicated_at')}")
        print("  " + "-" * 76)


def search_catalog_helper(workspace_root: str, search_term: str) -> None:
    """Helper to search evidence catalog by term to assist reviewer in finding evidence UUIDs."""
    catalog_path = os.path.join(workspace_root, "outputs", "unified_evidence_catalog.json")
    if not os.path.exists(catalog_path):
        print("  [!] Unified evidence catalog not found for searching.")
        return

    term = search_term.strip().lower()
    if not term:
        return

    print(f"\n  [*] Searching evidence catalog for '{term}'...")
    with open(catalog_path, "r", encoding="utf-8") as f:
        catalog = json.load(f)

    records = catalog.get("records", [])
    matches = []
    for r in records:
        raw_val = str(r.get("raw_value", "")).lower()
        norm_val = str(r.get("normalized_value", "")).lower()
        ctx = str(r.get("context", "")).lower()
        eid = r.get("evidence_id", "")
        src = r.get("source", "")
        etype = r.get("evidence_type", "")

        if term in raw_val or term in norm_val or term in ctx or term in eid.lower():
            matches.append(r)
            if len(matches) >= 10:
                break

    print(f"  [*] Found {len(matches)} matching candidate evidence record(s):")
    for i, m in enumerate(matches, 1):
        print(f"    [{i}] ID: {m.get('evidence_id')}")
        print(f"        Source: {m.get('source')} | Type: {m.get('evidence_type')}")
        print(f"        Value:  {m.get('raw_value')} (norm: {m.get('normalized_value')})")
        ctx_snippet = (m.get('context') or '')[:120].replace('\n', ' ')
        print(f"        Context: {ctx_snippet}...")
    print()


def conduct_manual_review(query: Dict[str, Any], workspace_root: str) -> Optional[Dict[str, Any]]:
    """Prompt reviewer through the adjudication questions for a holdout query."""
    print("\n  Adjudication Questions:")
    print("  ------------------------------------------------------------------------")

    existing_mr = query.get("manual_review") or {}
    curr_targets = existing_mr.get("target_evidence_ids")

    # Question 1: query_valid
    q1 = prompt_boolean("1. Is this query realistic and valid for security retrieval? (query_valid)")
    if q1 in ("SKIP", "PREV", "NEXT", "JUMP", "EDIT", "QUIT"):
        return {"action": q1}

    # Question 2: query_validity_notes
    q2 = prompt_text("2. Query validity notes", default=existing_mr.get("query_validity_notes") or "")
    if q2 in ("SKIP", "PREV", "NEXT", "JUMP", "EDIT", "QUIT"):
        return {"action": q2}

    # Question 3: target_evidence_ids
    while True:
        q3 = prompt_evidence_ids(
            "3. Relevant Target Evidence IDs",
            current_ids=curr_targets,
        )
        if q3 in ("SKIP", "PREV", "NEXT", "JUMP", "EDIT", "QUIT"):
            return {"action": q3}
        if q3 == "SEARCH_CATALOG":
            search_query = input("    Enter search keyword or observable value: ").strip()
            search_catalog_helper(workspace_root, search_query)
            continue
        break

    target_ids: List[str] = q3 if isinstance(q3, list) else []

    # Question 4: relevance_notes
    q4 = prompt_text("4. Relevance notes / rationale", default=existing_mr.get("relevance_notes") or "")
    if q4 in ("SKIP", "PREV", "NEXT", "JUMP", "EDIT", "QUIT"):
        return {"action": q4}

    # Confirmation
    print("\n  Review Summary to be Recorded:")
    print(f"    query_valid:          {q1}")
    print(f"    query_validity_notes: '{q2 or ''}'")
    print(f"    target_evidence_ids:  {target_ids} (Count: {len(target_ids)})")
    print(f"    relevance_notes:      '{q4 or ''}'")

    confirm = prompt_boolean("Save this adjudication decision?")
    if confirm is not True:
        print("  [Review discarded / not confirmed]")
        return {"action": "SKIP"}

    decision = {
        "query_valid": q1,
        "query_validity_notes": str(q2).strip() if q2 else None,
        "target_evidence_ids": target_ids,
        "relevance_notes": str(q4).strip() if q4 else None,
        "adjudicated_at": datetime.now(timezone.utc).isoformat(),
        "reviewer": "human_reviewer",
    }

    return {
        "action": "RECORD",
        "decision": decision,
    }


def run_holdout_review_cli(workspace_root: Optional[str] = None) -> None:
    """Run interactive holdout set adjudication CLI."""
    if workspace_root is None:
        workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

    holdout_path = os.path.join(
        workspace_root, "outputs", "retrieval_v1_1", "pilot_retrieval_holdout_set.json"
    )
    annotated_path = os.path.join(
        workspace_root, "outputs", "retrieval_v1_1", "pilot_retrieval_holdout_annotated.json"
    )

    print("\n" + "#" * 80)
    print("RETRIEVAL HOLDOUT MANUAL ADJUDICATION CLI")
    print("#" * 80)

    # 1. Load or initialize review document
    annotated_doc, holdout_sha = load_or_init_annotated_file(holdout_path, annotated_path, workspace_root)
    queries: List[Dict[str, Any]] = annotated_doc["queries"]
    total_queries = len(queries)
    query_id_to_idx = {q["query_id"]: i for i, q in enumerate(queries)}

    # 2. Display startup status block
    status = get_holdout_review_status(workspace_root)
    print(format_holdout_status_block(status))

    # 3. Main Review Loop
    idx = 0
    # Resume at first unreviewed query
    for i, q in enumerate(queries):
        if q.get("manual_review", {}).get("query_valid") is None:
            idx = i
            break

    while 0 <= idx < total_queries:
        query = queries[idx]
        display_query(idx, total_queries, query)

        mr = query.get("manual_review")
        already_reviewed = (
            mr is not None
            and mr.get("query_valid") is not None
            and mr.get("target_evidence_ids") is not None
        )

        if already_reviewed:
            prompt_choice = input(
                "\n  This query has already been adjudicated.\n"
                "  Commands: [e=edit / n=next / p=prev / j=jump / q=quit]: "
            ).strip().lower()

            if prompt_choice in ("q", "quit", "exit"):
                print("  [+] Saving and exiting...")
                save_annotated_file(annotated_path, annotated_doc)
                break
            elif prompt_choice in ("p", "prev", "previous"):
                idx = max(0, idx - 1)
                continue
            elif prompt_choice in ("n", "next", "s", "skip", ""):
                idx += 1
                continue
            elif prompt_choice in ("j", "jump"):
                target = prompt_jump(query_id_to_idx, total_queries)
                if target is not None:
                    idx = target
                continue
            elif prompt_choice in ("e", "edit"):
                pass  # Fall through to conduct_manual_review
            else:
                print("  [!] Unknown command. Enter 'e' to edit, 'n' for next, 'p' for prev, 'j' to jump, or 'q' to quit.")
                continue

        # Conduct review
        res = conduct_manual_review(query, workspace_root)
        if not res:
            idx += 1
            continue

        action = res.get("action")
        if action == "RECORD":
            decision = res["decision"]
            query["manual_review"] = decision
            query["target_evidence_ids"] = decision["target_evidence_ids"]
            save_annotated_file(annotated_path, annotated_doc)
            print(f"  [+] Decision saved atomically for query {query['query_id']}!")
            idx += 1
        elif action in ("SKIP", "NEXT"):
            print("  [+] Skipped to next query.")
            idx += 1
        elif action == "PREV":
            idx = max(0, idx - 1)
        elif action == "JUMP":
            target = prompt_jump(query_id_to_idx, total_queries)
            if target is not None:
                idx = target
        elif action == "EDIT":
            # Just re-loop on current sample
            continue
        elif action == "QUIT":
            print("  [+] Saving progress and exiting...")
            save_annotated_file(annotated_path, annotated_doc)
            break

    # Save final progress
    save_annotated_file(annotated_path, annotated_doc)
    final_status = get_holdout_review_status(workspace_root)
    print("\n" + format_holdout_status_block(final_status))
    print("[*] Holdout manual adjudication session finished.")

def search_catalog_helper(workspace_root: str, search_term: str) -> None:
    """Search the actual retrieval-v1 evidence catalog cache."""
    catalog_path = os.path.join(
        workspace_root,
        "outputs",
        "retrieval_v1",
        "evidence_catalog_cache.json",
    )

    if not os.path.exists(catalog_path):
        print(f"  [!] Evidence catalog not found: {catalog_path}")
        return

    term = search_term.strip().lower()
    if not term:
        print("  [!] Empty search term.")
        return

    print(f"\n  [*] Searching evidence catalog for '{term}'...")

    with open(catalog_path, "r", encoding="utf-8") as f:
        catalog = json.load(f)

    # Support either:
    # 1. {"records": [...]}
    # 2. direct list [...]
    if isinstance(catalog, dict):
        records = catalog.get("records", [])
    elif isinstance(catalog, list):
        records = catalog
    else:
        print("  [!] Unsupported evidence catalog format.")
        return

    matches = []

    for r in records:
        raw_val = str(r.get("raw_value", "") or "")
        norm_val = str(r.get("normalized_value", "") or "")
        ctx = str(r.get("context", "") or "")
        eid = str(r.get("evidence_id", "") or "")
        src = str(r.get("source", "") or "")
        etype = str(r.get("evidence_type", "") or "")

        searchable = " ".join([
            raw_val,
            norm_val,
            ctx,
            eid,
        ]).lower()

        if term in searchable:
            matches.append(r)

    print(f"  [*] Found {len(matches)} matching evidence record(s).")

    # Show all exact observable matches first.
    exact_matches = [
        r for r in matches
        if str(r.get("raw_value", "") or "").strip().lower() == term
        or str(r.get("normalized_value", "") or "").strip().lower() == term
    ]

    other_matches = [r for r in matches if r not in exact_matches]

    ordered_matches = exact_matches + other_matches

    # Limit screen output, not search result count.
    for i, m in enumerate(ordered_matches[:30], 1):
        print(f"\n    [{i}]")
        print(f"        ID:         {m.get('evidence_id')}")
        print(f"        Source:     {m.get('source')}")
        print(f"        Type:       {m.get('evidence_type')}")
        print(f"        Role:       {m.get('evidence_role')}")
        print(f"        Raw Value:  {m.get('raw_value')}")
        print(f"        Normalized: {m.get('normalized_value')}")

        context = str(m.get("context", "") or "").replace("\n", " ")
        print(f"        Context:    {context[:300]}")

        provenance = m.get("provenance")
        if provenance:
            print(f"        Provenance: {provenance}")

    if len(ordered_matches) > 30:
        print(
            f"\n  [*] Showing first 30 of {len(ordered_matches)} matches."
        )

    print()

def main() -> None:
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    run_holdout_review_cli(workspace_root)


if __name__ == "__main__":
    main()
