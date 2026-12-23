"""Interactive CLI for Manual Adjudication of Domain Removal Review Sample.

Enables human-in-the-loop review of the 30 stratified domain removal samples:
- 10 filename_or_file_artifact
- 8 unsupported_indicator_type
- 7 iso_timestamp
- 5 kubernetes_api_group

Requirements & Invariants:
- Never modifies the original review sample (outputs/v1_2_comparison/domain_removal_review_sample.json).
- Never auto-labels any review decisions.
- Writes decisions to outputs/v1_2_comparison/domain_removal_review_annotated.json.
- Automatically resumes from existing saved progress.
- Navigation commands supported at prompts:
  * 's' / 'skip': Skip current sample without recording decision
  * 'p' / 'prev': Navigate to previous sample
  * 'j' / 'jump': Jump directly to sample ID (e.g. rem-sample-04) or sample number (1-30)
  * 'e' / 'edit': Edit existing decision for the current sample
  * 'q' / 'quit' or Ctrl+C: Safely save all progress and exit
- Autosaves atomically after every completed review decision.
- Displays progress status at startup and exit.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from backend.analysis.domain_removal_review_status import REMOVAL_REASONS, format_status_block, get_review_status


def compute_sha256(filepath: str) -> str:
    """Compute SHA-256 digest of a file."""
    with open(filepath, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def prompt_boolean(prompt_msg: str) -> Any:
    """Prompt user for a yes/no boolean value, or navigation/edit command."""
    while True:
        try:
            val = input(f"  {prompt_msg} [y/n/s=skip/p=prev/j=jump/e=edit/q=quit]: ").strip().lower()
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
        if val in ("j", "jump"):
            return "JUMP"
        if val in ("e", "edit"):
            return "EDIT"
        if val in ("q", "quit", "exit"):
            return "QUIT"
        print("    [!] Invalid response. Enter 'y', 'n', 's' to skip, 'p' for prev, 'j' to jump, 'e' to edit, or 'q' to quit.")


def prompt_text(prompt_msg: str) -> Any:
    """Prompt user for free text or navigation command."""
    try:
        val = input(f"  {prompt_msg} (Enter to leave blank, or command: s/p/j/e/q): ").strip()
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
    if val_lower in ("q", "quit", "exit"):
        return "QUIT"
    return val


def prompt_jump(sample_id_to_idx: Dict[str, int], total_samples: int) -> Optional[int]:
    """Prompt user for target sample ID or sample number and return target 0-based index."""
    try:
        raw_input = input(f"  Enter sample ID or number (1-{total_samples}, e.g. rem-sample-04 or 4, or Enter to cancel): ").strip()
    except (KeyboardInterrupt, EOFError):
        return None

    if not raw_input:
        print("  [Jump cancelled]")
        return None

    # Check exact sample_id
    if raw_input in sample_id_to_idx:
        target_idx = sample_id_to_idx[raw_input]
        print(f"  [+] Jumping to sample {raw_input} (Sample {target_idx + 1}/{total_samples})")
        return target_idx

    # Check case-insensitive sample_id
    for sid, idx in sample_id_to_idx.items():
        if sid.lower() == raw_input.lower():
            print(f"  [+] Jumping to sample {sid} (Sample {idx + 1}/{total_samples})")
            return idx

    # Check 1-based sample number
    if raw_input.isdigit():
        num = int(raw_input)
        if 1 <= num <= total_samples:
            target_idx = num - 1
            sid = list(sample_id_to_idx.keys())[target_idx]
            print(f"  [+] Jumping to sample {sid} (Sample {num}/{total_samples})")
            return target_idx

    print(f"  [!] Invalid sample identifier: '{raw_input}'. Target not found.")
    return None


def load_or_init_annotated_file(
    sample_file_path: str,
    annotated_file_path: str,
    workspace_root: str,
) -> Tuple[Dict[str, Any], str]:
    """Load existing review progress or initialize a fresh annotated file from sample."""
    if not os.path.exists(sample_file_path):
        raise FileNotFoundError(f"Review sample file not found: {sample_file_path}")

    sample_sha = compute_sha256(sample_file_path)

    with open(sample_file_path, "r", encoding="utf-8") as f:
        sample_doc = json.load(f)

    if os.path.exists(annotated_file_path):
        with open(annotated_file_path, "r", encoding="utf-8") as f:
            annotated_doc = json.load(f)

        existing_reviews = {}
        for s in annotated_doc.get("samples", []):
            mr = s.get("manual_review")
            if mr and mr.get("removal_correct") is not None:
                existing_reviews[s["sample_id"]] = mr

        reconciled_samples = copy.deepcopy(sample_doc.get("samples", []))
        for s in reconciled_samples:
            if s["sample_id"] in existing_reviews:
                s["manual_review"] = existing_reviews[s["sample_id"]]

        reviewed_count = sum(1 for s in reconciled_samples if s.get("manual_review", {}).get("removal_correct") is not None)
        annotated_doc["samples"] = reconciled_samples
        annotated_doc["metadata"]["reviewed_count"] = reviewed_count
        annotated_doc["metadata"]["original_sample_sha256"] = sample_sha
        if reviewed_count == len(reconciled_samples) and not annotated_doc["metadata"].get("annotation_completed_at"):
            annotated_doc["metadata"]["annotation_completed_at"] = datetime.now(timezone.utc).isoformat()

        return annotated_doc, sample_sha

    # Fresh initialization
    total_samples = len(sample_doc.get("samples", []))
    fresh_doc = {
        "metadata": {
            "original_sample_file": os.path.relpath(sample_file_path, workspace_root).replace("\\", "/"),
            "original_sample_sha256": sample_sha,
            "annotation_started_at": datetime.now(timezone.utc).isoformat(),
            "annotation_completed_at": None,
            "reviewed_count": 0,
            "total_samples": total_samples,
            "reviewer_type": "human",
            "milestone": "DOMAIN_REMOVAL_MANUAL_ADJUDICATION",
        },
        "samples": copy.deepcopy(sample_doc.get("samples", [])),
    }
    return fresh_doc, sample_sha


def save_annotated_file(annotated_file_path: str, doc: Dict[str, Any]) -> None:
    """Save review progress atomically to physical disk using temporary file replacement."""
    reviewed_count = sum(1 for s in doc.get("samples", []) if s.get("manual_review", {}).get("removal_correct") is not None)
    doc["metadata"]["reviewed_count"] = reviewed_count
    total_samples = len(doc.get("samples", []))
    if reviewed_count == total_samples and total_samples > 0:
        if not doc["metadata"].get("annotation_completed_at"):
            doc["metadata"]["annotation_completed_at"] = datetime.now(timezone.utc).isoformat()

    temp_path = f"{annotated_file_path}.tmp"
    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
    os.replace(temp_path, annotated_file_path)


def display_sample(idx: int, total: int, sample: Dict[str, Any]) -> None:
    """Display comprehensive information about the sample to reviewer."""
    sid = sample.get("sample_id", "unknown")
    cval = sample.get("canonical_value", "unknown")
    reason = sample.get("removal_reason", "unknown")
    sources = sample.get("source", [])
    raw_vals = sample.get("raw_values", [])
    ctx = sample.get("context", "")
    meta = sample.get("metadata", {})
    upstream_types = meta.get("upstream_types", [])
    upstream_cats = meta.get("upstream_categories", [])
    aliases = meta.get("aliases", [])
    cid = meta.get("canonical_entity_id", "")
    strength = meta.get("resolution_strength", "")

    print("\n" + "=" * 80)
    print(f"SAMPLE [{idx + 1}/{total}] | ID: {sid} | Reason: {reason}")
    print("=" * 80)
    print(f"  sample_id:            {sid}")
    print(f"  canonical_value:      {cval}")
    print(f"  removal_reason:       {reason}")
    print(f"  source:               {sources}")
    print(f"  raw_values:           {raw_vals}")
    print(f"  context:              {ctx if ctx else '(none)'}")
    print(f"  indicator_type:       {upstream_types if upstream_types else '(inferred from context/regex)'}")
    print("  relevant metadata:")
    print(f"    canonical_entity_id: {cid}")
    print(f"    resolution_strength: {strength}")
    if upstream_cats:
        print(f"    upstream_categories: {upstream_cats}")
    if aliases:
        print(f"    aliases:             {aliases}")

    mr = sample.get("manual_review")
    if mr and mr.get("removal_correct") is not None:
        print("\n  " + "-" * 76)
        print("  [CURRENT REVIEW DECISION ALREADY RECORDED]:")
        print(f"    removal_correct:       {mr.get('removal_correct')}")
        print(f"    actually_valid_domain: {mr.get('actually_valid_domain')}")
        print(f"    notes:                 '{mr.get('notes') or ''}'")
        print("  " + "-" * 76)


def conduct_manual_review(sample: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Prompt reviewer through the review questions for a sample."""
    print("\n  Adjudication Questions:")
    print("  ------------------------------------------------------------------------")

    # Question 1: removal_correct
    q1 = prompt_boolean("1. Was removal from the domain ontology correct? (removal_correct)")
    if q1 in ("SKIP", "PREV", "JUMP", "EDIT", "QUIT"):
        return {"action": q1}

    # Question 2: actually_valid_domain
    q2 = prompt_boolean("2. Is this actually a valid network/domain IOC in this source context? (actually_valid_domain)")
    if q2 in ("SKIP", "PREV", "JUMP", "EDIT", "QUIT"):
        return {"action": q2}

    # Question 3: notes
    q3 = prompt_text("3. Notes")
    if q3 in ("SKIP", "PREV", "JUMP", "EDIT", "QUIT"):
        return {"action": q3}

    notes_val = str(q3).strip() if q3 else None

    return {
        "action": "RECORD",
        "decision": {
            "removal_correct": q1,
            "actually_valid_domain": q2,
            "notes": notes_val,
        },
    }


def run_domain_removal_cli(workspace_root: Optional[str] = None) -> None:
    """Run interactive domain removal review CLI."""
    if workspace_root is None:
        workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

    sample_path = os.path.join(workspace_root, "outputs", "v1_2_comparison", "domain_removal_review_sample.json")
    annotated_path = os.path.join(workspace_root, "outputs", "v1_2_comparison", "domain_removal_review_annotated.json")

    print("\n" + "#" * 80)
    print("DOMAIN REMOVAL MANUAL ADJUDICATION CLI")
    print("#" * 80)

    # 1. Load or initialize review document
    annotated_doc, sample_sha = load_or_init_annotated_file(sample_path, annotated_path, workspace_root)
    samples: List[Dict[str, Any]] = annotated_doc["samples"]
    total_samples = len(samples)
    sample_id_to_idx = {s["sample_id"]: i for i, s in enumerate(samples)}

    # 2. Display startup status block
    status = get_review_status(workspace_root)
    print(format_status_block(status))

    # 3. Main Review Loop
    idx = 0
    # Resume at first unreviewed sample
    for i, s in enumerate(samples):
        if s.get("manual_review", {}).get("removal_correct") is None:
            idx = i
            break

    while 0 <= idx < total_samples:
        current_sample = samples[idx]
        display_sample(idx, total_samples, current_sample)

        existing_mr = current_sample.get("manual_review", {})
        is_already_reviewed = existing_mr.get("removal_correct") is not None

        if is_already_reviewed:
            print("\n  This sample already has a recorded decision.")
            choice = prompt_boolean("Edit this existing decision?")
            if choice == "QUIT":
                break
            elif choice == "SKIP":
                idx += 1
                continue
            elif choice == "PREV":
                idx = max(0, idx - 1)
                continue
            elif choice == "JUMP":
                target = prompt_jump(sample_id_to_idx, total_samples)
                if target is not None:
                    idx = target
                continue
            elif choice is False:
                # Do not edit, move to next
                idx += 1
                continue
            # If choice is True or 'EDIT', proceed to review questions below

        # Conduct review
        res = conduct_manual_review(current_sample)
        if not res:
            idx += 1
            continue

        action = res.get("action")
        if action == "QUIT":
            break
        elif action == "SKIP":
            print("  [Sample skipped]")
            idx += 1
            continue
        elif action == "PREV":
            idx = max(0, idx - 1)
            continue
        elif action == "JUMP":
            target = prompt_jump(sample_id_to_idx, total_samples)
            if target is not None:
                idx = target
            continue
        elif action == "EDIT":
            # Re-run current sample
            continue
        elif action == "RECORD":
            decision = res["decision"]
            current_sample["manual_review"] = decision
            save_annotated_file(annotated_path, annotated_doc)
            print(f"  [+] Decision recorded for {current_sample['sample_id']}. Progress autosaved atomically.")
            idx += 1

    # 4. Exit / Summary
    save_annotated_file(annotated_path, annotated_doc)
    print("\n" + "=" * 80)
    print("SESSION FINISHED / PROGRESS SAVED")
    print("=" * 80)
    final_status = get_review_status(workspace_root)
    print(format_status_block(final_status))
    print(f"Annotated file saved to: {annotated_path}\n")


if __name__ == "__main__":
    run_domain_removal_cli()
