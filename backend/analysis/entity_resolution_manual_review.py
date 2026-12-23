"""Interactive CLI for Manual Adjudication of Entity Resolution Sample.

Enables human-in-the-loop review of the 50 stratified entity resolution samples:
- 15 DETERMINISTIC merges
- 15 STRONG semantic merges
- 10 CANDIDATE relations
- 10 UNRESOLVED entities

Features:
- Never modifies the original sample file (outputs/entity_resolution_review_sample.json)
- Writes decisions incrementally to outputs/entity_resolution_review_annotated.json
- Automatically resumes from existing saved progress
- Navigation:
  * 'j' / 'jump': Jump directly to any sample by sample_id without losing reviews
  * 'e' / 'edit': Edit existing decision for the current sample
  * 's' / 'skip': Skip current sample without recording decision
  * 'p' / 'prev': Navigate to previous sample
  * 'q' / 'quit' or Ctrl+C: Safely save all progress and exit
- Validates all input responses against the official annotation guideline
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

GUIDELINE_VERSION = "1.0"
REVIEWER_TYPE = "human"

ERROR_CATEGORIES = [
    "wrong_alias",
    "wrong_exact_match",
    "wrong_type",
    "representation_confusion",
    "canonicalization_error",
    "source_identity_error",
    "other",
]

SEMANTIC_RELATIONS = [
    "same_entity",
    "variant_or_family_related",
    "contextually_related",
    "unrelated",
]

MISS_REASONS = [
    "no_authoritative_alias",
    "normalization_gap",
    "missing_reference_entity",
    "type_mismatch",
    "insufficient_context",
    "truly_single_source",
    "other",
]


def compute_sha256(filepath: str) -> str:
    """Compute SHA-256 digest of a file."""
    with open(filepath, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def prompt_boolean(prompt_msg: str, allow_skip: bool = True) -> Optional[Any]:
    """Prompt user for a yes/no boolean value, or navigation/edit command."""
    while True:
        try:
            val = input(f"  {prompt_msg} [y/n/s=skip/p=prev/j=jump/e=edit/q=quit]: ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print("\n  [!] Review interrupted.")
            sys.exit(0)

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


def prompt_tri_state(prompt_msg: str) -> Optional[Any]:
    """Prompt user for true / false / not_applicable, or navigation/edit command."""
    while True:
        try:
            val = input(f"  {prompt_msg} [y/n/na/s=skip/p=prev/j=jump/e=edit/q=quit]: ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print("\n  [!] Review interrupted.")
            sys.exit(0)

        if val in ("y", "yes", "true", "t"):
            return True
        if val in ("n", "no", "false", "f"):
            return False
        if val in ("na", "n/a", "not_applicable"):
            return "not_applicable"
        if val in ("s", "skip"):
            return "SKIP"
        if val in ("p", "prev"):
            return "PREV"
        if val in ("j", "jump"):
            return "JUMP"
        if val in ("e", "edit"):
            return "EDIT"
        if val in ("q", "quit"):
            return "QUIT"
        print("    [!] Invalid response. Enter 'y', 'n', 'na' (not applicable), 's', 'p', 'j', 'e', or 'q'.")


def prompt_choice(prompt_msg: str, choices: List[str], optional: bool = False) -> Optional[Any]:
    """Prompt user to choose one option from a list by number or name, or enter a command."""
    print(f"  {prompt_msg}:")
    for idx, c in enumerate(choices, 1):
        print(f"    [{idx}] {c}")
    if optional:
        print("    [Enter] Skip / None")

    while True:
        try:
            val = input("    Selection [number or command: s/p/j/e/q]: ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print("\n  [!] Review interrupted.")
            sys.exit(0)

        if optional and val == "":
            return None
        if val in ("s", "skip"):
            return "SKIP"
        if val in ("p", "prev"):
            return "PREV"
        if val in ("j", "jump"):
            return "JUMP"
        if val in ("e", "edit"):
            return "EDIT"
        if val in ("q", "quit"):
            return "QUIT"

        if val.isdigit():
            num = int(val)
            if 1 <= num <= len(choices):
                return choices[num - 1]
        elif val in choices:
            return val

        print(f"    [!] Invalid selection. Please enter a number from 1 to {len(choices)}, or command (s/p/j/e/q).")


def prompt_text(prompt_msg: str) -> Any:
    """Prompt user for optional free text or command."""
    try:
        val = input(f"  {prompt_msg} (Enter to leave empty, or command: s/p/j/e/q): ").strip()
    except (KeyboardInterrupt, EOFError):
        print("\n  [!] Review interrupted.")
        sys.exit(0)

    val_lower = val.lower()
    if val_lower in ("j", "jump"):
        return "JUMP"
    if val_lower in ("e", "edit"):
        return "EDIT"
    if val_lower in ("p", "prev"):
        return "PREV"
    if val_lower in ("s", "skip"):
        return "SKIP"
    if val_lower in ("q", "quit"):
        return "QUIT"
    return val


def prompt_jump(sample_id_to_idx: Dict[str, int]) -> Optional[int]:
    """Prompt user for target sample ID and return target index.

    Returns the target index if valid, or None if invalid or cancelled.
    """
    try:
        sid = input("  Enter sample ID (e.g. det-sample-04, or Enter to cancel): ").strip()
    except (KeyboardInterrupt, EOFError):
        return None

    if not sid:
        print("  [Jump cancelled]")
        return None

    if sid in sample_id_to_idx:
        target_idx = sample_id_to_idx[sid]
        print(f"  [+] Jumping to sample {sid} (Index {target_idx + 1}/{len(sample_id_to_idx)})")
        return target_idx

    print(f"  [!] Invalid sample ID: '{sid}'. Sample not found.")
    return None


def load_or_init_annotated_file(
    sample_file_path: str,
    annotated_file_path: str,
) -> Tuple[Dict[str, Any], str]:
    """Load existing review progress or initialize a fresh review file from the sample file."""
    if not os.path.exists(sample_file_path):
        raise FileNotFoundError(f"Original review sample file not found: {sample_file_path}")

    sample_sha = compute_sha256(sample_file_path)

    with open(sample_file_path, "r", encoding="utf-8") as f:
        sample_doc = json.load(f)

    if os.path.exists(annotated_file_path):
        with open(annotated_file_path, "r", encoding="utf-8") as f:
            annotated_doc = json.load(f)

        # Reconcile samples: ensure all sample records exist and preserve completed reviews
        existing_reviews = {
            s["sample_id"]: s.get("manual_review")
            for s in annotated_doc.get("samples", [])
            if s.get("manual_review") is not None
        }

        reconciled_samples = copy.deepcopy(sample_doc["samples"])
        for s in reconciled_samples:
            if s["sample_id"] in existing_reviews:
                s["manual_review"] = existing_reviews[s["sample_id"]]

        reviewed_count = sum(1 for s in reconciled_samples if s.get("manual_review") is not None)
        annotated_doc["samples"] = reconciled_samples
        annotated_doc["metadata"]["reviewed_count"] = reviewed_count
        annotated_doc["metadata"]["original_sample_sha256"] = sample_sha
        if reviewed_count == len(reconciled_samples) and not annotated_doc["metadata"].get("annotation_completed_at"):
            annotated_doc["metadata"]["annotation_completed_at"] = datetime.now(timezone.utc).isoformat()

        return annotated_doc, sample_sha

    # Fresh initialization
    fresh_doc = {
        "metadata": {
            "original_sample_file": os.path.relpath(sample_file_path).replace("\\", "/"),
            "original_sample_sha256": sample_sha,
            "annotation_started_at": datetime.now(timezone.utc).isoformat(),
            "annotation_completed_at": None,
            "reviewed_count": 0,
            "reviewer_type": REVIEWER_TYPE,
            "annotation_guideline_version": GUIDELINE_VERSION,
            "milestone": "ENTITY_RESOLUTION_MANUAL_ADJUDICATION",
        },
        "samples": copy.deepcopy(sample_doc["samples"]),
    }
    return fresh_doc, sample_sha


def save_annotated_file(annotated_file_path: str, doc: Dict[str, Any]) -> None:
    """Save annotated review progress safely to disk using atomic rename."""
    reviewed_count = sum(1 for s in doc.get("samples", []) if s.get("manual_review") is not None)
    doc["metadata"]["reviewed_count"] = reviewed_count
    if reviewed_count == len(doc.get("samples", [])):
        if not doc["metadata"].get("annotation_completed_at"):
            doc["metadata"]["annotation_completed_at"] = datetime.now(timezone.utc).isoformat()

    temp_path = f"{annotated_file_path}.tmp"
    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
    os.replace(temp_path, annotated_file_path)


def display_sample(idx: int, total: int, sample: Dict[str, Any]) -> None:
    """Print human-readable summary of a sample record."""
    sid = sample.get("sample_id", "unknown")
    st = sample.get("resolution_strength", "unknown")
    etype = sample.get("entity_type", "unknown")
    basis = sample.get("basis", "")

    print("\n" + "=" * 80)
    print(f"SAMPLE [{idx + 1}/{total}] | ID: {sid} | Strength: {st} | Type: {etype}")
    print("=" * 80)
    print(f"Resolution Basis: {basis}")

    # Evidence items
    inputs = sample.get("input_evidence", [])
    print(f"\nInput Evidence Records ({len(inputs)} items):")
    for i, ev in enumerate(inputs, 1):
        if "evidence_id" in ev:
            print(f"  [{i}] ID: {ev.get('evidence_id')} | Source: {ev.get('source')} | Type: {ev.get('evidence_type')}")
            print(f"      Raw Value:        '{ev.get('raw_value')}'")
            print(f"      Normalized Value: '{ev.get('normalized_value')}'")
        else:
            print(f"  [{i}] Entity: {ev.get('entity_a_canonical_id') or ev.get('entity_b_canonical_id')}")

    # Canonical Entity or Candidate Relation
    if "proposed_canonical_entity" in sample:
        prop = sample["proposed_canonical_entity"]
        print("\nProposed Canonical Entity:")
        print(f"  Canonical ID:    {prop.get('canonical_entity_id')}")
        print(f"  Display Name:    {prop.get('display_name')}")
        print(f"  Canonical Value: {prop.get('canonical_value')}")
        print(f"  Sources:         {prop.get('sources')}")
        if prop.get("aliases"):
            print(f"  Aliases:         {prop.get('aliases')}")
    elif "proposed_candidate_relation" in sample:
        cand = sample["proposed_candidate_relation"]
        print("\nProposed Candidate Relation (FLAGGED, NOT MERGED):")
        print(f"  Relation ID:    {cand.get('relation_id')}")
        print(f"  Entity A ID:    {cand.get('entity_a_id')}")
        print(f"  Entity B ID:    {cand.get('entity_b_id')}")
        print(f"  Basis Category: {cand.get('basis_category')}")
        print(f"  Auto Merged:    {cand.get('auto_merged')}")

    # Current Review Status
    mr = sample.get("manual_review")
    if mr:
        print("\n[Current Decision Already Recorded]:")
        for k, v in mr.items():
            print(f"  * {k}: {v}")
    else:
        print("\n[Status: UNREVIEWED]")


def review_deterministic_or_strong(sample: Dict[str, Any]) -> Optional[Any]:
    """Prompt reviewer for deterministic or strong merge decision."""
    print("\n--- Review Criteria: DETERMINISTIC / STRONG MERGE ---")

    c_match = prompt_boolean("Is this a correct entity match (same real-world entity)?")
    if c_match in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return c_match

    c_type = prompt_boolean("Is the entity type correct across all evidence?")
    if c_type in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return c_type

    c_canon = prompt_boolean("Is the canonical identity (ID, display name, value) correct?")
    if c_canon in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return c_canon

    should_merge = prompt_boolean("Should these evidence records be merged into a single canonical entity?")
    if should_merge in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return should_merge

    prov = prompt_tri_state("Was source provenance preserved without loss?")
    if prov in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return prov

    err_cat = None
    if not should_merge or not c_match or not c_canon or not c_type:
        err_cat = prompt_choice("Select primary error category (optional)", ERROR_CATEGORIES, optional=True)
        if err_cat in ("PREV", "QUIT", "JUMP", "EDIT"):
            return err_cat
        if err_cat == "SKIP":
            err_cat = None

    notes = prompt_text("Reviewer notes / rationale")
    if notes in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return notes

    return {
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
        "reviewer_type": REVIEWER_TYPE,
        "correct_entity_match": c_match,
        "correct_entity_type": c_type,
        "canonical_identity_correct": c_canon,
        "merge_should_happen": should_merge,
        "provenance_preserved": prov,
        "error_category": err_cat,
        "notes": notes,
    }


def review_candidate_relation(sample: Dict[str, Any]) -> Optional[Any]:
    """Prompt reviewer for candidate relation decision."""
    print("\n--- Review Criteria: CANDIDATE RELATION (Similarity / Variant Pair) ---")

    c_useful = prompt_boolean("Is this candidate relation useful/actionable to a CTI analyst?")
    if c_useful in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return c_useful

    sem_rel = prompt_choice("Select semantic relationship type", SEMANTIC_RELATIONS)
    if sem_rel in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return sem_rel

    should_merge = prompt_boolean("Should these two entities be merged into one (or remain separate)?")
    if should_merge in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return should_merge

    basis_valid = prompt_boolean("Is the heuristic candidate basis rule factually/logically valid?")
    if basis_valid in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return basis_valid

    notes = prompt_text("Reviewer notes / rationale")
    if notes in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return notes

    return {
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
        "reviewer_type": REVIEWER_TYPE,
        "candidate_useful": c_useful,
        "semantic_relation": sem_rel,
        "should_merge": should_merge,
        "candidate_basis_valid": basis_valid,
        "notes": notes,
    }


def review_unresolved_entity(sample: Dict[str, Any]) -> Optional[Any]:
    """Prompt reviewer for unresolved entity decision."""
    print("\n--- Review Criteria: UNRESOLVED ENTITY (Singleton) ---")

    correctly_unres = prompt_boolean("Is this entity correctly unresolved (genuine singleton)?")
    if correctly_unres in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return correctly_unres

    match_exists = prompt_boolean("Does a known matching entity exist elsewhere in the catalog (missed link)?")
    if match_exists in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return match_exists

    expected_id = None
    if match_exists:
        try:
            expected_id = input("  Expected Canonical Entity ID (e.g. threat_actor:G0034): ").strip() or None
        except (KeyboardInterrupt, EOFError):
            sys.exit(0)

    miss_reason = prompt_choice("Select primary reason for remaining unresolved", MISS_REASONS)
    if miss_reason in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return miss_reason

    notes = prompt_text("Reviewer notes / rationale")
    if notes in ("PREV", "QUIT", "JUMP", "EDIT", "SKIP"):
        return notes

    return {
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
        "reviewer_type": REVIEWER_TYPE,
        "correctly_unresolved": correctly_unres,
        "known_match_exists": match_exists,
        "expected_canonical_entity_id": expected_id,
        "miss_reason": miss_reason,
        "notes": notes,
    }


def run_manual_review_cli() -> None:
    """Main CLI entrypoint for manual adjudication with jump and edit support."""
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    outputs_dir = os.path.join(workspace_root, "outputs")
    sample_file = os.path.join(outputs_dir, "entity_resolution_review_sample.json")
    annotated_file = os.path.join(outputs_dir, "entity_resolution_review_annotated.json")

    print("=" * 80)
    print("ENTITY RESOLUTION MANUAL ADJUDICATION CLI")
    print(f"Guideline Version: {GUIDELINE_VERSION} | Reviewer Type: {REVIEWER_TYPE}")
    print("=" * 80)

    doc, orig_sha = load_or_init_annotated_file(sample_file, annotated_file)
    samples = doc["samples"]
    total = len(samples)
    sample_id_to_idx = {s["sample_id"]: i for i, s in enumerate(samples)}

    reviewed_count = sum(1 for s in samples if s.get("manual_review") is not None)
    print(f"Loaded {total} samples. Currently reviewed: {reviewed_count}/{total}")
    print(f"Target annotated output: {annotated_file}")
    print("Commands:")
    print("s=skip")
    print("p=previous")
    print("j=jump")
    print("e=edit")
    print("q=save and exit")

    # Find initial sample index: first unreviewed sample, or 0 if all reviewed
    curr_idx = 0
    for idx, s in enumerate(samples):
        if s.get("manual_review") is None:
            curr_idx = idx
            break

    while 0 <= curr_idx < total:
        sample = samples[curr_idx]
        display_sample(curr_idx, total, sample)

        has_existing_review = sample.get("manual_review") is not None

        # If sample already has an existing review decision:
        if has_existing_review:
            ans = prompt_boolean("Edit this decision?", allow_skip=True)
            if ans == "QUIT":
                save_annotated_file(annotated_file, doc)
                print("\n[+] Progress saved. Exiting review CLI.")
                break
            elif ans == "JUMP":
                target_idx = prompt_jump(sample_id_to_idx)
                if target_idx is not None:
                    curr_idx = target_idx
                continue
            elif ans == "PREV":
                curr_idx = max(0, curr_idx - 1)
                continue
            elif ans in ("SKIP", False):
                # User chose not to edit ('n') or skipped ('s'): advance to next
                print(f"  [Keeping existing decision for {sample.get('sample_id')}]")
                curr_idx += 1
                continue
            elif ans in (True, "EDIT"):
                print(f"\n  [*] Re-running adjudication questions for {sample.get('sample_id')}...")

        # Run appropriate review questions for the sample
        st = sample.get("resolution_strength")
        if st in ("DETERMINISTIC", "STRONG"):
            decision = review_deterministic_or_strong(sample)
        elif st == "CANDIDATE":
            decision = review_candidate_relation(sample)
        else:  # NONE or unresolved
            decision = review_unresolved_entity(sample)

        # Handle commands returned from review questions
        if decision == "QUIT":
            save_annotated_file(annotated_file, doc)
            print("\n[+] Progress saved. Exiting review CLI.")
            break
        elif decision == "JUMP":
            target_idx = prompt_jump(sample_id_to_idx)
            if target_idx is not None:
                curr_idx = target_idx
            continue
        elif decision == "EDIT":
            print(f"  [*] Restarting review for {sample.get('sample_id')}...")
            continue
        elif decision == "PREV":
            curr_idx = max(0, curr_idx - 1)
            continue
        elif decision == "SKIP":
            print(f"  [Skipped sample {sample.get('sample_id')}]")
            curr_idx += 1
            continue
        else:
            # Valid dictionary decision completed
            if has_existing_review:
                confirm = prompt_boolean(f"Confirm overwrite decision for {sample.get('sample_id')}?")
                if confirm is not True:
                    print(f"  [!] Overwrite cancelled. Existing decision for {sample.get('sample_id')} preserved.")
                    curr_idx += 1
                    continue

            # Overwrite ONLY this sample's manual_review
            sample["manual_review"] = decision
            save_annotated_file(annotated_file, doc)
            reviewed_now = sum(1 for s in samples if s.get("manual_review") is not None)
            print(f"\n  [+] Saved decision for {sample.get('sample_id')}! ({reviewed_now}/{total} reviewed)")
            curr_idx += 1

    if curr_idx >= total:
        reviewed_final = sum(1 for s in samples if s.get("manual_review") is not None)
        print("\n" + "=" * 80)
        if reviewed_final == total:
            print("ALL 50 SAMPLES HAVE BEEN REVIEWED! Adjudication complete.")
        else:
            print(f"Reached end of sample list. {reviewed_final}/{total} reviewed ({total - reviewed_final} skipped).")
        print("Run 'python backend/analysis/entity_resolution_review_status.py' to inspect review status.")
        print("=" * 80)


if __name__ == "__main__":
    try:
        run_manual_review_cli()
    except KeyboardInterrupt:
        print("\n[!] Process terminated by user (KeyboardInterrupt).")
        sys.exit(0)
