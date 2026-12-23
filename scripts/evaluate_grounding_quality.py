#!/usr/bin/env python3
"""CLI utility to evaluate Grounding Quality of Detection Specification Drafts (Phase APP-5.6).

Extracts persisted generation run data from the application database,
evaluates verification pass rates and grounding error taxonomies,
and outputs JSON, CSV, and thesis-ready Markdown reports.

Usage:
    python scripts/evaluate_grounding_quality.py
    python scripts/evaluate_grounding_quality.py --db-url sqlite:///data/app.db --print
    python scripts/evaluate_grounding_quality.py --mode CONTROLLED_TEST_PROVIDER --output-dir outputs/grounding_eval
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Add project root to sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.analysis.grounding_quality_evaluator import GroundingQualityEvaluator
from backend.persistence.database import DEFAULT_DB_PATH, DEFAULT_DB_URL, get_engine


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Evaluate Grounding Quality of Detection Specification Drafts."
    )
    parser.add_argument(
        "--db-url",
        type=str,
        default=DEFAULT_DB_URL,
        help=f"Database connection URL (default: {DEFAULT_DB_URL})",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=str(REPO_ROOT / "outputs" / "grounding_evaluation"),
        help="Directory to write evaluation reports (default: outputs/grounding_evaluation)",
    )
    parser.add_argument(
        "--mode",
        type=str,
        default="ALL",
        choices=["ALL", "CONTROLLED_TEST_PROVIDER", "EXTERNAL_LIVE_PROVIDER"],
        help="Provider mode filter (default: ALL)",
    )
    parser.add_argument(
        "--print",
        action="store_true",
        help="Print markdown evaluation report to stdout",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    print(f"[INFO] Connecting to database: {args.db_url}")
    engine = create_engine(args.db_url)
    session_factory = sessionmaker(bind=engine)

    mode_filter = None if args.mode == "ALL" else args.mode

    with session_factory() as session:
        evaluator = GroundingQualityEvaluator(session)
        reports = evaluator.evaluate(provider_mode_filter=mode_filter)

    if not reports:
        print("[WARN] No generation runs found matching the requested scope.")
        return 0

    print(f"[INFO] Evaluated {len(reports)} provider cohort(s): {list(reports.keys())}")

    combined_json: dict = {}

    for mode, report in reports.items():
        mode_slug = mode.lower().replace("-", "_")

        # 1. Save JSON
        json_path = output_dir / f"grounding_quality_report_{mode_slug}.json"
        report_dict = report.to_dict()
        combined_json[mode] = report_dict
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report_dict, f, indent=2)
        print(f"[INFO] Saved JSON report: {json_path}")

        # 2. Save CSV
        csv_path = output_dir / f"grounding_quality_runs_{mode_slug}.csv"
        csv_content = report.to_csv()
        with open(csv_path, "w", encoding="utf-8") as f:
            f.write(csv_content)
        print(f"[INFO] Saved CSV records: {csv_path}")

        # 3. Save Markdown
        md_path = output_dir / f"grounding_quality_summary_{mode_slug}.md"
        md_content = report.to_markdown()
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(md_content)
        print(f"[INFO] Saved Markdown summary: {md_path}")

        if args.print:
            print("\n" + "=" * 80)
            print(md_content)
            print("=" * 80 + "\n")

    # If evaluating ALL, also save combined JSON
    if len(reports) > 1:
        combined_path = output_dir / "grounding_quality_report_all.json"
        with open(combined_path, "w", encoding="utf-8") as f:
            json.dump(combined_json, f, indent=2)
        print(f"[INFO] Saved combined JSON report: {combined_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
