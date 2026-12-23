import json
from pathlib import Path
from typing import Dict, List, Optional, Union

from pydantic import BaseModel, ConfigDict, Field

# Default path resolving to thesis-cti/datasets/...
DEFAULT_REPORTS_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "datasets"
    / "inspect_evals"
    / "src"
    / "inspect_evals"
    / "cti_realm"
    / "cti_reports"
    / "reports.jsonl"
)


class CTIReport(BaseModel):
    model_config = ConfigDict(coerce_numbers_to_str=True)

    id: str
    title: str
    link: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    content: str


class CTIRealmLoader:
    """Service to load and retrieve CTI reports from CTI-REALM dataset."""

    def __init__(self, reports_path: Optional[Union[Path, str]] = None):
        if reports_path is None:
            self.reports_path = DEFAULT_REPORTS_PATH
        else:
            self.reports_path = Path(reports_path)
        self._reports: Dict[str, CTIReport] = {}

    def load_reports(self) -> List[CTIReport]:
        """Load all reports from the jsonl file into memory."""
        self._reports.clear()

        if not self.reports_path.exists():
            raise FileNotFoundError(f"CTI reports file not found at: {self.reports_path}")

        with open(self.reports_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                report = CTIReport.model_validate(data)
                self._reports[str(report.id)] = report

        return list(self._reports.values())

    def get_report_by_id(self, report_id: Union[str, int]) -> Optional[CTIReport]:
        """Retrieve a specific report by its ID."""
        if not self._reports:
            self.load_reports()
        return self._reports.get(str(report_id))

    def search_by_keyword(self, keyword: str) -> List[CTIReport]:
        """Search reports containing keyword in title, tags, or content (case-insensitive)."""
        if not self._reports:
            self.load_reports()

        kw = keyword.strip().lower()
        if not kw:
            return []

        matches: List[CTIReport] = []
        for report in self._reports.values():
            if (
                kw in report.title.lower()
                or kw in report.content.lower()
                or any(kw in tag.lower() for tag in report.tags)
            ):
                matches.append(report)

        return matches

    def count(self) -> int:
        """Return the total number of loaded reports."""
        if not self._reports:
            self.load_reports()
        return len(self._reports)
