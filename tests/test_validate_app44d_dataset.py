import json
import tempfile
import unittest
from pathlib import Path

from scripts.validate_app44d_dataset import validate


def event(**update):
    base = {
        "event_id": "ev-01", "scenario_id": "case-01", "label": "UNKNOWN",
        "label_provenance": None, "origin": "OTHER_DISCLOSED", "split": "DIAGNOSTIC",
        "logsource": {"category": "process_creation", "product": "windows", "service": "sysmon"},
        "normalized_fields": {"Image": "powershell.exe"}, "raw_reference": None,
    }
    base.update(update)
    return base


class DatasetValidatorTests(unittest.TestCase):
    def run_check(self, events):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "e.jsonl"
            p.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
            return validate(p)

    def test_unknown_allowed(self):
        self.assertTrue(self.run_check([event()])["valid"])

    def test_binary_truth_requires_provenance(self):
        self.assertFalse(self.run_check([event(label="ATTACK")])["valid"])

    def test_duplicate_id_rejected(self):
        self.assertFalse(self.run_check([event(), event()])["valid"])

    def test_binary_truth_with_provenance(self):
        self.assertTrue(self.run_check([event(label="BENIGN", label_provenance="analyst-review-1")])["valid"])


if __name__ == "__main__":
    unittest.main()
