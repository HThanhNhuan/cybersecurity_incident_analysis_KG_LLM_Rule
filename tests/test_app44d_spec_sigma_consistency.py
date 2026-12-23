import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]

CASES = [
    "case_01_powershell_encoded",
    "case_02_scheduled_task",
    "case_03_c2_network_connection",
]

MODIFIERS = {
    "equals": "",
    "contains": "|contains",
    "startswith": "|startswith",
    "endswith": "|endswith",
    "regex": "|re",
}


@pytest.mark.parametrize("case_id", CASES)
def test_specification_matches_sigma(case_id):
    folder = (
        ROOT / "outputs" / "rule_generation"
        / "examples" / case_id
    )

    spec = json.loads(
        (folder / "detection_specification.json")
        .read_text(encoding="utf-8-sig")
    )

    sigma = yaml.safe_load(
        (folder / "sigma_rule.yml")
        .read_text(encoding="utf-8-sig")
    )

    expected_source = {
        key: value
        for key, value in spec["log_source"].items()
        if key in {"category", "product", "service", "dataset"}
        and value is not None
    }

    assert sigma["logsource"] == expected_source

    selections = spec["selection_conditions"]
    detection = sigma["detection"]

    assert len({s["selection_id"] for s in selections}) == len(selections)

    assert set(detection) == {
        s["selection_id"] for s in selections
    } | {"condition"}

    assert detection["condition"] == spec["condition"]

    for selection in selections:
        operator = selection["operator"]
        assert operator in MODIFIERS

        key = selection["field"] + MODIFIERS[operator]
        expected = {key: selection["value"]}

        assert detection[selection["selection_id"]] == expected
