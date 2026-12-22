"""The LLM-off vs LLM-on comparison: what it reports, and what it refuses to claim."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "evaluation"))

import ablation  # noqa: E402

MOCK_RESULTS = ROOT / "evaluation" / "results" / "fixture-mock" / "results.json"

pytestmark = pytest.mark.skipif(not MOCK_RESULTS.exists(), reason="run the mock benchmark first")


def _off() -> dict:
    return json.loads(MOCK_RESULTS.read_text(encoding="utf-8"))


def _live(off: dict) -> dict:
    on = copy.deepcopy(off)
    on["run"]["provider"] = "gemini"
    on["run"]["model"] = "test-model"
    for target in on["targets"].values():
        target["agent"]["provider"] = "gemini"
    return on


def test_identical_findings_are_reported_as_identical():
    off = _off()
    result = ablation.compare(off, _live(off))
    s = result["summary"]
    assert s["identical_findings"] == s["targets_compared"] == 5
    assert s["findings_lost_with_model"] == 0 == s["findings_only_with_model"]


def test_lazy_model_that_stops_early_is_caught():
    off = _off()
    on = _live(off)
    first = on["targets"]["T1"]
    dropped = [item["cve_id"] for item in first["surfaced"][:10]]
    first["surfaced"] = first["surfaced"][10:]
    first["score"]["recall"] = 0.886
    result = ablation.compare(off, on)
    row = result["targets"]["T1"]
    assert not row["same_findings"]
    assert sorted(row["lost_with_model"]) == sorted(dropped)
    assert result["summary"]["findings_lost_with_model"] == 10
    assert "**no**" in ablation.render(result)


def test_refuses_two_mock_runs():
    off = _off()
    with pytest.raises(ablation.AblationError):
        ablation.compare(off, copy.deepcopy(off))


def test_refuses_a_live_file_as_the_off_arm():
    off = _off()
    with pytest.raises(ablation.AblationError):
        ablation.compare(_live(off), _live(off))


def test_refuses_files_with_no_shared_targets():
    off = _off()
    on = _live(off)
    on["targets"] = {"Z9": next(iter(on["targets"].values()))}
    with pytest.raises(ablation.AblationError):
        ablation.compare(off, on)


def test_cli_writes_markdown_and_json(tmp_path):
    off = _off()
    on_path = tmp_path / "on.json"
    on_path.write_text(json.dumps(_live(off)), encoding="utf-8")
    out = tmp_path / "ablation.md"
    assert ablation.main([str(MOCK_RESULTS), str(on_path), "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("# LLM off vs LLM on")
    assert json.loads(out.with_suffix(".json").read_text())["on_provider"] == "gemini"


def test_cli_exit_code_2_on_bad_input(tmp_path):
    assert ablation.main([str(MOCK_RESULTS), str(tmp_path / "missing.json")]) == 2
