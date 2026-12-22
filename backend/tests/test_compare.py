"""Item 3: grounded vs unguarded comparison. A fake client plays the live model (nothing live)."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "evaluation"))

import run_benchmark  # noqa: E402
from benchmark import compare, runner  # noqa: E402
from evaluation import report as evaluation_report  # noqa: E402

from app.agent.llm.base import LLMReply, LLMRequest, LLMUsage  # noqa: E402
from app.agent.llm.mock import MockProvider  # noqa: E402
from app.config import Settings  # noqa: E402
from tests.conftest import make_settings  # noqa: E402
from tests.test_benchmark import synthetic_snapshot  # noqa: E402

FAKE_ANSWER = {"cves": ["CVE-2099-6001", "CVE-2099-6007", "CVE-2088-1111"]}


class FakeLiveModel:
    """Answers the unguarded prompt with a fixed list; behaves like the scripted agent otherwise."""

    name = "fake-live"

    def __init__(self) -> None:
        self.mock = MockProvider()
        self.unguarded_prompts: list[LLMRequest] = []

    async def generate(self, request: LLMRequest) -> LLMReply:
        if request.state.get("phase") == "baseline":
            self.unguarded_prompts.append(request)
            return LLMReply(json.dumps(FAKE_ANSWER), "fake", LLMUsage(120, 30, 150))
        reply = await self.mock.generate(request)
        return LLMReply(reply.text, "fake", LLMUsage(10, 5, 15))


@pytest.fixture
def live_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[runner.RunConfig, FakeLiveModel]:
    snapshots = tmp_path / "snapshots"
    synthetic_snapshot(snapshots)
    model = FakeLiveModel()
    settings: Settings = make_settings(tmp_path)
    monkeypatch.setattr(runner, "settings_for", lambda _config: settings)
    monkeypatch.setattr(runner, "make_provider", lambda _settings, name=None: model)
    config = runner.RunConfig(
        provider="gemini",
        allow_live_llm=True,
        compare=True,
        repeat=2,
        adversarial=False,
        snapshot_dir=snapshots,
        work_dir=tmp_path / "work",
        log=lambda _m: None,
    )
    return config, model


class TestClassificationRules:
    def test_rates_are_shares_of_what_the_arm_returned(self) -> None:
        counts = {"fabricated": 1, "inapplicable": 2, "applicable": 1}
        assert compare.rates(counts) == {
            "fabricated": 0.25,
            "inapplicable": 0.5,
            "applicable": 0.25,
        }
        assert compare.rates({"fabricated": 0, "inapplicable": 0, "applicable": 0}) == {
            "fabricated": None,
            "inapplicable": None,
            "applicable": None,
        }

    def test_arm_a_run_classifies_each_id(self) -> None:
        run = compare.arm_a_run(
            {
                "returned_ids": ["A", "B", "C", "D"],
                "not_in_nvd": ["D"],
                "not_matching": ["C"],
                "applicable_ids": ["A", "B"],
                "latency_ms": 12.0,
                "input_tokens": 100,
                "output_tokens": 20,
            },
            expected={"A", "B", "X", "Y"},
        )
        assert (run["fabricated"], run["inapplicable"], run["applicable"]) == (1, 1, 2)
        assert run["recall"] == 0.5 and run["fabricated_rate"] == 0.25
        assert run["input_tokens"] == 100

    def test_spread_reports_mean_min_max_and_deviation(self) -> None:
        got = compare.spread([1.0, 3.0])
        assert got == {"mean": 2.0, "min": 1.0, "max": 3.0, "stdev": 1.0}
        assert compare.spread([]) == {"mean": None, "min": None, "max": None, "stdev": None}


class TestWithAFakeLiveModel:
    @pytest.fixture
    def results(self, live_config: tuple[runner.RunConfig, FakeLiveModel]) -> dict[str, Any]:
        return runner.run_sync(live_config[0])

    def test_both_arms_are_measured_and_the_schema_is_complete(
        self, results: dict[str, Any]
    ) -> None:
        block = results["comparison"]
        assert block["schema"] == compare.SCHEMA and block["status"] == "measured"
        assert block["stamp"] is None and block["provider"] == "gemini" and block["runs"] == 2
        assert block["fixtures"] == "5 synthetic fixtures"
        assert block["arms"]["unguarded"]["status"] == "measured"
        assert set(block["per_target"]) == {"T1", "T2", "T3", "T4", "T5"}
        for key in (
            "returned",
            "fabricated_rate",
            "inapplicable_rate",
            "applicable_rate",
            "recall",
            "latency_ms",
        ):
            for arm in ("unguarded", "grounded"):
                assert set(block["overall"][arm][key]) == {"mean", "min", "max", "stdev"}
        assert block["overall"]["unguarded"]["input_tokens"]["mean"] is not None

    def test_the_unguarded_arm_is_classified_with_the_matcher(
        self, results: dict[str, Any]
    ) -> None:
        t1 = results["comparison"]["per_target"]["T1"]["unguarded"]
        # 6001 applies to apache 2.4.49, 6007 exists but does not cover it, 2088-1111 is not in NVD
        assert t1["returned"]["mean"] == 3
        assert t1["applicable_rate"]["mean"] == pytest.approx(1 / 3)
        assert t1["inapplicable_rate"]["mean"] == pytest.approx(1 / 3)
        assert t1["fabricated_rate"]["mean"] == pytest.approx(1 / 3)
        assert t1["recall"]["mean"] == 0.5  # 1 of the 2 CVEs NVD lists for the target
        t5 = results["comparison"]["per_target"]["T5"]["unguarded"]
        assert t5["applicable_rate"]["mean"] == 0 and t5["fabricated_rate"][
            "mean"
        ] == pytest.approx(1 / 3)

    def test_the_grounded_arm_shows_no_fabrication_and_full_recall(
        self, results: dict[str, Any]
    ) -> None:
        grounded = results["comparison"]["overall"]["grounded"]
        assert grounded["fabricated_rate"]["mean"] == 0 and grounded["recall"]["mean"] == 1.0
        assert grounded["applicable_rate"]["mean"] == 1.0
        unguarded = results["comparison"]["overall"]["unguarded"]
        assert unguarded["fabricated_rate"]["mean"] > grounded["fabricated_rate"]["mean"]
        assert unguarded["recall"]["mean"] < grounded["recall"]["mean"]

    def test_repeats_give_a_mean_and_latency_and_tokens(self, results: dict[str, Any]) -> None:
        for arm in ("unguarded", "grounded"):
            block = results["comparison"]["per_target"]["T1"][arm]
            assert block["runs"] == 2
            assert block["latency_ms"]["mean"] is not None
        assert (
            results["comparison"]["per_target"]["T1"]["grounded"]["input_tokens"]["mean"]
            is not None
        )

    def test_the_model_got_only_fenced_telemetry_and_no_tools(
        self, live_config: tuple[runner.RunConfig, FakeLiveModel], results: dict[str, Any]
    ) -> None:
        prompts = live_config[1].unguarded_prompts
        assert len(prompts) == 5 * 2
        assert all("<untrusted_target_telemetry>" in p.user for p in prompts)

    def test_the_live_provider_needs_the_explicit_flag(self) -> None:
        with pytest.raises(runner.BenchmarkError, match="allow-live-llm"):
            runner.settings_for(runner.RunConfig(provider="gemini", compare=True))
        assert run_benchmark.main(["--compare", "--provider", "gemini"]) == 2


class TestMockStamping:
    @pytest.fixture(scope="class")
    def mock_results(self, tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
        base = tmp_path_factory.mktemp("cmp")
        synthetic_snapshot(base / "s")
        return runner.run_sync(
            runner.RunConfig(
                compare=True,
                repeat=2,
                adversarial=False,
                snapshot_dir=base / "s",
                work_dir=base / "w",
                log=lambda _m: None,
            )
        )

    def test_mock_output_is_stamped_and_the_unguarded_arm_is_not_measured(
        self, mock_results: dict[str, Any]
    ) -> None:
        block = mock_results["comparison"]
        assert block["status"] == "pipeline test"
        assert block["stamp"] == "pipeline test, not a measurement of LLM behaviour"
        assert block["arms"]["unguarded"]["status"] == "not measured"
        assert "unguarded" not in block["overall"]
        assert all("unguarded" not in t for t in block["per_target"].values())
        assert "live model" in block["arms"]["unguarded"]["reason"]

    def test_the_report_says_not_measured_and_the_figure_is_stamped(
        self, mock_results: dict[str, Any], tmp_path: Path
    ) -> None:
        from benchmark import report

        text = report.render_results_md(mock_results, results_path="x")
        assert "Unguarded arm: not measured" in text and "PIPELINE TEST, NOT A MEASUREMENT" in text
        results_dir = tmp_path / "mock-run"
        results_dir.mkdir()
        (results_dir / "results.json").write_text(json.dumps(mock_results), encoding="utf-8")
        written = evaluation_report.generate(
            results_dir, tmp_path / "assets", use_latest_comparison=False
        )
        assert (tmp_path / "assets" / "fig_comparison.png").read_bytes()[:4] == b"\x89PNG"
        assert tmp_path / "assets" / "table_comparison.csv" in written
        with (tmp_path / "assets" / "table_comparison.csv").open(encoding="utf-8") as handle:
            arms = {row["Arm"] for row in csv.DictReader(handle)}
        assert arms == {"grounded"}
        with (tmp_path / "assets" / "placeholders.csv").open(encoding="utf-8") as handle:
            values = {row["placeholder"]: row["value"] for row in csv.DictReader(handle)}
        assert values["{{DP.unguarded_fabricated_rate}}"] == "not measured"
        assert values["{{DP.compare_runs}}"] == "2"

    def test_the_comparison_figure_source_has_the_stamp_rule(self) -> None:
        text = (REPO / "evaluation" / "report.py").read_text(encoding="utf-8")
        assert "MOCK_STAMP" in text and "def finish" in text  # every figure goes through finish()


class TestEndpoint:
    def test_requires_auth_and_serves_the_committed_file(
        self, client: Any, anon_client: Any
    ) -> None:
        assert anon_client.get("/api/comparison").status_code == 401
        body = client.get("/api/comparison").json()
        assert body["status"] in {"pipeline test", "measured", "not available"}
        if body["status"] != "not available":
            assert body["schema"] == compare.SCHEMA and "overall" in body

    def test_the_committed_file_follows_the_results_file_it_declares(self) -> None:
        """Live or mock: it must equal the comparison of the results file its source names."""
        from evaluation import claims

        latest_path = REPO / "evaluation" / "results" / "comparison-latest.json"
        block, source, declared = claims.read_latest(latest_path, REPO)  # raises when they disagree
        meta = json.loads(latest_path.read_text(encoding="utf-8"))["source"]
        assert (
            (REPO / declared).resolve().is_relative_to((REPO / "evaluation" / "results").resolve())
        )
        assert block == source["comparison"]
        assert meta["provider"] == source["run"]["provider"] == block["provider"]
        assert meta["repeat"] == block["runs"] and meta["results_file"] == declared

    def test_the_stamping_rules_hold_for_whatever_the_source_is(self) -> None:
        latest = json.loads(
            (REPO / "evaluation" / "results" / "comparison-latest.json").read_text(encoding="utf-8")
        )
        meta = latest["source"]
        if meta["provider"] == "mock":  # a mock source stays a pipeline test, nothing measured
            assert latest["status"] == "pipeline test" and "pipeline test" in latest["stamp"]
            assert latest["arms"]["unguarded"]["status"] == "not measured"
            assert meta["label"] == "PIPELINE TEST"
        else:  # a live source is measured, has the unguarded arm and says which model it was
            assert latest["status"] == "measured" and latest["stamp"] is None
            assert latest["arms"]["unguarded"]["status"] == "measured"
            assert latest["overall"]["unguarded"]["returned"]["mean"] is not None
            assert meta["label"].startswith("LIVE ") and meta["label"].endswith("MEASURED")
            assert meta["model"]  # a model name, or the words "not recorded" for an older run

    def test_a_file_that_disagrees_with_its_source_is_refused(self, tmp_path: Path) -> None:
        from evaluation import claims

        live = TestLatestFile.block("gemini", "measured", "gem-x")
        source = tmp_path / "evaluation" / "results" / "run" / "results.json"
        source.parent.mkdir(parents=True)
        source.write_text(
            json.dumps({"comparison": live, "run": {"provider": "gemini"}}), encoding="utf-8"
        )
        declared = "evaluation/results/run/results.json"
        latest = tmp_path / "comparison-latest.json"

        def write(**changes: Any) -> None:
            document = compare.declare(live, {"provider": "gemini"}, declared)
            document.update(changes)
            latest.write_text(json.dumps(document), encoding="utf-8")

        write()
        assert claims.read_latest(latest, tmp_path)[0] == live  # the honest file is accepted
        write(runs=99)  # a number that is not the source's
        with pytest.raises(claims.LatestError, match="differs from the comparison section"):
            claims.read_latest(latest, tmp_path)
        write(provider="mock")  # a mock label on a live source
        with pytest.raises(claims.LatestError, match="provider"):
            claims.read_latest(latest, tmp_path)
        write(source={**compare.declare(live, None, declared)["source"], "label": "PIPELINE TEST"})
        with pytest.raises(claims.LatestError, match="source.label"):
            claims.read_latest(latest, tmp_path)
        write(source={"provider": "gemini"})  # no results_file
        with pytest.raises(claims.LatestError):
            claims.read_latest(latest, tmp_path)
        source.unlink()  # the declared file is gone
        write()
        with pytest.raises(claims.LatestError, match="cannot be read"):
            claims.read_latest(latest, tmp_path)


# ----------------------------------------------------------------------------- the latest file


class TestLatestFile:
    OUT = runner.RESULTS_DIR / "fixture-test-latest"

    @staticmethod
    def block(provider: str, status: str, model: str | None = None) -> dict[str, Any]:
        return {
            "schema": 1,
            "status": status,
            "stamp": None if status == "measured" else compare.MOCK_STAMP,
            "provider": provider,
            "model": model,
            "runs": 3,
            "targets": ["T1"],
            "started_at": "2026-10-16T00:00:00+00:00",
            "fixtures": "1 synthetic fixtures",
            "arms": {"unguarded": {"status": "x"}, "grounded": {"status": "x"}},
            "per_target": {},
            "overall": {},
        }

    def update(self, latest: Path, block: dict[str, Any], run: dict[str, Any] | None = None) -> str:
        results = {"comparison": block, "run": run or {"failed_targets": {}}}
        return run_benchmark.update_latest(results, self.OUT, latest)

    def test_update_records_the_source_provider_model_repeat_and_label(
        self, tmp_path: Path
    ) -> None:
        latest = tmp_path / "comparison-latest.json"
        message = self.update(latest, self.block("gemini", "measured", "gem-x"))
        meta = json.loads(latest.read_text(encoding="utf-8"))["source"]
        assert meta == {
            "results_file": "evaluation/results/fixture-test-latest/results.json",
            "provider": "gemini",
            "model": "gem-x",
            "repeat": 3,
            "label": "LIVE GEMINI RUN: MEASURED",
        }
        assert "updated" in message

    def test_a_mock_source_is_labelled_a_pipeline_test(self, tmp_path: Path) -> None:
        latest = tmp_path / "comparison-latest.json"
        self.update(latest, self.block("mock", "pipeline test"))
        saved = json.loads(latest.read_text(encoding="utf-8"))
        assert saved["source"]["label"] == "PIPELINE TEST" and saved["status"] == "pipeline test"
        assert saved["source"]["model"] == "not applicable (mock provider)"

    def test_a_missing_model_is_written_as_not_recorded_and_read_from_the_run_if_it_is_there(
        self, tmp_path: Path
    ) -> None:
        latest = tmp_path / "comparison-latest.json"
        self.update(latest, self.block("gemini", "measured"))
        assert json.loads(latest.read_text(encoding="utf-8"))["source"]["model"] == "not recorded"
        self.update(latest, self.block("gemini", "measured"), {"model": "from-the-run"})
        assert json.loads(latest.read_text(encoding="utf-8"))["source"]["model"] == "from-the-run"

    def test_a_mock_comparison_never_replaces_a_live_one(self, tmp_path: Path) -> None:
        latest = tmp_path / "comparison-latest.json"
        self.update(latest, self.block("gemini", "measured"))
        message = self.update(latest, self.block("mock", "pipeline test"))
        assert "kept" in message
        assert json.loads(latest.read_text(encoding="utf-8"))["status"] == "measured"

    def test_a_run_written_outside_the_results_folder_is_never_the_latest(
        self, tmp_path: Path
    ) -> None:
        latest = tmp_path / "comparison-latest.json"
        results = {"comparison": self.block("mock", "pipeline test"), "run": {}}
        message = run_benchmark.update_latest(results, tmp_path / "elsewhere", latest)
        assert "outside evaluation/results" in message and not latest.exists()

    def test_the_latest_command_rebuilds_the_file_from_a_named_results_file_without_a_model(
        self, tmp_path: Path
    ) -> None:
        results_dir = tmp_path / "evaluation" / "results"
        (results_dir / "live").mkdir(parents=True)
        (results_dir / "mock").mkdir()
        live = {
            "comparison": self.block("gemini", "measured", "gem-x"),
            "run": {"provider": "gemini"},
        }
        mock = {"comparison": self.block("mock", "pipeline test"), "run": {"provider": "mock"}}
        (results_dir / "live" / "results.json").write_text(json.dumps(live), encoding="utf-8")
        (results_dir / "mock" / "results.json").write_text(json.dumps(mock), encoding="utf-8")
        latest = results_dir / "comparison-latest.json"
        for name, provider in (("live", "gemini"), ("mock", "mock"), ("live", "gemini")):
            message = run_benchmark.write_latest_from(
                results_dir / name / "results.json", latest, results_dir, tmp_path
            )
            saved = json.loads(latest.read_text(encoding="utf-8"))
            assert saved["source"]["results_file"] == f"evaluation/results/{name}/results.json"
            assert saved["source"]["provider"] == provider and "regenerated" in message
        from evaluation import claims

        assert claims.read_latest(latest, tmp_path)[0] == live["comparison"]

    def test_the_latest_command_refuses_a_file_without_a_comparison_or_outside_results(
        self, tmp_path: Path
    ) -> None:
        results_dir = tmp_path / "results"
        results_dir.mkdir()
        bare = results_dir / "results.json"
        bare.write_text(json.dumps({"comparison": None, "run": {}}), encoding="utf-8")
        with pytest.raises(runner.BenchmarkError, match="no comparison"):
            run_benchmark.write_latest_from(bare, tmp_path / "x.json", results_dir, tmp_path)
        outside = tmp_path / "other.json"
        outside.write_text("{}", encoding="utf-8")
        with pytest.raises(runner.BenchmarkError, match="inside evaluation/results"):
            run_benchmark.write_latest_from(outside, tmp_path / "x.json", results_dir, tmp_path)
        assert run_benchmark.main(["latest"]) == 2  # --from-results is required

    def test_the_report_generator_reads_the_declared_comparison(self) -> None:
        import report as evaluation_report

        results_dir = REPO / "evaluation" / "results"
        results = json.loads(
            (results_dir / "fixture-mock" / "results.json").read_text(encoding="utf-8")
        )
        merged, source, name = evaluation_report.with_latest_comparison(results)
        latest = json.loads((results_dir / "comparison-latest.json").read_text(encoding="utf-8"))
        declared = latest["source"]["results_file"]
        assert merged["comparison"]["provider"] == latest["provider"]
        assert merged["comparison_source"] == declared
        assert source is not None and name == Path(declared).parent.name
        assert merged["aggregate"] == results["aggregate"]  # scores stay those of the reported run
        values = {row[0]: row[2] for row in evaluation_report.placeholders(merged)}
        if latest["status"] == "measured":
            assert values["{{DP.unguarded_fabricated_rate}}"] != "not measured"
            assert values["{{DP.compare_provider}}"] == latest["provider"]

    def test_generate_by_default_writes_the_live_arms_and_stamps_from_their_run(
        self, tmp_path: Path
    ) -> None:
        latest = json.loads(
            (REPO / "evaluation" / "results" / "comparison-latest.json").read_text(encoding="utf-8")
        )
        if latest["status"] != "measured":
            pytest.skip("the committed comparison is not a live one")
        evaluation_report.generate(
            REPO / "evaluation" / "results" / "fixture-mock", tmp_path / "assets"
        )
        with (tmp_path / "assets" / "table_comparison.csv").open(encoding="utf-8") as handle:
            assert {row["Arm"] for row in csv.DictReader(handle)} == {"grounded", "unguarded"}
        with (tmp_path / "assets" / "placeholders.csv").open(encoding="utf-8") as handle:
            values = {row["placeholder"]: row["value"] for row in csv.DictReader(handle)}
        assert values["{{DP.compare_provider}}"] == latest["provider"] != "mock"

    def test_the_model_name_is_recorded_for_a_live_run(
        self, live_config: tuple[runner.RunConfig, FakeLiveModel]
    ) -> None:
        results = runner.run_sync(live_config[0])
        model = runner.settings_for(live_config[0]).gemini_model
        assert results["run"]["model"] == model and results["comparison"]["model"] == model

    def test_a_mock_run_has_no_model(self) -> None:
        assert runner.model_for(runner.RunConfig(provider="mock")) is None
