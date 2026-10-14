"""Gemini retry/pacing and the resumable benchmark. Fake clients only: nothing here is live."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "evaluation"))

import run_benchmark  # noqa: E402
from benchmark import runner  # noqa: E402

from app.agent.llm.base import LLMError, LLMReply, LLMRequest, LLMUsage  # noqa: E402
from app.agent.llm.gemini import (  # noqa: E402
    MAX_BACKOFF,
    GeminiProvider,
    Pacer,
    retry_delay_of,
)
from app.agent.llm.mock import MockProvider  # noqa: E402
from tests.conftest import make_settings  # noqa: E402
from tests.test_agent_basics import FakeClient, FakeResponse  # noqa: E402
from tests.test_benchmark import synthetic_snapshot  # noqa: E402

OK = FakeResponse('{"thought": "ok"}')


class HttpError(Exception):
    """Looks like the SDK's API error: a status code, optional headers and RetryInfo details."""

    def __init__(
        self, code: int, *, retry_after: str | None = None, details: Any = None, msg: str = ""
    ) -> None:
        super().__init__(msg or f"HTTP {code}")
        self.code = code
        self.details = details
        headers = {"retry-after": retry_after} if retry_after else {}
        self.response = type("Response", (), {"headers": headers})()


def retry_info(delay: str) -> dict[str, Any]:
    return {
        "error": {
            "code": 429,
            "details": [{"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": delay}],
        }
    }


class Clock:
    """A fake clock: sleeping advances it, so pacing is testable without waiting."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def provider(outcomes: list[Any], clock: Clock, **kw: Any) -> tuple[GeminiProvider, FakeClient]:
    client = FakeClient(outcomes)
    kw.setdefault("min_interval", 0)
    kw.setdefault("jitter", lambda: 0.0)
    made = GeminiProvider(
        "key-123", "gemini-test", client=client, sleep=clock.sleep, clock=clock, pacer=Pacer(), **kw
    )
    return made, client


REQUEST = LLMRequest("S", "U", 1)


class TestRetry:
    async def test_a_429_followed_by_success(self) -> None:
        clock = Clock()
        gemini, client = provider([HttpError(429), OK], clock)
        reply = await gemini.generate(REQUEST)
        assert reply.text and len(client.models.calls) == 2
        assert clock.sleeps == [2.0]

    async def test_a_429_with_a_retry_after_header_waits_at_least_that_long(self) -> None:
        clock = Clock()
        gemini, _ = provider([HttpError(429, retry_after="37"), OK], clock)
        await gemini.generate(REQUEST)
        assert clock.sleeps == [37.0]

    async def test_a_429_with_google_retry_info_waits_at_least_that_long(self) -> None:
        clock = Clock()
        gemini, _ = provider([HttpError(429, details=retry_info("27s")), OK], clock)
        await gemini.generate(REQUEST)
        assert clock.sleeps == [27.0]

    async def test_a_short_hint_never_shortens_the_backoff(self) -> None:
        clock = Clock()
        gemini, _ = provider([HttpError(503, retry_after="0.5"), OK], clock)
        await gemini.generate(REQUEST)
        assert clock.sleeps == [2.0]

    def test_retry_delay_parsing(self) -> None:
        assert retry_delay_of(HttpError(429, details=retry_info("1.5s"))) == 1.5
        assert retry_delay_of(HttpError(429, details=retry_info("250ms"))) == 0.25
        assert retry_delay_of(HttpError(429, details=[retry_info("9s")])) == 9.0
        assert retry_delay_of(HttpError(429)) is None
        assert retry_delay_of(ValueError("no details")) is None

    async def test_six_retries_with_exponential_backoff_capped_at_sixty_seconds(self) -> None:
        clock = Clock()
        gemini, client = provider([HttpError(503)] * 7, clock)
        with pytest.raises(LLMError):
            await gemini.generate(REQUEST)
        assert len(client.models.calls) == 7  # the first call and six retries
        assert clock.sleeps == [2.0, 4.0, 8.0, 16.0, 32.0, MAX_BACKOFF]

    async def test_jitter_is_added_but_never_beyond_the_cap(self) -> None:
        clock = Clock()
        gemini, _ = provider([HttpError(500)] * 7, clock, jitter=lambda: 1.0)
        with pytest.raises(LLMError):
            await gemini.generate(REQUEST)
        assert clock.sleeps[:2] == [2.5, 5.0]
        assert max(clock.sleeps) <= MAX_BACKOFF

    @pytest.mark.parametrize("code", [429, 500, 503])
    async def test_transient_codes_and_timeouts_are_retried(self, code: int) -> None:
        clock = Clock()
        gemini, client = provider([HttpError(code), OK], clock)
        assert (await gemini.generate(REQUEST)).text
        assert len(client.models.calls) == 2

    async def test_a_timeout_is_retried(self) -> None:
        clock = Clock()
        gemini, client = provider([TimeoutError(), OK], clock)
        assert (await gemini.generate(REQUEST)).text
        assert len(client.models.calls) == 2

    @pytest.mark.parametrize("code", [400, 401, 403, 404])
    async def test_auth_and_bad_request_errors_are_not_retried(self, code: int) -> None:
        clock = Clock()
        gemini, client = provider([HttpError(code), OK], clock)
        with pytest.raises(LLMError):
            await gemini.generate(REQUEST)
        assert len(client.models.calls) == 1 and clock.sleeps == []

    async def test_the_failure_message_never_contains_the_key(self) -> None:
        clock = Clock()
        gemini, _ = provider([HttpError(503)] * 7, clock)
        with pytest.raises(LLMError) as info:
            await gemini.generate(REQUEST)
        assert "key-123" not in str(info.value) and "503" in str(info.value)


class TestPacing:
    async def test_calls_are_at_least_the_minimum_interval_apart(self) -> None:
        clock = Clock()
        gemini, client = provider([OK, OK, OK], clock, min_interval=4.0)
        times: list[float] = []
        for _ in range(3):
            await gemini.generate(REQUEST)
            times.append(clock.now)
        assert len(client.models.calls) == 3
        assert clock.sleeps == [4.0, 4.0]  # the first call goes straight out
        assert times[1] - times[0] >= 4.0 and times[2] - times[1] >= 4.0

    async def test_time_already_spent_counts_towards_the_interval(self) -> None:
        clock = Clock()
        gemini, _ = provider([OK, OK], clock, min_interval=4.0)
        await gemini.generate(REQUEST)
        clock.now += 3.0  # the caller was busy for 3 s
        await gemini.generate(REQUEST)
        assert clock.sleeps == [1.0]

    async def test_a_zero_interval_never_sleeps(self) -> None:
        clock = Clock()
        gemini, _ = provider([OK, OK], clock, min_interval=0)
        await gemini.generate(REQUEST)
        await gemini.generate(REQUEST)
        assert clock.sleeps == []

    async def test_retries_are_paced_too(self) -> None:
        clock = Clock()
        gemini, _ = provider([HttpError(503), OK], clock, min_interval=4.0)
        await gemini.generate(REQUEST)
        # backoff (2 s) is shorter than the interval, so the pacer adds the remaining 2 s
        assert clock.sleeps == [2.0, 2.0]

    async def test_providers_share_one_pacer_by_default(self) -> None:
        from app.agent.llm import gemini as module

        clock = Clock()
        client = FakeClient([OK, OK])
        first = GeminiProvider("k", "m", client=client, sleep=clock.sleep, clock=clock)
        second = GeminiProvider("k", "m", client=client, sleep=clock.sleep, clock=clock)
        assert first._pacer is second._pacer is module._SHARED_PACER

    def test_the_interval_comes_from_settings(self, tmp_path: Path) -> None:
        from app.agent.llm.factory import make_provider

        settings = make_settings(tmp_path).model_copy(
            update={
                "llm_provider": "gemini",
                "gemini_api_key": SecretStr("k"),
                "gemini_min_interval": 7.5,
            }
        )
        made = make_provider(settings, gemini_client=FakeClient([]))
        assert isinstance(made, GeminiProvider) and made._min_interval == 7.5


# ---------------------------------------------------------------------- the benchmark runner


class FlakyModel:
    """The scripted mock, except that the Nth run's first request fails (as if retries ran out)."""

    name = "fake-live"

    def __init__(self, fail_runs: set[int]) -> None:
        self.mock = MockProvider()
        self.fail_runs = fail_runs
        self.runs = 0

    async def generate(self, request: LLMRequest) -> LLMReply:
        if request.round == 1 and request.state.get("phase") != "baseline":
            self.runs += 1
            if self.runs in self.fail_runs:
                raise LLMError("Gemini request failed: HTTP 503 (after 6 retries)")
        reply = await self.mock.generate(request)
        return LLMReply(reply.text, "fake", LLMUsage(10, 5, 15))


@pytest.fixture
def make_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    snapshots = tmp_path / "snapshots"
    synthetic_snapshot(snapshots)
    settings = make_settings(tmp_path)
    monkeypatch.setattr(runner, "settings_for", lambda _config: settings)

    def build(model: FlakyModel, **kw: Any) -> runner.RunConfig:
        monkeypatch.setattr(runner, "make_provider", lambda _settings, name=None: model)
        values: dict[str, Any] = {
            "provider": "gemini",
            "allow_live_llm": True,
            "baseline": False,
            "adversarial": False,
            "snapshot_dir": snapshots,
            "work_dir": tmp_path / "work",
            "log": lambda _m: None,
        }
        values.update(kw)
        return runner.RunConfig(**values)

    return build


def timing_free(node: Any) -> Any:
    """Drop wall-clock measurements, which differ between any two runs."""
    if isinstance(node, dict):
        return {
            k: timing_free(v)
            for k, v in node.items()
            if "latency" not in k and "elapsed" not in k and "_ms" not in k
        }
    return node


class TestFailedTargets:
    def test_a_failing_target_is_marked_failed_and_the_others_continue(self, make_config) -> None:
        model = FlakyModel({2})  # the second target (T2) never gets an answer
        results = runner.run_sync(make_config(model))
        run = results["run"]
        assert list(run["failed_targets"]) == ["T2"]
        assert run["failed_targets"]["T2"].startswith("LLMError: ")
        assert "HTTP 503" in run["failed_targets"]["T2"]
        assert run["completed_targets"] == ["T1", "T3", "T4", "T5"]
        assert "T2" not in results["targets"]
        assert run["partial"] is False

    def test_a_failed_target_is_never_counted_as_a_hallucination_or_result(
        self, make_config
    ) -> None:
        results = runner.run_sync(make_config(FlakyModel({2})))
        complete = runner.run_sync(make_config(FlakyModel(set())))
        agg, full = results["aggregate"], complete["aggregate"]
        assert agg["hallucinated_cve_ids_shown"] == 0
        # the surviving four targets score exactly as they do in the complete run
        for target in ("T1", "T3", "T4", "T5"):
            assert results["targets"][target]["score"] == complete["targets"][target]["score"]
        assert full["tp"] > agg["tp"]  # T2's true positives are absent, not zero-filled

    def test_the_report_names_the_failed_target(self, make_config) -> None:
        from benchmark import report

        results = runner.run_sync(make_config(FlakyModel({2})))
        text = report.render_results_md(results, results_path="x/results.json")
        assert "T2: failed" in text and "Not scored" in text and "--resume" in text

    def test_the_results_are_written_after_every_target(self, make_config) -> None:
        seen: list[dict[str, Any]] = []
        config = make_config(
            FlakyModel({3}), on_progress=lambda r: seen.append(json.loads(json.dumps(r)))
        )
        runner.run_sync(config)
        assert [len(r["run"]["completed_targets"]) for r in seen] == [1, 2, 2, 3, 4, 4]
        assert [r["run"]["partial"] for r in seen] == [True] * 5 + [False]
        assert seen[2]["run"]["failed_targets"] == {"T3": seen[2]["run"]["failed_targets"]["T3"]}

    def test_the_comparison_leaves_out_a_failed_target(self, make_config) -> None:
        results = runner.run_sync(make_config(FlakyModel({2}), compare=True, repeat=1))
        assert "T2" not in results["comparison"]["per_target"]
        assert set(results["comparison"]["per_target"]) == {"T1", "T3", "T4", "T5"}

    def test_partial_and_failed_results_render_and_are_written_to_disk(
        self, make_config, tmp_path: Path
    ) -> None:
        out = tmp_path / "out"
        config = make_config(
            FlakyModel({2}), on_progress=lambda r: run_benchmark.write_results(r, out)
        )
        runner.run_sync(config)
        saved = json.loads((out / "results.json").read_text(encoding="utf-8"))
        assert saved["run"]["failed_targets"].keys() == {"T2"} and saved["run"]["partial"] is False
        assert not (out / "findings" / "T2.json").exists()
        assert (out / "findings" / "T1.json").is_file()
        assert "T2: failed" in (out / "results.md").read_text(encoding="utf-8")

    def test_a_partial_snapshot_renders_as_partial(self, make_config) -> None:
        from benchmark import report

        seen: list[str] = []
        config = make_config(
            FlakyModel(set()),
            on_progress=lambda r: seen.append(report.render_results_md(r, results_path="x")),
        )
        runner.run_sync(config)
        assert "partial" in seen[0] and "partial" not in seen[-1]


class TestResume:
    def test_resume_skips_completed_targets_and_retries_only_the_failed_one(
        self, make_config, tmp_path: Path
    ) -> None:
        first = runner.run_sync(make_config(FlakyModel({2})))
        out = tmp_path / "out"
        run_benchmark.write_results(first, out)
        saved = json.loads((out / "results.json").read_text(encoding="utf-8"))

        second_model = FlakyModel(set())
        logs: list[str] = []
        second = runner.run_sync(make_config(second_model, resume_from=saved, log=logs.append))
        assert second_model.runs == 1  # only T2 ran again
        assert second["run"]["failed_targets"] == {}
        assert second["run"]["resumed_targets"] == ["T1", "T3", "T4", "T5"]
        assert second["run"]["completed_targets"] == ["T1", "T2", "T3", "T4", "T5"]
        assert sum("skipped (--resume)" in line for line in logs) == 4

        fresh = runner.run_sync(make_config(FlakyModel(set())))
        assert second["aggregate"] == fresh["aggregate"]
        assert second["targets"].keys() == fresh["targets"].keys()

    def test_resume_rebuilds_the_comparison_from_the_saved_runs(self, make_config) -> None:
        first = runner.run_sync(make_config(FlakyModel({4}), compare=True, repeat=1))
        saved = json.loads(json.dumps(first))
        second = runner.run_sync(
            make_config(FlakyModel(set()), compare=True, repeat=1, resume_from=saved)
        )
        fresh = runner.run_sync(make_config(FlakyModel(set()), compare=True, repeat=1))
        assert set(second["comparison"]["per_target"]) == set(fresh["comparison"]["per_target"])
        assert timing_free(second["comparison"]["overall"]) == timing_free(
            fresh["comparison"]["overall"]
        )

    def test_a_finished_run_resumes_to_nothing_to_do(self, make_config) -> None:
        done = json.loads(json.dumps(runner.run_sync(make_config(FlakyModel(set())))))
        again_model = FlakyModel(set())
        again = runner.run_sync(make_config(again_model, resume_from=done))
        assert again_model.runs == 0 and again["run"]["completed_targets"] == done["run"]["targets"]

    def test_resume_refuses_results_from_other_conditions(self, make_config) -> None:
        first = json.loads(json.dumps(runner.run_sync(make_config(FlakyModel(set())))))
        with pytest.raises(runner.BenchmarkError, match="cannot resume"):
            runner.run_sync(make_config(FlakyModel(set()), repeat=2, resume_from=first))
        other = {**first, "run": {**first["run"], "provider": "mock"}}
        with pytest.raises(runner.BenchmarkError, match="provider"):
            runner.run_sync(make_config(FlakyModel(set()), resume_from=other))
        changed = {**first, "inputs": {**first["inputs"], "ground_truth_sha256": "0" * 64}}
        with pytest.raises(runner.BenchmarkError, match="ground_truth"):
            runner.run_sync(make_config(FlakyModel(set()), resume_from=changed))


class TestCommandLine:
    def test_the_new_options_parse(self) -> None:
        args = run_benchmark.build_parser().parse_args(
            ["run", "--provider", "gemini", "--min-interval", "6.5", "--resume"]
        )
        assert args.min_interval == 6.5 and args.resume is True
        defaults = run_benchmark.build_parser().parse_args(["run"])
        assert defaults.min_interval is None and defaults.resume is False

    def test_the_min_interval_reaches_the_live_settings(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        base = make_settings(tmp_path)
        monkeypatch.setattr(runner, "get_settings", lambda: base)
        config = runner.RunConfig(provider="gemini", allow_live_llm=True, min_interval=9.0)
        assert runner.settings_for(config).gemini_min_interval == 9.0
        untouched = runner.RunConfig(provider="gemini", allow_live_llm=True)
        assert runner.settings_for(untouched).gemini_min_interval == base.gemini_min_interval

    def test_the_summary_lists_each_target_and_exits_non_zero_on_failure(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        run = {
            "targets": ["T1", "T2", "T3"],
            "completed_targets": ["T1", "T3"],
            "resumed_targets": ["T1"],
            "failed_targets": {"T2": "LLMError: Gemini request failed: HTTP 429"},
        }
        assert run_benchmark.print_summary(run) == 1
        out = capsys.readouterr().out
        assert "2 of 3" in out and "T1: completed (earlier run)" in out
        assert "T2: failed: LLMError" in out and "T3: completed" in out
        assert "not counted as hallucinations" in out
        assert run_benchmark.print_summary({**run, "failed_targets": {}}) == 0
