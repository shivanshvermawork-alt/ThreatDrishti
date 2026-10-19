"""XaiProvider (xAI / Grok through the openai SDK): fake client only, never a real network call."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import openai
import pytest
from pydantic import ValidationError

from app.agent.llm.base import LLMError, LLMOutputError, LLMRequest, parse_step
from app.agent.llm.factory import make_provider
from app.agent.llm.gemini import MAX_BACKOFF, Pacer
from app.agent.llm.xai import BASE_URL, MAX_OUTPUT_TOKENS, XaiProvider, retry_delay_of
from tests.conftest import make_settings

KEY = "xai-secret-key-0123456789"
REQUEST = LLMRequest("SYSTEM TEXT", "USER TEXT", 1)
STEP = '{"thought": "ok", "actions": [], "done": true, "explanations": []}'


class Usage:
    prompt_tokens = 120
    completion_tokens = 30
    total_tokens = 150


class Message:
    def __init__(self, content: str | None) -> None:
        self.content = content


class Choice:
    def __init__(self, content: str | None, finish_reason: str = "stop") -> None:
        self.message = Message(content)
        self.finish_reason = finish_reason


class Completion:
    def __init__(
        self, content: str | None = STEP, usage: Any = Usage, finish_reason: str = "stop"
    ) -> None:
        self.choices = [Choice(content, finish_reason)]
        self.usage = usage() if isinstance(usage, type) else usage


class Response:
    """What an SDK status error carries: a status code and headers."""

    def __init__(self, status: int, headers: dict[str, str] | None = None) -> None:
        self.status_code = status
        self.headers = headers or {}
        self.request = object()


def status_error(code: int, headers: dict[str, str] | None = None, message: str = "") -> Exception:
    """A REAL openai SDK error of the right class for the status, built from a fake response."""
    classes = {
        400: openai.BadRequestError,
        401: openai.AuthenticationError,
        403: openai.PermissionDeniedError,
        404: openai.NotFoundError,
        429: openai.RateLimitError,
    }
    cls = classes.get(code, openai.InternalServerError if code >= 500 else openai.APIStatusError)
    return cls(message or f"HTTP {code}", response=Response(code, headers), body=None)  # type: ignore[arg-type]


class Completions:
    def __init__(self, outcomes: list[Any]) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[dict[str, Any]] = []

    async def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        outcome = self.outcomes.pop(0) if self.outcomes else Completion()
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


class FakeClient:
    def __init__(self, outcomes: list[Any]) -> None:
        self.completions = Completions(outcomes)
        self.chat = type("Chat", (), {"completions": self.completions})()


class Clock:
    """A fake clock: sleeping advances it, so pacing and backoff need no real waiting."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def provider(
    outcomes: list[Any], clock: Clock | None = None, **kw: Any
) -> tuple[XaiProvider, FakeClient, Clock]:
    clock = clock or Clock()
    client = FakeClient(outcomes)
    kw.setdefault("min_interval", 0)
    kw.setdefault("jitter", lambda: 0.0)
    made = XaiProvider(
        KEY, "grok-test", client=client, sleep=clock.sleep, clock=clock, pacer=Pacer(), **kw
    )
    return made, client, clock


class TestSuccess:
    async def test_request_shape_reply_and_usage(self, caplog: pytest.LogCaptureFixture) -> None:
        xai, client, _ = provider([Completion()])
        with caplog.at_level(logging.INFO, logger="threatdrishti.llm.xai"):
            reply = await xai.generate(REQUEST)
        call = client.completions.calls[0]
        assert call["model"] == "grok-test"
        assert call["messages"] == [
            {"role": "system", "content": "SYSTEM TEXT"},
            {"role": "user", "content": "USER TEXT"},
        ]
        assert call["response_format"] == {"type": "json_object"}
        assert call["temperature"] == 0.0 and call["max_completion_tokens"] == MAX_OUTPUT_TOKENS
        assert reply.text == STEP and reply.model == "grok-test"
        assert (reply.usage.input_tokens, reply.usage.output_tokens, reply.usage.total_tokens) == (
            120,
            30,
            150,
        )
        assert "input_tokens=120" in caplog.text and "output_tokens=30" in caplog.text

    async def test_a_reply_without_usage_has_none(self) -> None:
        xai, _, _ = provider([Completion(usage=None)])
        assert (await xai.generate(REQUEST)).usage is None

    async def test_the_repair_note_is_appended_to_the_user_text(self) -> None:
        xai, client, _ = provider([Completion()])
        await xai.generate(LLMRequest("S", "U", 2, repair_note="reply is not valid JSON"))
        sent = client.completions.calls[0]["messages"][1]["content"]
        assert (
            sent.startswith("U") and "reply is not valid JSON" in sent and "valid JSON only" in sent
        )

    async def test_the_reply_is_valid_for_the_loop(self) -> None:
        xai, _, _ = provider([Completion()])
        assert parse_step((await xai.generate(REQUEST)).text).done is True


class TestMalformedOutput:
    async def test_malformed_json_comes_back_as_text_and_parse_step_rejects_it(self) -> None:
        xai, _, _ = provider([Completion("this is not json")])
        reply = await xai.generate(REQUEST)  # transport succeeded; the loop validates the content
        with pytest.raises(LLMOutputError, match="not valid JSON"):
            parse_step(reply.text)

    @pytest.mark.parametrize("content", [None, "", "   \n"])
    async def test_empty_content_is_an_output_error(self, content: str | None) -> None:
        xai, _, _ = provider([Completion(content, finish_reason="length")])
        with pytest.raises(LLMOutputError, match="no text.*length"):
            await xai.generate(REQUEST)

    async def test_no_choices_is_an_output_error(self) -> None:
        response = Completion()
        response.choices = []
        xai, _, _ = provider([response])
        with pytest.raises(LLMOutputError):
            await xai.generate(REQUEST)

    async def test_a_json_array_is_rejected_by_parse_step(self) -> None:
        xai, _, _ = provider([Completion("[1, 2]")])
        with pytest.raises(LLMOutputError):
            parse_step((await xai.generate(REQUEST)).text)


class TestRetry:
    async def test_a_429_followed_by_success(self) -> None:
        xai, client, clock = provider([status_error(429), Completion()])
        assert (await xai.generate(REQUEST)).text == STEP
        assert len(client.completions.calls) == 2 and clock.sleeps == [2.0]

    async def test_retry_after_seconds_is_honoured(self) -> None:
        xai, _, clock = provider([status_error(429, {"retry-after": "37"}), Completion()])
        await xai.generate(REQUEST)
        assert clock.sleeps == [37.0]

    async def test_retry_after_ms_is_honoured(self) -> None:
        xai, _, clock = provider([status_error(429, {"retry-after-ms": "9500"}), Completion()])
        await xai.generate(REQUEST)
        assert clock.sleeps == [9.5]

    async def test_retry_after_as_a_date_is_honoured(self) -> None:
        when = format_datetime(datetime.now(UTC) + timedelta(seconds=40), usegmt=True)
        xai, _, clock = provider([status_error(503, {"Retry-After": when}), Completion()])
        await xai.generate(REQUEST)
        assert 30 <= clock.sleeps[0] <= 41

    async def test_a_short_hint_never_shortens_the_backoff_and_a_huge_one_is_capped(self) -> None:
        xai, _, clock = provider([status_error(429, {"retry-after": "0.5"}), Completion()])
        await xai.generate(REQUEST)
        assert clock.sleeps == [2.0]
        xai, _, clock = provider([status_error(429, {"retry-after": "99999"}), Completion()])
        await xai.generate(REQUEST)
        assert clock.sleeps == [300.0]

    def test_retry_delay_parsing(self) -> None:
        assert retry_delay_of(status_error(429, {"retry-after": "12"})) == 12.0
        assert retry_delay_of(status_error(429, {"retry-after": "soon"})) is None
        assert retry_delay_of(status_error(429)) is None
        assert retry_delay_of(ValueError("x")) is None
        past = format_datetime(datetime.now(UTC) - timedelta(seconds=60), usegmt=True)
        assert retry_delay_of(status_error(429, {"retry-after": past})) == 0.0

    async def test_six_retries_with_exponential_backoff_capped_at_sixty_seconds(self) -> None:
        xai, client, clock = provider([status_error(503)] * 7)
        with pytest.raises(LLMError) as info:
            await xai.generate(REQUEST)
        assert len(client.completions.calls) == 7
        assert clock.sleeps == [2.0, 4.0, 8.0, 16.0, 32.0, MAX_BACKOFF]
        assert "503" in str(info.value)

    async def test_jitter_is_added_but_never_beyond_the_cap(self) -> None:
        xai, _, clock = provider([status_error(500)] * 7, jitter=lambda: 1.0)
        with pytest.raises(LLMError):
            await xai.generate(REQUEST)
        assert clock.sleeps[:2] == [2.5, 5.0] and max(clock.sleeps) <= MAX_BACKOFF

    @pytest.mark.parametrize("code", [408, 429, 500, 502, 503, 504])
    async def test_transient_statuses_are_retried(self, code: int) -> None:
        xai, client, _ = provider([status_error(code), Completion()])
        assert (await xai.generate(REQUEST)).text
        assert len(client.completions.calls) == 2

    @pytest.mark.parametrize(
        "error",
        [
            lambda: openai.APITimeoutError(request=object()),  # type: ignore[arg-type]
            lambda: openai.APIConnectionError(message="x", request=object()),  # type: ignore[arg-type]
            lambda: TimeoutError(),
        ],
    )
    async def test_timeouts_and_connection_errors_are_retried(self, error: Any) -> None:
        xai, client, _ = provider([error(), Completion()])
        assert (await xai.generate(REQUEST)).text
        assert len(client.completions.calls) == 2

    async def test_a_call_that_never_returns_times_out_and_is_retried(self) -> None:
        class Slow(Completions):
            async def create(self, **kwargs: Any) -> Any:
                self.calls.append(kwargs)
                if len(self.calls) == 1:
                    await asyncio.sleep(3600)
                return Completion()

        xai, client, _ = provider([], timeout_s=0.01)
        client.completions = Slow([])
        client.chat = type("Chat", (), {"completions": client.completions})()
        xai._timeout_s = -4.99  # the outer wait_for becomes 0.01 s without a real wait
        assert (await xai.generate(REQUEST)).text
        assert len(client.completions.calls) == 2

    @pytest.mark.parametrize("code", [400, 401, 403, 404])
    async def test_auth_and_bad_request_errors_are_not_retried(self, code: int) -> None:
        xai, client, clock = provider([status_error(code), Completion()])
        with pytest.raises(LLMError) as info:
            await xai.generate(REQUEST)
        assert len(client.completions.calls) == 1 and clock.sleeps == []
        assert str(code) in str(info.value)

    async def test_an_unknown_error_is_not_retried(self) -> None:
        xai, client, _ = provider([ValueError("boom"), Completion()])
        with pytest.raises(LLMError):
            await xai.generate(REQUEST)
        assert len(client.completions.calls) == 1


class TestPacing:
    async def test_calls_are_at_least_the_minimum_interval_apart(self) -> None:
        xai, client, clock = provider([Completion()] * 3, min_interval=4.0)
        for _ in range(3):
            await xai.generate(REQUEST)
        assert len(client.completions.calls) == 3
        assert clock.sleeps == [4.0, 4.0]  # the first call goes straight out

    async def test_time_already_spent_counts_towards_the_interval(self) -> None:
        xai, _, clock = provider([Completion(), Completion()], min_interval=4.0)
        await xai.generate(REQUEST)
        clock.now += 3.0
        await xai.generate(REQUEST)
        assert clock.sleeps == [1.0]

    async def test_retries_are_paced_too(self) -> None:
        xai, _, clock = provider([status_error(503), Completion()], min_interval=4.0)
        await xai.generate(REQUEST)
        assert clock.sleeps == [2.0, 2.0]  # backoff 2 s, then the pacer adds the other 2 s

    async def test_instances_share_one_pacer_by_default(self) -> None:
        from app.agent.llm import xai as module

        a = XaiProvider("k", "m", client=FakeClient([]))
        b = XaiProvider("k", "m", client=FakeClient([]))
        assert a._pacer is b._pacer is module._SHARED_PACER

    async def test_xai_does_not_share_a_pacer_with_gemini(self) -> None:
        from app.agent.llm import gemini
        from app.agent.llm import xai as module

        assert module._SHARED_PACER is not gemini._SHARED_PACER


class TestTheKeyIsNeverExposed:
    async def test_not_in_errors_or_logs_even_when_the_sdk_message_contains_it(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        leaky = f"Incorrect API key provided: {KEY}. You can find your key at https://console.x.ai"
        xai, _, _ = provider([status_error(401, message=leaky)])
        with caplog.at_level(logging.DEBUG), pytest.raises(LLMError) as info:
            await xai.generate(REQUEST)
        assert KEY not in str(info.value) and KEY not in repr(info.value)
        assert KEY not in caplog.text

    async def test_not_in_retry_warnings_or_the_final_error(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        leaky = f"upstream said: bearer {KEY}"
        xai, _, _ = provider([status_error(503, message=leaky)] * 3, max_retries=2)
        with caplog.at_level(logging.DEBUG), pytest.raises(LLMError) as info:
            await xai.generate(REQUEST)
        assert "retry 1 of 2" in caplog.text
        assert KEY not in caplog.text and KEY not in str(info.value)

    async def test_not_in_the_success_log(self, caplog: pytest.LogCaptureFixture) -> None:
        xai, _, _ = provider([Completion()])
        with caplog.at_level(logging.DEBUG):
            await xai.generate(REQUEST)
        assert KEY not in caplog.text

    async def test_a_missing_key_is_a_clear_error_without_any_network_call(self) -> None:
        with pytest.raises(LLMError, match="XAI_API_KEY"):
            await XaiProvider("", "grok-test").generate(REQUEST)

    def test_the_model_name_is_required(self) -> None:
        with pytest.raises(ValueError):
            XaiProvider(KEY, "")


class TestTheRealClientIsBuiltOffline:
    """Constructing the SDK client does not touch the network; these check how it is configured."""

    def test_base_url_is_fixed_and_the_sdk_does_not_retry_on_its_own(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENAI_BASE_URL", "https://evil.example.test/v1")
        monkeypatch.setenv("OPENAI_API_KEY", "other-key")
        client = XaiProvider(KEY, "grok-test", timeout_s=30)._get_client()
        assert BASE_URL == "https://api.x.ai/v1"
        assert str(client.base_url).rstrip("/") == BASE_URL
        assert client.max_retries == 0 and client.timeout == 30
        assert client.api_key == KEY

    def test_the_client_is_created_once(self) -> None:
        xai = XaiProvider(KEY, "grok-test")
        assert xai._get_client() is xai._get_client()


class TestConfigAndFactory:
    def test_xai_needs_a_key_at_startup(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError, match="XAI_API_KEY"):
            make_settings(tmp_path, llm_provider="xai", xai_api_key="")
        settings = make_settings(tmp_path, llm_provider="xai", xai_api_key=KEY)
        assert settings.llm_provider == "xai"

    def test_an_unknown_provider_name_is_still_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError):
            make_settings(tmp_path, llm_provider="grok")

    def test_defaults_and_bounds(self, tmp_path: Path) -> None:
        settings = make_settings(tmp_path)
        assert settings.xai_api_key.get_secret_value() == ""
        assert settings.xai_model and settings.xai_max_retries == 6
        assert settings.xai_timeout_seconds == 120.0 and settings.xai_min_interval == 1.0
        for bad in ({"xai_max_retries": 11}, {"xai_timeout_seconds": 1}, {"xai_min_interval": -1}):
            with pytest.raises(ValidationError):
                make_settings(tmp_path, **bad)

    def test_the_key_is_a_secret_and_never_printed(self, tmp_path: Path) -> None:
        settings = make_settings(tmp_path, llm_provider="xai", xai_api_key=KEY)
        assert KEY not in repr(settings) and KEY not in str(settings.model_dump())

    def test_the_factory_builds_an_xai_provider_from_the_settings(self, tmp_path: Path) -> None:
        settings = make_settings(
            tmp_path,
            llm_provider="xai",
            xai_api_key=KEY,
            xai_model="grok-x",
            xai_max_retries=3,
            xai_min_interval=2.5,
        )
        fake = FakeClient([])
        made = make_provider(settings, xai_client=fake)
        assert isinstance(made, XaiProvider) and made.name == "xai"
        assert made.model == "grok-x" and made._max_retries == 3 and made._min_interval == 2.5
        assert made._client is fake

    def test_a_name_overrides_the_setting_and_gemini_and_mock_are_unchanged(
        self, tmp_path: Path
    ) -> None:
        settings = make_settings(tmp_path)
        assert make_provider(settings, name="mock").name == "mock"
        keyed = make_settings(tmp_path, xai_api_key=KEY)
        assert make_provider(keyed, name="xai", xai_client=FakeClient([])).name == "xai"
        with pytest.raises(ValueError, match="'mock', 'gemini', 'xai' or 'groq'"):
            make_provider(settings, name="nope")


class TestTheSdkIsImportedInOneModuleOnly:
    def test_openai_is_imported_only_by_the_shared_provider_module(self) -> None:
        root = Path(__file__).resolve().parents[1] / "app"
        offenders = [
            p.relative_to(root).as_posix()
            for p in root.rglob("*.py")
            if "from openai" in p.read_text(encoding="utf-8")
            or "import openai" in p.read_text(encoding="utf-8")
        ]
        assert offenders == ["agent/llm/openai_compat.py"]

    def test_the_base_url_literal_lives_only_in_xai_py(self) -> None:
        root = Path(__file__).resolve().parents[1] / "app"
        hits = [
            p.relative_to(root).as_posix()
            for p in root.rglob("*.py")
            if "api.x.ai" in p.read_text(encoding="utf-8")
        ]
        assert hits == ["agent/llm/xai.py"]

    def test_the_provider_is_registered_with_the_agent_cli(self) -> None:
        text = (Path(__file__).resolve().parents[1] / "app" / "agent" / "run.py").read_text(
            encoding="utf-8"
        )
        assert '"xai"' in text

    def test_the_example_env_has_no_real_key(self) -> None:
        env = (Path(__file__).resolve().parents[2] / ".env.example").read_text(encoding="utf-8")
        assert "XAI_API_KEY=\n" in env.replace("\r\n", "\n")
        assert json.dumps(env).count("xai-") == 0
