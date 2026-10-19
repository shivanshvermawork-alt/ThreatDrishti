"""GroqProvider (Groq via the shared OpenAI-compatible provider): fake client only, no network."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import openai
import pytest
from pydantic import ValidationError

from app.agent.llm.base import LLMError, LLMOutputError, LLMRequest, parse_step
from app.agent.llm.factory import make_provider
from app.agent.llm.gemini import MAX_BACKOFF, Pacer
from app.agent.llm.groq import BASE_URL, DEFAULT_MIN_INTERVAL, GroqProvider
from app.agent.llm.openai_compat import (
    MAX_OUTPUT_TOKENS,
    OpenAICompatibleProvider,
    retry_delay_of,
)
from app.agent.llm.xai import XaiProvider
from tests.conftest import make_settings
from tests.test_xai import STEP, Clock, Completion, FakeClient, Response

KEY = "gsk_secret_key_0123456789abcdef"
REQUEST = LLMRequest("SYSTEM TEXT", "USER TEXT", 1)
LIMIT_MESSAGE = (
    "Rate limit reached for model `llama-3.3-70b-versatile` in organization `org_x` service tier "
    "`on_demand` on tokens per minute (TPM): Limit 12000, Used 11900, Requested 3000. "
    "Please try again in {wait}. Need more tokens? Upgrade to Dev Tier today."
)


def groq_error(
    code: int,
    headers: dict[str, str] | None = None,
    message: str = "",
    body: Any = None,
) -> Exception:
    """A REAL openai SDK error (class chosen by status), built from a fake response."""
    classes = {
        400: openai.BadRequestError,
        401: openai.AuthenticationError,
        403: openai.PermissionDeniedError,
        404: openai.NotFoundError,
        413: openai.APIStatusError,
        429: openai.RateLimitError,
    }
    cls = classes.get(code, openai.InternalServerError if code >= 500 else openai.APIStatusError)
    return cls(message or f"HTTP {code}", response=Response(code, headers), body=body)  # type: ignore[arg-type]


def provider(
    outcomes: list[Any], clock: Clock | None = None, **kw: Any
) -> tuple[GroqProvider, FakeClient, Clock]:
    clock = clock or Clock()
    client = FakeClient(outcomes)
    kw.setdefault("min_interval", 0)
    kw.setdefault("jitter", lambda: 0.0)
    made = GroqProvider(
        KEY, "llama-test", client=client, sleep=clock.sleep, clock=clock, pacer=Pacer(), **kw
    )
    return made, client, clock


class TestSuccess:
    async def test_request_shape_reply_and_usage(self, caplog: pytest.LogCaptureFixture) -> None:
        groq, client, _ = provider([Completion()])
        with caplog.at_level(logging.INFO, logger="threatdrishti.llm.groq"):
            reply = await groq.generate(REQUEST)
        call = client.completions.calls[0]
        assert call["model"] == "llama-test"
        assert call["messages"] == [
            {"role": "system", "content": "SYSTEM TEXT"},
            {"role": "user", "content": "USER TEXT"},
        ]
        assert call["response_format"] == {"type": "json_object"}
        assert call["temperature"] == 0.0 and call["max_completion_tokens"] == MAX_OUTPUT_TOKENS
        for unsupported in ("logprobs", "logit_bias", "top_logprobs", "n", "tools", "stream"):
            assert unsupported not in call  # Groq rejects some of these; the agent never sends them
        assert reply.text == STEP and reply.model == "llama-test"
        usage = reply.usage
        assert (usage.input_tokens, usage.output_tokens, usage.total_tokens) == (120, 30, 150)
        assert "groq usage model=llama-test input_tokens=120" in caplog.text

    async def test_the_repair_note_is_appended(self) -> None:
        groq, client, _ = provider([Completion()])
        await groq.generate(LLMRequest("S", "U", 2, repair_note="reply is not valid JSON"))
        sent = client.completions.calls[0]["messages"][1]["content"]
        assert "reply is not valid JSON" in sent and "valid JSON only" in sent

    async def test_the_prompt_asks_for_json_as_groq_requires_in_json_mode(self) -> None:
        from app.agent.llm.base import STEP_SCHEMA_HINT

        assert "JSON" in STEP_SCHEMA_HINT  # JSON object mode needs the prompt to say so


class TestMalformedOutput:
    async def test_malformed_json_is_rejected_by_parse_step(self) -> None:
        groq, _, _ = provider([Completion("Sure! here you go: {oops")])
        reply = await groq.generate(REQUEST)
        with pytest.raises(LLMOutputError, match="not valid JSON"):
            parse_step(reply.text)

    @pytest.mark.parametrize("content", [None, "", "  "])
    async def test_empty_content_is_an_output_error_that_names_groq(
        self, content: str | None
    ) -> None:
        groq, _, _ = provider([Completion(content, finish_reason="length")])
        with pytest.raises(LLMOutputError, match="Groq returned no text.*length"):
            await groq.generate(REQUEST)


class TestRetry:
    async def test_a_429_followed_by_success(self) -> None:
        groq, client, clock = provider([groq_error(429), Completion()])
        assert (await groq.generate(REQUEST)).text == STEP
        assert len(client.completions.calls) == 2 and clock.sleeps == [2.0]

    async def test_the_retry_after_header_of_a_429_is_honoured(self) -> None:
        groq, _, clock = provider([groq_error(429, {"retry-after": "23"}), Completion()])
        await groq.generate(REQUEST)
        assert clock.sleeps == [23.0]

    async def test_a_wait_named_only_in_the_message_is_honoured(self) -> None:
        body = {"error": {"message": LIMIT_MESSAGE.format(wait="7.66s"), "type": "tokens"}}
        groq, _, clock = provider([groq_error(429, body=body), Completion()])
        await groq.generate(REQUEST)
        assert clock.sleeps == [7.66]

    @pytest.mark.parametrize(
        ("wait", "seconds"),
        [("850ms", 2.0), ("12.5s", 12.5), ("1m30.5s", 90.5), ("2m5s", 125.0), ("1h", 300.0)],
    )
    async def test_message_waits_in_groqs_formats(self, wait: str, seconds: float) -> None:
        body = {"error": {"message": LIMIT_MESSAGE.format(wait=wait)}}
        groq, _, clock = provider([groq_error(429, body=body), Completion()])
        await groq.generate(REQUEST)
        assert clock.sleeps == [seconds]  # never below the backoff (2 s), never above 300 s

    async def test_the_header_wins_over_the_message(self) -> None:
        body = {"error": {"message": LIMIT_MESSAGE.format(wait="50s")}}
        groq, _, clock = provider([groq_error(429, {"retry-after": "11"}, body=body), Completion()])
        await groq.generate(REQUEST)
        assert clock.sleeps == [11.0]

    def test_retry_delay_parsing(self) -> None:
        assert retry_delay_of(groq_error(429, {"retry-after": "5"})) == 5.0
        assert retry_delay_of(groq_error(429)) is None
        body = {"error": {"message": "no hint here"}}
        assert retry_delay_of(groq_error(429, body=body)) is None
        assert retry_delay_of(groq_error(429, message="please try again in 3s")) == 3.0

    async def test_a_daily_limit_message_without_a_number_is_just_backoff(self) -> None:
        body = {"error": {"message": "Rate limit reached on requests per day (RPD)."}}
        groq, _, clock = provider([groq_error(429, body=body), Completion()])
        await groq.generate(REQUEST)
        assert clock.sleeps == [2.0]

    async def test_six_retries_with_backoff_capped_at_sixty_seconds(self) -> None:
        groq, client, clock = provider([groq_error(503)] * 7)
        with pytest.raises(LLMError) as info:
            await groq.generate(REQUEST)
        assert len(client.completions.calls) == 7
        assert clock.sleeps == [2.0, 4.0, 8.0, 16.0, 32.0, MAX_BACKOFF]
        assert "Groq request failed" in str(info.value) and "503" in str(info.value)

    @pytest.mark.parametrize("code", [408, 429, 500, 502, 503, 504])
    async def test_transient_statuses_are_retried(self, code: int) -> None:
        groq, client, _ = provider([groq_error(code), Completion()])
        assert (await groq.generate(REQUEST)).text
        assert len(client.completions.calls) == 2

    async def test_timeouts_and_connection_errors_are_retried(self) -> None:
        for error in (
            openai.APITimeoutError(request=object()),  # type: ignore[arg-type]
            openai.APIConnectionError(message="x", request=object()),  # type: ignore[arg-type]
            TimeoutError(),
        ):
            groq, client, _ = provider([error, Completion()])
            assert (await groq.generate(REQUEST)).text
            assert len(client.completions.calls) == 2

    @pytest.mark.parametrize("code", [400, 401, 403, 404, 413])
    async def test_auth_and_bad_request_errors_are_not_retried(self, code: int) -> None:
        groq, client, clock = provider([groq_error(code), Completion()])
        with pytest.raises(LLMError) as info:
            await groq.generate(REQUEST)
        assert len(client.completions.calls) == 1 and clock.sleeps == []
        assert str(code) in str(info.value)


class TestPacing:
    async def test_calls_are_at_least_the_minimum_interval_apart(self) -> None:
        groq, client, clock = provider([Completion()] * 3, min_interval=4.0)
        for _ in range(3):
            await groq.generate(REQUEST)
        assert len(client.completions.calls) == 3 and clock.sleeps == [4.0, 4.0]

    async def test_the_default_interval_is_groqs_own(self) -> None:
        assert DEFAULT_MIN_INTERVAL == 2.0
        assert GroqProvider(KEY, "m", client=FakeClient([]))._min_interval == 2.0
        assert XaiProvider(KEY, "m", client=FakeClient([]))._min_interval == 1.0

    async def test_each_vendor_has_its_own_shared_pacer(self) -> None:
        from app.agent.llm import gemini
        from app.agent.llm import groq as groq_module
        from app.agent.llm import xai as xai_module

        a = GroqProvider(KEY, "m", client=FakeClient([]))
        b = GroqProvider(KEY, "m", client=FakeClient([]))
        assert a._pacer is b._pacer is groq_module._SHARED_PACER
        assert groq_module._SHARED_PACER is not xai_module._SHARED_PACER
        assert groq_module._SHARED_PACER is not gemini._SHARED_PACER


class TestTheKeyIsNeverExposed:
    async def test_not_in_errors_or_logs_even_when_the_sdk_message_contains_it(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        body = {"error": {"message": f"Invalid API Key: {KEY}", "type": "invalid_request_error"}}
        groq, _, _ = provider([groq_error(401, message=f"Invalid API Key {KEY}", body=body)])
        with caplog.at_level(logging.DEBUG), pytest.raises(LLMError) as info:
            await groq.generate(REQUEST)
        assert KEY not in str(info.value) and KEY not in repr(info.value)
        assert KEY not in caplog.text

    async def test_not_in_retry_warnings_even_if_a_rate_limit_message_echoes_it(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        body = {"error": {"message": f"{KEY} hit a limit. Please try again in 1s."}}
        groq, _, _ = provider([groq_error(429, body=body)] * 3, max_retries=2)
        with caplog.at_level(logging.DEBUG), pytest.raises(LLMError) as info:
            await groq.generate(REQUEST)
        assert "retry 1 of 2" in caplog.text
        assert KEY not in caplog.text and KEY not in str(info.value)

    async def test_not_in_the_success_log(self, caplog: pytest.LogCaptureFixture) -> None:
        groq, _, _ = provider([Completion()])
        with caplog.at_level(logging.DEBUG):
            await groq.generate(REQUEST)
        assert KEY not in caplog.text

    async def test_a_missing_key_names_the_groq_setting(self) -> None:
        with pytest.raises(LLMError, match="GROQ_API_KEY"):
            await GroqProvider("", "llama-test").generate(REQUEST)

    def test_the_model_name_is_required(self) -> None:
        with pytest.raises(ValueError, match="Groq"):
            GroqProvider(KEY, "")


class TestTheBaseUrlIsFixed:
    def test_it_is_groqs_url_and_cannot_be_redirected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for name in ("OPENAI_BASE_URL", "GROQ_BASE_URL", "OPENAI_API_BASE", "OPENAI_API_KEY"):
            monkeypatch.setenv(name, "https://evil.example.test/v1")
        client = GroqProvider(KEY, "llama-test", timeout_s=30)._get_client()
        assert BASE_URL == "https://api.groq.com/openai/v1"
        assert str(client.base_url).rstrip("/") == BASE_URL
        assert client.max_retries == 0 and client.timeout == 30 and client.api_key == KEY

    def test_there_is_no_way_to_pass_a_base_url(self) -> None:
        with pytest.raises(TypeError):
            GroqProvider(KEY, "m", base_url="https://evil.example.test/v1")  # type: ignore[call-arg]
        with pytest.raises(TypeError):
            XaiProvider(KEY, "m", base_url="https://evil.example.test/v1")  # type: ignore[call-arg]

    def test_each_vendor_class_carries_its_own_fixed_url(self) -> None:
        assert GroqProvider.base_url == "https://api.groq.com/openai/v1"
        assert XaiProvider.base_url == "https://api.x.ai/v1"
        assert GroqProvider.base_url != XaiProvider.base_url
        for cls in (GroqProvider, XaiProvider):
            assert issubclass(cls, OpenAICompatibleProvider)
            assert cls.base_url.startswith("https://")

    def test_the_url_literals_live_in_their_vendor_module_only(self) -> None:
        root = Path(__file__).resolve().parents[1] / "app"
        hits = [
            p.relative_to(root).as_posix()
            for p in root.rglob("*.py")
            if "api.groq.com" in p.read_text(encoding="utf-8")
        ]
        assert hits == ["agent/llm/groq.py"]


class TestConfigAndFactory:
    def test_groq_needs_a_key_at_startup(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError, match="GROQ_API_KEY"):
            make_settings(tmp_path, llm_provider="groq", groq_api_key="")
        assert make_settings(tmp_path, llm_provider="groq", groq_api_key=KEY).llm_provider == "groq"

    def test_the_other_providers_still_validate(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError, match="XAI_API_KEY"):
            make_settings(tmp_path, llm_provider="xai", xai_api_key="")
        with pytest.raises(ValidationError, match="GEMINI_API_KEY"):
            make_settings(tmp_path, llm_provider="gemini", gemini_api_key="")
        with pytest.raises(ValidationError):
            make_settings(tmp_path, llm_provider="llama")

    def test_defaults_and_bounds(self, tmp_path: Path) -> None:
        settings = make_settings(tmp_path)
        assert settings.groq_api_key.get_secret_value() == ""
        assert settings.groq_model == "llama-3.3-70b-versatile"
        assert settings.groq_max_retries == 6 and settings.groq_min_interval == 2.0
        assert settings.groq_timeout_seconds == 60.0
        for bad in (
            {"groq_max_retries": 11},
            {"groq_timeout_seconds": 1},
            {"groq_min_interval": -1},
        ):
            with pytest.raises(ValidationError):
                make_settings(tmp_path, **bad)

    def test_the_key_is_a_secret(self, tmp_path: Path) -> None:
        settings = make_settings(tmp_path, llm_provider="groq", groq_api_key=KEY)
        assert KEY not in repr(settings) and KEY not in str(settings.model_dump())

    def test_the_factory_builds_a_groq_provider_from_the_settings(self, tmp_path: Path) -> None:
        settings = make_settings(
            tmp_path,
            llm_provider="groq",
            groq_api_key=KEY,
            groq_model="openai/gpt-oss-20b",
            groq_max_retries=3,
            groq_min_interval=5.0,
        )
        fake = FakeClient([])
        made = make_provider(settings, groq_client=fake)
        assert isinstance(made, GroqProvider) and made.name == "groq"
        assert made.model == "openai/gpt-oss-20b" and made._max_retries == 3
        assert made._min_interval == 5.0 and made._client is fake

    def test_a_name_selects_groq_and_the_others_are_unchanged(self, tmp_path: Path) -> None:
        keyed = make_settings(tmp_path, groq_api_key=KEY, xai_api_key=KEY)
        assert make_provider(keyed, name="groq", groq_client=FakeClient([])).name == "groq"
        assert make_provider(keyed, name="xai", xai_client=FakeClient([])).name == "xai"
        assert make_provider(keyed, name="mock").name == "mock"

    def test_the_agent_cli_and_the_benchmarks_accept_groq(self) -> None:
        root = Path(__file__).resolve().parents[2]
        for relative in (
            "backend/app/agent/run.py",
            "evaluation/run_benchmark.py",
            "evaluation/run_real_sites.py",
        ):
            text = (root / relative).read_text(encoding="utf-8")
            assert '"groq"' in text, relative

    def test_the_model_name_is_recorded_in_the_results_metadata(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys

        root = Path(__file__).resolve().parents[2]
        sys.path.insert(0, str(root / "evaluation"))
        from benchmark import runner

        settings = make_settings(tmp_path, groq_model="m-groq", xai_model="m-xai")
        monkeypatch.setattr(runner, "settings_for", lambda _config: settings)
        assert runner.model_for(runner.RunConfig(provider="groq")) == "m-groq"
        assert runner.model_for(runner.RunConfig(provider="xai")) == "m-xai"
        assert runner.model_for(runner.RunConfig(provider="mock")) is None

    def test_the_example_env_has_the_groq_settings_and_no_key(self) -> None:
        env = (Path(__file__).resolve().parents[2] / ".env.example").read_text(encoding="utf-8")
        env = env.replace("\r\n", "\n")
        for name in (
            "GROQ_API_KEY=\n",
            "GROQ_MODEL=",
            "GROQ_TIMEOUT_SECONDS=",
            "GROQ_MAX_RETRIES=",
            "GROQ_MIN_INTERVAL=",
        ):
            assert name in env, name
        assert "gsk_" not in env


class TestTheSdkIsImportedInOnePlace:
    def test_only_the_shared_module_imports_openai(self) -> None:
        root = Path(__file__).resolve().parents[1] / "app"
        offenders = [
            p.relative_to(root).as_posix()
            for p in root.rglob("*.py")
            if "from openai" in p.read_text(encoding="utf-8")
            or "import openai" in p.read_text(encoding="utf-8")
        ]
        assert offenders == ["agent/llm/openai_compat.py"]

    def test_the_vendor_modules_only_name_the_vendor(self) -> None:
        for name in ("xai", "groq"):
            text = (
                Path(__file__).resolve().parents[1] / "app" / "agent" / "llm" / f"{name}.py"
            ).read_text(encoding="utf-8")
            assert "AsyncOpenAI" not in text.replace("``AsyncOpenAI``", "")
            assert "asyncio.wait_for" not in text  # no second copy of the call/retry logic
