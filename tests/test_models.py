"""Starter model registration and provider request compatibility."""

from decimal import Decimal

import pytest
from pydantic_ai.models import infer_model
from pydantic_ai.models.anthropic import AnthropicModel
from pydantic_ai.models.openai import OpenAIResponsesModel
from pydantic_ai.usage import RunUsage
from sqlalchemy import select

from sleeper_service.cli.main import _seed_models
from sleeper_service.db.models import Model
from sleeper_service.db.session import get_sessionmaker
from sleeper_service.runtime.providers import build_model, validate_model_registration
from sleeper_service.runtime.runner import _calc_cost


async def test_seed_models_registers_starter_models_once():
    await _seed_models()
    async with get_sessionmaker()() as db:
        first = {row.id for row in await db.scalars(select(Model))}
    await _seed_models()
    async with get_sessionmaker()() as db:
        rows = list(await db.scalars(select(Model)))
    assert {row.id for row in rows} == first
    registered = {(row.provider, row.name): row.model_string for row in rows}
    for provider, name in (
        ("openai", "gpt-6-sol"),
        ("openai", "gpt-6-astra"),
        ("openai", "gpt-6-luna"),
        ("openai", "gpt-6-terra"),
        ("anthropic", "claude-opus-5-5"),
        ("anthropic", "claude-opus-5-6"),
        ("anthropic", "claude-sonnet-5-5"),
        ("anthropic", "claude-sonnet-5-6"),
        ("anthropic", "claude-haiku-5-5"),
        ("anthropic", "claude-fable-5-1"),
        ("anthropic", "claude-fable-5-2"),
        ("google", "gemini-3.8-flash"),
        ("google", "gemini-3.5-flash-lite"),
        ("google", "gemini-3.1-pro-preview"),
        ("google", "gemini-4-argon"),
        ("google", "gemini-4-hydrogen"),
        ("google", "gemini-4-neon"),
        ("google", "gemini-decision-1"),
    ):
        assert registered[provider, name] == f"{provider}:{name}"
        assert validate_model_registration(provider, registered[provider, name]) is None
    for name in ("glm-5.3", "glm-5.3-flash", "glm-5.4"):
        assert registered["openrouter", name] == f"openrouter:z-ai/{name}"
        assert validate_model_registration("openrouter", registered["openrouter", name]) is None


@pytest.mark.filterwarnings("error:`ModelProfile` key")
@pytest.mark.parametrize("name", ["gpt-6-sol", "gpt-6-astra", "gpt-6-luna", "gpt-6-terra"])
@pytest.mark.parametrize("scoped_key", [None, "scoped-key"])
def test_gpt6_uses_responses_with_scoped_or_environment_credentials(monkeypatch, name, scoped_key):
    monkeypatch.setenv("OPENAI_API_KEY", "environment-key")
    model = infer_model(build_model(f"openai:{name}", scoped_key))
    assert isinstance(model, OpenAIResponsesModel)
    assert model.model_name == name
    assert model.client.api_key == (scoped_key or "environment-key")
    assert model.profile["openai_supports_reasoning"]
    assert model.profile["thinking_enabled_by_default"]
    assert model.profile["openai_supports_encrypted_reasoning_content"]
    assert model.profile["openai_supports_phase"]
    assert model.profile["thinking_always_enabled"] == (name == "gpt-6-astra")
    assert model.profile["openai_supports_reasoning_effort_none"] == (name != "gpt-6-astra")


@pytest.mark.filterwarnings("error:`ModelProfile` key")
@pytest.mark.parametrize("name", ["claude-opus-5-5", "claude-opus-5-6", "claude-sonnet-5-6"])
@pytest.mark.parametrize("scoped_key", [None, "scoped-key"])
def test_claude_uses_native_output_without_forced_tools(monkeypatch, name, scoped_key):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "environment-key")
    model = infer_model(build_model(f"anthropic:{name}", scoped_key))
    assert isinstance(model, AnthropicModel)
    assert model.model_name == name
    assert model.client.api_key == (scoped_key or "environment-key")
    assert model.profile["default_structured_output_mode"] == "native"
    assert model.profile["supports_json_schema_output"]
    assert model.profile["thinking_always_enabled"]
    assert not model.profile["supports_forced_tool_choice"]
    assert model.profile["anthropic_binds_thinking_blocks"]
    assert model.profile["anthropic_supports_fast_speed"] == (name == "claude-opus-5-5")


@pytest.mark.parametrize(
    ("name", "expected"),
    [("claude-opus-5-6", Decimal("24")), ("claude-sonnet-5-6", Decimal("12"))],
)
def test_claude_56_cost_counts_toward_spending_limits(name, expected):
    usage = RunUsage(input_tokens=1_000_000, output_tokens=1_000_000)
    assert _calc_cost(usage, name) == (expected, True)
