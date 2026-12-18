import pytest
import yaml
from pydantic import ValidationError

from src.config import load_settings


def write_settings(tmp_path, change=None):
    data = yaml.safe_load(open("config/settings.yaml", encoding="utf-8"))
    if change:
        change(data)
    path = tmp_path / "settings.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_project_settings_load():
    settings = load_settings()
    assert settings.llm.temperature == 0
    assert settings.retrieval.top_k == 5
    assert settings.agent.max_attempts == 2


def test_typo_in_key_is_rejected(tmp_path):
    path = write_settings(tmp_path, lambda d: d["llm"].update(temprature=0))
    with pytest.raises(ValidationError):
        load_settings(path)


def test_unknown_provider_is_rejected(tmp_path):
    path = write_settings(tmp_path, lambda d: d["llm"].update(provider="gemini"))
    with pytest.raises(ValidationError):
        load_settings(path)


def test_nonzero_temperature_is_rejected(tmp_path):
    path = write_settings(tmp_path, lambda d: d["llm"].update(temperature=0.7))
    with pytest.raises(ValidationError):
        load_settings(path)


def test_prices_are_optional(tmp_path):
    path = write_settings(tmp_path, lambda d: d["llm"].update(input_usd_per_1m=2.0, output_usd_per_1m=None))
    settings = load_settings(path)
    assert settings.llm.input_usd_per_1m == 2.0
    assert settings.llm.output_usd_per_1m is None


def test_request_limits_are_required_and_positive(tmp_path):
    """D29: without an output cap and a timeout one runaway call can run for minutes."""
    assert load_settings().llm.max_output_tokens > 0
    for key, bad in [("max_output_tokens", 0), ("timeout_s", 0), ("max_retries", -1)]:
        with pytest.raises(ValidationError):
            load_settings(write_settings(tmp_path, lambda d: d["llm"].update({key: bad})))
    with pytest.raises(ValidationError):
        load_settings(write_settings(tmp_path, lambda d: d["llm"].pop("timeout_s")))
