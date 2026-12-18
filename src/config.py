"""Load and check config/settings.yaml.

Every section is a Pydantic model with extra="forbid", so a typo in the YAML (for example
`temprature: 0`) stops the program instead of being silently ignored.

Usage:
    from src.config import load_settings
    settings = load_settings()
    settings.llm.model, settings.retrieval.top_k, settings.agent.max_attempts, settings.l2.max_timeline_events
"""
from pathlib import Path
from typing import Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field

SETTINGS_FILE = Path("config/settings.yaml")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LLMSettings(Strict):
    provider: Literal["openai", "xai"]
    model: str
    temperature: Literal[0]                       # the plan fixes temperature 0
    input_usd_per_1m: Optional[float] = Field(default=None, ge=0)
    output_usd_per_1m: Optional[float] = Field(default=None, ge=0)
    max_output_tokens: int = Field(gt=0)          # per request, so one runaway call is bounded (D29)
    timeout_s: float = Field(gt=0)                # per HTTP request
    max_retries: int = Field(ge=0)                # the client's own retries of failed requests
    max_call_s: float = Field(gt=0)               # total time for one call, retries included (D66)


class RetrievalSettings(Strict):
    top_k: int = Field(gt=0)
    embedding_model: str
    procedures: bool                              # D67: fuse the procedure-example index


class AgentSettings(Strict):
    max_raw_log_chars: int = Field(gt=0)
    max_attempts: int = Field(ge=1)
    samples: int = Field(ge=1)                    # self-consistency (D65, D66)
    host_context: Literal["off", "on", "empty"]   # D70
    context_window_minutes: int = Field(gt=0)
    max_context_events: int = Field(gt=0)
    context_command_chars: int = Field(gt=0)
    severity_rubric: bool                         # D74: l1-prompt-v3 (needs host_context on/empty)


class L2Settings(Strict):
    timeline_window_minutes: int = Field(gt=0)
    max_timeline_events: int = Field(gt=0)
    timeline_command_chars: int = Field(gt=0)


class PathSettings(Strict):
    unified: str
    index: str
    mitre: str
    results: str


class Settings(Strict):
    llm: LLMSettings
    retrieval: RetrievalSettings
    agent: AgentSettings
    l2: L2Settings
    paths: PathSettings


def load_settings(path=SETTINGS_FILE):
    """Read the YAML file and return a checked Settings object."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return Settings(**data)
