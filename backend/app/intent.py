from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

INTENT_PATH = Path(__file__).resolve().parents[2] / "cluster" / "intent.yaml"


class IntendedFlow(BaseModel):
    source: str = Field(alias="from")
    target: str = Field(alias="to")
    port: int


@lru_cache
def load_intent(path: Path = INTENT_PATH) -> tuple[IntendedFlow, ...]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return tuple(IntendedFlow(**flow) for flow in data.get("flows", []))


def is_intended(source: str, target: str, port: int, intent=None) -> bool:
    intent = load_intent() if intent is None else intent
    return any(f.source == source and f.target == target and f.port == port for f in intent)


def intended_sources(target: str, intent=None) -> list[IntendedFlow]:
    intent = load_intent() if intent is None else intent
    return [f for f in intent if f.target == target]
