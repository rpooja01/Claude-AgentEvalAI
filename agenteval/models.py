"""Trace data model. A trace is an ordered list of agent steps."""
from __future__ import annotations
import json
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Step:
    index: int
    type: str  # "llm" | "tool_call" | "tool_result" | "final"
    tool: str | None = None
    args: dict[str, Any] = field(default_factory=dict)
    content: str = ""
    error: str | None = None
    approved_by: str | None = None  # human approval marker
    tokens: int = 0
    latency_ms: int = 0


@dataclass(frozen=True)
class Trace:
    id: str
    agent: str
    task: str
    steps: tuple[Step, ...]

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Trace":
        steps = tuple(
            Step(
                index=i,
                type=s["type"],
                tool=s.get("tool"),
                args=s.get("args", {}),
                content=s.get("content", ""),
                error=s.get("error"),
                approved_by=s.get("approved_by"),
                tokens=s.get("tokens", 0),
                latency_ms=s.get("latency_ms", 0),
            )
            for i, s in enumerate(d["steps"])
        )
        return Trace(d["id"], d.get("agent", "unknown"), d.get("task", ""), steps)


def load_traces(path: str) -> list[Trace]:
    """Load a JSON file holding one trace object or a list of them."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = [data]
    return [Trace.from_dict(d) for d in data]
