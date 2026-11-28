from __future__ import annotations
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any


@dataclass
class MetricsRegistry:
    counters: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    observations: list[dict[str, Any]] = field(default_factory=list)

    def inc(self, name: str, amount: int = 1) -> None:
        self.counters[name] += amount

    def get(self, name: str) -> int:
        return self.counters[name]

    def observe(self, **kwargs: Any) -> None:
        self.observations.append(dict(kwargs))
        self.inc("observations_total", 1)

    def render_prometheus(self) -> str:
        lines = [f"# TYPE {k} counter\n{k} {v}" for k, v in sorted(self.counters.items())]
        return "\n".join(lines) + ("\n" if lines else "")
