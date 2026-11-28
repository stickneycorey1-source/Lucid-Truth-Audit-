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

_PROM_ESCAPE_TABLE = str.maketrans({
    "\\": r"\\",
    "\n": r"\n",
    '"': r'\"',
})


def _escape_prom_label(value: object) -> str:
    """Escape a string for safe inclusion inside Prometheus label quotes."""
    return str(value).translate(_PROM_ESCAPE_TABLE)


def _safe_latency_ms(latency_ms: object, *, default: float = 0.0) -> float:
    """Normalize latency measurements into a non-negative finite float in milliseconds."""
    try:
        val = float(latency_ms)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return float(default)
    if val != val or val in (float("inf"), float("-inf")):
        return float(default)
    return max(0.0, val)
