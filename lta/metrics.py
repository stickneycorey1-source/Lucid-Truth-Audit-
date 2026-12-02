from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
import math
from typing import Any, Deque, Dict, Optional


def _escape_prom_label(value: Any) -> str:
    text = str(value)
    return (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "")
    )


def _safe_latency_ms(value: Any) -> float:
    if isinstance(value, bool):
        return 0.0
    try:
        num = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(num) or num < 0.0:
        return 0.0
    return num


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = math.ceil((pct / 100.0) * len(sorted_vals)) - 1
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return round(sorted_vals[idx], 3)


@dataclass
class MetricsRegistry:
    max_latency_samples: int = 1024
    counters: Dict[str, int] = field(default_factory=dict)
    observations: list[Dict[str, Any]] = field(default_factory=list)
    _latencies: Deque[float] = field(default_factory=deque, init=False, repr=False)
    _request_counts: Dict[tuple[str, str], int] = field(
        default_factory=lambda: defaultdict(int), init=False, repr=False
    )
    _block_counts: Dict[tuple[str, str], int] = field(
        default_factory=lambda: defaultdict(int), init=False, repr=False
    )

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_latency_samples, bool)
            or not isinstance(self.max_latency_samples, int)
            or self.max_latency_samples < 1
        ):
            raise ValueError("max_latency_samples must be >= 1")
        self._latencies = deque(maxlen=self.max_latency_samples)
        for obs in self.observations:
            if isinstance(obs, dict) and "latency_ms" in obs:
                self._latencies.append(_safe_latency_ms(obs["latency_ms"]))

    def inc(self, name: str, amount: int = 1) -> None:
        self.counters[name] = self.counters.get(name, 0) + amount

    def observe(
        self,
        *,
        policy_pack: str = "default",
        http_status: int = 200,
        latency_ms: float = 0.0,
        vector: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        clamped_latency = _safe_latency_ms(latency_ms)
        self._latencies.append(clamped_latency)
        self._request_counts[(str(policy_pack), str(http_status))] += 1
        vec_str = str(vector) if vector else ""
        if vec_str or int(http_status) >= 400:
            self._block_counts[(str(policy_pack), vec_str)] += 1
        self.inc("observations_total", 1)

        record: Dict[str, Any] = {
            "policy_pack": policy_pack,
            "http_status": http_status,
            "latency_ms": clamped_latency,
        }
        if vector is not None:
            record["vector"] = vector
        if extra:
            record.update(extra)
        self.observations.append(record)

    def quantiles_ms(self) -> Dict[str, float]:
        if not self._latencies:
            return {"p50": 0.0, "p95": 0.0, "p99": 0.0}
        ordered = sorted(self._latencies)
        return {
            "p50": _percentile(ordered, 50.0),
            "p95": _percentile(ordered, 95.0),
            "p99": _percentile(ordered, 99.0),
        }

    def render_prometheus(self) -> str:
        lines: list[str] = [
            "# HELP lta_requests_total Total LTA gateway requests",
            "# TYPE lta_requests_total counter",
        ]
        for (policy, status), count in sorted(self._request_counts.items()):
            pol_esc = _escape_prom_label(policy)
            st_esc = _escape_prom_label(status)
            lines.append(
                f'lta_requests_total{{policy="{pol_esc}",status="{st_esc}"}} {count}'
            )

        lines.append("# HELP lta_blocks_total Total LTA blocked or flagged requests")
        lines.append("# TYPE lta_blocks_total counter")
        for (policy, vector), count in sorted(self._block_counts.items()):
            pol_esc = _escape_prom_label(policy)
            if vector:
                vec_esc = _escape_prom_label(vector)
                lines.append(
                    f'lta_blocks_total{{policy="{pol_esc}",vector="{vec_esc}"}} {count}'
                )
            else:
                lines.append(
                    f'lta_blocks_total{{policy="{pol_esc}"}} {count}'
                )

        q = self.quantiles_ms()
        lines.append("# HELP lta_gateway_latency_ms LTA gateway latency quantiles in milliseconds")
        lines.append("# TYPE lta_gateway_latency_ms gauge")
        lines.append(f'lta_gateway_latency_ms{{quantile="0.50"}} {q["p50"]}')
        lines.append(f'lta_gateway_latency_ms{{quantile="0.95"}} {q["p95"]}')
        lines.append(f'lta_gateway_latency_ms{{quantile="0.99"}} {q["p99"]}')
        return "\n".join(lines) + "\n"
