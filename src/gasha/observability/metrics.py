from __future__ import annotations

from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from math import ceil
from statistics import median
from threading import Lock
from typing import Protocol

# Only low-cardinality, tenant-safe dimensions may ever become labels.
# Customer/account identifiers, device IDs, IPs and payload fields are
# structurally excluded by this whitelist.
ALLOWED_LABEL_KEYS = frozenset(
    {"tenant_id", "action", "outcome", "reason", "source_system"}
)

LabelSet = frozenset[tuple[str, str]]


def _labels(labels: Mapping[str, str] | None) -> LabelSet:
    if not labels:
        return frozenset()
    disallowed = set(labels) - ALLOWED_LABEL_KEYS
    if disallowed:
        raise ValueError(
            f"metric label keys not allowed (cardinality/PII risk): "
            f"{sorted(disallowed)}"
        )
    return frozenset(labels.items())


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile over observed samples."""

    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, ceil(pct / 100 * len(ordered)) - 1))
    return ordered[index]


class MetricsRegistry(Protocol):
    """Operational metrics port — swap for the bank's metrics stack."""

    def increment(
        self, name: str, *, labels: Mapping[str, str] | None = None
    ) -> None: ...

    def observe(
        self,
        name: str,
        value: float,
        *,
        labels: Mapping[str, str] | None = None,
    ) -> None: ...


LATENCY_SAMPLE_LIMIT = 4096


@dataclass(slots=True)
class _LatencySeries:
    # Retain the latest bounded sample window for percentiles; lifetime
    # count, mean and maximum are independent of the retained window.
    samples: deque[float] = field(
        default_factory=lambda: deque(maxlen=LATENCY_SAMPLE_LIMIT)
    )
    count: int = 0
    mean: float = 0.0
    maximum: float = float("-inf")

    def add(self, value: float) -> None:
        self.count += 1
        self.mean += (value - self.mean) / self.count
        self.maximum = max(self.maximum, value)
        self.samples.append(value)


class InMemoryMetricsRegistry:
    """Thread-safe local registry; bounded latency storage per metric/label series.

    Percentiles and median describe the latest LATENCY_SAMPLE_LIMIT observations,
    not the lifetime distribution. Export to a real metrics backend for long-run
    workload percentiles. Count, mean and maximum cover the full series.
    """

    def __init__(self) -> None:
        self._counters: dict[tuple[str, LabelSet], int] = {}
        self._observations: dict[tuple[str, LabelSet], _LatencySeries] = {}
        self._lock = Lock()

    def increment(
        self, name: str, *, labels: Mapping[str, str] | None = None
    ) -> None:
        key = (name, _labels(labels))
        with self._lock:
            self._counters[key] = self._counters.get(key, 0) + 1

    def observe(
        self,
        name: str,
        value: float,
        *,
        labels: Mapping[str, str] | None = None,
    ) -> None:
        key = (name, _labels(labels))
        with self._lock:
            series = self._observations.get(key)
            if series is None:
                series = self._observations[key] = _LatencySeries()
            series.add(value)

    def counter(
        self, name: str, *, labels: Mapping[str, str] | None = None
    ) -> int:
        key = (name, _labels(labels))
        with self._lock:
            return self._counters.get(key, 0)

    def latency_summary(
        self, name: str, *, labels: Mapping[str, str] | None = None
    ) -> dict[str, float] | None:
        key = (name, _labels(labels))
        with self._lock:
            series = self._observations.get(key)
            if series is None:
                return None
            samples = list(series.samples)
            count, mean, maximum = series.count, series.mean, series.maximum
        return {
            "count": float(count),
            "mean": mean,
            "median": median(samples),
            "p95": percentile(samples, 95),
            "p99": percentile(samples, 99),
            "max": maximum,
            "percentile_sample_count": float(len(samples)),
        }
