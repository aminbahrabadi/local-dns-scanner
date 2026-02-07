from __future__ import annotations

from typing import List

from .config import ScanConfig
from .models import ResolverMetrics


def _norm_inverse(value: float, min_v: float, max_v: float) -> float:
    if max_v == min_v:
        return 1.0
    return 1.0 - ((value - min_v) / (max_v - min_v))


def _norm(value: float, min_v: float, max_v: float) -> float:
    if max_v == min_v:
        return 1.0
    return (value - min_v) / (max_v - min_v)


def score(metrics: List[ResolverMetrics], config: ScanConfig) -> None:
    latencies = [m.p50_ms for m in metrics if m.p50_ms is not None]
    if not latencies:
        return
    min_lat = min(latencies)
    max_lat = max(latencies)

    for m in metrics:
        latency_score = 0.0
        if m.p50_ms is not None:
            latency_score = _norm_inverse(m.p50_ms, min_lat, max_lat)

        reliability_score = m.success_rate * (1 - m.timeout_rate)
        correctness_score = 1.0 - (m.baseline_mismatch_rate + m.private_ip_rate + m.nxdomain_rate) / 3.0
        penalties = 0.0
        if m.flags.possible_poisoning:
            penalties += 0.2
        if m.flags.nxdomain_hijack_suspected:
            penalties += 0.2
        if m.flags.private_ip_returned:
            penalties += 0.1
        if m.flags.unusual_ttl:
            penalties += 0.05
        if m.flags.walled_garden_ip:
            penalties += 0.1

        m.score_fastest = latency_score
        m.score_reliable = reliability_score
        m.score_correct = max(0.0, correctness_score)
        m.score_overall = (
            latency_score * config.weights.latency
            + reliability_score * config.weights.reliability
            + m.score_correct * config.weights.correctness
            - penalties * config.weights.penalties
        )


def rank(metrics: List[ResolverMetrics], key: str, top_n: int = 10) -> List[ResolverMetrics]:
    return sorted(metrics, key=lambda m: getattr(m, key), reverse=True)[:top_n]
