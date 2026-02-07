from __future__ import annotations

import ipaddress
import statistics
from collections import defaultdict
from typing import Dict, Iterable, List, Optional, Tuple

from .config import ScanConfig
from .doh import BaselineAnswer
from .models import Protocol, QuerySample, Resolver, ResolverFlags, ResolverMetrics


def _percentile(values: List[float], p: float) -> Optional[float]:
    if not values:
        return None
    values = sorted(values)
    k = int(round((len(values) - 1) * p))
    return values[k]


def _is_private_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def _answer_set(answers: Iterable[str]) -> set[str]:
    return {a.rstrip(".") for a in answers}


def compare_to_baseline(
    sample: QuerySample, baseline: Dict[str, Dict[str, List[BaselineAnswer]]]
) -> Tuple[bool, bool]:
    base = baseline.get(sample.qname, {}).get(sample.qtype.value, [])
    if not base:
        return False, False
    base_rcodes = {b.rcode for b in base}
    base_answers = set().union(*[_answer_set(b.answers) for b in base])

    mismatch = False
    nxdomain_hijack = False

    if sample.rcode not in base_rcodes:
        mismatch = True
        if sample.rcode == "NXDOMAIN" and "NOERROR" in base_rcodes:
            nxdomain_hijack = True

    if sample.answers:
        if not _answer_set(sample.answers).intersection(base_answers):
            mismatch = True

    return mismatch, nxdomain_hijack


def build_metrics(
    resolvers: List[Resolver],
    samples: List[QuerySample],
    baseline: Dict[str, Dict[str, List[BaselineAnswer]]],
    edns_map: Dict[str, Dict[str, bool]],
    dnssec_map: Dict[str, Optional[bool]],
    config: ScanConfig,
) -> List[ResolverMetrics]:
    by_resolver_protocol: Dict[Tuple[str, str], List[QuerySample]] = defaultdict(list)
    for s in samples:
        key = (s.address, s.protocol.value)
        by_resolver_protocol[key].append(s)

    metrics: List[ResolverMetrics] = []
    resolver_by_addr = {r.address: r for r in resolvers}

    for (addr, proto), items in by_resolver_protocol.items():
        resolver = resolver_by_addr.get(addr)
        if not resolver:
            continue
        latencies = [s.latency_ms for s in items if s.latency_ms is not None]
        latencies_f = [x for x in latencies if x is not None]
        successes = [s for s in items if s.latency_ms is not None and s.rcode != "ERROR"]
        errors = [s for s in items if s.rcode == "ERROR" or s.latency_ms is None]
        servfail = [s for s in items if s.rcode == "SERVFAIL"]
        nxdomain = [s for s in items if s.rcode == "NXDOMAIN"]

        mismatches = 0
        nxdomain_hijack = 0
        private_ips = 0
        unusual_ttl = 0
        walled_garden = 0
        inconsistency = 0

        walled_set = set(config.walled_garden_ips)

        answers_by_q = defaultdict(set)
        for s in items:
            mismatch, nxh = compare_to_baseline(s, baseline)
            if mismatch:
                mismatches += 1
            if nxh:
                nxdomain_hijack += 1
            if any(_is_private_ip(a) for a in s.answers):
                private_ips += 1
            if s.ttls and (min(s.ttls) < config.ttl_min or max(s.ttls) > config.ttl_max):
                unusual_ttl += 1
            if walled_set and s.answers and all(a in walled_set for a in s.answers):
                walled_garden += 1
            answers_by_q[(s.qname, s.qtype.value)].add(tuple(sorted(_answer_set(s.answers))))

        for variants in answers_by_q.values():
            if len(variants) > 1:
                inconsistency += 1

        p50 = _percentile(latencies_f, 0.50)
        p90 = _percentile(latencies_f, 0.90)
        p99 = _percentile(latencies_f, 0.99)
        jitter = statistics.pstdev(latencies_f) if len(latencies_f) >= 2 else None
        success_rate = len(successes) / len(items) if items else 0.0
        timeout_rate = len(errors) / len(items) if items else 0.0
        servfail_rate = len(servfail) / len(items) if items else 0.0
        nxdomain_rate = len(nxdomain) / len(items) if items else 0.0
        mismatch_rate = mismatches / len(items) if items else 0.0
        private_rate = private_ips / len(items) if items else 0.0

        flags = ResolverFlags(
            possible_poisoning=mismatch_rate > 0.2,
            nxdomain_hijack_suspected=nxdomain_hijack > 0,
            private_ip_returned=private_rate > 0.0,
            baseline_mismatch=mismatch_rate > 0.05,
            unstable=(jitter or 0) > 200 or (p99 and p50 and p99 / max(p50, 1) > 6) or inconsistency > 0,
            ipv6_broken=not any(s.qtype.value == "AAAA" and s.rcode == "NOERROR" for s in successes),
            tcp_only_works=proto == "tcp" and success_rate > 0.5,
            servfail_rate_high=servfail_rate > 0.2,
            timeout_rate_high=timeout_rate > 0.2,
            unusual_ttl=unusual_ttl > 0,
            walled_garden_ip=walled_garden > 0,
        )

        metrics.append(
            ResolverMetrics(
                resolver=resolver,
                protocol=Protocol(proto),
                p50_ms=p50,
                p90_ms=p90,
                p99_ms=p99,
                jitter_ms=jitter,
                timeout_rate=timeout_rate,
                success_rate=success_rate,
                servfail_rate=servfail_rate,
                baseline_mismatch_rate=mismatch_rate,
                nxdomain_rate=nxdomain_rate,
                private_ip_rate=private_rate,
                ipv6_supported=not flags.ipv6_broken,
                edns0_supported=edns_map.get(addr, {}).get(proto, False),
                dnssec_ok=dnssec_map.get(addr),
                tcp_works=proto == "tcp" and success_rate > 0,
                udp_works=proto == "udp" and success_rate > 0,
                flags=flags,
            )
        )

    return metrics
