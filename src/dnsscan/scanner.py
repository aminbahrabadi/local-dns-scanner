from __future__ import annotations

import asyncio
import random
import time
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import dns.asyncquery
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

from .config import ScanConfig
from .models import Protocol, QuerySample, RecordType, Resolver


class RateLimiter:
    def __init__(self, qps: Optional[float]):
        self.qps = qps
        self._lock = asyncio.Lock()
        self._last = 0.0

    async def wait(self) -> None:
        if not self.qps:
            return
        async with self._lock:
            now = time.monotonic()
            min_interval = 1.0 / self.qps
            delta = now - self._last
            if delta < min_interval:
                await asyncio.sleep(min_interval - delta)
            self._last = time.monotonic()


def _make_query(qname: str, qtype: str) -> dns.message.Message:
    msg = dns.message.make_query(qname, dns.rdatatype.from_text(qtype), use_edns=True, want_dnssec=True)
    return msg


async def _send_query(
    resolver: Resolver,
    qname: str,
    qtype: str,
    protocol: Protocol,
    timeout: float,
    source_ip: Optional[str],
    retries: int,
) -> Tuple[QuerySample, bool, Optional[bool]]:
    msg = _make_query(qname, qtype)
    attempt = 0
    while True:
        start = time.monotonic()
        try:
            if protocol == Protocol.UDP:
                resp = await dns.asyncquery.udp(
                    msg, resolver.address, port=resolver.port, timeout=timeout, source=source_ip
                )
            else:
                resp = await dns.asyncquery.tcp(
                    msg, resolver.address, port=resolver.port, timeout=timeout, source=source_ip
                )
            latency = (time.monotonic() - start) * 1000
            answers: List[str] = []
            ttls: List[int] = []
            for rrset in resp.answer:
                for item in rrset:
                    answers.append(item.to_text())
                    ttls.append(rrset.ttl)
            ad_flag = bool(resp.flags & dns.flags.AD)
            edns_supported = resp.edns >= 0
            sample = QuerySample(
                resolver=resolver.name,
                address=resolver.address,
                protocol=protocol,
                qname=qname,
                qtype=RecordType(qtype),
                rcode=dns.rcode.to_text(resp.rcode()),
                latency_ms=latency,
                answers=answers,
                ttls=ttls,
                truncated=bool(resp.flags & dns.flags.TC),
                timestamp=datetime.utcnow(),
            )
            return sample, edns_supported, ad_flag
        except Exception as exc:
            attempt += 1
            if attempt > retries:
                sample = QuerySample(
                    resolver=resolver.name,
                    address=resolver.address,
                    protocol=protocol,
                    qname=qname,
                    qtype=RecordType(qtype),
                    rcode="ERROR",
                    latency_ms=None,
                    answers=[],
                    ttls=[],
                    truncated=False,
                    error=str(exc),
                    timestamp=datetime.utcnow(),
                )
                return sample, False, None
            backoff = min(1.5 ** attempt, 5.0)
            await asyncio.sleep(backoff)


async def scan_resolvers(
    resolvers: List[Resolver],
    qnames: List[str],
    qtypes: List[str],
    config: ScanConfig,
) -> Tuple[List[QuerySample], List[QuerySample], Dict[str, Dict[str, bool]], Dict[str, Optional[bool]]]:
    all_samples: List[QuerySample] = []
    kept_samples: List[QuerySample] = []
    edns_map: Dict[str, Dict[str, bool]] = defaultdict(lambda: {"udp": False, "tcp": False})
    dnssec_map: Dict[str, Optional[bool]] = defaultdict(lambda: None)

    per_resolver_sems = {r.address: asyncio.Semaphore(config.per_resolver_concurrency) for r in resolvers}

    global_rl = RateLimiter(config.global_rate_limit_qps)
    per_resolver_rl = {r.address: RateLimiter(config.per_resolver_qps) for r in resolvers}

    timeout = config.timeout_ms / 1000.0

    async def run_one(resolver: Resolver, qname: str, qtype: str, protocol: Protocol) -> None:
        async with per_resolver_sems[resolver.address]:
            await global_rl.wait()
            await per_resolver_rl[resolver.address].wait()
            sample, edns_supported, ad_flag = await _send_query(
                resolver, qname, qtype, protocol, timeout, config.source_ip, config.retries
            )
            if edns_supported:
                edns_map[resolver.address][protocol.value] = True
            if ad_flag is not None:
                dnssec_map[resolver.address] = ad_flag
            all_samples.append(sample)
            if _should_keep_sample(len(kept_samples), config.keep_sample_rate, config.max_samples):
                kept_samples.append(sample)

    queue: asyncio.Queue = asyncio.Queue()
    protocols: List[Protocol] = []
    if config.use_udp:
        protocols.append(Protocol.UDP)
    if config.use_tcp:
        protocols.append(Protocol.TCP)

    for _round in range(config.rounds):
        random.shuffle(resolvers)
        for resolver in resolvers:
            for qname in qnames:
                for qtype in qtypes:
                    for protocol in protocols:
                        await queue.put((resolver, qname, qtype, protocol))

    async def worker() -> None:
        while True:
            item = await queue.get()
            if item is None:
                queue.task_done()
                break
            resolver, qname, qtype, protocol = item
            await run_one(resolver, qname, qtype, protocol)
            queue.task_done()

    workers = [asyncio.create_task(worker()) for _ in range(config.concurrency)]
    for _ in workers:
        await queue.put(None)
    await queue.join()
    await asyncio.gather(*workers)

    return all_samples, kept_samples, edns_map, dnssec_map


def _should_keep_sample(current: int, rate: float, max_samples: int) -> bool:
    if current >= max_samples:
        return False
    return random.random() <= rate
