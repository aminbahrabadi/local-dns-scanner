from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from typing import Dict, List, Optional

import dns.message
import dns.rdatatype
import httpx


@dataclass
class BaselineAnswer:
    qname: str
    qtype: str
    rcode: str
    answers: List[str]
    ttls: List[int]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


async def doh_query(
    client: httpx.AsyncClient, endpoint: str, qname: str, qtype: str, timeout_s: float
) -> BaselineAnswer:
    msg = dns.message.make_query(qname, dns.rdatatype.from_text(qtype), use_edns=True)
    wire = msg.to_wire()
    headers = {"accept": "application/dns-message"}
    params = {"dns": _b64url(wire)}
    r = await client.get(endpoint, params=params, headers=headers, timeout=timeout_s)
    r.raise_for_status()
    resp = dns.message.from_wire(r.content)
    answers: List[str] = []
    ttls: List[int] = []
    for rrset in resp.answer:
        for item in rrset:
            answers.append(item.to_text())
            ttls.append(rrset.ttl)
    return BaselineAnswer(
        qname=qname,
        qtype=qtype,
        rcode=dns.rcode.to_text(resp.rcode()),
        answers=answers,
        ttls=ttls,
    )


async def get_baseline(
    endpoints: List[str],
    qnames: List[str],
    qtypes: List[str],
    timeout_s: float = 5.0,
    concurrency: int = 20,
) -> Dict[str, Dict[str, List[BaselineAnswer]]]:
    if not endpoints:
        return {q: {t: [] for t in qtypes} for q in qnames}
    baseline: Dict[str, Dict[str, List[BaselineAnswer]]] = {}
    # HTTP/2 is optional; fall back to HTTP/1.1 if h2 is not installed.
    sem = asyncio.Semaphore(concurrency)

    async def one(endpoint: str, qname: str, qtype: str) -> Optional[BaselineAnswer]:
        async with sem:
            try:
                return await doh_query(client, endpoint, qname, qtype, timeout_s)
            except Exception:
                return None

    async with httpx.AsyncClient(http2=False) as client:
        for qname in qnames:
            baseline[qname] = {}
            for qtype in qtypes:
                tasks = [one(ep, qname, qtype) for ep in endpoints]
                results = await asyncio.gather(*tasks)
                baseline[qname][qtype] = [r for r in results if r is not None]
    return baseline
