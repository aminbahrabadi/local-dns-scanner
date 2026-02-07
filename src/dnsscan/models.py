from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class Protocol(str, Enum):
    UDP = "udp"
    TCP = "tcp"


class RecordType(str, Enum):
    A = "A"
    AAAA = "AAAA"
    CNAME = "CNAME"
    NS = "NS"


class Resolver(BaseModel):
    name: str
    address: str
    port: int = 53
    tags: List[str] = Field(default_factory=list)
    doh: Optional[str] = None
    dot: Optional[str] = None


class QuerySample(BaseModel):
    resolver: str
    address: str
    protocol: Protocol
    qname: str
    qtype: RecordType
    rcode: str
    latency_ms: Optional[float]
    answers: List[str] = Field(default_factory=list)
    ttls: List[int] = Field(default_factory=list)
    truncated: bool = False
    error: Optional[str] = None
    timestamp: datetime


class ResolverFlags(BaseModel):
    possible_poisoning: bool = False
    nxdomain_hijack_suspected: bool = False
    private_ip_returned: bool = False
    baseline_mismatch: bool = False
    unstable: bool = False
    ipv6_broken: bool = False
    tcp_only_works: bool = False
    servfail_rate_high: bool = False
    timeout_rate_high: bool = False
    unusual_ttl: bool = False
    walled_garden_ip: bool = False


class ResolverMetrics(BaseModel):
    resolver: Resolver
    protocol: Protocol
    p50_ms: Optional[float] = None
    p90_ms: Optional[float] = None
    p99_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    timeout_rate: float = 0.0
    success_rate: float = 0.0
    servfail_rate: float = 0.0
    baseline_mismatch_rate: float = 0.0
    nxdomain_rate: float = 0.0
    private_ip_rate: float = 0.0
    ipv6_supported: bool = False
    edns0_supported: bool = False
    dnssec_ok: Optional[bool] = None
    tcp_works: bool = False
    udp_works: bool = False
    score_overall: float = 0.0
    score_fastest: float = 0.0
    score_reliable: float = 0.0
    score_correct: float = 0.0
    flags: ResolverFlags = Field(default_factory=ResolverFlags)


class RunMeta(BaseModel):
    run_id: str
    started_at: datetime
    finished_at: datetime
    config: Dict[str, Any]
    environment: Dict[str, Any]


class ScanResult(BaseModel):
    meta: RunMeta
    metrics: List[ResolverMetrics]
    samples: List[QuerySample]
    warnings: List[str] = Field(default_factory=list)
