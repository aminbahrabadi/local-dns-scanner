from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings


DEFAULT_GLOBAL_DOMAINS = [
    "google.com",
    "cloudflare.com",
    "wikipedia.org",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "mozilla.org",
]

DEFAULT_CDN_DOMAINS = [
    "cdn.jsdelivr.net",
    "ajax.googleapis.com",
    "fonts.googleapis.com",
    "static.cloudflareinsights.com",
    "images.unsplash.com",
]


class Weights(BaseModel):
    latency: float = 0.35
    reliability: float = 0.25
    correctness: float = 0.35
    penalties: float = 0.05


class ScanConfig(BaseSettings):
    run_id: str = "auto"
    output_dir: Path = Path("runs")

    resolvers_builtin: bool = True
    resolver_files: List[Path] = Field(default_factory=list)
    resolver_urls: List[str] = Field(default_factory=list)

    test_domains_global: List[str] = Field(default_factory=lambda: DEFAULT_GLOBAL_DOMAINS)
    test_domains_cdn: List[str] = Field(default_factory=lambda: DEFAULT_CDN_DOMAINS)
    test_domains_custom_files: List[Path] = Field(default_factory=list)

    blocklist_sensitive_file: Optional[Path] = None

    rounds: int = 3
    timeout_ms: int = 1200
    retries: int = 1
    concurrency: int = 200
    per_resolver_concurrency: int = 20
    global_rate_limit_qps: Optional[float] = None
    per_resolver_qps: Optional[float] = None

    use_udp: bool = True
    use_tcp: bool = True

    source_ip: Optional[str] = None
    source_interface: Optional[str] = None
    include_ipv6: bool = True

    max_resolvers: Optional[int] = None
    max_domains: Optional[int] = None

    two_phase: bool = True
    deep_rounds: int = 2
    deep_max_resolvers: int = 10
    deep_use_tcp: bool = True
    deep_record_types: List[str] = Field(default_factory=lambda: ["A", "AAAA", "CNAME", "NS"])

    doh_baselines: List[str] = Field(
        default_factory=lambda: [
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/dns-query",
        ]
    )
    doh_timeout_s: float = 5.0
    doh_concurrency: int = 20
    baseline_enabled: bool = True
    baseline_max_time_s: float = 15.0

    record_types: List[str] = Field(default_factory=lambda: ["A", "AAAA", "CNAME", "NS"])

    ttl_min: int = 30
    ttl_max: int = 86400

    walled_garden_ips: List[str] = Field(default_factory=list)

    keep_sample_rate: float = 0.25
    max_samples: int = 20000

    weights: Weights = Field(default_factory=Weights)

    json_logs: bool = False

    class Config:
        env_prefix = "DNSSCAN_"


class CLIOverrides(BaseModel):
    config_file: Optional[Path] = None
