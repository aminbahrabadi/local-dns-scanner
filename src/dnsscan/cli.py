from __future__ import annotations

import asyncio
import json
import os
import uuid
from datetime import datetime
from pathlib import Path
from typing import List, Optional
import ipaddress

import httpx
import typer
import yaml
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from .analyzer import build_metrics
from .config import ScanConfig
from .doh import get_baseline
from .models import ScanResult
from .report import write_csv, write_html, write_json
from .resolvers import BUILTIN_RESOLVERS, load_resolvers_from_file, merge_resolvers
from .scanner import scan_resolvers
from .scoring import rank, score
from .utils import get_logger

app = typer.Typer(add_completion=False)
console = Console()


def load_config(path: Optional[Path]) -> ScanConfig:
    if not path:
        return ScanConfig()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return ScanConfig(**data)


def load_resolvers(config: ScanConfig) -> List:
    resolvers: List = []
    if config.resolvers_builtin:
        resolvers.extend(BUILTIN_RESOLVERS)

    for f in config.resolver_files:
        resolvers.extend(load_resolvers_from_file(f))

    for url in config.resolver_urls:
        try:
            resp = httpx.get(url, timeout=10.0)
            resp.raise_for_status()
            temp = Path("/tmp/dnsscan_resolvers.txt")
            temp.write_text(resp.text, encoding="utf-8")
            resolvers.extend(load_resolvers_from_file(temp))
        except Exception:
            continue

    merged = merge_resolvers(resolvers)
    if not config.include_ipv6:
        merged = [r for r in merged if not _is_ipv6(r.address)]
    if config.max_resolvers:
        merged = merged[: config.max_resolvers]
    return merged


def load_domains(config: ScanConfig, apply_limits: bool = True) -> List[str]:
    domains = list(dict.fromkeys(config.test_domains_global + config.test_domains_cdn))
    for f in config.test_domains_custom_files:
        if not f.exists():
            continue
        for line in f.read_text(encoding="utf-8").splitlines():
            raw = line.strip()
            if raw and not raw.startswith("#"):
                domains.append(raw)
    if config.blocklist_sensitive_file and config.blocklist_sensitive_file.exists():
        for line in config.blocklist_sensitive_file.read_text(encoding="utf-8").splitlines():
            raw = line.strip()
            if raw and not raw.startswith("#"):
                domains.append(raw)
    domains = list(dict.fromkeys(domains))
    if apply_limits and config.max_domains:
        domains = domains[: config.max_domains]
    return domains


def _is_ipv6(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).version == 6
    except ValueError:
        return False


@app.command()
def scan(
    config: Optional[Path] = typer.Option(None, "--config", help="Path to YAML config"),
    fast: bool = typer.Option(False, "--fast", help="Quick scan: fewer rounds and skip baseline"),
):
    cfg = load_config(config)
    logger = get_logger("dnsscan", cfg.json_logs)
    if fast:
        cfg.rounds = max(1, min(cfg.rounds, 1))
        cfg.baseline_enabled = False
        cfg.record_types = ["A"]
        cfg.use_tcp = False
        cfg.include_ipv6 = False
        cfg.timeout_ms = min(cfg.timeout_ms, 900)
        cfg.max_domains = cfg.max_domains or 5
        cfg.max_resolvers = cfg.max_resolvers or 25
    if cfg.run_id == "auto":
        cfg.run_id = datetime.utcnow().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
    out_dir = cfg.output_dir / cfg.run_id

    warnings: List[str] = []
    if cfg.source_interface:
        warnings.append("source_interface is not supported by dnspython; use source_ip instead")
        logger.warning("source_interface set but not supported; using source_ip only")

    resolvers = load_resolvers(cfg)
    domains = load_domains(cfg, apply_limits=True)
    all_domains = load_domains(cfg, apply_limits=False)
    qtypes = cfg.record_types

    if not resolvers:
        console.print("No resolvers loaded")
        raise typer.Exit(code=1)

    console.print(f"Resolvers: {len(resolvers)}")
    console.print(f"Domains: {len(domains)}")
    console.print(f"Rounds: {cfg.rounds}")

    start_time = datetime.utcnow()
    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console) as progress:
        task = progress.add_task("Preparing baseline", total=None)
        if cfg.baseline_enabled and not cfg.two_phase:
            try:
                baseline = asyncio_run(
                    asyncio.wait_for(
                        get_baseline(
                            cfg.doh_baselines,
                            domains,
                            qtypes,
                            timeout_s=cfg.doh_timeout_s,
                            concurrency=cfg.doh_concurrency,
                        ),
                        timeout=cfg.baseline_max_time_s,
                    )
                )
            except Exception as exc:
                warnings.append(f"baseline timed out or failed: {exc}")
                baseline = {q: {t: [] for t in qtypes} for q in domains}
        else:
            baseline = {q: {t: [] for t in qtypes} for q in domains}
        progress.update(task, description="Scanning resolvers")
        all_samples, kept_samples, edns_map, dnssec_map = asyncio_run(
            scan_resolvers(resolvers, domains, qtypes, cfg)
        )

    metrics = build_metrics(resolvers, all_samples, baseline, edns_map, dnssec_map, cfg)
    score(metrics, cfg)

    # Two-phase: quick UDP-only pass, then deep check on top N with baseline + TCP
    if cfg.two_phase:
        top_candidates = rank(metrics, "score_overall", top_n=cfg.deep_max_resolvers)
        deep_resolvers = [m.resolver for m in top_candidates]
        deep_domains = all_domains
        deep_qtypes = cfg.deep_record_types

        deep_cfg = cfg.model_copy()
        deep_cfg.rounds = cfg.deep_rounds
        deep_cfg.use_tcp = cfg.deep_use_tcp
        deep_cfg.use_udp = True
        deep_cfg.record_types = deep_qtypes
        deep_cfg.max_resolvers = None
        deep_cfg.max_domains = None

        try:
            deep_baseline = asyncio_run(
                asyncio.wait_for(
                    get_baseline(
                        cfg.doh_baselines,
                        deep_domains,
                        deep_qtypes,
                        timeout_s=cfg.doh_timeout_s,
                        concurrency=cfg.doh_concurrency,
                    ),
                    timeout=cfg.baseline_max_time_s,
                )
            )
        except Exception as exc:
            warnings.append(f"deep baseline timed out or failed: {exc}")
            deep_baseline = {q: {t: [] for t in deep_qtypes} for q in deep_domains}

        deep_all, deep_kept, deep_edns, deep_dnssec = asyncio_run(
            scan_resolvers(deep_resolvers, deep_domains, deep_qtypes, deep_cfg)
        )
        deep_metrics = build_metrics(deep_resolvers, deep_all, deep_baseline, deep_edns, deep_dnssec, cfg)
        score(deep_metrics, cfg)

        metrics = deep_metrics
        kept_samples = deep_kept

    meta = {
        "run_id": cfg.run_id,
        "started_at": start_time,
        "finished_at": datetime.utcnow(),
        "config": cfg.model_dump(),
        "environment": {
            "cwd": os.getcwd(),
            "platform": os.uname().sysname,
            "python": f"{os.sys.version_info.major}.{os.sys.version_info.minor}.{os.sys.version_info.micro}",
            "methodology": "DoH baseline comparison, multi-round UDP/TCP queries, latency distribution and correctness checks",
        },
    }

    result = ScanResult(meta=meta, metrics=metrics, samples=kept_samples, warnings=warnings)

    write_json(result, out_dir)
    write_csv(result, out_dir)
    write_html(result, out_dir)

    top = rank(metrics, "score_overall", top_n=10)
    console.print("Top 10 overall:")
    for m in top:
        console.print(f"{m.resolver.name} {m.resolver.address} {m.protocol.value} score={m.score_overall:.3f}")

    console.print("Top 10 fastest:")
    for m in rank(metrics, "score_fastest", top_n=10):
        console.print(f"{m.resolver.name} {m.resolver.address} {m.protocol.value} p50={m.p50_ms}")

    console.print("Top 10 reliable:")
    for m in rank(metrics, "score_reliable", top_n=10):
        console.print(f"{m.resolver.name} {m.resolver.address} {m.protocol.value} success={m.success_rate:.2f}")

    console.print("Top 10 correct:")
    for m in rank(metrics, "score_correct", top_n=10):
        console.print(f"{m.resolver.name} {m.resolver.address} {m.protocol.value} mismatch={m.baseline_mismatch_rate:.2f}")

    if warnings:
        console.print("Warnings:")
        for w in warnings:
            console.print(f"- {w}")


@app.command()
def report(
    json_report: Path = typer.Argument(..., help="Path to report.json"),
):
    data = json.loads(json_report.read_text(encoding="utf-8"))
    result = ScanResult(**data)
    out_dir = json_report.parent
    write_csv(result, out_dir)
    write_html(result, out_dir)
    console.print(f"Re-rendered reports into {out_dir}")


def asyncio_run(coro):
    import asyncio

    try:
        return asyncio.run(coro)
    except RuntimeError:
        loop = asyncio.get_event_loop()
        return loop.run_until_complete(coro)


if __name__ == "__main__":
    app()
