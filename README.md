# dnsscan

Production-grade DNS scanner and benchmarking tool focused on measuring resolver performance and correctness under Iran network conditions. It detects likely interference patterns without providing any guidance on bypassing censorship.

## Features
- Large resolver set with built-in list and import from text/CSV/URL
- Two-phase scan: quick UDP ranking, then deep TCP+baseline on top N
- UDP/TCP testing with concurrency and rate controls
- Latency distribution, reliability, correctness, EDNS0, DNSSEC signal
- Interference heuristics: poisoning, NXDOMAIN hijack, walled garden IPs, TTL anomalies
- JSON/CSV/HTML reports with charts

## Install (Poetry)

```bash
pip install poetry
poetry install
```

Optional for HTTP/2 DoH performance:

```bash
poetry add "httpx[http2]"
```

## Quick Start

Fast two-phase default (short runtime):

```bash
poetry run dnsscan scan --config configs/iran.yaml
```

Ultra-fast mode (UDP-only, A records, no baseline):

```bash
poetry run dnsscan scan --config configs/iran.yaml --fast
```

Deeper scan with larger lists:

```bash
poetry run dnsscan scan --config configs/iran-full.yaml
```

## How It Chooses “Best DNS”
- Phase 1: ranks by latency and reliability using UDP only.
- Phase 2: re-tests top N using TCP+UDP and DoH baseline correctness checks.
- Final ranking is a weighted score of speed, reliability, and correctness.

## Inputs
- Resolver lists: built-in + local `txt` or `csv` + optional URLs
- Test domains: built-in global/CDN + custom files
- Blocklist-sensitive domains: use a local file; do not embed political/extremist content

### Resolver List Formats
Text (`.txt`):
- `1.1.1.1 cloudflare`
- `8.8.8.8 google`

CSV (`.csv`):
- headers: `name,ip,port`

## Outputs
Each run is saved under `runs/<run-id>/`:
- `report.json`: full structured results + configuration snapshot
- `summary.csv`: per-resolver summary
- `report.html`: offline dashboard

## Report-Only Rerender

```bash
poetry run dnsscan report runs/<run-id>/report.json
```

## Safety Note
This tool is for measuring DNS performance/correctness only. It does not provide instructions or mechanisms to bypass censorship.

## Troubleshooting
- If scans are slow, reduce `rounds`, `max_resolvers`, and `max_domains` in the config.
- If baseline is slow, set `baseline_enabled: false` or reduce `baseline_max_time_s`.

## Interpreting Results
- **Fastest**: lowest latency; may not be most reliable.
- **Reliable**: highest success rate and lowest timeouts.
- **Correct**: closest to DoH baseline answers (requires baseline enabled).
- **Best overall**: weighted combination of speed, reliability, correctness.
