from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path
from typing import List

import plotly.graph_objects as go

from .models import ScanResult
from .scoring import rank


def write_json(result: ScanResult, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "report.json"
    with path.open("w", encoding="utf-8") as f:
        json.dump(result.model_dump(), f, indent=2, default=str)
    return path


def write_csv(result: ScanResult, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "summary.csv"
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "name",
                "address",
                "protocol",
                "p50_ms",
                "p90_ms",
                "p99_ms",
                "jitter_ms",
                "success_rate",
                "timeout_rate",
                "baseline_mismatch_rate",
                "score_overall",
                "flags",
            ]
        )
        for m in result.metrics:
            flags = ";".join([k for k, v in m.flags.model_dump().items() if v])
            writer.writerow(
                [
                    m.resolver.name,
                    m.resolver.address,
                    m.protocol.value,
                    m.p50_ms,
                    m.p90_ms,
                    m.p99_ms,
                    m.jitter_ms,
                    m.success_rate,
                    m.timeout_rate,
                    m.baseline_mismatch_rate,
                    m.score_overall,
                    flags,
                ]
            )
    return path


def _build_top_chart(metrics, key: str, title: str, include_js: bool) -> str:
    top = rank(metrics, key=key, top_n=10)
    names = [f"{m.resolver.name} {m.resolver.address} ({m.protocol.value})" for m in top]
    values = [getattr(m, key) for m in top]
    fig = go.Figure([go.Bar(x=names, y=values)])
    fig.update_layout(title=title, xaxis_title="Resolver", yaxis_title=key)
    return fig.to_html(full_html=False, include_plotlyjs="inline" if include_js else False)


def write_html(result: ScanResult, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "report.html"

    config_json = json.dumps(result.meta.config, indent=2, default=str)
    env_json = json.dumps(result.meta.environment, indent=2, default=str)
    methodology = result.meta.environment.get("methodology", "N/A")

    charts = [
        _build_top_chart(result.metrics, "score_overall", "Top Overall", include_js=True),
        _build_top_chart(result.metrics, "score_fastest", "Top Fastest", include_js=False),
        _build_top_chart(result.metrics, "score_reliable", "Top Reliable", include_js=False),
        _build_top_chart(result.metrics, "score_correct", "Top Correct", include_js=False),
    ]

    rows = []
    for m in result.metrics:
        flags = ", ".join([k for k, v in m.flags.model_dump().items() if v])
        rows.append(
            "<tr>"
            f"<td>{m.resolver.name}</td>"
            f"<td>{m.resolver.address}</td>"
            f"<td>{m.protocol.value}</td>"
            f"<td>{m.p50_ms}</td>"
            f"<td>{m.p90_ms}</td>"
            f"<td>{m.success_rate:.2f}</td>"
            f"<td>{m.baseline_mismatch_rate:.2f}</td>"
            f"<td>{m.score_overall:.3f}</td>"
            f"<td>{flags}</td>"
            "</tr>"
        )

    html = f"""
<!doctype html>
<html>
<head>
  <meta charset=\"utf-8\" />
  <title>DNS Scan Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 16px; }}
    th, td {{ border: 1px solid #ddd; padding: 8px; font-size: 12px; }}
    th {{ background: #f6f6f6; text-align: left; }}
    .meta {{ font-size: 12px; color: #444; }}
  </style>
</head>
<body>
  <h1>DNS Scan Report</h1>
  <div class=\"meta\">Generated: {datetime.utcnow().isoformat()}Z</div>
  <div class=\"meta\">Run ID: {result.meta.run_id}</div>
  <div class=\"meta\">Resolvers: {len(result.metrics)}</div>
  <h2>Methodology</h2>
  <div class=\"meta\">{methodology}</div>
  <h2>Configuration</h2>
  <pre>{config_json}</pre>
  <h2>Environment</h2>
  <pre>{env_json}</pre>
  <h2>Charts</h2>
  {''.join(charts)}
  <h2>Summary</h2>
  <table>
    <thead>
      <tr>
        <th>Name</th>
        <th>Address</th>
        <th>Protocol</th>
        <th>p50 (ms)</th>
        <th>p90 (ms)</th>
        <th>Success</th>
        <th>Mismatch</th>
        <th>Score</th>
        <th>Flags</th>
      </tr>
    </thead>
    <tbody>
      {''.join(rows)}
    </tbody>
  </table>
</body>
</html>
"""

    with path.open("w", encoding="utf-8") as f:
        f.write(html)

    return path
