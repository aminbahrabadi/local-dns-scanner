from dnsscan.config import ScanConfig
from dnsscan.models import Protocol, Resolver, ResolverMetrics
from dnsscan.scoring import score


def test_scoring_sets_scores():
    cfg = ScanConfig()
    metrics = [
        ResolverMetrics(
            resolver=Resolver(name="r1", address="1.1.1.1"),
            protocol=Protocol.UDP,
            p50_ms=20,
            success_rate=1.0,
            timeout_rate=0.0,
            baseline_mismatch_rate=0.0,
            nxdomain_rate=0.0,
            private_ip_rate=0.0,
        ),
        ResolverMetrics(
            resolver=Resolver(name="r2", address="8.8.8.8"),
            protocol=Protocol.UDP,
            p50_ms=100,
            success_rate=0.5,
            timeout_rate=0.2,
            baseline_mismatch_rate=0.1,
            nxdomain_rate=0.1,
            private_ip_rate=0.0,
        ),
    ]

    score(metrics, cfg)
    assert metrics[0].score_overall > metrics[1].score_overall
    assert metrics[0].score_fastest >= 0
