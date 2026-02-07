from dnsscan.analyzer import compare_to_baseline
from dnsscan.doh import BaselineAnswer
from dnsscan.models import Protocol, QuerySample, RecordType


def test_compare_to_baseline_detects_mismatch():
    baseline = {
        "example.com": {
            "A": [BaselineAnswer(qname="example.com", qtype="A", rcode="NOERROR", answers=["93.184.216.34"], ttls=[60])]
        }
    }
    sample = QuerySample(
        resolver="r1",
        address="1.1.1.1",
        protocol=Protocol.UDP,
        qname="example.com",
        qtype=RecordType.A,
        rcode="NXDOMAIN",
        latency_ms=10.0,
        answers=[],
        ttls=[],
        truncated=False,
        error=None,
        timestamp=__import__("datetime").datetime.utcnow(),
    )

    mismatch, nxh = compare_to_baseline(sample, baseline)
    assert mismatch is True
    assert nxh is True
