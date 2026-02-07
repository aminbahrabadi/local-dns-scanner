from pathlib import Path

from dnsscan.resolvers import load_resolvers_from_file


def test_load_resolvers_from_txt(tmp_path: Path):
    content = "1.1.1.1 cloudflare\n8.8.8.8 google\n"
    path = tmp_path / "resolvers.txt"
    path.write_text(content, encoding="utf-8")

    res = load_resolvers_from_file(path)
    assert len(res) == 2
    assert res[0].address == "1.1.1.1"
