from __future__ import annotations

import csv
from pathlib import Path
from typing import Iterable, List

from .models import Resolver


BUILTIN_RESOLVERS: List[Resolver] = [
    Resolver(name="Cloudflare", address="1.1.1.1", tags=["global"]),
    Resolver(name="Cloudflare", address="1.0.0.1", tags=["global"]),
    Resolver(name="Cloudflare", address="2606:4700:4700::1111", tags=["global", "ipv6"]),
    Resolver(name="Cloudflare", address="2606:4700:4700::1001", tags=["global", "ipv6"]),
    Resolver(name="Google", address="8.8.8.8", tags=["global"]),
    Resolver(name="Google", address="8.8.4.4", tags=["global"]),
    Resolver(name="Google", address="2001:4860:4860::8888", tags=["global", "ipv6"]),
    Resolver(name="Google", address="2001:4860:4860::8844", tags=["global", "ipv6"]),
    Resolver(name="Quad9", address="9.9.9.9", tags=["global"]),
    Resolver(name="Quad9", address="149.112.112.112", tags=["global"]),
    Resolver(name="Quad9", address="2620:fe::fe", tags=["global", "ipv6"]),
    Resolver(name="Quad9", address="2620:fe::9", tags=["global", "ipv6"]),
    Resolver(name="OpenDNS", address="208.67.222.222", tags=["global"]),
    Resolver(name="OpenDNS", address="208.67.220.220", tags=["global"]),
    Resolver(name="OpenDNS", address="2620:119:35::35", tags=["global", "ipv6"]),
    Resolver(name="OpenDNS", address="2620:119:53::53", tags=["global", "ipv6"]),
    Resolver(name="AdGuard", address="94.140.14.14", tags=["global"]),
    Resolver(name="AdGuard", address="94.140.15.15", tags=["global"]),
    Resolver(name="AdGuard", address="2a10:50c0::ad1:ff", tags=["global", "ipv6"]),
    Resolver(name="AdGuard", address="2a10:50c0::ad2:ff", tags=["global", "ipv6"]),
    Resolver(name="CleanBrowsing", address="185.228.168.9", tags=["global"]),
    Resolver(name="CleanBrowsing", address="185.228.169.9", tags=["global"]),
    Resolver(name="CleanBrowsing", address="2a0d:2a00:1::2", tags=["global", "ipv6"]),
    Resolver(name="CleanBrowsing", address="2a0d:2a00:2::2", tags=["global", "ipv6"]),
    Resolver(name="ControlD", address="76.76.2.0", tags=["global"]),
    Resolver(name="ControlD", address="76.76.10.0", tags=["global"]),
    Resolver(name="ControlD", address="2606:1a40::", tags=["global", "ipv6"]),
    Resolver(name="ControlD", address="2606:1a40:1::", tags=["global", "ipv6"]),
    Resolver(name="Comodo Secure", address="8.26.56.26", tags=["global"]),
    Resolver(name="Comodo Secure", address="8.20.247.20", tags=["global"]),
    Resolver(name="Verisign", address="64.6.64.6", tags=["global"]),
    Resolver(name="Verisign", address="64.6.65.6", tags=["global"]),
    Resolver(name="DNS.Watch", address="84.200.69.80", tags=["global"]),
    Resolver(name="DNS.Watch", address="84.200.70.40", tags=["global"]),
    Resolver(name="DNS.Watch", address="2001:1608:10:25::1c04:b12f", tags=["global", "ipv6"]),
    Resolver(name="DNS.Watch", address="2001:1608:10:25::9249:d69b", tags=["global", "ipv6"]),
    Resolver(name="Level3", address="4.2.2.1", tags=["legacy"]),
    Resolver(name="Level3", address="4.2.2.2", tags=["legacy"]),
    Resolver(name="Level3", address="4.2.2.3", tags=["legacy"]),
    Resolver(name="Level3", address="4.2.2.4", tags=["legacy"]),
    Resolver(name="Level3", address="4.2.2.5", tags=["legacy"]),
    Resolver(name="Level3", address="4.2.2.6", tags=["legacy"]),
    Resolver(name="Yandex", address="77.88.8.8", tags=["regional"]),
    Resolver(name="Yandex", address="77.88.8.1", tags=["regional"]),
    Resolver(name="Yandex", address="2a02:6b8::feed:0ff", tags=["regional", "ipv6"]),
    Resolver(name="Yandex", address="2a02:6b8:0:1::feed:0ff", tags=["regional", "ipv6"]),
    Resolver(name="Neustar", address="156.154.70.1", tags=["global"]),
    Resolver(name="Neustar", address="156.154.71.1", tags=["global"]),
    Resolver(name="Neustar", address="2610:a1:1018::1", tags=["global", "ipv6"]),
    Resolver(name="Neustar", address="2610:a1:1019::1", tags=["global", "ipv6"]),
    Resolver(name="Alternate DNS", address="76.76.19.19", tags=["global"]),
    Resolver(name="Alternate DNS", address="76.223.122.150", tags=["global"]),
    Resolver(name="UltraDNS", address="64.6.64.6", tags=["global"]),
    Resolver(name="UltraDNS", address="64.6.65.6", tags=["global"]),
    Resolver(name="Hurricane Electric", address="74.82.42.42", tags=["global"]),
    Resolver(name="Hurricane Electric", address="2001:470:20::2", tags=["global", "ipv6"]),
    Resolver(name="IBM Quad9", address="9.9.9.10", tags=["global"]),
    Resolver(name="IBM Quad9", address="149.112.112.10", tags=["global"]),
    Resolver(name="OpenNIC", address="185.121.177.177", tags=["community"]),
    Resolver(name="OpenNIC", address="169.239.202.202", tags=["community"]),
    Resolver(name="OpenNIC", address="2a05:dfc1::53", tags=["community", "ipv6"]),
    Resolver(name="OpenNIC", address="2a05:dfc1::54", tags=["community", "ipv6"]),
    Resolver(name="Cisco Umbrella", address="208.67.222.123", tags=["global"]),
    Resolver(name="Cisco Umbrella", address="208.67.220.123", tags=["global"]),
]


def load_resolvers_from_file(path: Path) -> List[Resolver]:
    resolvers: List[Resolver] = []
    if not path.exists():
        return resolvers

    if path.suffix.lower() in {".csv"}:
        with path.open(newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                address = (row.get("ip") or row.get("address") or "").strip()
                if not address:
                    continue
                name = (row.get("name") or "community").strip()
                port = int(row.get("port") or 53)
                resolvers.append(Resolver(name=name, address=address, port=port, tags=["community"]))
        return resolvers

    with path.open(encoding="utf-8") as f:
        for line in f:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            parts = [p.strip() for p in raw.replace("\t", " ").split(" ") if p.strip()]
            if not parts:
                continue
            address = parts[0]
            name = parts[1] if len(parts) > 1 else "community"
            resolvers.append(Resolver(name=name, address=address, tags=["community"]))
    return resolvers


def merge_resolvers(*lists: Iterable[Resolver]) -> List[Resolver]:
    seen = set()
    merged: List[Resolver] = []
    for items in lists:
        for res in items:
            key = (res.address, res.port)
            if key in seen:
                continue
            seen.add(key)
            merged.append(res)
    return merged
