"""Compare real "show ip route" output with the routes netblast calculates.

Usage: python lab/compare.py [results folder]
"""

import re
import sys
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))

from netblast.network import Network  # noqa: E402

IP = r"\d+\.\d+\.\d+\.\d+"


def read_routes(text: str) -> dict[str, set[str]]:
    """Read static and OSPF routes as {prefix: next hops}. Connected routes are skipped."""
    routes: dict[str, set[str]] = {}
    heading = current = None
    for line in text.splitlines():
        line = re.sub(r"\s*--\s*More\s*--[\s\x08]*", "", line)
        if match := re.match(rf"\s+({IP}/\d+) is (variably )?subnetted", line):
            heading = None if match[2] else match[1].split("/")[1]
            current = None
            continue
        if match := re.match(rf"([A-Z][A-Za-z0-9* ]*?)\s+({IP})(/\d+)?\b(?=\s|$)", line):
            code, address, length = match.groups()
            if code[0] not in "SO":
                current = None
                continue
            current = str(IPv4Network(address + (length or f"/{heading or 32}")))
            routes.setdefault(current, set())
        if current:
            routes[current].update(re.findall(rf"\bvia ({IP})", line))
    return routes


def predicted_routes(network: Network, name: str) -> dict[str, set[str]]:
    device = network.devices[name]
    best: dict[IPv4Network, tuple[int, set[IPv4Address]]] = {}

    def offer(prefix, distance, hops):
        old = best.get(prefix)
        if old is None or distance < old[0]:
            best[prefix] = (distance, set(hops))
        elif distance == old[0]:
            old[1].update(hops)

    for route in device.routes:
        if network._resolve(device, route):
            offer(route.prefix, route.distance, [route.next_hop] if route.next_hop else [])
    for prefix, (distance, hops) in network._ospf.routes.get(name, {}).items():
        offer(prefix, distance, [h.next_hop for h in hops])
    connected = {a.network for i in device.interfaces.values() if not i.shutdown for a in i.addresses}
    return {str(p): {str(h) for h in hops} for p, (_, hops) in best.items() if p not in connected}


def main() -> int:
    results = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results"
    try:
        network = Network.load(results / "configs")
    except ValueError as error:
        print(f"{error}\nSave the router output first. See step 4 in lab/README.md.")
        return 2
    tables = {p.stem.upper(): p for p in (results / "routes").glob("*.txt")}
    problems = checked = 0
    for name in network.devices:
        path = tables.get(name.upper())
        if path is None:
            print(f"{name}: no route table, expected {results / 'routes' / (name + '.txt')}")
            problems += 1
            continue
        data = path.read_bytes()
        text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", errors="replace")
        real, predicted = read_routes(text), predicted_routes(network, name)
        for prefix in sorted(real.keys() | predicted.keys(), key=IPv4Network):
            checked += 1
            if real.get(prefix) == predicted.get(prefix):
                continue
            problems += 1
            show = lambda hops: "no route" if hops is None else ", ".join(sorted(hops)) or "no next hop"
            print(f"{name} {prefix}: router has {show(real.get(prefix))}; netblast has {show(predicted.get(prefix))}")
    for warning in network.warnings:
        print(f"Warning: {warning}")
    print(f"{checked} routes compared, {problems} problems")
    return 1 if problems or not checked else 0


if __name__ == "__main__":
    sys.exit(main())
