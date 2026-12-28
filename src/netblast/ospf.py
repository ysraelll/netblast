"""Calculate the routes OSPF would install, from the configs alone.

Follows the OSPFv2 route order: intra-area, inter-area, external type 1, then
external type 2. Anything that could change the result but is not modeled is
recorded as a doubt, so the caller can answer "unknown" instead of guessing.
"""

from __future__ import annotations

import heapq
import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network

DEFAULT = IPv4Network("0.0.0.0/0")
_SPEEDS_KBPS = [  # checked in order, by the start of the interface name
    ("hundredgig", 100_000_000), ("fortygig", 40_000_000), ("twentyfivegig", 25_000_000),
    ("tengig", 10_000_000), ("fivegig", 5_000_000), ("twogig", 2_500_000), ("gigabit", 1_000_000),
    ("vlan", 1_000_000), ("port-channel", 1_000_000), ("fastethernet", 100_000),
    ("ethernet", 10_000), ("serial", 1_544), ("tunnel", 100), ("loopback", 8_000_000),
]


@dataclass
class InterfaceOspf:
    """OSPF settings found under an interface."""
    process: int | None = None
    area: int | None = None
    cost: int | None = None
    bandwidth: int | None = None
    network_type: str | None = None
    hello: int | None = None
    dead: int | None = None


@dataclass
class Process:
    """One "router ospf" section."""
    pid: int
    networks: list[tuple[int, int, int]] = field(default_factory=list)  # address, wildcard, area
    passive_default: bool = False
    passive: set[str] = field(default_factory=set)
    not_passive: set[str] = field(default_factory=set)
    reference_mbps: int = 100
    distance: int = 110
    shutdown: bool = False
    stub: dict[int, bool] = field(default_factory=dict)  # area: True when "no-summary"
    stub_cost: dict[int, int] = field(default_factory=dict)
    redistribute: dict[str, tuple[int, int]] = field(default_factory=dict)  # source: metric, type
    default_metric: int | None = None
    default_originate: tuple[bool, int, int] | None = None  # always, metric, type
    doubts: list[str] = field(default_factory=list)

    def is_passive(self, name: str) -> bool:
        return name not in self.not_passive if self.passive_default else name in self.passive


def _area(word: str) -> int:
    return int(word) if word.isdigit() else int(IPv4Address(word))


def _metric(options: str) -> tuple[int | None, int, str]:
    """Read "metric N" and "metric-type N". Returns them and whatever is left."""
    metric = re.search(r"\bmetric (\d+)", options)
    kind = re.search(r"\bmetric-type ([12])", options)
    rest = re.sub(r"\bmetric(-type)? \d+", "", options).strip()
    return int(metric[1]) if metric else None, int(kind[1]) if kind else 2, rest


def process_line(process: Process, line: str, interface_name) -> bool:
    """Apply one line of a "router ospf" section. Returns False if not understood."""
    low = line.lower()
    no = low.startswith("no ")
    body = low[3:] if no else low
    if match := re.fullmatch(r"network (\S+) (\S+) area (\S+)", body):
        try:
            entry = (int(IPv4Address(match[1])), int(IPv4Address(match[2])), _area(match[3]))
        except ValueError:
            return False
        process.networks = [n for n in process.networks if n != entry]
        if not no:
            process.networks.append(entry)
    elif body == "passive-interface default":
        process.passive_default = not no
        process.passive.clear()
        process.not_passive.clear()
    elif match := re.fullmatch(r"passive-interface (.+)", body):
        name = interface_name(line.split(None, 2 if no else 1)[-1])
        add, drop = (process.not_passive, process.passive) if no else (process.passive, process.not_passive)
        add.add(name)
        drop.discard(name)
    elif match := re.fullmatch(r"auto-cost reference-bandwidth (\d+)", body):
        process.reference_mbps = 100 if no else int(match[1])
    elif match := re.fullmatch(r"distance (\d+)", body):
        process.distance = 110 if no else int(match[1])
    elif body == "shutdown":
        process.shutdown = not no
    elif match := re.fullmatch(r"area (\S+) stub( no-summary)?", body):
        area = _area(match[1])
        process.stub.pop(area, None)
        if not no:
            process.stub[area] = bool(match[2])
    elif match := re.fullmatch(r"area (\S+) default-cost (\d+)", body):
        process.stub_cost[_area(match[1])] = 1 if no else int(match[2])
    elif match := re.fullmatch(r"default-metric (\d+)", body):
        process.default_metric = None if no else int(match[1])
    elif match := re.fullmatch(r"redistribute (static|connected)\b(.*)", body):
        process.redistribute.pop(match[1], None)
        if not no:
            metric, kind, rest = _metric(match[2])
            process.redistribute[match[1]] = (metric or -1, kind)
            if rest != "subnets":
                _doubt(process, line, no)
    elif match := re.fullmatch(r"default-information originate\b(.*)", body):
        process.default_originate = None
        if not no:
            metric, kind, rest = _metric(match[1])
            process.default_originate = (rest.startswith("always"), 1 if metric is None else metric, kind)
            if rest not in ("", "always"):
                _doubt(process, line, no)
    elif re.match(r"(router-id|log-adjacency-changes|timers|area \S+ authentication|nsf|ispf|bfd|"
                  r"maximum-paths|capability|snmp|prefix-suppression$|max-lsa|limit)\b", body):
        if re.match(r"(prefix-suppression|maximum-paths)", body):
            _doubt(process, line, no)
    elif re.match(r"(area|redistribute|distribute-list|summary-address|max-metric|distance|neighbor|"
                  r"discard-route|local-rib-criteria)\b", body):
        _doubt(process, line, no)
    else:
        return False
    return True


def _doubt(process: Process, line: str, no: bool) -> None:
    if no:
        process.doubts = [d for d in process.doubts if not d.startswith(line[3:].strip())]
    elif line not in process.doubts:
        process.doubts.append(line)


def interface_line(ospf: InterfaceOspf, low: str) -> bool:
    """Apply one OSPF line found under an interface. Returns False if it is something else."""
    no = low.startswith("no ")
    body = low[3:] if no else low
    if match := re.fullmatch(r"ip ospf (\d+) area (\S+)(?: secondaries none)?", body):
        ospf.process, ospf.area = (None, None) if no else (int(match[1]), _area(match[2]))
    elif match := re.fullmatch(r"(?:ip ospf )?(cost|bandwidth|hello-interval|dead-interval)(?: (\d+))?", body):
        if (match[1] == "bandwidth") == body.startswith("ip ospf") or not (match[2] or no):
            return False
        setattr(ospf, match[1].split("-")[0], None if no else int(match[2]))
    elif match := re.fullmatch(r"ip ospf network ?(.*)", body):
        ospf.network_type = None if no else match[1]
    else:
        return bool(re.match(r"ip ospf (authentication|message-digest-key|priority|bfd|retransmit)", body))
    return True


# ---- calculation -----------------------------------------------------------
@dataclass(frozen=True)
class Hop:
    interface: str
    next_hop: IPv4Address


@dataclass
class Link:
    """An OSPF-enabled interface."""
    name: str
    ip: IPv4Address
    subnet: IPv4Network
    prefixes: list[IPv4Network]
    area: int
    cost: int
    passive: bool
    kind: str
    hello: int
    dead: int


@dataclass
class Router:
    device: object
    process: Process
    links: list[Link]
    neighbors: dict[int, list[tuple["Router", Link, Link]]] = field(default_factory=dict)
    mismatched: set[str] = field(default_factory=set)  # interfaces already explained by a warning

    def __hash__(self) -> int:
        return id(self)

    def __eq__(self, other) -> bool:
        return self is other

    @property
    def areas(self) -> set[int]:
        return {link.area for link in self.links}

    @property
    def is_abr(self) -> bool:
        return 0 in self.areas and len(self.areas) > 1


# A destination is a prefix, or a Router when finding the way to an ASBR.
Paths = dict[object, tuple[int, frozenset[Hop]]]


@dataclass
class Result:
    # device name: {prefix: (administrative distance, next hops)}
    routes: dict[str, dict[IPv4Network, tuple[int, frozenset[Hop]]]] = field(default_factory=dict)
    # device name: why its OSPF routes cannot be trusted
    doubts: dict[str, str] = field(default_factory=dict)
    # device name: why a missing route might exist in reality
    open_ends: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def calculate(devices, static_routes) -> Result:
    """static_routes(device) must return the prefixes of its usable static routes."""
    result = Result()
    routers = [r for d in devices if d.routing for r in _routers(d)]
    if not routers:
        return result
    _connect(routers, result)

    intra: dict[Router, dict[int, Paths]] = {r: {a: _intra(r, a) for a in r.areas} for r in routers}
    from_backbone: dict[Router, Paths] = {}
    for r in routers:
        if 0 in r.areas:
            found: Paths = {}
            for abr, path in _abrs(intra[r][0]):
                for area in abr.areas - {0}:
                    _extend(found, path, intra[abr][area])
            from_backbone[r] = _without(found, intra[r][0])

    externals = [(r, *e) for r in routers for e in _externals(r, static_routes(r.device))]
    for r in routers:
        best: dict[object, tuple[tuple, frozenset[Hop]]] = {}
        for paths in intra[r].values():
            _merge(best, paths, 1)
        if 0 in r.areas:
            _merge(best, from_backbone[r], 2)
        else:
            for area in r.areas:
                _merge(best, _into_area(r, area, intra, from_backbone), 2)
        if any(a not in r.process.stub for a in r.areas):
            for asbr, prefix, metric, kind in externals:
                if asbr is r or asbr not in best:
                    continue
                (_, cost, *_), hops = best[asbr]
                rank = (3, cost + metric) if kind == 1 else (4, metric, cost)
                _offer(best, prefix, rank, hops)
        table = result.routes.setdefault(r.device.name, {})
        for key, (_, hops) in best.items():
            if isinstance(key, IPv4Network) and hops:
                old = table.get(key)
                if old is None or r.process.distance < old[0]:
                    table[key] = (r.process.distance, hops)

    _spread_doubts(routers, result)
    return result


def _routers(device) -> list[Router]:
    links: dict[int, list[Link]] = {}
    for interface in device.interfaces.values():
        if interface.shutdown or not interface.addresses:
            continue
        for process in device.ospf.values():
            link = None if process.shutdown else _link(interface, process)
            if link:
                links.setdefault(process.pid, []).append(link)
                break
    return [Router(device, device.ospf[pid], found) for pid, found in links.items()]


def _link(interface, process: Process) -> Link | None:
    own = interface.ospf
    primary = interface.addresses[0]
    if own.process is not None:
        if own.process != process.pid:
            return None
        area = own.area
        covered = interface.addresses
    else:
        area = _network_area(process, primary.ip)
        covered = [a for a in interface.addresses if _network_area(process, a.ip) == area]
    if area is None:
        return None
    name = interface.name.lower()
    loopback = name.startswith("loopback")
    kind = own.network_type or ("loopback" if loopback else
                                "point-to-point" if name.startswith(("serial", "tunnel")) else "broadcast")
    prefixes = [IPv4Network(a.ip) if kind == "loopback" else a.network for a in covered]
    kbps = own.bandwidth or next((s for start, s in _SPEEDS_KBPS if name.startswith(start)), 1_000_000)
    cost = own.cost or (1 if loopback else min(65535, max(1, process.reference_mbps * 1000 // kbps)))
    hello = own.hello or (10 if kind in ("broadcast", "point-to-point", "loopback") else 30)
    return Link(interface.name, primary.ip, primary.network, prefixes, area, cost,
                loopback or process.is_passive(interface.name), kind, hello, own.dead or hello * 4)


def _network_area(process: Process, ip: IPv4Address) -> int | None:
    # IOS uses the most specific matching "network" statement.
    matches = [(bin(w).count("1"), a) for base, w, a in process.networks if (int(ip) ^ base) & ~w & 0xFFFFFFFF == 0]
    return min(matches, key=lambda m: m[0])[1] if matches else None


def _connect(routers: list[Router], result: Result) -> None:
    by_subnet: dict[IPv4Network, list[tuple[Router, Link]]] = {}
    for r in routers:
        for link in r.links:
            if not link.passive:
                by_subnet.setdefault(link.subnet, []).append((r, link))
    for members in by_subnet.values():
        for i, (r, link) in enumerate(members):
            for other, far in members[i + 1:]:
                if other.device is r.device:
                    continue
                problem = _mismatch(r, link, other, far)
                if problem:
                    r.mismatched.add(link.name)
                    other.mismatched.add(far.name)
                    result.warnings.append(
                        f"{r.device.name} {link.name} and {other.device.name} {far.name} "
                        f"cannot become OSPF neighbors: {problem}")
                    continue
                r.neighbors.setdefault(link.area, []).append((other, link, far))
                other.neighbors.setdefault(link.area, []).append((r, far, link))


def _mismatch(r: Router, link: Link, other: Router, far: Link) -> str | None:
    if link.area != far.area:
        return f"area {link.area} and area {far.area}"
    if (link.hello, link.dead) != (far.hello, far.dead):
        return "hello or dead timers differ"
    if link.kind != far.kind:
        return f"network types differ ({link.kind} and {far.kind})"
    if (link.area in r.process.stub) != (link.area in other.process.stub):
        return f"area {link.area} is a stub on only one side"
    return None


def _intra(start: Router, area: int) -> Paths:
    """Dijkstra inside one area, keeping every equal-cost next hop."""
    dist: dict[Router, int] = {start: 0}
    hops: dict[Router, frozenset[Hop]] = {start: frozenset()}
    queue = [(0, 0, start)]
    done: set[Router] = set()
    order = 1
    while queue:
        cost, _, r = heapq.heappop(queue)
        if r in done:
            continue
        done.add(r)
        for other, link, far in r.neighbors.get(area, []):
            if other in done:
                continue
            total = cost + link.cost
            via = frozenset({Hop(link.name, far.ip)}) if r is start else hops[r]
            if total < dist.get(other, 1 << 60):
                dist[other], hops[other] = total, via
                heapq.heappush(queue, (total, order, other))
                order += 1
            elif total == dist[other]:
                hops[other] |= via
    found: Paths = {}
    for r in done:
        _keep(found, r, dist[r], hops[r])
        for link in r.links:
            if link.area == area:
                for prefix in link.prefixes:
                    _keep(found, prefix, dist[r] + link.cost, hops[r])
    # Its own networks are connected, so they never need a next hop.
    for link in start.links:
        if link.area == area:
            for prefix in link.prefixes:
                found[prefix] = (link.cost, frozenset())
    return found


def _abrs(paths: Paths):
    return [(k, v) for k, v in paths.items() if isinstance(k, Router) and k.is_abr and v[1]]


def _into_area(r: Router, area: int, intra, from_backbone) -> Paths:
    """Routes that area border routers advertise into a non-backbone area."""
    found: Paths = {}
    for abr, path in _abrs(intra[r][area]):
        stub = area in abr.process.stub
        if stub:
            _keep(found, DEFAULT, path[0] + abr.process.stub_cost.get(area, 1), path[1])
        if stub and abr.process.stub[area]:
            continue
        best: dict[object, tuple[tuple, frozenset[Hop]]] = {}
        for other in abr.areas - {area}:
            _merge(best, intra[abr][other], 1)
        _merge(best, from_backbone[abr], 2)
        _extend(found, path, {k: (rank[1], hops) for k, (rank, hops) in best.items()
                              if not (stub and isinstance(k, Router))})
    return _without(found, intra[r][area])


def _externals(r: Router, statics: list[IPv4Network]):
    """Yield prefix, metric and type for each external route this router originates."""
    p = r.process
    base = 20 if p.default_metric is None else p.default_metric
    inside = {prefix for link in r.links for prefix in link.prefixes}
    if "connected" in p.redistribute:
        metric, kind = p.redistribute["connected"]
        for interface in r.device.interfaces.values():
            for address in [] if interface.shutdown else interface.addresses:
                if address.network not in inside:
                    yield address.network, base if metric < 0 else metric, kind
    if "static" in p.redistribute:
        metric, kind = p.redistribute["static"]
        for prefix in set(statics) - inside - {DEFAULT}:  # a default needs default-information
            yield prefix, base if metric < 0 else metric, kind
    if p.default_originate:
        always, metric, kind = p.default_originate
        if always or DEFAULT in statics:
            yield DEFAULT, metric, kind


def _keep(paths: Paths, key, cost: int, hops: frozenset[Hop]) -> None:
    old = paths.get(key)
    if old is None or cost < old[0]:
        paths[key] = (cost, hops)
    elif cost == old[0]:
        paths[key] = (cost, old[1] | hops)


def _extend(paths: Paths, start: tuple[int, frozenset[Hop]], further: Paths) -> None:
    for key, (cost, _) in further.items():
        _keep(paths, key, start[0] + cost, start[1])


def _without(paths: Paths, better: Paths) -> Paths:
    return {k: v for k, v in paths.items() if k not in better}


def _merge(best, paths: Paths, level: int) -> None:
    for key, (cost, hops) in paths.items():
        _offer(best, key, (level, cost), hops)


def _offer(best, key, rank: tuple, hops: frozenset[Hop]) -> None:
    old = best.get(key)
    if old is None or rank < old[0]:
        best[key] = (rank, hops)
    elif rank == old[0] and hops and old[1]:
        best[key] = (rank, old[1] | hops)


def _spread_doubts(routers: list[Router], result: Result) -> None:
    """A doubt on one router affects every router it exchanges routes with."""
    todo = set(routers)
    while todo:
        group, stack = [], [todo.pop()]
        while stack:
            r = stack.pop()
            group.append(r)
            for found in r.neighbors.values():
                for other, _, _ in found:
                    if other in todo:
                        todo.remove(other)
                        stack.append(other)
        doubt = open_end = None
        for r in group:
            for line in r.process.doubts:
                doubt = doubt or f"{r.device.name} uses \"{line}\", which is not modeled"
                result.warnings.append(f"{r.device.name}: OSPF setting not modeled, related paths show as unknown: {line}")
            linked = {link.name for found in r.neighbors.values() for _, link, _ in found} | r.mismatched
            for link in r.links:
                if not link.passive and link.name not in linked:
                    open_end = open_end or f"{r.device.name} {link.name} may have an OSPF neighbor that is not loaded"
                    result.warnings.append(
                        f"{r.device.name} {link.name} runs OSPF but has no working neighbor in these configs. "
                        "Add the missing config, or make the interface passive if none is expected")
        for r in group:
            if doubt:
                result.doubts.setdefault(r.device.name, doubt)
            if open_end:
                result.open_ends.setdefault(r.device.name, open_end)
