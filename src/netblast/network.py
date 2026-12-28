"""Load a folder of configs and follow packets through it."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from .groups import MAYBE, NO
from .ios import Ace, Device, Flow, Interface, Route, apply_lines, missing_groups, parse
from . import ospf
from .detect import problem
from .redact import redact

ALLOWED, BLOCKED, UNKNOWN = "allowed", "blocked", "unknown"
CONFIG_SUFFIXES = {".cfg", ".conf", ".txt", ".ios"}


@dataclass(frozen=True)
class Service:
    name: str
    protocol: str
    port: int
    kind: str  # "takeover" can give control of the host; "data" and "app" expose it


SERVICES = {
    s.name: s
    for s in [
        Service("ssh", "tcp", 22, "takeover"),
        Service("telnet", "tcp", 23, "takeover"),
        Service("rpc", "tcp", 135, "takeover"),
        Service("smb", "tcp", 445, "takeover"),
        Service("rdp", "tcp", 3389, "takeover"),
        Service("winrm", "tcp", 5985, "takeover"),
        Service("mssql", "tcp", 1433, "data"),
        Service("oracle", "tcp", 1521, "data"),
        Service("mysql", "tcp", 3306, "data"),
        Service("postgres", "tcp", 5432, "data"),
        Service("snmp", "udp", 161, "data"),
        Service("dns", "udp", 53, "app"),
        Service("http", "tcp", 80, "app"),
        Service("https", "tcp", 443, "app"),
    ]
}


@dataclass
class Asset:
    name: str
    ip: IPv4Address
    role: str = ""
    critical: bool = False
    services: list[str] = field(default_factory=lambda: list(SERVICES))


@dataclass
class Step:
    device: str
    detail: str
    verdict: str = ALLOWED


@dataclass
class Trace:
    verdict: str
    reason: str
    steps: list[Step]

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "reason": self.reason,
            "steps": [f"{s.device}: {s.detail}" for s in self.steps],
        }


def check_acl(device: Device, name: str | None, flow: Flow) -> tuple[str, str, Ace | None]:
    """Evaluate an ACL. Returns verdict, explanation, and the deciding entry."""
    if name is None:
        return ALLOWED, "no ACL", None
    acl = device.acls.get(name)
    if acl is None or not acl.entries:
        return ALLOWED, f"ACL {name} is applied but empty or missing, so IOS permits everything", None
    doubtful: Ace | None = None
    doubt = ""
    doubts: set[str] = set()
    verdict, decided, members = BLOCKED, None, ""
    for ace in acl.entries:
        answer, why = ace.matches(flow, device.groups)
        if answer == NO:
            continue
        outcome = ALLOWED if ace.action == "permit" else BLOCKED
        if answer == MAYBE:
            if doubtful is None:
                doubtful, doubt = ace, why
            doubts.add(outcome)
            continue
        verdict, decided, members = outcome, ace, why
        break
    if doubtful and doubts != {verdict}:
        return UNKNOWN, f"ACL {name} line {doubtful.seq} is not fully understood: {doubtful.text}{_because(doubt)}", doubtful
    if decided is None:
        return verdict, f"ACL {name}: implicit deny at the end", None
    return verdict, f"ACL {name} line {decided.seq}: {decided.text}{_because(members)}", decided


def _because(members: str) -> str:
    return f" (matched {members})" if members else ""


class Network:
    def __init__(self, devices: list[Device], assets: list[Asset] | None = None):
        self.devices = {d.name: d for d in devices}
        self.secrets_removed = 0
        self._traces: dict[tuple[str, str, str], Trace] = {}
        self.warnings: list[str] = []
        self.assets = {a.name: a for a in assets or []}
        if not self.assets:
            self._invent_assets()
        # A network never changes after this point, so lookups can be cached.
        self._address_list = list(self._addresses())
        self._cache: dict[tuple, object] = {}
        self._ospf = ospf.calculate(self.devices.values(), self._static_prefixes)
        self._cache.clear()  # drop routes looked up before OSPF was known
        self._check()

    # ---- loading -------------------------------------------------------
    @classmethod
    def load(cls, folder: str | Path) -> "Network":
        folder = Path(folder)
        if not folder.is_dir():
            raise ValueError(f"not a folder: {folder}")
        devices: list[Device] = []
        removed = 0
        rejected: list[str] = []
        skipped: list[str] = []
        for path in sorted(folder.iterdir()):
            if path.suffix.lower() not in CONFIG_SUFFIXES or not path.is_file():
                if path.name != "assets.json" and not path.name.startswith("."):
                    skipped.append(path.name)
                continue
            data = path.read_bytes()
            encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
            text = data.decode(encoding, errors="replace")
            if why := problem(text):
                rejected.append(f"  {path.name}: {why}")
                continue
            text, count = redact(text)
            removed += count
            device = parse(text, path.stem)
            if any(d.name == device.name for d in devices):
                raise ValueError(f"two configs use the hostname {device.name}")
            devices.append(device)
        if rejected:
            # Stop instead of skipping them: a missing device would make the results wrong.
            raise ValueError("these files cannot be used:\n" + "\n".join(rejected) +
                             "\nnetblast reads Cisco IOS and IOS XE output of \"show running-config\". "
                             "Replace these files or move them to another folder.")
        if not devices:
            raise ValueError(f"no config files ({', '.join(sorted(CONFIG_SUFFIXES))}) in {folder}. "
                             "Save the output of \"show running-config\" from each device there.")
        inventory = folder / "assets.json"
        assets = load_assets(inventory) if inventory.exists() else None
        network = cls(devices, assets)
        network.secrets_removed = removed
        if skipped:
            network.warnings.append(f"not read, because they are not config files: {', '.join(skipped)}")
        return network

    def _invent_assets(self) -> None:
        """Without an inventory, place one pretend host in every subnet."""
        self.warnings.append("no assets.json found, so one example host was placed in each subnet")
        used = {a.ip for d in self.devices.values() for i in d.interfaces.values() for a in i.addresses}
        seen: set[IPv4Network] = set()
        for _, interface, address in self._addresses():
            subnet = address.network
            if subnet in seen or subnet.prefixlen > 29:
                continue
            seen.add(subnet)
            ip = next((h for h in subnet.hosts() if h not in used), None)
            if ip:
                name = f"host-in-{subnet}"
                self.assets[name] = Asset(name, ip, f"example host on {interface.name}")

    def _check(self) -> None:
        for device in self.devices.values():
            self.warnings += [f"{device.name}: {w}" for w in device.warnings]
            self.warnings += [f"{device.name}: object-group {n} is used but not defined or empty, so its rules "
                              "may show as unknown" for n in missing_groups(device)]
        self.warnings += self._ospf.warnings
        for asset in self.assets.values():
            gateways = self.gateways(asset.ip)
            if not gateways:
                self.warnings.append(f"{asset.name} ({asset.ip}) is not in any subnet found in the configs")
            elif len(gateways) > 1:
                names = ", ".join(f"{d.name} {i.name}" for d, i in gateways)
                self.warnings.append(f"{asset.name} has several possible gateways ({names}); using the first")

    # ---- lookups -------------------------------------------------------
    def _addresses(self):
        for device in self.devices.values():
            if not device.routing:
                continue
            for interface in device.interfaces.values():
                if not interface.shutdown:
                    for address in interface.addresses:
                        yield device, interface, address

    def _cached(self, key: tuple, find):
        if key not in self._cache:
            self._cache[key] = find()
        return self._cache[key]

    def gateways(self, ip: IPv4Address) -> list[tuple[Device, Interface]]:
        return self._cached(("gateways", ip), lambda: self._find_gateways(ip))

    def _find_gateways(self, ip: IPv4Address) -> list[tuple[Device, Interface]]:
        found = [(a.network.prefixlen, d, i) for d, i, a in self._address_list if ip in a.network]
        best = max((f[0] for f in found), default=0)
        return [(d, i) for length, d, i in found if length == best]

    def subnet(self, ip: IPv4Address) -> IPv4Network | None:
        return self._cached(("subnet", ip), lambda: max(
            (a.network for _, _, a in self._address_list if ip in a.network),
            key=lambda n: n.prefixlen, default=None))

    def asset(self, name: str) -> Asset:
        for asset in self.assets.values():
            if name.lower() in (asset.name.lower(), str(asset.ip)):
                return asset
        raise ValueError(f"unknown asset {name!r}. Known assets: {', '.join(self.assets)}")

    # ---- packet walk ---------------------------------------------------
    def check(self, src: Asset, dst: Asset, service: Service) -> Trace:
        """Can src open this service on dst? Checks the request and the reply."""
        key = (src.name, dst.name, service.name)
        if key not in self._traces:
            self._traces[key] = self._check_flow(src, dst, service)
        return self._traces[key]

    def _check_flow(self, src: Asset, dst: Asset, service: Service) -> Trace:
        subnet = self.subnet(src.ip)
        if subnet is None or self.subnet(dst.ip) is None:
            return Trace(UNKNOWN, "an address is not in any known subnet", [])
        if dst.ip in subnet:
            return Trace(ALLOWED, f"same subnet ({subnet}), so no router or ACL is in the way", [])
        flow = Flow(src.ip, dst.ip, service.protocol, 50000, service.port)
        there = self._walk_from_host(flow)
        if there.verdict != ALLOWED:
            return there
        back = self._walk_from_host(flow.reversed())
        if back.verdict != ALLOWED:
            back.reason = f"request gets through, but the reply does not: {back.reason}"
            back.steps = there.steps + [Step("reply", "return traffic starts here")] + back.steps
            return back
        return there

    def _walk_from_host(self, flow: Flow) -> Trace:
        gateways = self.gateways(flow.src)
        if not gateways:
            return Trace(UNKNOWN, f"no gateway found for {flow.src}", [])
        device, interface = gateways[0]
        return self._enter(device, interface, flow, [], frozenset())

    def _enter(self, device: Device, interface: Interface, flow: Flow, steps: list[Step],
               seen: frozenset[str]) -> Trace:
        if device.name in seen:
            return Trace(BLOCKED, f"routing loop at {device.name}", steps)
        verdict, why, _ = check_acl(device, interface.acl_in, flow)
        steps = steps + [Step(device.name, f"in {interface.name}, {why}", verdict)]
        if verdict != ALLOWED:
            return Trace(verdict, f"{device.name} {interface.name} in: {why}", steps)
        return self._forward(device, flow, steps, seen | {device.name})

    def _forward(self, device: Device, flow: Flow, steps: list[Step], seen: frozenset[str]) -> Trace:
        connected = self._cached(("connected", device.name, flow.dst), lambda: self._connected(device, flow.dst))
        if connected:
            trace = self._leave(device, connected, flow, steps)
            return trace or Trace(ALLOWED, "delivered", steps + [Step(device.name, f"out {connected.name}, delivered")])

        prefix, from_ospf, routes = self._cached(
            ("routes", device.name, flow.dst), lambda: self._best_routes(device, flow.dst))
        weak = prefix is None or prefix.prefixlen == 0  # a better route may exist in reality
        if weak and device.dynamic_routing:
            return Trace(UNKNOWN, f"{device.name} may learn a route to {flow.dst} dynamically", steps)
        if (weak or from_ospf) and device.name in self._ospf.doubts:
            return Trace(UNKNOWN, f"OSPF routes are uncertain: {self._ospf.doubts[device.name]}", steps)
        if not routes:
            if device.name in self._ospf.open_ends:
                return Trace(UNKNOWN, f"{device.name} has no route to {flow.dst}, but "
                                      f"{self._ospf.open_ends[device.name]}", steps)
            return Trace(BLOCKED, f"{device.name} has no route to {flow.dst}", steps)
        results = [self._follow(device, interface, hop, flow, steps, seen) for interface, hop in routes]
        # With equal-cost paths, one open path is enough for an attacker.
        order = [ALLOWED, UNKNOWN, BLOCKED]
        return min(results, key=lambda t: order.index(t.verdict))

    def _follow(self, device: Device, interface: Interface, hop: IPv4Address | None, flow: Flow,
                steps: list[Step], seen: frozenset[str]) -> Trace:
        if interface.name == "Null0":
            return Trace(BLOCKED, f"{device.name} discards traffic to {flow.dst} (route to Null0)", steps)
        trace = self._leave(device, interface, flow, steps)
        if trace:
            return trace
        steps = steps + [Step(device.name, f"out {interface.name}, next hop {hop or 'unspecified'}")]
        peers = self._cached(("peers", device.name, interface.name, hop), lambda: self._peers(device, interface, hop))
        if len(peers) != 1:
            return Trace(UNKNOWN, f"next hop {hop or 'on ' + interface.name} is not one of the loaded configs", steps)
        return self._enter(peers[0][0], peers[0][1], flow, steps, seen)

    def _peers(self, device: Device, interface: Interface, hop: IPv4Address | None) -> list[tuple[Device, Interface]]:
        networks = [a.network for a in interface.addresses]
        return [(d, i) for d, i, a in self._address_list
                if d is not device and (a.ip == hop if hop else a.network in networks)]

    @staticmethod
    def _leave(device: Device, interface: Interface, flow: Flow, steps: list[Step]) -> Trace | None:
        verdict, why, _ = check_acl(device, interface.acl_out, flow)
        if verdict == ALLOWED:
            return None
        return Trace(verdict, f"{device.name} {interface.name} out: {why}",
                     steps + [Step(device.name, f"out {interface.name}, {why}", verdict)])

    @staticmethod
    def _connected(device: Device, ip: IPv4Address) -> Interface | None:
        best = None
        for interface in device.interfaces.values():
            for address in interface.addresses:
                if not interface.shutdown and ip in address.network:
                    if best is None or address.network.prefixlen > best[0]:
                        best = (address.network.prefixlen, interface)
        return best[1] if best else None

    def _best_routes(self, device: Device, ip: IPv4Address, depth: int = 0) -> tuple[
            IPv4Network | None, bool, list[tuple[Interface, IPv4Address | None]]]:
        """Return the winning prefix, whether OSPF supplied it, and its next hops."""
        # prefix, distance, from OSPF, interface, next hop
        usable: list[tuple[IPv4Network, int, bool, Interface, IPv4Address | None]] = []
        for route in device.routes:
            if ip in route.prefix:
                usable += [(route.prefix, route.distance, False, i, hop) for i, hop in self._resolve(device, route, depth)]
        for prefix, (distance, hops) in self._ospf.routes.get(device.name, {}).items():
            if ip in prefix:
                usable += [(prefix, distance, True, device.interfaces[h.interface], h.next_hop) for h in hops]
        if not usable:
            return None, False, []
        # Longest prefix first, then lowest distance.
        best = min(usable, key=lambda u: (-u[0].prefixlen, u[1]))
        return best[0], best[2], [(u[3], u[4]) for u in usable if u[:3] == best[:3]]

    def _resolve(self, device: Device, route: Route, depth: int = 0) -> list[tuple[Interface, IPv4Address | None]]:
        """Find the outgoing interface of a static route. Empty if the route is not usable."""
        if route.interface == "Null0":
            return [(Interface("Null0"), None)]
        if route.interface:
            interface = device.interfaces.get(route.interface)
            return [(interface, route.next_hop)] if interface and not interface.shutdown else []
        connected = self._connected(device, route.next_hop)
        if connected:
            return [(connected, route.next_hop)]
        if depth >= 4 or route.next_hop in route.prefix:
            return []
        return self._best_routes(device, route.next_hop, depth + 1)[2]

    def _static_prefixes(self, device: Device) -> list[IPv4Network]:
        """Static routes that can be advertised into OSPF."""
        self._ospf = ospf.Result()  # only connected and static routes exist at this point
        return [r.prefix for r in device.routes if self._resolve(device, r)]

    # ---- what-if -------------------------------------------------------
    def with_changes(self, changes: dict[str, str]) -> tuple["Network", list[str]]:
        """Copy the network, apply config lines to the copy, and report ignored lines."""
        devices = copy.deepcopy(self.devices)
        ignored: list[str] = []
        for name, text in changes.items():
            if name not in devices:
                raise ValueError(f"unknown device {name!r}. Known devices: {', '.join(devices)}")
            clean, _ = redact(text)
            ignored += [f"{name}: {line}" for line in apply_lines(devices[name], clean)]
        return Network(list(devices.values()), list(self.assets.values())), ignored


def load_assets(path: Path) -> list[Asset]:
    assets = []
    for item in json.loads(path.read_text(encoding="utf-8")):
        services = item.get("services", list(SERVICES))
        unknown = set(services) - set(SERVICES)
        if unknown:
            raise ValueError(f"{path.name}: unknown services {sorted(unknown)}. Use: {', '.join(SERVICES)}")
        assets.append(Asset(item["name"], IPv4Address(item["ip"]), item.get("role", ""),
                            bool(item.get("critical")), services))
    names = [a.name for a in assets]
    if len(set(names)) != len(names):
        raise ValueError(f"{path.name}: asset names must be unique")
    return assets

