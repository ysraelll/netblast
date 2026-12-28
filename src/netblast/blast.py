"""Work out the blast radius of a compromised host, and draft ACLs that shrink it."""

from __future__ import annotations

from dataclasses import dataclass, field

from .ios import Flow
from .network import ALLOWED, SERVICES, UNKNOWN, Asset, Network, check_acl


@dataclass
class Hit:
    asset: Asset
    hop: int
    via: str  # the asset the attacker comes from
    services: list[str]
    taken_over: bool  # False: a service is reachable, but not one that gives control


@dataclass
class Blast:
    source: Asset
    hits: dict[str, Hit] = field(default_factory=dict)
    unknown: dict[str, str] = field(default_factory=dict)
    safe: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        def row(hit: Hit) -> dict:
            return {
                "asset": hit.asset.name, "ip": str(hit.asset.ip), "role": hit.asset.role,
                "critical": hit.asset.critical, "hop": hit.hop, "via": hit.via, "services": hit.services,
            }
        hits = sorted(self.hits.values(), key=lambda h: (h.hop, h.asset.name))
        return {
            "source": self.source.name,
            "could_be_taken_over": [row(h) for h in hits if h.taken_over],
            "exposed_only": [row(h) for h in hits if not h.taken_over],
            "unknown": self.unknown,
            "not_reached": self.safe,
        }


def open_services(network: Network, src: Asset, dst: Asset) -> tuple[list[str], str | None]:
    """Services on dst that src can open, plus a reason if any could not be decided."""
    found, doubt = [], None
    for name in dst.services:
        trace = network.check(src, dst, SERVICES[name])
        if trace.verdict == ALLOWED:
            found.append(name)
        elif trace.verdict == UNKNOWN:
            doubt = doubt or f"{src.name} to {name}: {trace.reason}"
    return found, doubt


def blast_radius(network: Network, source: Asset, max_hops: int = 5) -> Blast:
    """Spread outward. Each host taken over becomes a new starting point.

    This is a worst case: it assumes the attacker succeeds wherever a takeover
    service (SSH, SMB, RDP and so on) can be reached.
    """
    blast = Blast(source)
    frontier = [source]
    for hop in range(1, max_hops + 1):
        next_frontier: list[Asset] = []
        for src in frontier:
            for dst in network.assets.values():
                known = blast.hits.get(dst.name)
                if dst is source or (known and known.taken_over):
                    continue
                services, doubt = open_services(network, src, dst)
                if doubt:
                    blast.unknown.setdefault(dst.name, doubt)
                if not services:
                    continue
                takeover = any(SERVICES[s].kind == "takeover" for s in services)
                if known and not takeover:
                    continue
                blast.hits[dst.name] = Hit(dst, hop, src.name, services, takeover)
                if takeover:
                    next_frontier.append(dst)
        frontier = next_frontier
        if not frontier:
            break
    blast.unknown = {k: v for k, v in blast.unknown.items() if k not in blast.hits}
    reached = {source.name, *blast.hits, *blast.unknown}
    blast.safe = [name for name in network.assets if name not in reached]
    return blast


def suggest_fix(network: Network, source: Asset) -> dict:
    """Draft ACL lines that stop the source's subnet from taking over other hosts.

    Blocks takeover and data services at the source's gateway. Web and DNS stay
    open. The draft is tested on a copy of the network before it is returned.
    """
    gateways = network.gateways(source.ip)
    before = blast_radius(network, source)
    if not gateways:
        return {"changes": {}, "notes": ["The source is not in any known subnet."]}
    device, interface = gateways[0]
    subnet = network.subnet(source.ip)

    targets: list[tuple[Asset, str]] = []
    for dst in network.assets.values():
        if dst.ip in subnet:
            continue
        services, _ = open_services(network, source, dst)
        targets += [(dst, s) for s in services if SERVICES[s].kind != "app"]
    notes = []
    if any(h.asset.ip in subnet for h in before.hits.values()):
        notes.append("Hosts in the same subnet can still reach each other. An interface ACL cannot stop that; "
                     "use private VLANs, protected ports or host firewalls.")
    if not targets:
        return {"changes": {}, "notes": ["Nothing to block at this gateway.", *notes]}

    acl = device.acls.get(interface.acl_in) if interface.acl_in else None
    has_rules = bool(acl and acl.entries)
    if has_rules and acl.kind == "standard":
        return {"changes": {}, "notes": [
            f"{device.name} {interface.name} uses standard ACL {acl.name}, which cannot filter by service. "
            "Replace it with an extended ACL first.", *notes]}

    name = acl.name if has_rules else _new_name(device, interface, subnet)
    ports: dict[tuple[str, str], list[str]] = {}
    for dst, s in targets:
        ports.setdefault((SERVICES[s].protocol, str(dst.ip)), []).append(str(SERVICES[s].port))
    # IOS accepts at most 10 ports after "eq", more than any protocol has here.
    denies = [
        f"deny {protocol} {subnet.network_address} {subnet.hostmask} host {ip} eq {' '.join(numbers)}"
        for (protocol, ip), numbers in ports.items()
    ]
    lines = [f"ip access-list extended {name}"]
    if has_rules:
        matched = [
            check_acl(device, name, Flow(source.ip, dst.ip, SERVICES[s].protocol, 50000, SERVICES[s].port))[2]
            for dst, s in targets
        ]
        first = min(ace.seq for ace in matched if ace)
        previous = max((e.seq for e in acl.entries if e.seq < first), default=0)
        if first - previous - 1 < len(denies):
            # Not enough free line numbers: rewrite the list with the denies in place.
            lines = [f"no ip access-list extended {name}", f"ip access-list extended {name}"]
            head = [e.text for e in acl.entries if e.seq < first]
            tail = [e.text for e in acl.entries if e.seq >= first]
            lines += [f" {t}" for t in [*head, *denies, *tail]]
            notes.append(f"ACL {name} has no room for new lines, so it is rewritten. Apply it in a maintenance window.")
        else:
            lines += [f" {previous + 1 + n} {text}" for n, text in enumerate(denies)]
    else:
        lines += [f" {text}" for text in denies]
        lines += [" permit ip any any", f"interface {interface.name}", f" ip access-group {name} in"]

    changes = {device.name: "\n".join(lines)}
    fixed, ignored = network.with_changes(changes)
    after = blast_radius(fixed, fixed.asset(source.name))
    notes.append(f"This affects every host in {subnet}. Check that nobody there needs these services for work.")
    return {
        "changes": changes,
        "ignored_lines": ignored,
        "before": before.to_dict(),
        "after": after.to_dict(),
        "notes": notes,
    }


def _new_name(device, interface, subnet) -> str:
    base = f"NETBLAST-{interface.name.upper().replace('/', '-').replace('.', '-')}-IN"
    name, n = base, 2
    while name in device.acls:
        name, n = f"{base}-{n}", n + 1
    return name
