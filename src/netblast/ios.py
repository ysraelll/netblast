"""Parse the parts of a Cisco IOS config that decide where packets can go."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

from . import ospf
from .groups import MAYBE, NO, YES, GroupRef, Groups, Member, ObjectGroup, match as match_group, references

PORTS = {
    "ftp-data": 20, "ftp": 21, "ssh": 22, "22": 22, "telnet": 23, "smtp": 25,
    "tacacs": 49, "domain": 53, "bootps": 67, "bootpc": 68, "tftp": 69,
    "www": 80, "http": 80, "pop3": 110, "sunrpc": 111, "ntp": 123,
    "netbios-ns": 137, "netbios-dgm": 138, "netbios-ss": 139, "snmp": 161,
    "snmptrap": 162, "bgp": 179, "isakmp": 500, "syslog": 514, "cmd": 514,
    "lpd": 515, "443": 443, "non500-isakmp": 4500,
}
PROTOCOLS = {"6": "tcp", "17": "udp", "1": "icmp"}
KNOWN_PROTOCOLS = {"ip", "tcp", "udp", "icmp", "esp", "ahp", "gre", "ospf", "eigrp", "igmp", "pim"}


@dataclass(frozen=True)
class Flow:
    src: IPv4Address
    dst: IPv4Address
    protocol: str
    sport: int
    dport: int
    reply: bool = False  # True for return traffic, which "established" matches

    def reversed(self) -> "Flow":
        return Flow(self.dst, self.src, self.protocol, self.dport, self.sport, True)


@dataclass
class Ace:
    seq: int
    action: str
    text: str
    protocol: str = "ip"
    src: tuple[int, int] | GroupRef = (0, 0xFFFFFFFF)  # address, wildcard mask
    dst: tuple[int, int] | GroupRef = (0, 0xFFFFFFFF)
    service: GroupRef | None = None  # replaces the protocol and ports
    sport: tuple[str, tuple[int, ...]] | None = None
    dport: tuple[str, tuple[int, ...]] | None = None
    established: bool = False
    supported: bool = True

    def matches(self, flow: Flow, groups: Groups) -> tuple[int, str]:
        """Does this entry match? Returns YES, NO or MAYBE, and which group members decided it."""
        if self.protocol != "ip" and self.protocol != flow.protocol:
            return NO, ""
        if self.established and not flow.reply:
            return NO, ""
        if not (_port_ok(self.sport, flow.sport) and _port_ok(self.dport, flow.dport)):
            return NO, ""
        answer, reasons = YES if self.supported else MAYBE, []
        checks = [
            (self.service, "service", lambda v: _service_ok(v, flow)),
            (self.src, "network", lambda v: _member_has(v, flow.src)),
            (self.dst, "network", lambda v: _member_has(v, flow.dst)),
        ]
        for spec, kind, test in checks:
            if isinstance(spec, GroupRef):
                found, why = match_group(groups, spec.name, kind, test)
                answer = min(answer, found)
                reasons.append(f"{spec.name}: {why}")
        for spec, ip in ((self.src, flow.src), (self.dst, flow.dst)):
            if not isinstance(spec, GroupRef) and not _in(ip, spec):
                return NO, ""
        return answer, "; ".join(reasons)

    def group_names(self) -> list[str]:
        return [x.name for x in (self.service, self.src, self.dst) if isinstance(x, GroupRef)]


@dataclass
class Acl:
    name: str
    kind: str  # "standard" or "extended"
    entries: list[Ace] = field(default_factory=list)

    def add(self, ace: Ace) -> None:
        self.entries = [e for e in self.entries if e.seq != ace.seq]
        self.entries.append(ace)
        self.entries.sort(key=lambda e: e.seq)

    def next_seq(self) -> int:
        return (self.entries[-1].seq // 10) * 10 + 10 if self.entries else 10


@dataclass
class Interface:
    name: str
    addresses: list[IPv4Interface] = field(default_factory=list)
    acl_in: str | None = None
    acl_out: str | None = None
    shutdown: bool = False
    ospf: ospf.InterfaceOspf = field(default_factory=ospf.InterfaceOspf)


@dataclass(frozen=True)
class Route:
    prefix: IPv4Network
    next_hop: IPv4Address | None
    interface: str | None
    distance: int = 1


@dataclass
class Device:
    name: str
    interfaces: dict[str, Interface] = field(default_factory=dict)
    acls: dict[str, Acl] = field(default_factory=dict)
    routes: list[Route] = field(default_factory=list)
    groups: Groups = field(default_factory=dict)
    ospf: dict[int, ospf.Process] = field(default_factory=dict)
    dynamic_routing: bool = False  # a protocol other than OSPF, which is not modeled
    routing: bool = True
    warnings: list[str] = field(default_factory=list)

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)


def _in(ip: IPv4Address, spec: tuple[int, int]) -> bool:
    base, wildcard = spec
    return (int(ip) ^ base) & ~wildcard & 0xFFFFFFFF == 0


def _member_has(value: tuple[int, int, int], ip: IPv4Address) -> bool:
    low, high, mask = value
    return low <= int(ip) <= high if mask == 0xFFFFFFFF else (int(ip) & mask) == (low & mask)


def _service_ok(value: tuple, flow: Flow) -> bool:
    protocols, sport, dport = value
    return ("ip" in protocols or flow.protocol in protocols) and \
        _port_ok(sport, flow.sport) and _port_ok(dport, flow.dport)


def _port_ok(spec: tuple[str, tuple[int, ...]] | None, port: int) -> bool:
    if spec is None:
        return True
    op, values = spec
    if op == "eq":
        return port in values
    if op == "neq":
        return port not in values
    if op == "gt":
        return port > values[0]
    if op == "lt":
        return port < values[0]
    return values[0] <= port <= values[1]


def _is_ip(word: str) -> bool:
    try:
        IPv4Address(word)
        return True
    except ValueError:
        return False


def _port(word: str) -> int:
    if word.isdigit():
        return int(word)
    return PORTS[word]


def _take_address(words: list[str], standard: bool) -> tuple[int, int] | GroupRef:
    word = words.pop(0)
    if word == "object-group" and not standard:
        return GroupRef(words.pop(0))
    if word == "any":
        return 0, 0xFFFFFFFF
    if word == "host":
        return int(IPv4Address(words.pop(0))), 0
    base = int(IPv4Address(word))
    if words and _is_ip(words[0]):
        return base, int(IPv4Address(words.pop(0)))
    if standard:
        return base, 0
    raise ValueError("missing wildcard mask")


def _take_ports(words: list[str]) -> tuple[str, tuple[int, ...]] | None:
    if not words or words[0] not in ("eq", "neq", "gt", "lt", "range"):
        return None
    op = words.pop(0)
    if op == "range":
        return op, (_port(words.pop(0)), _port(words.pop(0)))
    values = [_port(words.pop(0))]
    while op in ("eq", "neq") and words and (words[0].isdigit() or words[0] in PORTS):
        values.append(_port(words.pop(0)))
    return op, tuple(values)


def parse_ace(text: str, seq: int, standard: bool) -> Ace:
    # Group names are kept exactly as written. Everything else is not case-sensitive.
    raw = text.split()
    words = [w if i and raw[i - 1].lower() == "object-group" else w.lower() for i, w in enumerate(raw)]
    ace = Ace(seq, words.pop(0), text)
    try:
        if not standard:
            word = words.pop(0)
            if word == "object-group":
                ace.service = GroupRef(words.pop(0))
                word = "ip"
            ace.protocol = PROTOCOLS.get(word, word)
            if ace.protocol not in KNOWN_PROTOCOLS:
                ace.protocol = "ip"  # an unknown protocol: may match anything
                raise ValueError("unsupported protocol")
        ace.src = _take_address(words, standard)
        if not standard:
            has_ports = ace.protocol in ("tcp", "udp")
            ace.sport = _take_ports(words) if has_ports else None
            ace.dst = _take_address(words, standard)
            ace.dport = _take_ports(words) if has_ports else None
        for word in words:
            if word == "established":
                ace.established = True
            elif word not in ("log", "log-input"):
                raise ValueError(f"unsupported option {word}")
    except (ValueError, KeyError, IndexError):
        ace.supported = False
    return ace


def _parse_member(kind: str, line: str) -> Member | None:
    """Read one line of an object group. Returns None if it does not belong to one."""
    words = line.lower().split()
    first = words[0]
    if first == "group-object" and len(words) == 2:
        return Member(line, GroupRef(line.split()[1]))
    try:
        if kind == "network":
            if not (first in ("host", "any", "range") or first[0].isdigit()):
                return None
            return Member(line, _network_member(words))
        if first not in KNOWN_PROTOCOLS | {"tcp-udp"} and not first.isdigit() or first == "ip" and len(words) > 1:
            return None
        return Member(line, _service_member(words))
    except (ValueError, KeyError, IndexError):
        return Member(line, None)


def _network_member(words: list[str]) -> tuple[int, int, int]:
    everything = 0xFFFFFFFF
    if words == ["any"]:
        return 0, everything, 0
    if words[0] == "range" and len(words) == 3:
        return int(IPv4Address(words[1])), int(IPv4Address(words[2])), everything
    if words[0] == "host" and len(words) == 2:
        words = words[1:]
    if len(words) == 2 and words[1].startswith("/"):
        words = [words[0] + words[1]]
    if len(words) == 1:
        address, _, length = words[0].partition("/")
        mask = int(IPv4Network(f"0.0.0.0/{length or 32}").netmask)
    elif len(words) == 2:
        # Groups use subnet masks, unlike ACL lines. Anything else was probably a mistake.
        address, mask = words[0], int(IPv4Address(words[1]))
        if (~mask & everything) & ((~mask & everything) + 1):
            raise ValueError("not a subnet mask")
    else:
        raise ValueError("not an address")
    ip = int(IPv4Address(address))
    return ip, ip, mask


def _service_member(words: list[str]) -> tuple:
    first = words.pop(0)
    protocols = ("tcp", "udp") if first == "tcp-udp" else (PROTOCOLS.get(first, first),)
    if protocols[0] not in ("tcp", "udp"):
        return protocols, None, None  # ICMP types do not matter: only TCP and UDP services are checked
    sport = None
    if words and words[0] == "source":
        words.pop(0)
        sport = _group_ports(words)
    dport = _group_ports(words) if words else None
    if words:
        raise ValueError("unsupported option")
    return protocols, sport, dport


def _group_ports(words: list[str]) -> tuple[str, tuple[int, ...]]:
    """Read one port condition. "eq" may be left out, and takes a single port."""
    op = words.pop(0) if words[0] in ("eq", "lt", "gt", "range") else "eq"
    ports = [_port(words.pop(0)) for _ in range(2 if op == "range" else 1)]
    return op, tuple(ports)


# Settings that change where packets go, but that this version does not model.
_UNMODELED = [
    (r"ip nat (inside|outside)\b", "NAT is configured but not modeled"),
    (r"(ip )?vrf (definition|forwarding|member|\S+$)", "VRFs are configured but not modeled"),
    (r"ip policy route-map\b", "policy-based routing is configured but not modeled"),
    (r"zone-member security\b", "zone-based firewall is configured but not modeled"),
    (r"ip inspect\b", "stateful inspection (CBAC) is configured but not modeled"),
    (r"crypto map\b", "crypto maps (VPN) are configured but not modeled"),
    (r"vlan access-map\b|vlan filter\b", "VLAN access maps are configured but not modeled"),
    (r"object-group (?!network |service )", "this type of object-group is not modeled"),
]
_UNMODELED_RE = [(re.compile(p), m) for p, m in _UNMODELED]

_PREFIXES = {
    "gi": "GigabitEthernet", "fa": "FastEthernet", "te": "TenGigabitEthernet",
    "vl": "Vlan", "lo": "Loopback", "po": "Port-channel", "se": "Serial", "et": "Ethernet", "tu": "Tunnel",
}


def interface_name(raw: str) -> str:
    match = re.fullmatch(r"([A-Za-z-]+)\s*([\d/.:]+)", raw.strip())
    if not match:
        return raw.strip()
    letters, number = match.groups()
    full = _PREFIXES.get(letters[:2].lower())
    if full and full.lower().startswith(letters.lower()):
        return full + number
    return letters[0].upper() + letters[1:] + number


def parse(text: str, fallback_name: str = "device") -> Device:
    """Parse a full config."""
    device = Device(fallback_name)
    apply_lines(device, text)
    return device


def apply_lines(device: Device, text: str) -> list[str]:
    """Apply config lines to a device. Returns the lines that had no effect here."""
    ignored: list[str] = []
    mode: Interface | Acl | ObjectGroup | ospf.Process | str | None = None
    has_gateway = has_routing = no_routing = False

    for raw in text.splitlines():
        line = " ".join(raw.split())
        if not line or line.startswith("!"):
            continue
        low = line.lower()
        if low in ("end", "exit", "configure terminal", "conf t"):
            mode = None
            continue
        for pattern, message in _UNMODELED_RE:
            if pattern.match(low):
                device.warn(message)

        if isinstance(mode, Interface) and _interface_line(device, mode, line):
            continue
        if isinstance(mode, Acl) and _acl_line(device, mode, line):
            continue

        if isinstance(mode, ObjectGroup) and _group_line(device, mode, line, raw[0].isspace()):
            continue
        if isinstance(mode, ospf.Process) and ospf.process_line(mode, line, interface_name):
            continue

        words = low.split()
        if low.startswith("interface "):
            name = interface_name(line.split(None, 1)[1])
            mode = device.interfaces.setdefault(name, Interface(name))
        elif match := re.fullmatch(r"ip access-list (standard|extended) (\S+)", line, re.I):
            kind, name = match.group(1).lower(), match.group(2)
            mode = device.acls.setdefault(name, Acl(name, kind))
        elif match := re.fullmatch(r"no (?:ip access-list (?:standard|extended)|access-list) (\S+)", line, re.I):
            device.acls.pop(match.group(1), None)
            mode = None
        elif match := re.fullmatch(r"(no )?object-group (network|service) (\S+)", line, re.I):
            kind, name = match.group(2).lower(), match.group(3)
            mode = None
            if not match.group(1):
                group = device.groups.setdefault(name, ObjectGroup(name, kind))
                if group.kind == kind:
                    mode = group
                else:
                    ignored.append(line)
            elif name in _used_groups(device):
                ignored.append(line)  # IOS refuses to delete a group that is in use
            else:
                device.groups.pop(name, None)
        elif match := re.fullmatch(r"access-list (\d+) (.+)", line, re.I):
            number, body = match.groups()
            standard = 1 <= int(number) <= 99 or 1300 <= int(number) <= 1999
            acl = device.acls.setdefault(number, Acl(number, "standard" if standard else "extended"))
            if not body.lower().startswith("remark"):
                _add_ace(device, acl, body, acl.next_seq())
            mode = None
        elif low.startswith("ip route ") or low.startswith("no ip route "):
            mode = None
            if not _route_line(device, words):
                device.warn(f"route not understood: {line}")
                ignored.append(line)
        elif match := re.fullmatch(r"(no )?router ospf (\d+)", low):
            pid = int(match.group(2))
            if match.group(1):
                device.ospf.pop(pid, None)
                mode = None
            else:
                mode = device.ospf.setdefault(pid, ospf.Process(pid))
        elif words[0] == "router":
            mode = "router"
            device.dynamic_routing = True
            device.warn(f"dynamic routing ({' '.join(words[1:2])}) is not modeled; missing routes show as unknown")
        elif words[0] == "hostname" and len(words) > 1:
            device.name = line.split()[1]
            mode = None
        elif low == "no ip routing":
            no_routing = True
        elif low == "ip routing":
            has_routing = True
            device.routing = True
        elif low.startswith("ip default-gateway "):
            has_gateway = True
        else:
            if not raw.startswith(" "):
                mode = None
            ignored.append(line)

    if no_routing or (has_gateway and not has_routing):
        device.routing = False
    return ignored


def _interface_line(device: Device, interface: Interface, line: str) -> bool:
    low = line.lower()
    if match := re.fullmatch(r"ip address (\S+) (\S+)( secondary)?", low):
        if not (_is_ip(match.group(1)) and _is_ip(match.group(2))):
            return False
        address = IPv4Interface(f"{match.group(1)}/{match.group(2)}")
        if match.group(3):
            interface.addresses.append(address)
        else:
            interface.addresses[:1] = [address]
    elif low.startswith("ip address "):
        device.warn(f"{interface.name}: address is not static, so it is not modeled")
    elif low == "no ip address":
        interface.addresses.clear()
    elif match := re.fullmatch(r"ip access-group (\S+) (in|out)", line, re.I):
        setattr(interface, f"acl_{match.group(2).lower()}", match.group(1))
    elif match := re.fullmatch(r"no ip access-group (?:\S+ )?(in|out)", low):
        setattr(interface, f"acl_{match.group(1)}", None)
    elif low == "shutdown":
        interface.shutdown = True
    elif low == "no shutdown":
        interface.shutdown = False
    else:
        return ospf.interface_line(interface.ospf, low)
    return True


def _group_line(device: Device, group: ObjectGroup, line: str, indented: bool) -> bool:
    low = line.lower()
    if low.startswith(("description ", "no description")):
        return True
    remove = low.startswith("no ")
    text = line[3:] if remove else line
    member = _parse_member(group.kind, text)
    if member is None:
        if not indented:
            return False
        member = Member(text, None)
    group.members = [m for m in group.members if m.text.lower() != text.lower()]
    if not remove:
        group.members.append(member)
        if member.value is None:
            device.warn(f"object-group {group.name}: line not understood, so related rules may show as unknown: {text}")
    return True


def _used_groups(device: Device) -> set[str]:
    return {n for acl in device.acls.values() for ace in acl.entries for n in ace.group_names()} \
        | references(device.groups)


def missing_groups(device: Device) -> list[str]:
    """Groups that rules refer to, but that are not defined or are empty."""
    return sorted(n for n in _used_groups(device) if n not in device.groups or not device.groups[n].members)


def _acl_line(device: Device, acl: Acl, line: str) -> bool:
    if match := re.fullmatch(r"no (\d+)", line, re.I):
        acl.entries = [e for e in acl.entries if e.seq != int(match.group(1))]
        return True
    if re.match(r"(\d+ )?remark\b", line, re.I):
        return True
    match = re.fullmatch(r"(?:(\d+) )?((?:permit|deny) .+)", line, re.I)
    if not match:
        return False
    seq = int(match.group(1)) if match.group(1) else acl.next_seq()
    _add_ace(device, acl, match.group(2), seq)
    return True


def _add_ace(device: Device, acl: Acl, body: str, seq: int) -> None:
    ace = parse_ace(body, seq, acl.kind == "standard")
    if not ace.supported:
        device.warn(f"ACL {acl.name}: rule not fully understood: {body}")
    acl.add(ace)


def _route_line(device: Device, words: list[str]) -> bool:
    remove = words[0] == "no"
    words = words[3:] if remove else words[2:]
    if len(words) < 2 or not (_is_ip(words[0]) and _is_ip(words[1])):
        return False
    try:
        prefix = IPv4Network(f"{words[0]}/{words[1]}")
    except ValueError:
        return False
    rest = words[2:]
    interface = next_hop = None
    if rest and not _is_ip(rest[0]):
        interface = interface_name(rest.pop(0))
    if rest and _is_ip(rest[0]):
        next_hop = IPv4Address(rest.pop(0))
    distance = int(rest.pop(0)) if rest and rest[0].isdigit() else 1
    if remove:
        device.routes = [
            r for r in device.routes
            if r.prefix != prefix or (next_hop and r.next_hop != next_hop)
        ]
        return True
    if interface is None and next_hop is None:
        return False
    if "track" in rest:
        device.warn("tracked static routes are treated as always up")
    device.routes.append(Route(prefix, next_hop, interface, distance))
    return True
