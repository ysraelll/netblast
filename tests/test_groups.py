import random
from ipaddress import IPv4Address

import pytest

from netblast.blast import suggest_fix
from netblast.ios import Flow, parse
from netblast.network import Asset, Network, check_acl


def flow(src="10.0.0.5", dst="10.0.1.5", port=443, protocol="tcp", sport=50000):
    return Flow(IPv4Address(src), IPv4Address(dst), protocol, sport, port)


def verdict(groups, rule, f, name="T"):
    return check_acl(parse(f"{groups}\nip access-list extended {name}\n {rule}"), name, f)


@pytest.mark.parametrize("line,inside,outside", [
    ("host 10.0.0.5", "10.0.0.5", "10.0.0.6"),
    ("10.0.0.5", "10.0.0.5", "10.0.0.6"),
    ("10.0.0.0 255.255.255.0", "10.0.0.200", "10.0.1.1"),
    ("10.0.0.0 /24", "10.0.0.200", "10.0.1.1"),
    ("10.0.0.0/25", "10.0.0.127", "10.0.0.128"),
    ("range 10.0.0.5 10.0.0.9", "10.0.0.9", "10.0.0.10"),
    ("any", "8.8.8.8", None),
])
def test_network_members(line, inside, outside):
    groups = f"object-group network G\n {line}"
    assert verdict(groups, "permit ip object-group G any", flow(src=inside))[0] == "allowed"
    if outside:
        assert verdict(groups, "permit ip object-group G any", flow(src=outside))[0] == "blocked"


@pytest.mark.parametrize("line,yes,no", [
    ("tcp eq 443", flow(), flow(port=80)),
    ("tcp 443", flow(), flow(protocol="udp")),
    ("tcp www", flow(port=80), flow()),
    ("tcp", flow(port=9), flow(protocol="udp")),
    ("ip", flow(protocol="udp"), None),
    ("17", flow(protocol="udp"), flow()),
    ("tcp-udp range 440 450", flow(protocol="udp"), flow(port=451)),
    ("tcp gt 442", flow(), flow(port=442)),
    ("tcp lt 444", flow(), flow(port=444)),
    ("tcp source 2000 443", flow(sport=2000), flow()),
    ("tcp source range 1 65535 443", flow(), flow(port=80)),
    ("tcp source eq 2000", flow(sport=2000, port=7), flow()),
    ("icmp echo", None, flow()),
])
def test_service_members(line, yes, no):
    groups = f"object-group service S\n {line}"
    if yes:
        assert verdict(groups, "permit object-group S any any", yes)[0] == "allowed"
    if no:
        assert verdict(groups, "permit object-group S any any", no)[0] == "blocked"


def test_all_three_positions_and_explanation():
    groups = """object-group service WEB
 tcp eq 443
object-group network PCs
 host 10.0.0.5
object-group network SERVERS
 description internal
 group-object MORE
object-group network MORE
 10.0.1.0 255.255.255.0"""
    found, why, _ = verdict(groups, "permit object-group WEB object-group PCs object-group SERVERS log", flow())
    assert found == "allowed"
    assert "SERVERS: MORE: 10.0.1.0 255.255.255.0" in why
    assert verdict(groups, "permit tcp object-group PCs any eq 443", flow())[0] == "allowed"
    assert verdict(groups, "permit tcp object-group PCs any eq 80", flow())[0] == "blocked"


@pytest.mark.parametrize("groups", [
    "",                                                                     # not defined
    "object-group network G",                                               # empty
    "object-group service G\n tcp 443",                                     # wrong type
    "object-group network g\n host 10.0.0.5",                               # different case
    "object-group network G\n host fileserver.example",                     # host name
    "object-group network G\n 10.0.0.0 0.0.0.255",                          # wildcard mask by mistake
    "object-group network G\n group-object H\nobject-group network H\n group-object G",  # circular
])
def test_uncertain_groups_are_unknown(groups):
    assert verdict(groups, "permit ip object-group G any", flow())[0] == "unknown"
    assert verdict(groups, "deny ip object-group G any\n permit ip any any", flow())[0] == "unknown"
    # A certain part of the rule still rules it out.
    assert verdict(groups, "permit udp object-group G any", flow())[0] == "blocked"


def test_one_bad_line_does_not_hide_a_clear_match():
    groups = "object-group network G\n host fileserver.example\n host 10.0.0.5"
    assert verdict(groups, "permit ip object-group G any", flow())[0] == "allowed"
    assert verdict(groups, "permit ip object-group G any", flow(src="10.0.0.6"))[0] == "unknown"


def network(groups, rule="permit tcp any object-group Servers eq 445"):
    text = f"""hostname R1
interface Vlan10
 ip address 10.0.0.1 255.255.255.0
 ip access-group In in
interface Vlan20
 ip address 10.0.1.1 255.255.255.0
{groups}
ip access-list extended In
 1 {rule}"""
    return Network([parse(text)], [Asset("A", IPv4Address("10.0.0.5")), Asset("B", IPv4Address("10.0.1.5"))])


def test_missing_group_warns():
    assert any("Servers is used but not defined" in w for w in network("").warnings)
    assert network("object-group network Servers\n host 10.0.1.5").warnings == []


def test_what_if_can_edit_a_group():
    before = network("object-group network Servers\n 10.0.1.0 255.255.255.0")
    after, ignored = before.with_changes({"R1": "object-group network Servers\n no 10.0.1.0 255.255.255.0\n host 10.0.1.9"})
    assert ignored == []
    check = lambda n: check_acl(n.devices["R1"], "In", flow(port=445))[0]
    assert (check(before), check(after)) == ("allowed", "blocked")
    _, ignored = before.with_changes({"R1": "no object-group network Servers"})
    assert ignored  # IOS refuses to delete a group that is in use


def test_fix_keeps_group_names_as_written():
    net = network("object-group network Servers\n 10.0.1.0 255.255.255.0")
    fix = suggest_fix(net, net.asset("A"))
    assert "object-group Servers" in fix["changes"]["R1"]
    assert fix["after"]["could_be_taken_over"] == [] and fix["ignored_lines"] == []


@pytest.mark.parametrize("seed", range(200))
def test_groups_match_the_same_rules_written_out(seed):
    """Each rule with groups must act like the plain rules it stands for."""
    rng = random.Random(seed)
    nets = {"10.0.0.0 255.255.255.252": "10.0.0.0 0.0.0.3", "10.0.0.4 255.255.255.254": "10.0.0.4 0.0.0.1", "any": "any"}

    def network_group(name):
        lines, plain = [], []
        for _ in range(rng.randint(1, 3)):
            pick = rng.random()
            if pick < .4:
                ip = f"10.0.0.{rng.randrange(8)}"
                lines.append(f"host {ip}")
                plain.append(f"host {ip}")
            elif pick < .7:
                low = rng.randrange(6)
                high = rng.randrange(low, 8)
                lines.append(f"range 10.0.0.{low} 10.0.0.{high}")
                plain += [f"host 10.0.0.{n}" for n in range(low, high + 1)]
            else:
                member = rng.choice(list(nets)[:2] if rng.random() < .8 else list(nets))
                lines.append(member)
                plain.append(nets[member])
        return f"object-group network {name}\n" + "\n".join(f" {x}" for x in lines), plain

    def service_group(name):
        lines, plain = [], []
        for _ in range(rng.randint(1, 3)):
            protocol = rng.choice(["tcp", "udp", "tcp-udp"])
            port = rng.choice(["eq 80", "80", "gt 80", "lt 80", "range 22 80", ""])
            source = rng.choice(["", "", "source gt 1024", "source 53"])
            lines.append(" ".join(x for x in (protocol, source, port) if x))
            number = lambda p: "eq " + p if p.isdigit() else p
            plain += [(p, number(source.removeprefix("source ")), number(port)) for p in protocol.split("-")]
        return f"object-group service {name}\n" + "\n".join(f" {x}" for x in lines), plain

    (n1, p1), (n2, p2), (inner, p3), (s1, services) = network_group("N1"), network_group("N2"), network_group("N3"), service_group("S1")
    n2 += "\n group-object N3"
    p2 = p2 + p3
    grouped, plain = [], []
    for _ in range(rng.randint(1, 4)):
        action = rng.choice(["permit", "deny"])
        src_name, src = rng.choice([("object-group N1", p1), ("object-group N2", p2), ("any", ["any"])])
        dst_name, dst = rng.choice([("object-group N1", p1), ("object-group N2", p2), ("any", ["any"])])
        if rng.random() < .5:
            grouped.append(f"{action} object-group S1 {src_name} {dst_name}")
            used = services
        else:
            grouped.append(f"{action} tcp {src_name} {dst_name} eq 80")
            used = [("tcp", "", "eq 80")]
        plain += [f"{action} {p} {a} {sp} {b} {dp}" for p, sp, dp in used for a in src for b in dst]
    a = parse("\n".join([inner, n1, n2, s1, "ip access-list extended T", *(f" {x}" for x in grouped)]))
    b = parse("\n".join(["ip access-list extended T", *(f" {x}" for x in plain)]))
    assert a.warnings == b.warnings == []
    for _ in range(60):
        f = flow(f"10.0.0.{rng.randrange(9)}", f"10.0.0.{rng.randrange(9)}", rng.choice([22, 79, 80, 81]),
                 rng.choice(["tcp", "udp"]), rng.choice([53, 1024, 50000]))
        assert check_acl(a, "T", f)[0] == check_acl(b, "T", f)[0], (f, grouped, plain)
