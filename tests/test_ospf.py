import random
from ipaddress import IPv4Address, IPv4Network

import pytest

from netblast.ios import parse
from netblast.network import SERVICES, Asset, Network

OSPF = "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0"


def lab(a="", b="", a_link="", b_link="", a_ospf=OSPF, b_ospf=OSPF, passive=True):
    """Host A - R1 - R2 - Host B, with OSPF on every interface."""
    quiet = "\n passive-interface GigabitEthernet0/0" if passive else ""
    def router(name, lan, link, link_extra, process, extra):
        return parse(f"hostname {name}\ninterface GigabitEthernet0/0\n ip address {lan} 255.255.255.0\n"
                     f"interface GigabitEthernet0/1\n ip address {link} 255.255.255.252\n{link_extra}\n"
                     f"{process}{quiet if process else ''}\n{extra}")
    return Network([router("R1", "10.0.0.1", "10.9.0.1", a_link, a_ospf, a),
                    router("R2", "10.0.1.1", "10.9.0.2", b_link, b_ospf, b)],
                   [Asset("A", IPv4Address("10.0.0.5")), Asset("B", IPv4Address("10.0.1.5"))])


def result(network):
    return network.check(network.asset("A"), network.asset("B"), SERVICES["smb"])


def hops(network, device, ip):
    found = network._best_routes(network.devices[device], IPv4Address(ip))[2]
    return {str(h) for _, h in found}


def test_neighbors_learn_routes():
    network = lab()
    assert result(network).verdict == "allowed"
    assert network.warnings == []


@pytest.mark.parametrize("change,text", [
    ({"a_link": " ip ospf 1 area 5"}, "area 5 and area 0"),
    ({"a_link": " ip ospf hello-interval 5"}, "timers"),
    ({"a_link": " ip ospf network point-to-point"}, "network types"),
    ({"a_ospf": OSPF + "\n area 0 stub"}, "stub"),
])
def test_mismatch_blocks_and_warns(change, text):
    network = lab(**change)
    assert result(network).verdict == "blocked"
    assert any(text in w for w in network.warnings)


@pytest.mark.parametrize("change", [
    {"a_ospf": OSPF + "\n distribute-list 10 in"},
    {"b_ospf": OSPF + "\n area 0 range 10.0.0.0 255.255.0.0 not-advertise"},
    {"b_ospf": OSPF + "\n redistribute bgp 65000 subnets"},
    {"b_ospf": OSPF + "\n redistribute static subnets route-map X"},
    {"b_ospf": "", "a_ospf": OSPF},                      # neighbor does not run OSPF, so ours may be elsewhere
])
def test_uncertain_ospf_is_never_a_definite_answer(change):
    assert result(lab(**change)).verdict == "unknown"


def test_passive_and_shutdown():
    assert result(lab(a_ospf=OSPF + "\n passive-interface default")).verdict != "allowed"
    assert result(lab(a_ospf=OSPF + "\n passive-interface default\n no passive-interface Gi0/1")).verdict == "allowed"
    assert result(lab(a_ospf=OSPF + "\n shutdown")).verdict != "allowed"
    assert result(lab(a_link=" shutdown")).verdict == "blocked"


def test_static_route_beats_ospf():
    assert result(lab(a="ip route 10.0.1.0 255.255.255.0 Null0")).verdict == "blocked"
    assert result(lab(a="ip route 10.0.1.0 255.255.255.0 Null0 200")).verdict == "allowed"
    assert result(lab(a="ip route 10.0.0.0 255.0.0.0 Null0")).verdict == "allowed"  # OSPF prefix is longer


def test_static_next_hop_learned_through_ospf():
    network = lab(a="ip route 172.16.0.0 255.255.0.0 10.0.1.9")
    assert hops(network, "R1", "172.16.1.1") == {"10.9.0.2"}


def test_redistribution():
    link_only = "router ospf 1\n network 10.9.0.0 0.0.0.3 area 0"
    assert result(lab(b_ospf=link_only, passive=False, a_ospf=OSPF + "\n passive-interface Gi0/0")).verdict == "blocked"
    network = lab(b_ospf=link_only + "\n redistribute connected subnets")
    assert result(network).verdict == "allowed"
    network = lab(b="ip route 172.16.0.0 255.255.0.0 10.0.1.9\nip route 172.17.0.0 255.255.0.0 10.77.0.1",
                  b_ospf=OSPF + "\n redistribute static subnets")
    assert hops(network, "R1", "172.16.1.1") == {"10.9.0.2"}
    assert hops(network, "R1", "172.17.1.1") == set()  # next hop is unreachable, so it is not advertised


def test_default_route_origin():
    originate = OSPF + "\n default-information originate"
    assert hops(lab(b_ospf=originate), "R1", "8.8.8.8") == set()
    assert hops(lab(b_ospf=originate + " always"), "R1", "8.8.8.8") == {"10.9.0.2"}
    assert hops(lab(b_ospf=originate, b="ip route 0.0.0.0 0.0.0.0 10.0.1.9"), "R1", "8.8.8.8") == {"10.9.0.2"}


def test_what_if_recalculates_ospf():
    network = lab()
    changed, ignored = network.with_changes({"R2": "router ospf 1\n no network 0.0.0.0 255.255.255.255 area 0"})
    assert ignored == []
    assert result(network).verdict == "allowed" and result(changed).verdict != "allowed"


def topology(links, process=None, lans=(), extra=None):
    """links: (router, router, cost, area[, cost back]). lans: (router, area). Router n owns 10.1.n.0/24."""
    text = {}
    for n, (a, b, cost, area, *back) in enumerate(links):
        for host, r, c in ((1, a, cost), (2, b, back[0] if back else cost)):
            text.setdefault(r, []).append(
                f"interface GigabitEthernet{n}/0\n ip address 10.{200 + n // 256}.{n % 256}.{host} 255.255.255.0\n"
                f" ip ospf 1 area {area}\n ip ospf cost {c}")
    for r, area in lans:
        text[r].append(f"interface Vlan1\n ip address 10.1.{r}.1 255.255.255.0\n ip ospf 1 area {area}\n ip ospf cost 1")
    configs = [f"hostname R{r}\n" + "\n".join(parts) + "\nrouter ospf 1\n passive-interface Vlan1\n"
               + (process or {}).get(r, "") + "\n" + (extra or {}).get(r, "") for r, parts in text.items()]
    return Network([parse(c) for c in configs], [Asset("X", IPv4Address("10.1.0.9"))])


def neighbors(network, r, ip):
    """Next hops as router numbers."""
    owner = {str(a.ip): int(d.name[1:]) for d, _, a in network._addresses()}
    return {owner[h] for h in hops(network, f"R{r}", ip)}


def test_lowest_cost_and_equal_cost():
    square = [(0, 1, 10, 0), (0, 2, 10, 0), (1, 3, 10, 0), (2, 3, 10, 0)]
    assert neighbors(topology(square, lans=[(3, 0)]), 0, "10.1.3.5") == {1, 2}
    square[0] = (0, 1, 11, 0)
    assert neighbors(topology(square, lans=[(3, 0)]), 0, "10.1.3.5") == {2}


def test_default_costs_follow_bandwidth():
    text = """hostname R{n}
interface Serial0/0
 ip address 10.8.0.{n} 255.255.255.0
interface FastEthernet0/1
 ip address 10.9.0.{n} 255.255.255.0
 {bw}
interface Loopback0
 ip address 10.7.0.{n} 255.255.255.255
""" + OSPF
    fast = Network([parse(text.format(n=n, bw="")) for n in (1, 2)])
    assert hops(fast, "R1", "10.7.0.2") == {"10.9.0.2"}
    slow = Network([parse(text.format(n=n, bw="bandwidth 64")) for n in (1, 2)])
    assert hops(slow, "R1", "10.7.0.2") == {"10.8.0.2"}


def test_external_type_1_beats_type_2_whatever_the_metric():
    links = [(0, 1, 1, 0), (0, 2, 50, 0)]
    static = "ip route 172.16.0.0 255.255.0.0 Null0"
    both = lambda one, two: topology(links, {1: " redistribute static subnets" + one, 2: " redistribute static subnets" + two},
                                     extra={1: static, 2: static})
    assert neighbors(both("", " metric-type 1"), 0, "172.16.0.1") == {2}
    assert neighbors(both("", ""), 0, "172.16.0.1") == {1}
    assert neighbors(both("", " metric 5"), 0, "172.16.0.1") == {2}


def test_stub_areas():
    # R0 in area 7, R1 border router, R2 backbone with a static route
    links = [(0, 1, 1, 7), (1, 2, 1, 0)]
    def net(stub, border):
        return topology(links, {0: stub, 1: border, 2: " redistribute static subnets"}, [(2, 0)],
                        {2: "ip route 172.16.0.0 255.255.0.0 Null0"})
    prefix = lambda n, ip: str(n._best_routes(n.devices["R0"], IPv4Address(ip))[0])
    normal = net("", "")
    assert prefix(normal, "172.16.0.1") == "172.16.0.0/16" and prefix(normal, "8.8.8.8") == "None"
    stub = net(" area 7 stub", " area 7 stub")
    assert prefix(stub, "172.16.0.1") == "0.0.0.0/0" and prefix(stub, "10.1.2.5") == "10.1.2.0/24"
    total = net(" area 7 stub", " area 7 stub no-summary")
    assert prefix(total, "10.1.2.5") == "0.0.0.0/0"


def test_areas_only_connect_through_the_backbone():
    # Area 1 - R1 - area 2: R1 is not in area 0, so it must not pass routes along.
    network = topology([(0, 1, 1, 1), (1, 2, 1, 2)], lans=[(2, 2)])
    assert neighbors(network, 0, "10.1.2.5") == set()
    assert neighbors(network, 1, "10.1.2.5") == {2}


@pytest.mark.parametrize("seed", range(150))
def test_random_networks_match_brute_force(seed):
    """Compare with a separate calculation: all-pairs costs per area, then every border router pair."""
    rng = random.Random(seed)
    inf = 10 ** 9
    core = list(range(rng.randint(2, 5)))
    members = {0: set(core)}
    pairs = {0: {(rng.randrange(n), n) for n in core[1:]}}
    nxt = len(core)
    for area in range(1, rng.randint(1, 4)):
        new = list(range(nxt, nxt + rng.randint(1, 4)))
        nxt += len(new)
        order = rng.sample(core, rng.randint(1, min(2, len(core)))) + new
        members[area] = set(order)
        pairs[area] = {(order[rng.randrange(i)], order[i]) for i in range(1, len(order))}
    for area, nodes in members.items():
        for _ in range(rng.randint(0, 4)):
            a, b = rng.choice(sorted(nodes)), rng.choice(sorted(nodes))
            if a != b:
                pairs[area].add((a, b))
    links = [(a, b, rng.randint(1, 4), area, rng.randint(1, 4)) for area, ps in pairs.items() for a, b in sorted(ps)]
    home = {r: rng.choice([a for a in members if r in members[a]]) for r in range(nxt)}

    dist = {}
    for area, nodes in members.items():
        d = {(a, b): 0 if a == b else inf for a in nodes for b in nodes}
        for a, b, cost, link_area, back in links:
            if link_area == area:
                d[a, b], d[b, a] = min(d[a, b], cost), min(d[b, a], back)
        for k in nodes:
            for a in nodes:
                for b in nodes:
                    d[a, b] = min(d[a, b], d[a, k] + d[k, b])
        dist[area] = d

    def border_cost(b, target):
        """Cost a border router advertises, and None if it has no route."""
        if b in members[home[target]]:
            return dist[home[target]][b, target]
        return min((dist[0][b, x] + dist[home[target]][x, target] for x in members[0] & members[home[target]]), default=inf)

    def expected(r, target):
        area = home[target]
        if r in members[area]:
            goals = [(area, target, 0)]
        elif r in members[0]:
            goals = [(0, x, dist[area][x, target]) for x in members[0] & members[area]]
        else:
            mine = home[r]
            goals = [(mine, x, border_cost(x, target)) for x in members[mine] & members[0]]
        best = min(dist[a][r, x] + rest for a, x, rest in goals)
        out = set()
        for a, x, rest in goals:
            for p, q, cost, link_area, back in links:
                for here, there, c in ((p, q, cost), (q, p, back)):
                    if link_area == a and here == r and c + dist[a][there, x] + rest == best and r != x:
                        out.add(there)
        return out

    network = topology(links, lans=home.items())
    for r in range(nxt):
        for target in range(nxt):
            if r != target:
                assert neighbors(network, r, f"10.1.{target}.5") == expected(r, target), (r, target, links, home)
