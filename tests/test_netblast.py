from ipaddress import IPv4Address
from pathlib import Path

import pytest

from netblast.blast import blast_radius, suggest_fix
from netblast.ios import Flow, parse
from netblast.map import render
from netblast.network import SERVICES, Asset, Network, check_acl
from netblast.redact import redact

SAMPLE = Path(__file__).parent.parent / "samples" / "acme-corp"


def flow(src="10.0.0.5", dst="10.0.1.5", port=445, protocol="tcp", reply=False, sport=50000):
    return Flow(IPv4Address(src), IPv4Address(dst), protocol, sport, port, reply)


def verdict(acl_lines, f, kind="extended"):
    device = parse(f"ip access-list {kind} T\n" + "\n".join(f" {x}" for x in acl_lines))
    return check_acl(device, "T", f)[0]


def two_subnets(extra="", acl=""):
    text = f"""hostname R1
interface Vlan10
 ip address 10.0.0.1 255.255.255.0
{extra}
interface Vlan20
 ip address 10.0.1.1 255.255.255.0
{acl}"""
    assets = [Asset("A", IPv4Address("10.0.0.5")), Asset("B", IPv4Address("10.0.1.5"))]
    return Network([parse(text)], assets)


def result(network, service="smb"):
    return network.check(network.asset("A"), network.asset("B"), SERVICES[service])


# ---- secrets ---------------------------------------------------------------
@pytest.mark.parametrize("line", [
    "enable secret 9 $9$TOPSECRET",
    "username bob privilege 15 password 7 TOPSECRET",
    "snmp-server community TOPSECRET RO 10",
    "snmp-server host 10.0.0.1 version 2c TOPSECRET",
    "snmp-server user bob grp v3 auth sha TOPSECRET priv aes 128 TOPSECRET",
    "crypto isakmp key TOPSECRET address 1.2.3.4",
    "crypto isakmp key 6 TOPSECRET",
    " pre-shared-key local TOPSECRET",
    "  key-string 7 TOPSECRET",
    " ip ospf message-digest-key 1 md5 7 TOPSECRET",
    " ip ospf authentication-key TOPSECRET",
    "ntp authentication-key 1 md5 TOPSECRET 7",
    "tacacs-server host 10.0.0.1 key TOPSECRET",
    "radius-server key 7 TOPSECRET",
    " key 7 TOPSECRET",
    " key TOPSECRET",
    " server-private 10.0.0.1 key 7 TOPSECRET",
    " neighbor 10.0.0.1 password TOPSECRET",
    " standby 1 authentication md5 key-string TOPSECRET",
    " ppp chap password 0 TOPSECRET",
])
def test_secrets_are_removed(line):
    clean, count = redact(line)
    assert "TOPSECRET" not in clean
    assert count == 1


def test_certificates_removed_and_config_kept():
    clean, _ = redact("crypto pki certificate chain X\n certificate 01\n  3082ABCD\n  \tquit\ninterface Vlan1\n key chain K")
    assert "3082ABCD" not in clean
    assert "interface Vlan1" in clean and "key chain K" in clean


# ---- ACLs ------------------------------------------------------------------
@pytest.mark.parametrize("lines,f,expected", [
    (["permit tcp any any eq 445"], flow(), "allowed"),
    (["permit tcp any any eq 445"], flow(port=22), "blocked"),
    (["permit udp any any eq 445"], flow(), "blocked"),
    (["deny ip host 10.0.0.5 any", "permit ip any any"], flow(), "blocked"),
    (["permit tcp 10.0.0.0 0.0.0.255 host 10.0.1.5 range 440 450"], flow(), "allowed"),
    (["permit tcp any any neq 445"], flow(), "blocked"),
    (["permit tcp any any gt 445"], flow(), "blocked"),
    (["permit tcp any any eq 22 445 www"], flow(), "allowed"),
    (["permit tcp any eq 445 any"], flow(), "blocked"),
    (["permit ip 10.0.0.1 0.0.0.254 any"], flow(), "allowed"),   # odd hosts only
    (["permit ip 10.0.0.0 0.0.0.254 any"], flow(), "blocked"),   # even hosts only
    (["permit tcp any any established"], flow(), "blocked"),
    (["permit tcp any any established"], flow(reply=True), "allowed"),
    (["20 permit ip any any", "10 deny tcp any any eq 445"], flow(), "blocked"),
    (["permit ip any any", "no 10", "deny ip any any"], flow(), "blocked"),
    # Rules that are not understood must never look like a definite answer...
    (["permit tcp object-group PCS any eq 445"], flow(), "unknown"),
    (["deny tcp any any eq 445 time-range NIGHT", "permit ip any any"], flow(), "unknown"),
    # ...unless every outcome is the same.
    (["deny tcp any any eq 445 time-range NIGHT", "deny ip any any"], flow(), "blocked"),
])
def test_acl(lines, f, expected):
    assert verdict(lines, f) == expected


def test_standard_and_numbered_acls():
    assert verdict(["permit 10.0.0.0 0.0.0.255"], flow(), "standard") == "allowed"
    assert verdict(["permit 10.0.0.9"], flow(), "standard") == "blocked"
    device = parse("access-list 110 deny tcp any any eq 445\naccess-list 110 permit ip any any")
    assert check_acl(device, "110", flow())[0] == "blocked"
    assert check_acl(device, "110", flow(port=22))[0] == "allowed"
    assert check_acl(device, "MISSING", flow())[0] == "allowed"


# ---- paths -----------------------------------------------------------------
def test_acl_direction_and_shutdown():
    deny = "ip access-list extended X\n deny ip any any"
    assert result(two_subnets()).verdict == "allowed"
    assert result(two_subnets(" ip access-group X in", deny)).verdict == "blocked"
    assert result(two_subnets(" shutdown")).verdict == "unknown"


def test_blocked_reply_blocks_the_connection():
    acl = "ip access-list extended X\n deny ip any any"
    trace = result(two_subnets(" ip access-group X out", acl))
    assert trace.verdict == "blocked" and "reply" in trace.reason


def _routed(route, extra=""):
    r1 = parse(f"hostname R1\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n"
               f"interface Gi0/1\n ip address 10.9.0.1 255.255.255.252\n{route}")
    r2 = parse("hostname R2\ninterface Gi0/0\n ip address 10.0.1.1 255.255.255.0\n"
               "interface Gi0/1\n ip address 10.9.0.2 255.255.255.252\nip route 0.0.0.0 0.0.0.0 10.9.0.1")
    return Network([r1, r2], [Asset("A", IPv4Address("10.0.0.5")), Asset("B", IPv4Address("10.0.1.5"))])


@pytest.mark.parametrize("route,expected", [
    ("ip route 10.0.1.0 255.255.255.0 10.9.0.2", "allowed"),
    ("ip route 10.0.1.0 255.255.255.0 GigabitEthernet0/1", "allowed"),
    ("", "blocked"),
    ("router ospf 1\n network 10.0.0.0 0.255.255.255 area 0", "unknown"),
    ("ip route 10.0.0.0 255.0.0.0 10.9.0.2\nip route 10.0.1.0 255.255.255.0 Null0", "blocked"),
    ("ip route 10.0.1.0 255.255.255.0 10.9.0.2 200\nip route 10.0.1.0 255.255.255.0 10.9.0.3", "unknown"),
])
def test_routing(route, expected):
    assert result(_routed(route)).verdict == expected


def test_routing_loop_ends():
    network = _routed("ip route 0.0.0.0 0.0.0.0 10.9.0.2")
    network.devices["R2"].interfaces["GigabitEthernet0/0"].shutdown = True
    flow_ = Flow(IPv4Address("10.0.0.5"), IPv4Address("10.0.1.5"), "tcp", 50000, 22)
    assert "loop" in network._walk_from_host(flow_).reason


# ---- sample company --------------------------------------------------------
@pytest.fixture(scope="module")
def acme():
    return Network.load(SAMPLE)


def test_sample_blast_radius(acme):
    blast = blast_radius(acme, acme.asset("HR-LAPTOP"))
    taken = {n: h.hop for n, h in blast.hits.items() if h.taken_over}
    assert taken == {"BRANCH-PC": 1, "DC01": 1, "FILE01": 1, "APP01": 2, "BACKUP01": 2, "IT-ADMIN": 2, "DB01": 3}
    assert blast.safe == ["GUEST-PHONE"]
    assert acme.warnings == []


def test_every_suggested_fix_is_understood_and_never_makes_things_worse(acme):
    for asset in acme.assets.values():
        fix = suggest_fix(acme, asset)
        if fix["changes"]:
            assert fix["ignored_lines"] == []
            assert len(fix["after"]["could_be_taken_over"]) < len(fix["before"]["could_be_taken_over"])


def test_fix_keeps_web_and_dns(acme):
    fixed, _ = acme.with_changes(suggest_fix(acme, acme.asset("HR-LAPTOP"))["changes"])
    hr = fixed.asset("HR-LAPTOP")
    assert fixed.check(hr, fixed.asset("APP01"), SERVICES["https"]).verdict == "allowed"
    assert fixed.check(hr, fixed.asset("DC01"), SERVICES["dns"]).verdict == "allowed"
    assert fixed.check(hr, fixed.asset("DC01"), SERVICES["smb"]).verdict == "blocked"


def test_fix_rewrites_a_full_acl():
    network = two_subnets(" ip access-group X in", "ip access-list extended X\n 1 permit ip any any")
    fix = suggest_fix(network, network.asset("A"))
    assert "no ip access-list extended X" in next(iter(fix["changes"].values()))
    assert fix["after"]["could_be_taken_over"] == []


def test_what_if_leaves_the_original_alone_and_reports_ignored_lines():
    network = two_subnets()
    changed, ignored = network.with_changes({"R1": "int vlan10\ninterface Vlan10\n shutdown\n bogus command"})
    assert ignored == ["R1: int vlan10", "R1: bogus command"]
    assert result(network).verdict == "allowed" and result(changed).verdict != "allowed"


def test_works_without_an_inventory(tmp_path):
    (tmp_path / "core.cfg").write_text((SAMPLE / "core-sw1.cfg").read_text(encoding="utf-8"), encoding="utf-8")
    network = Network.load(tmp_path)
    assert len(network.assets) == 6
    assert "assets.json" in network.warnings[0]


def test_map_has_no_secrets_and_escapes_names():
    network = two_subnets()
    network.assets["A"].role = "</script><script>alert(1)"
    html = render(network)
    assert "</script><script>alert" not in html
    assert "Fake" not in render(Network.load(SAMPLE))
