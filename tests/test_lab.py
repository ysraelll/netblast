"""The expected routes below were worked out by hand from the lab configs."""
import importlib.util
import shutil
from pathlib import Path

import pytest

from netblast.network import SERVICES, Network

LAB = Path(__file__).parent.parent / "lab"
spec = importlib.util.spec_from_file_location("compare", LAB / "compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)

R1, R3 = {"10.0.12.1"}, {"10.0.23.2"}  # how R2 reaches its neighbors
EXPECTED = {
    "R1": {"0.0.0.0/0": {"10.0.12.2"}, "172.16.0.0/16": {"10.0.12.2"}, "10.0.23.0/30": {"10.0.12.2"},
           "10.1.2.0/24": {"10.0.12.2"}, "10.255.2.1/32": {"10.0.12.2"},
           "10.1.3.0/24": {"10.0.12.2", "10.0.13.2"}, "10.255.3.1/32": {"10.0.12.2", "10.0.13.2"}},
    "R2": {"0.0.0.0/0": {"203.0.113.2"}, "172.16.0.0/16": {"203.0.113.2"}, "10.0.13.0/30": R3,
           "10.1.1.0/24": R1, "10.255.1.1/32": R1, "10.1.3.0/24": R3, "10.255.3.1/32": R3},
    "R3": {"0.0.0.0/0": {"10.0.23.1"}, "172.16.0.0/16": {"10.0.23.1"}, "10.0.12.0/30": {"10.0.23.1", "10.0.13.1"},
           "10.1.1.0/24": {"10.0.13.1"}, "10.255.1.1/32": {"10.0.13.1"},
           "10.1.2.0/24": {"10.0.23.1"}, "10.255.2.1/32": {"10.0.23.1"}},
}


@pytest.fixture
def network(tmp_path):
    for name in EXPECTED:
        shutil.copy(LAB / f"{name}.txt", tmp_path)
    shutil.copy(LAB / "results" / "configs" / "assets.json", tmp_path)
    return Network.load(tmp_path)


def test_lab_routes(network):
    assert network.warnings == []
    assert {name: compare.predicted_routes(network, name) for name in EXPECTED} == EXPECTED


@pytest.mark.parametrize("src,dst,service,expected", [
    ("PC1", "SRV2", "http", "allowed"), ("PC1", "SRV2", "https", "allowed"),
    ("PC1", "SRV3", "http", "allowed"), ("PC1", "SRV3", "https", "blocked"),
    ("SRV2", "SRV3", "https", "allowed"), ("SRV3", "SRV2", "http", "blocked"),
])
def test_lab_connections(network, src, dst, service, expected):
    assert network.check(network.asset(src), network.asset(dst), SERVICES[service]).verdict == expected


def test_reads_show_ip_route():
    text = """R1#show ip route
Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP
       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area
Gateway of last resort is 10.0.12.2 to network 0.0.0.0

     10.0.0.0/8 is variably subnetted, 12 subnets, 4 masks
C       10.0.12.0/30 is directly connected, GigabitEthernet0/1
L       10.0.12.1/32 is directly connected, GigabitEthernet0/1
O       10.1.2.0/24 [110/2] via 10.0.12.2, 00:05:11, GigabitEthernet0/1
 --More-- O IA    10.1.3.0/24 [110/3] via 10.0.12.2, 00:05:11, GigabitEthernet0/1
                    [110/3] via 10.0.13.2, 00:05:11, GigabitEthernet0/2
     172.20.0.0/24 is subnetted, 1 subnets
O       172.20.5.0 [110/2] via 10.0.12.2, 00:05:11, GigabitEthernet0/1
O E2 172.16.0.0/16 [110/20] via 10.0.12.2, 00:05:11, GigabitEthernet0/1
O*E2 0.0.0.0/0 [110/1] via 10.0.12.2, 00:05:11, GigabitEthernet0/1
S*   0.0.0.0/0 [1/0] via 203.0.113.2
"""
    assert compare.read_routes(text) == {
        "10.1.2.0/24": {"10.0.12.2"}, "10.1.3.0/24": {"10.0.12.2", "10.0.13.2"}, "172.20.5.0/24": {"10.0.12.2"},
        "172.16.0.0/16": {"10.0.12.2"}, "0.0.0.0/0": {"10.0.12.2", "203.0.113.2"},
    }


def test_matches_saved_packet_tracer_output():
    """Real "show ip route" output, saved from Packet Tracer 9.0.1."""
    results = LAB / "results"
    network = Network.load(results / "configs")
    assert network.warnings == []
    for name in EXPECTED:
        real = compare.read_routes((results / "routes" / f"{name}.txt").read_text(encoding="utf-8"))
        assert real == compare.predicted_routes(network, name)
