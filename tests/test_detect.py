from pathlib import Path

import pytest

from netblast.cli import main
from netblast.detect import problem
from netblast.network import Network

ROOT = Path(__file__).parent.parent
IOS = "version 17.9\nhostname R1\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n"


@pytest.mark.parametrize("vendor,text", [
    ("Fortinet", '#config-version=FGT60F-7.4.1\nconfig system global\n    set hostname "FW"\nend'),
    ("Fortinet", 'config system interface\n    edit "port1"\n    next\nend'),
    ("Palo Alto", '<?xml version="1.0"?>\n<config version="11.0.0">'),
    ("Palo Alto", "set deviceconfig system hostname FW"),
    ("Juniper", "set version 21.4R1\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24"),
    ("Juniper", "## Last commit: 2026-01-01\nsystem {\n    host-name SRX;\n}"),
    ("MikroTik", "# 2026-01-01 10:00:00 by RouterOS 7.12\n/interface bridge\nadd name=bridge1"),
    ("ASA", "ASA Version 9.16(1)\nhostname FW\ninterface GigabitEthernet0/0\n nameif outside\n ip address 1.1.1.1 255.255.255.0"),
    ("IOS XR", "!! IOS XR Configuration 7.5.1\ninterface GigabitEthernet0/0/0/0\n ipv4 address 10.0.0.1 255.255.255.0"),
    ("Arista", "! device: sw1 (DCS-7050, EOS-4.30.1F)\ninterface Ethernet1\n ip address 10.0.0.1/24"),
    ("Nexus", "!Command: show running-config\nversion 9.3(8)\nfeature ospf\ninterface Ethernet1/1\n ip address 10.0.0.1/24"),
    ("Huawei", "sysname SW1\ninterface Vlanif10\n ip address 10.0.0.1 255.255.255.0"),
])
def test_other_vendors_are_named(vendor, text):
    assert vendor in problem(text)


def test_not_a_config():
    assert "no interfaces" in problem((ROOT / "lab/results/routes/R1.txt").read_text(encoding="utf-8"))
    assert "no interfaces" in problem("Remember to call the ISP about the interface on Monday")
    assert "not a text file" in problem("PK\x03\x04\0\0")


@pytest.mark.parametrize("path", [
    *(ROOT / "samples/acme-corp").glob("*.cfg"), *(ROOT / "lab").glob("R?.txt"), *(ROOT / "lab/results/configs").glob("*.txt"),
], ids=lambda p: p.name)
def test_real_ios_configs_are_accepted(path):
    assert problem(path.read_text(encoding="utf-8")) is None


def test_ios_lines_that_resemble_other_vendors():
    assert problem(IOS + "route-map X permit 10\n set interface Null0\nip nat inside source list 1 interface Gi0/0 overload") is None


def test_every_bad_file_is_listed_and_nothing_is_loaded(tmp_path, capsys):
    (tmp_path / "R1.txt").write_text(IOS)
    (tmp_path / "fw.conf").write_text("config system global\nend")
    (tmp_path / "notes.txt").write_text("hello")
    assert main(["summary", str(tmp_path)]) == 2
    error = capsys.readouterr().err
    assert "fw.conf" in error and "Fortinet" in error and "notes.txt" in error and "R1.txt" not in error


def test_utf16_from_powershell_is_accepted(tmp_path):
    (tmp_path / "R1.txt").write_bytes(IOS.encode("utf-16"))
    assert list(Network.load(tmp_path).devices) == ["R1"]


def test_ignored_files_are_mentioned(tmp_path):
    (tmp_path / "lab.pkt").write_bytes(b"\0\1")
    with pytest.raises(ValueError, match="show running-config"):
        Network.load(tmp_path)
    (tmp_path / "R1.txt").write_text(IOS)
    (tmp_path / "old").mkdir()
    (tmp_path / ".hidden").write_text("")
    assert any("lab.pkt, old" in w for w in Network.load(tmp_path).warnings)
