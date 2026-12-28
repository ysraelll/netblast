"""Reject files that are not Cisco IOS or IOS XE configs, instead of misreading them."""

from __future__ import annotations

import re

# Text that only appears in configs from another system. The first match wins.
_OTHERS = [
    ("Fortinet FortiGate", r"^#config-version=|^config system (global|interface)\b"),
    ("Palo Alto PAN-OS", r"^\s*<config version=|^set deviceconfig "),
    ("Juniper Junos", r"^set (version|system|interfaces) |^(system|interfaces) \{|^## Last (commit|changed)"),
    ("MikroTik RouterOS", r"^# .*by RouterOS|^/(interface|ip|system)( |$)"),
    ("Cisco ASA or Firepower", r"^(ASA|PIX|NGFW) Version |^: Saved|^\s*nameif \S"),
    ("Cisco IOS XR", r"^!! IOS XR|^\s+ipv4 address \d"),
    ("Arista EOS", r"^! device: .*EOS"),
    ("Cisco Nexus (NX-OS)", r"^!Command: show |^feature [a-z]|^vdc \S+ id \d"),
    ("Huawei VRP", r"^\s*sysname \S"),
    ("Aruba or HP switch", r"^; .*Configuration Editor"),
]
_OTHERS_RE = [(name, re.compile(pattern, re.MULTILINE)) for name, pattern in _OTHERS]
_INTERFACE = re.compile(r"^\s*interface \S", re.MULTILINE | re.IGNORECASE)


def problem(text: str) -> str | None:
    """Say why this text cannot be read, or return None if it looks like an IOS config."""
    if "\0" in text:
        return "this is not a text file"
    for name, pattern in _OTHERS_RE:
        if pattern.search(text):
            return f"this looks like a {name} config, which is not supported yet"
    if not _INTERFACE.search(text):
        return "this does not look like a router or switch config, because it has no interfaces"
    return None
