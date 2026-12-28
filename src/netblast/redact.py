"""Remove secrets from Cisco IOS configs before anything else sees the text.

Lines are redacted as files are read, so the parsed model, the map and the MCP
tools never hold a secret.
"""

import re

MARK = "<redacted>"

# Each pattern keeps group 1 and replaces everything after it, unless a group
# named "tail" marks text that is safe to keep.
_PATTERNS = [
    r"(.*\b(?:password|secret)\s+)\S.*",
    r"(\s*snmp-server community\s+)\S+(?P<tail>.*)",
    r"(\s*snmp-server host\s+\S+\s+).*",
    r"(\s*snmp-server user\s+).*",
    r"(\s*crypto isakmp key\s+).*?(?P<tail>\s+(?:address|hostname)\s.*)",
    r"(\s*crypto isakmp key\s+).*",
    r"(.*\bpre-shared-key\s+).*",
    r"(.*\bkey-string\s+).*",
    r"(.*\bmessage-digest-key\s+\d+\s+\S+\s+).*",
    r"(.*\bauthentication-key\s+).*",
    r"(\s*(?:tacacs|radius)-server\s+(?:.*\s)?key\s+).*",
    r"(.*\bserver-private\s+.*\bkey\s+).*",
    r"(\s*key\s+(?:[0-9]\s+)?)(?!chain\b|\d+\s*$)\S.*",
    r"(\s*(?:standby|vrrp|glbp)\s+.*\bauthentication\s+).*",
    r"(\s*wpa-psk\s+).*",
    r"(.*\b(?:ppp chap|ppp pap).*\bpassword\s+).*",
]
_COMPILED = [re.compile(p, re.IGNORECASE) for p in _PATTERNS]
_CERT_START = re.compile(r"\s+certificate\s+\S+", re.IGNORECASE)


def redact(text: str) -> tuple[str, int]:
    """Return the text without secrets, and how many secrets were removed."""
    out: list[str] = []
    count = 0
    in_cert = False
    for line in text.splitlines():
        if in_cert:
            if line.strip().lower() == "quit":
                in_cert = False
            continue
        if _CERT_START.match(line):
            in_cert = True
            count += 1
            out.append(f" certificate {MARK}")
            continue
        for pattern in _COMPILED:
            match = pattern.fullmatch(line)
            if match:
                tail = match.groupdict().get("tail") or ""
                line = f"{match.group(1)}{MARK}{tail}"
                count += 1
                break
        out.append(line)
    return "\n".join(out), count
