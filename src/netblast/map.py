"""Render the interactive map as one HTML file that works offline."""

from __future__ import annotations

import json
from importlib.resources import files

from .blast import blast_radius, suggest_fix
from .network import Network


def render(network: Network) -> str:
    sources = {}
    for asset in network.assets.values():
        fix = suggest_fix(network, asset)
        before = fix.get("before") or blast_radius(network, asset).to_dict()
        sources[asset.name] = {
            "before": before, "after": fix.get("after"), "changes": fix["changes"], "notes": fix["notes"],
        }
    data = {
        "assets": [
            {"name": a.name, "ip": str(a.ip), "role": a.role, "critical": a.critical}
            for a in network.assets.values()
        ],
        "sources": sources,
        "warnings": network.warnings,
    }
    # Names come from config files, so keep them from closing the script tag.
    payload = json.dumps(data).replace("<", "\\u003c")
    template = files("netblast").joinpath("map.html").read_text(encoding="utf-8")
    return template.replace("__NETBLAST_DATA__", payload)
