"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .blast import blast_radius, suggest_fix
from .network import SERVICES, Network


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netblast", description="See how far an attacker could spread, from exported Cisco IOS configs.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, text: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=text, description=text)
        sub.add_argument("folder", help="folder with exported configs and an optional assets.json")
        return sub

    add("summary", "List assets and anything that could not be modeled")
    sub = add("blast", "Show what an attacker could reach from one asset")
    sub.add_argument("source")
    sub.add_argument("--json", action="store_true")
    sub = add("path", "Explain why one connection is allowed or blocked")
    sub.add_argument("source")
    sub.add_argument("destination")
    sub.add_argument("service", choices=list(SERVICES))
    sub = add("fix", "Draft and test ACL commands that contain one asset")
    sub.add_argument("source")
    sub = add("map", "Write an interactive map to one HTML file")
    sub.add_argument("-o", "--output", default="netblast-map.html")
    add("mcp", "Run the MCP server on stdin/stdout")

    args = parser.parse_args(argv)
    try:
        return _run(args)
    except (ValueError, KeyError, OSError) as error:
        print(f"netblast: {error}", file=sys.stderr)
        return 2


def _run(args: argparse.Namespace) -> int:
    if args.command == "mcp":
        Network.load(args.folder)  # fail early with a clear message
        try:
            from .mcp_server import build_server
            server = build_server(args.folder)
        except ImportError:
            raise ValueError('the MCP server needs an extra: pip install "netblast[mcp]"') from None
        server.run()
        return 0

    network = Network.load(args.folder)
    if args.command == "summary":
        print(f"{len(network.devices)} devices, {len(network.assets)} assets, "
              f"{network.secrets_removed} secrets removed on load")
        for asset in network.assets.values():
            print(f"  {asset.name:<16} {str(asset.ip):<16} {asset.role}{' (critical)' if asset.critical else ''}")
        _print_warnings(network)
    elif args.command == "blast":
        result = blast_radius(network, network.asset(args.source)).to_dict()
        if args.json:
            print(json.dumps({**result, "warnings": network.warnings}, indent=2))
        else:
            _print_blast(result)
            _print_warnings(network)
    elif args.command == "path":
        trace = network.check(network.asset(args.source), network.asset(args.destination), SERVICES[args.service])
        for step in trace.steps:
            print(f"  {step.device}: {step.detail}")
        print(f"{trace.verdict.upper()}: {trace.reason}")
    elif args.command == "fix":
        fix = suggest_fix(network, network.asset(args.source))
        for device, text in fix["changes"].items():
            print(f"! {device}\n{text}\n")
        if fix["changes"]:
            before, after = (len(fix[k]["could_be_taken_over"]) for k in ("before", "after"))
            print(f"Hosts that could be taken over: {before} before, {after} after")
        for note in fix["notes"]:
            print(f"Note: {note}")
    elif args.command == "map":
        from .map import render
        Path(args.output).write_text(render(network), encoding="utf-8")
        print(f"Wrote {args.output}")
    return 0


def _print_blast(result: dict) -> None:
    print(f"If {result['source']} is compromised:")
    for title, key in (("Could be taken over", "could_be_taken_over"), ("Exposed only", "exposed_only")):
        print(f"\n{title}: {len(result[key])}")
        for row in result[key]:
            flag = " CRITICAL" if row["critical"] else ""
            print(f"  hop {row['hop']}  {row['asset']:<16} from {row['via']:<16} {', '.join(row['services'])}{flag}")
    if result["unknown"]:
        print("\nCould not decide (treat as reachable):")
        for name, why in result["unknown"].items():
            print(f"  {name}: {why}")
    print(f"\nNot reached: {', '.join(result['not_reached']) or 'none'}")


def _print_warnings(network: Network) -> None:
    if network.warnings:
        print("\nLimits of this result:")
        for warning in network.warnings:
            print(f"  - {warning}")


if __name__ == "__main__":
    sys.exit(main())
