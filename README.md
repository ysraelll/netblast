# netblast

[![Tests](https://github.com/ysraelll/netblast/actions/workflows/tests.yml/badge.svg)](https://github.com/ysraelll/netblast/actions/workflows/tests.yml)

**One laptop gets ransomware. What falls next?**

![The netblast map: one infected HR laptop puts 7 other hosts at risk, and the suggested fix brings that to 0](docs/demo.gif)

netblast reads exported Cisco IOS configs and shows how far an attacker could spread from any host. It then drafts the ACL lines that contain the attack and tests them on a copy of your network.

Use it from the command line, as an interactive map, or by asking an AI assistant through MCP.

- **It never touches your devices.** It only reads files you export.
- **Secrets are removed as files are read.** Passwords, SNMP communities and keys are stripped before the map or the AI sees anything. Hostnames, IP addresses and ACL rules are kept.
- **Code finds the paths, not AI.** The same configs always give the same answer. The AI explains the results.
- **It says when it doesn't know.** Rules it can't read are reported as unknown, not safe.

## Try it

You need Python 3.10 or newer. From this folder:

```
pip install ".[mcp]"
netblast blast samples/acme-corp HR-LAPTOP
```

```
If HR-LAPTOP is compromised:

Could be taken over: 7
  hop 1  BRANCH-PC        from HR-LAPTOP        smb, rdp
  hop 1  DC01             from HR-LAPTOP        dns, smb CRITICAL
  hop 1  FILE01           from HR-LAPTOP        smb
  hop 2  APP01            from BRANCH-PC        https, ssh
  hop 2  BACKUP01         from DC01             ssh CRITICAL
  hop 2  IT-ADMIN         from BRANCH-PC        rdp, smb
  hop 3  DB01             from IT-ADMIN         ssh CRITICAL
```

| Command | What it does |
|---|---|
| `netblast summary FOLDER` | Lists assets, and anything netblast could not model |
| `netblast blast FOLDER HOST` | Shows what an attacker could reach from a host |
| `netblast path FOLDER FROM TO SERVICE` | Names the rule that allows or blocks a connection |
| `netblast fix FOLDER HOST` | Drafts and tests ACL lines that contain a host |
| `netblast map FOLDER` | Writes the interactive map to one HTML file |

## Use it with an AI assistant

netblast works with AI assistants that can run local MCP servers. Add this to your assistant's MCP settings:

```json
{
  "mcpServers": {
    "netblast": {"command": "netblast", "args": ["mcp", "/full/path/to/configs"]}
  }
}
```

Some assistants use a different settings format. The command to run is always `netblast mcp FOLDER`.

Then ask:

- "If the HR laptop gets ransomware, what can it reach?"
- "Why can HR reach the domain controller?"
- "Block that, but keep the file share working. Test it first."

## Use your own configs

1. Save the output of `show running-config` from each router and layer 3 switch as a `.cfg` or `.txt` file in one folder.
2. Optionally, add an `assets.json` that lists the hosts you care about. [The sample](samples/acme-corp/assets.json) shows the format. Without it, netblast places one example host in each subnet.
3. Run `netblast summary FOLDER` and read the warnings first.

Keep other text files out of the folder. netblast stops with an error if a file comes from another vendor or is not a config.

Only analyze networks you are allowed to assess, and keep real configs out of git. Secret removal covers common IOS commands. Check the output before you share it.

## Limits

This is an early version. Review every suggested command before you use it.

- **Modeled:** Cisco IOS and IOS XE, connected and static routes, OSPF, standard and extended ACLs, object-groups, and return traffic.
- **OSPF covers:** multiple areas, costs, equal-cost paths, passive interfaces, stub areas, default routes, and redistributed static and connected routes. Routers that cannot become neighbors get a warning. Load every OSPF router's config, because a missing one leaves gaps.
- **OSPF does not cover:** NSSA areas, virtual links, route filters, summary ranges and other redistribution. Paths that depend on them show as unknown. Authentication keys are removed, so netblast assumes they match. It does not compare MTU either.
- **Detected but not modeled, with a warning:** EIGRP, BGP and other routing protocols, NAT, VRFs, policy routing, zone-based firewalls and VPNs.
- **Not supported:** other vendors, and other Cisco systems such as ASA, NX-OS and IOS XR. netblast recognizes the common ones and refuses to read them.
- **Not checked:** switch port security, host firewalls, IPv6, and access to the routers and switches themselves.
- **Object-groups:** network and service groups, including nested ones. Rules that use a missing group, an empty group or a host name show as unknown. This follows Cisco's documentation and has not been tested on a real router, because Packet Tracer does not support object-groups on routers.
- **Worst case:** any reachable SSH, Telnet, RPC, SMB, RDP or WinRM service counts as a possible takeover. In practice, an attacker also needs a password or a vulnerability.

## Check it against real routers

[The lab guide](lab/README.md) has ready-made Packet Tracer configs and a script that compares real routing tables with the ones netblast calculates. In the latest run on Packet Tracer 9.0.1, all 21 routes and all 6 test connections matched. That is one small simulated network, not proof for every network.

## Develop

```
pip install -e ".[dev]"
pytest
```

To record the demo GIF again, run `python docs/make_demo.py`. It needs Google Chrome and `pip install playwright pillow`.

| File | Purpose |
|---|---|
| `src/netblast/detect.py` | Rejects unsupported files |
| `src/netblast/redact.py` | Removes secrets |
| `src/netblast/ios.py` | Parses Cisco IOS. A new vendor needs its own parser that returns the same `Device` |
| `src/netblast/groups.py` | Looks inside object-groups |
| `src/netblast/ospf.py` | Calculates OSPF routes |
| `src/netblast/network.py` | Follows packets. Add services to `SERVICES` here |
| `src/netblast/blast.py` | Spreads the attack and drafts fixes |

Want to help? [The contributor guide](CONTRIBUTING.md) explains how to report a wrong result, add a service or support a new command.

MIT license.
