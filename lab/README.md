# Lab: check netblast against real routing

You will build three OSPF routers in Cisco Packet Tracer, then compare their routing tables with the ones netblast calculates.

## Latest result

Run on 28 December 2026 in Packet Tracer 9.0.1, with 2911 routers on simulated IOS 15.1:

- **Routes:** 21 of 21 match.
- **Web connections:** 6 of 6 match.

The router output is in [results](results/). To repeat the lab, start from step 1. Saving your own output replaces these files.

## 1. Place the devices

Add three **2911** routers, one PC and two servers (**Server-PT**). Connect them with the automatic cable type, choosing these ports:

| From | To | Subnet |
|---|---|---|
| R1 G0/1 | R2 G0/1 | 10.0.12.0/30 |
| R1 G0/2 | R3 G0/2 | 10.0.13.0/30 |
| R2 G0/2 | R3 G0/1 | 10.0.23.0/30 |
| R1 G0/0 | PC1 | 10.1.1.0/24 |
| R2 G0/0 | SRV2 | 10.1.2.0/24 |
| R3 G0/0 | SRV3 | 10.1.3.0/24 |

If the automatic cable picks a different port, use a copper crossover cable and choose the port yourself.

## 2. Set the host addresses

On each host, open **Desktop > IP Configuration**. The mask is always `255.255.255.0`.

| Host | IP address | Default gateway |
|---|---|---|
| PC1 | 10.1.1.10 | 10.1.1.1 |
| SRV2 | 10.1.2.10 | 10.1.2.1 |
| SRV3 | 10.1.3.10 | 10.1.3.1 |

On both servers, check under **Services > HTTP** that HTTP and HTTPS are on.

## 3. Configure the routers

On each router, open the **CLI** tab. Answer `no` to the setup question and press Enter until you see `Router>`. Then paste the whole file for that router: [R1.txt](R1.txt), [R2.txt](R2.txt) or [R3.txt](R3.txt).

Look for lines starting with `%` that report a rejected command, and write down any you see. Messages about links coming up or OSPF neighbors are normal.

Wait about a minute, then run `show ip ospf neighbor` on each router. Each one should list two neighbors in the `FULL` state.

## 4. Save the results

For each router, save two text files, using R1, R2 or R3 as the name:

| Command | Save the output as |
|---|---|
| `show running-config` | `lab/results/configs/R1.txt` |
| `show ip route` | `lab/results/routes/R1.txt` |

Press the space bar at each `--More--` until the prompt returns, then copy all of the output. Use the running config from the router, not the file you pasted.

## 5. Compare the routes

From the main project folder:

```
python lab/compare.py
```

If everything agrees, the last line is `21 routes compared, 0 problems`. Otherwise, each difference is listed.

The script compares destinations and next hops, not costs or route types. On R1 and R2, also check that `10.1.3.0/24` is marked `O IA`, which means it came from another area.

## 6. Test real connections

Open **Desktop > Web Browser** on the source host and enter the address. A blocked connection ends in a timeout.

| From | Address | netblast says | Packet Tracer |
|---|---|---|---|
| PC1 | `http://10.1.2.10` | allowed | page loaded |
| PC1 | `https://10.1.2.10` | allowed | page loaded |
| PC1 | `http://10.1.3.10` | allowed | page loaded |
| PC1 | `https://10.1.3.10` | blocked by LAN1-IN | timed out |
| SRV2 | `https://10.1.3.10` | allowed | page loaded |
| SRV3 | `http://10.1.2.10` | blocked by LAN3-IN | timed out |

To see why netblast gives an answer:

```
netblast path lab/results/configs PC1 SRV3 https
```

## What this lab covers

- Two OSPF areas, with R3 as the border router
- A changed link cost that gives R1 two equal paths to LAN 3
- Loopbacks, which OSPF advertises as /32 even though they are configured as /24
- A default route and a static route shared into OSPF by R2
- ACLs, including `established`

Packet Tracer simulates IOS, so agreement here is good evidence but not final proof. GNS3 or Cisco Modeling Labs run real IOS images, and the same configs work there if you adjust the interface names.
