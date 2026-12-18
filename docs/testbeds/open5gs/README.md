# Open5GS testbed

A 5G SA network in Docker Compose for trying raxedge: [Open5GS] core, [eUPF],
and [PacketRusher] as gNBs + UE. raxedge routes between the RAN and the core and
offloads the UE's traffic for the edge network to an edge server.

[Open5GS]: https://github.com/open5gs/open5gs
[eUPF]: https://github.com/edgecomllc/eupf
[PacketRusher]: https://github.com/HewlettPackard/PacketRusher

```
 RAN 172.21.0.0/24                       CORE 172.20.0.0/24
                                              AMF .120, SMF .110
 PacketRusher ── .2  raxedge  .2 ──────────── UPF .130 ── DN .155
  gNB 000002 .160        .2
  gNB 000003 .161        │
                   EDGE 172.22.0.0/24
                   edge server .10 (iperf3 -s)
UE pool: 10.60.0.0/16
```

Addresses are in [`.env`](.env). Some are repeated in `config/*.yaml` and in
`config/{base,local}.yaml` at the repository root: keep them in sync.

## Requirements

Linux with Docker Compose, a kernel with eBPF/XDP (6.6+ for PacketRusher's eBPF
tunnel), and the `sctp` module (`sudo modprobe sctp`). Build the Open5GS image
once (a few minutes):

```sh
docker build -t open5gs-base ./base
```

## Run

```sh
docker compose up -d --build

docker logs packetrusher | grep "PDU session 1 address"   # UE is up
docker logs raxedge | grep raxedge::session               # raxedge offloads it

alias ue='docker exec packetrusher ip vrf exec vrf0000000002'
ue ping -c 3 172.22.0.10              # edge server: offloaded by raxedge
ue ping -c 3 172.20.0.155             # DN: through the UPF
ue iperf3 -c 172.22.0.10 -t 10        # uplink to the edge
ue iperf3 -c 172.22.0.10 -t 10 -R     # downlink from the edge
```

Stop (`-v` also re-provisions the subscriber on the next start):

```sh
docker compose down -v
```

raxedge only knows sessions set up while it runs: after restarting it, run
`docker compose restart packetrusher`. More logs: `RAXEDGE_LOG=...,raxedge_ebpf=debug`
prints every packet XDP sees (fine for ping, too slow for iperf3).

## Capture a handover with traffic

[`scripts/handover.sh`](scripts/handover.sh) re-registers the UE, runs iperf3,
hands the UE over to the other gNB mid-transfer and deregisters it, while
capturing N2 + N3 (RAN side), N4 (SMF) and the edge server:

```sh
./scripts/handover.sh xn               # Xn handover (Path Switch), uplink to the edge
REVERSE=1 ./scripts/handover.sh xn     # downlink
DEST=dn ./scripts/handover.sh ng       # N2 handover, traffic through the UPF
```

Output: `captures/handover-<xn|ng>-<timestamp>.pcap` (one merged file) and the
iperf3 log. Options: `DEST` (`edge`/`dn`), `DURATION` (20 s), `HANDOVER_AT`
(10 s), `BITRATE` (`2M`), `REVERSE`, `PROTOCOL` (`tcp`/`udp`).

raxedge follows Xn handovers only. After an N2 handover, offloaded downlink
still goes to the old gNB, so use `DEST=dn` for `ng`.

To trigger procedures by hand:

```sh
alias prctl='docker exec packetrusher /packetrusher/packetrusher control --socket /run/packetrusher.sock'
prctl                                               # state
prctl --ue 1 --action xn-handover --target 000003
prctl --ue 1 --action deregister                    # / register
```
