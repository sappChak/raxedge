# raxedge

raxedge redirects the traffic of 5G UEs to a local edge network, without an I-UPF. It
sits on the path between the RAN and the core, as a router or firewall at the edge site
would, and:

- **uplink**: decapsulates the GTP-U packets that UEs send to a pre-configured edge subnet
  and routes them to the edge network, instead of letting them continue to the UPF;
- **downlink**: encapsulates the replies of the edge servers into the UE's GTP-U tunnel, as
  the UPF would, and sends them to the gNB.

Everything else (traffic to the data network, GTP-U of unknown sessions, N2 itself) is
routed by the kernel as usual.

The TEIDs of a tunnel are not the same in both directions, and raxedge is not part of the
control plane. It learns them by watching N2 (NGAP between the gNB and the AMF):

| NGAP message (TS 38.413) | What raxedge reads |
|--------------------------|--------------------|
| PDU Session Resource Setup Request, Initial Context Setup Request | UL F-TEID (UPF address + TEID), QFIs |
| PDU Session Resource Setup Response, Initial Context Setup Response | DL F-TEID (gNB address + TEID), QFI |
| PDU Session Resource Release Response | PDU sessions released |
| UE Context Release Command | the UE goes idle or deregisters: all its sessions |
| Path Switch Request | DL F-TEID (gNB address + TEID) |
| Path Switch Acknowledge | Optional UL F-TEID (UPF address + TEID) |

The UE address travels in NAS, which is normally ciphered, so it cannot be read from N2.
The dataplane learns it from the inner source address of the first uplink packet of a
session. Until a UE has sent one uplink packet, the downlink from the edge is not offloaded.

## Architecture

```
            N2 (SCTP) ──── pnet capture ── SCTP chunks ── oxirush-ngap ──┐
                                                                         ▼
RAN iface ──► XDP: G-PDU to a known UL F-TEID?                     session tracker
               ├─ learn the UE address                                  │ UL_SESSIONS
               ├─ inner destination in an edge subnet: decap, redirect  │ (UL F-TEID ->
               └─ otherwise: pass (to the UPF)                          │  DL F-TEID, QFI)
edge iface ─► XDP: from an edge subnet, to a known UE address?  ◄───────┘
               ├─ encap (src UPF, dst gNB, DL TEID, QFI), redirect
               └─ otherwise: pass
```

- `raxedge-ebpf`: the XDP programs, attached to the RAN- and edge-facing interfaces.
- `raxedge-common`: the types shared by the eBPF programs and userspace.
- `raxedge`: loads the programs, captures N2, correlates requests and responses
  (`session.rs`) and writes the eBPF maps (`dataplane.rs`).

## Configuration

`config/base.yaml`, overridden by `config/<APP_ENV>.yaml` (`local` by default) and by
`APP_<SECTION>__<KEY>` environment variables:

```yaml
edge:
  subnets: [172.22.0.0/24]   # destinations to offload
interfaces:
  ran: eth0                  # N2 + N3; a name, or an IPv4 address of the interface
  edge: eth2                 # towards the edge network
xdp:
  mode: skb                  # or driver
```

The edge network must route the UE pool back to raxedge (there is no NAT yet).

## Building and testing

```sh
cargo build --release
cargo test -p raxedge --lib --test n2_replay   # unprivileged: SCTP, NGAP, session tracking
cargo test -p raxedge --test dataplane         # root: the XDP programs, with BPF_PROG_TEST_RUN
```

`n2_replay` feeds a capture of the testbed (`raxedge/tests/fixtures`) through the whole
control path. `dataplane` loads the eBPF object in a throwaway network namespace that
mirrors the testbed. Cargo runs the tests with `sudo -E` (see `.cargo/config.toml`).

End to end, [`docs/testbeds/open5gs`](docs/testbeds/open5gs) is a 5G SA network in
Docker Compose with raxedge between the RAN and the core.

## Limitations

- IPv4 only, for N3 and for UE traffic.
- One QFI per PDU session: the first QoS flow of the downlink tunnel.
- No N2 handover yet: an N2 handover moves the DL tunnel, and raxedge keeps sending
  the offloaded downlink to the old gNB until the next setup.
- No NAT: UE addresses must be routable in the edge network.
- Offloaded traffic bypasses the UPF, so it is not counted or policed by it.
- State is in memory: after a restart, raxedge only offloads sessions set up afterwards.
- The N2 capture copies every frame of the RAN interface to userspace (no socket filter
  yet), and NGAP messages fragmented by SCTP or IP are skipped.
- No MAC address update for a neighbor that changed its address.

## License

With the exception of eBPF code, raxedge is distributed under the terms
of either the [MIT license] or the [Apache License] (version 2.0), at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

### eBPF

All eBPF code is distributed under either the terms of the
[GNU General Public License, Version 2] or the [MIT license], at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the GPL-2 license, shall be
dual licensed as above, without any additional terms or conditions.

[Apache license]: LICENSE-APACHE
[MIT license]: LICENSE-MIT
[GNU General Public License, Version 2]: LICENSE-GPL2
