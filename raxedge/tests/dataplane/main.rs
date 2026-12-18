//! Dataplane tests: the real eBPF object, run with BPF_PROG_TEST_RUN in a throwaway network
//! namespace that mirrors the testbed. Needs root (cargo's runner is `sudo -E`), and
//! APP_ENV is not used: the namespace is set up here.
#![allow(dead_code)]

mod topology;

use std::process::Command;

use aya::{
    programs::{TestRun, TestRunOptions},
    test_helpers::NetNsGuard,
};
use etherparse::{Ethernet2Header, Ipv4HeaderSlice, PacketBuilder, UdpHeaderSlice};
use raxedge::{
    dataplane::{BpfMaps, Dataplane, Ipv4Subnet, set_edge_subnets},
    loader::{XdpProgs, entry_prog, load_ebpf, load_xdp_progs},
};
use raxedge_common::{
    bytes_of,
    gtpu::{GTPU_PORT, GtpuHdr, GtpuOptFields, GtpuULPduExtensionHdr},
    ue_session::{UeSessionPod, UlKey},
};
use topology::*;
use xdp_action_codes as xdp_action;

/// XDP action codes (include/uapi/linux/bpf.h).
mod xdp_action_codes {
    pub const XDP_PASS: u32 = 2;
    pub const XDP_TX: u32 = 3;
    pub const XDP_REDIRECT: u32 = 4;
}

fn ip(args: &[&str]) {
    let st = Command::new("ip").args(args).status().unwrap();
    assert!(st.success(), "ip {args:?} failed");
}

fn fmt_mac(mac: [u8; 6]) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

fn add_iface_with_neighbours(
    name: &str,
    mac: [u8; 6],
    cidrs: &[&str],
    neighbours: &[(std::net::Ipv4Addr, [u8; 6])],
) -> u32 {
    ip(&["link", "add", name, "type", "dummy"]);
    ip(&["link", "set", name, "address", &fmt_mac(mac)]);
    for cidr in cidrs {
        ip(&["addr", "add", cidr, "dev", name]);
    }
    ip(&["link", "set", name, "up"]);
    for (addr, mac) in neighbours {
        ip(&[
            "neigh",
            "add",
            &addr.to_string(),
            "lladdr",
            &fmt_mac(*mac),
            "dev",
            name,
            "nud",
            "permanent",
        ]);
    }
    nix::net::if_::if_nametoindex(name).unwrap()
}

struct Setup {
    ran_ifindex: u32,
    edge_ifindex: u32,
    _netns: NetNsGuard,
}

/// raxedge between a RAN network (gNB) and an edge network (edge server), as on the testbed.
fn prepare_netns() -> Setup {
    let netns = NetNsGuard::new().unwrap();
    // bpf_fib_lookup refuses to route for an interface that does not forward
    std::fs::write("/proc/sys/net/ipv4/conf/all/forwarding", "1").unwrap();

    let ran_ifindex = add_iface_with_neighbours(
        RAN_IFACE,
        RAXEDGE_RAN_MAC,
        &[&format!("{RAXEDGE_RAN_IP}/24")],
        &[(GNB_IP, GNB_MAC)],
    );
    let edge_ifindex = add_iface_with_neighbours(
        EDGE_IFACE,
        RAXEDGE_EDGE_MAC,
        &[&format!("{RAXEDGE_EDGE_IP}/24")],
        &[(EDGE_SRV_IP, EDGE_SRV_MAC)],
    );
    Setup {
        ran_ifindex,
        edge_ifindex,
        _netns: netns,
    }
}

fn prepare_netns_single() -> Setup {
    let netns = NetNsGuard::new().unwrap();
    // bpf_fib_lookup refuses to route for an interface that does not forward
    std::fs::write("/proc/sys/net/ipv4/conf/all/forwarding", "1").unwrap();

    let ifindex = add_iface_with_neighbours(
        RAN_IFACE,
        RAXEDGE_RAN_MAC,
        &[
            &format!("{RAXEDGE_RAN_IP}/24"),
            &format!("{RAXEDGE_EDGE_IP}/24"),
        ],
        &[(GNB_IP, GNB_MAC), (EDGE_SRV_IP, EDGE_SRV_MAC)],
    );

    Setup {
        ran_ifindex: ifindex,
        edge_ifindex: ifindex,
        _netns: netns,
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct XdpMd {
    data: u32,
    data_end: u32,
    data_meta: u32,
    ingress_ifindex: u32,
    rx_queue_index: u32,
    egress_ifindex: u32,
}

struct Harness {
    ebpf: aya::Ebpf,
    maps: BpfMaps,
    _progs: XdpProgs,
    setup: Setup,
}

impl Harness {
    fn new() -> Self {
        let setup = prepare_netns();
        let mut ebpf = load_ebpf().unwrap();
        let progs = load_xdp_progs(&mut ebpf).unwrap();
        set_edge_subnets(&mut ebpf, &[EDGE_SUBNET.parse::<Ipv4Subnet>().unwrap()]).unwrap();
        let maps = BpfMaps::new(&mut ebpf).unwrap();
        Self {
            ebpf,
            maps,
            _progs: progs,
            setup,
        }
    }

    fn install_session(&self) -> UlKey {
        let key = UlKey::new(UPF_IP.to_bits(), UL_TEID);
        let session = UeSessionPod::new(GNB_IP.to_bits(), UPF_IP.to_bits(), DL_TEID, QFI);
        self.maps.install(key, session).unwrap();
        key
    }

    /// Runs the entry program on `packet` as received on `ifindex`.
    fn run(&mut self, packet: &[u8], ifindex: u32) -> (u32, Vec<u8>) {
        let ctx = XdpMd {
            data: 0,
            data_end: packet.len() as u32,
            data_meta: 0,
            ingress_ifindex: ifindex,
            rx_queue_index: 0,
            egress_ifindex: 0,
        };
        let mut ctx_out = vec![0u8; size_of::<XdpMd>()];
        let mut packet_out = vec![0u8; 2048];

        let opts = TestRunOptions {
            data_in: Some(packet),
            data_out: Some(&mut packet_out),
            ctx_in: Some(bytes_of(&ctx)),
            ctx_out: Some(&mut ctx_out),
            repeat: 1,
            ..TestRunOptions::default()
        };
        let result = entry_prog(&mut self.ebpf).unwrap().test_run(opts).unwrap();
        let len = result.data_size_out as usize;
        packet_out.truncate(len);
        (result.return_value, packet_out)
    }

    fn run_from_ran(&mut self, packet: &[u8]) -> (u32, Vec<u8>) {
        let ifindex = self.setup.ran_ifindex;
        self.run(packet, ifindex)
    }

    fn run_from_edge(&mut self, packet: &[u8]) -> (u32, Vec<u8>) {
        let ifindex = self.setup.edge_ifindex;
        self.run(packet, ifindex)
    }
}

fn udp_packet(src: std::net::Ipv4Addr, dst: std::net::Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let builder =
        PacketBuilder::ipv4(src.octets(), dst.octets(), IPV4_TTL).udp(UE_UDP_PORT, EDGE_UDP_PORT);
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).unwrap();
    out
}

/// An uplink G-PDU from the gNB to the UPF, as PacketRusher sends it.
fn uplink_gpdu(teid: u32, inner: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(GNB_MAC, RAXEDGE_RAN_MAC)
        .ipv4(GNB_IP.octets(), UPF_IP.octets(), IPV4_TTL)
        .udp(GTPU_PORT, GTPU_PORT);

    let gtpu_len = GtpuOptFields::LEN + GtpuULPduExtensionHdr::LEN + inner.len();
    let mut payload = Vec::new();
    payload.extend_from_slice(bytes_of(&GtpuHdr::new(teid, gtpu_len as u16).unwrap()));
    payload.extend_from_slice(bytes_of(&GtpuOptFields::new()));
    payload.extend_from_slice(bytes_of(&GtpuULPduExtensionHdr::new(QFI).unwrap()));
    payload.extend_from_slice(inner);

    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, &payload).unwrap();
    out
}

/// A plain packet from the edge server to the UE, as it reaches raxedge's edge interface.
fn downlink_plain(src: std::net::Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(EDGE_SRV_MAC, RAXEDGE_EDGE_MAC)
        .ipv4(src.octets(), UE_IP.octets(), IPV4_TTL)
        .udp(EDGE_UDP_PORT, UE_UDP_PORT);
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).unwrap();
    out
}

fn ipv4_checksum_ok(header: &[u8]) -> bool {
    let sum: u32 = header
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
        .sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    ((folded & 0xffff) + (folded >> 16)) as u16 == 0xffff
}

#[tokio::test]
async fn uplink_to_edge_is_decapsulated_and_redirected() {
    let mut h = Harness::new();
    let key = h.install_session();

    let inner = udp_packet(UE_IP, EDGE_SRV_IP, b"to the edge");
    let (action, out) = h.run_from_ran(&uplink_gpdu(UL_TEID, &inner));

    assert_eq!(action, xdp_action::XDP_REDIRECT);
    let eth = etherparse::Ethernet2HeaderSlice::from_slice(&out).unwrap();
    assert_eq!(eth.source(), RAXEDGE_EDGE_MAC);
    assert_eq!(eth.destination(), EDGE_SRV_MAC);
    // The inner packet, untouched
    assert_eq!(&out[Ethernet2Header::LEN..], &inner[..]);

    assert_eq!(h.maps.learned_ue_ip(key), Some(UE_IP));
}

#[tokio::test]
async fn uplink_to_unresolved_edge_host_is_decapsulated_and_passed() {
    let mut h = Harness::new();
    h.install_session();

    // In the edge subnet, but with no neighbour entry: the kernel has to resolve it, so it
    // must get a valid frame, still addressed to raxedge.
    let unresolved = std::net::Ipv4Addr::from(EDGE_SRV_IP.to_bits() + 1);
    let inner = udp_packet(UE_IP, unresolved, b"to the edge");
    let (action, out) = h.run_from_ran(&uplink_gpdu(UL_TEID, &inner));

    assert_eq!(action, xdp_action::XDP_PASS);
    let eth = etherparse::Ethernet2HeaderSlice::from_slice(&out).unwrap();
    assert_eq!(eth.source(), GNB_MAC);
    assert_eq!(eth.destination(), RAXEDGE_RAN_MAC);
    assert_eq!(eth.ether_type(), etherparse::EtherType::IPV4);
    assert_eq!(&out[Ethernet2Header::LEN..], &inner[..]);
}

#[tokio::test]
async fn uplink_to_the_dn_continues_to_the_upf() {
    let mut h = Harness::new();
    let key = h.install_session();

    let packet = uplink_gpdu(UL_TEID, &udp_packet(UE_IP, DN_IP, b"to the dn"));
    let (action, out) = h.run_from_ran(&packet);

    assert_eq!(action, xdp_action::XDP_PASS);
    assert_eq!(out, packet);
    // The UE address is learned from any uplink packet
    assert_eq!(h.maps.learned_ue_ip(key), Some(UE_IP));
}

#[tokio::test]
async fn uplink_of_unknown_session_continues_to_the_upf() {
    let mut h = Harness::new();
    h.install_session();

    let packet = uplink_gpdu(UL_TEID + 1, &udp_packet(UE_IP, EDGE_SRV_IP, b"unknown"));
    let (action, out) = h.run_from_ran(&packet);

    assert_eq!(action, xdp_action::XDP_PASS);
    assert_eq!(out, packet);
}

#[tokio::test]
async fn downlink_from_edge_is_encapsulated_towards_the_gnb() {
    let mut h = Harness::new();
    h.install_session();
    // Learn the UE address
    let (action, _) = h.run_from_ran(&uplink_gpdu(UL_TEID, &udp_packet(UE_IP, DN_IP, b"hi")));
    assert_eq!(action, xdp_action::XDP_PASS);

    let packet = downlink_plain(EDGE_SRV_IP, b"from the edge");
    let (action, out) = h.run_from_edge(&packet);

    assert_eq!(action, xdp_action::XDP_REDIRECT);
    let eth = etherparse::Ethernet2HeaderSlice::from_slice(&out).unwrap();
    assert_eq!(eth.source(), RAXEDGE_RAN_MAC);
    assert_eq!(eth.destination(), GNB_MAC);

    // Outer IPv4: from the UPF, so the gNB accepts it, to the gNB
    let outer = Ipv4HeaderSlice::from_slice(&out[Ethernet2Header::LEN..]).unwrap();
    assert_eq!(outer.source_addr(), UPF_IP);
    assert_eq!(outer.destination_addr(), GNB_IP);
    assert!(ipv4_checksum_ok(outer.slice()));
    let inner_ip = &packet[Ethernet2Header::LEN..];
    assert_eq!(outer.total_len() as usize, 20 + 8 + 16 + inner_ip.len());

    let udp = UdpHeaderSlice::from_slice(&out[Ethernet2Header::LEN + 20..]).unwrap();
    assert_eq!(udp.destination_port(), GTPU_PORT);

    // GTP-U: G-PDU, DL TEID, PDU Session Container with the DL PDU type and the QFI
    let gtpu = &out[Ethernet2Header::LEN + 28..];
    assert_eq!(gtpu[0], 0x34);
    assert_eq!(gtpu[1], 0xff);
    assert_eq!(
        u16::from_be_bytes([gtpu[2], gtpu[3]]) as usize,
        8 + inner_ip.len()
    );
    assert_eq!(u32::from_be_bytes(gtpu[4..8].try_into().unwrap()), DL_TEID);
    assert_eq!(gtpu[11], 0x85);
    assert_eq!(&gtpu[12..16], &[0x01, 0x00, QFI, 0x00]);
    assert_eq!(&gtpu[16..], inner_ip);
}

#[tokio::test]
async fn downlink_before_the_ue_address_is_known_passes() {
    let mut h = Harness::new();
    h.install_session();

    let packet = downlink_plain(EDGE_SRV_IP, b"too early");
    let (action, out) = h.run_from_edge(&packet);
    assert_eq!(action, xdp_action::XDP_PASS);
    assert_eq!(out, packet);
}

#[tokio::test]
async fn downlink_after_release_passes() {
    let mut h = Harness::new();
    let key = h.install_session();
    h.run_from_ran(&uplink_gpdu(UL_TEID, &udp_packet(UE_IP, DN_IP, b"hi")));
    h.maps.remove(key).unwrap();

    let packet = downlink_plain(EDGE_SRV_IP, b"released");
    let (action, _) = h.run_from_edge(&packet);
    assert_eq!(action, xdp_action::XDP_PASS);
}

#[tokio::test]
async fn downlink_from_outside_the_edge_passes() {
    let mut h = Harness::new();
    h.install_session();
    h.run_from_ran(&uplink_gpdu(UL_TEID, &udp_packet(UE_IP, DN_IP, b"hi")));

    let packet = downlink_plain(DN_IP, b"not from the edge");
    let (action, out) = h.run_from_edge(&packet);
    assert_eq!(action, xdp_action::XDP_PASS);
    assert_eq!(out, packet);
}

#[tokio::test]
async fn reinstall_keeps_the_learned_ue_address() {
    let mut h = Harness::new();
    let key = h.install_session();
    h.run_from_ran(&uplink_gpdu(UL_TEID, &udp_packet(UE_IP, DN_IP, b"hi")));

    // The DL tunnel changes (e.g. new setup response): the UE address stays
    let session = UeSessionPod::new(GNB_IP.to_bits(), UPF_IP.to_bits(), DL_TEID + 1, QFI);
    h.maps.install(key, session).unwrap();
    assert_eq!(h.maps.learned_ue_ip(key), Some(UE_IP));
}
