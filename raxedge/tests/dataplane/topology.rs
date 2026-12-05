//! Addresses of the testbed (docs/testbeds/open5gs).

#![allow(dead_code)]

use std::net::Ipv4Addr;

pub const RAN_IFACE: &str = "ran0";
pub const EDGE_IFACE: &str = "edge0";

pub const RAXEDGE_RAN_IP: Ipv4Addr = Ipv4Addr::new(172, 21, 0, 2);
pub const RAXEDGE_EDGE_IP: Ipv4Addr = Ipv4Addr::new(172, 22, 0, 2);
pub const GNB_IP: Ipv4Addr = Ipv4Addr::new(172, 21, 0, 160);
pub const UPF_IP: Ipv4Addr = Ipv4Addr::new(172, 20, 0, 130);
pub const DN_IP: Ipv4Addr = Ipv4Addr::new(172, 20, 0, 155);
pub const EDGE_SRV_IP: Ipv4Addr = Ipv4Addr::new(172, 22, 0, 10);
pub const UE_IP: Ipv4Addr = Ipv4Addr::new(10, 60, 0, 17);
pub const EDGE_SUBNET: &str = "172.22.0.0/24";

pub const fn docker_mac(ip: Ipv4Addr) -> [u8; 6] {
    let o = ip.octets();
    [0x02, 0x42, o[0], o[1], o[2], o[3]]
}

pub const RAXEDGE_RAN_MAC: [u8; 6] = docker_mac(RAXEDGE_RAN_IP);
pub const RAXEDGE_EDGE_MAC: [u8; 6] = docker_mac(RAXEDGE_EDGE_IP);
pub const GNB_MAC: [u8; 6] = docker_mac(GNB_IP);
pub const EDGE_SRV_MAC: [u8; 6] = docker_mac(EDGE_SRV_IP);

pub const UL_TEID: u32 = 0x5c7e;
pub const DL_TEID: u32 = 0x4;
pub const QFI: u8 = 1;

pub const UE_UDP_PORT: u16 = 58331;
pub const EDGE_UDP_PORT: u16 = 5299;
pub const IPV4_TTL: u8 = 64;
