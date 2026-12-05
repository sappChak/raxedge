use core::net::IpAddr;

use aya_ebpf::{bindings::xdp_action, maps::lpm_trie::Key, programs::XdpContext};
use aya_log_ebpf::{debug, error};
use network_types::{eth::EthHdr, ip::Ipv4Hdr, udp::UdpHdr};
use raxedge_common::ue_session::UlKey;

use crate::{
    gtpu::{AdjustResult, decapsulate_gtpu},
    helpers::route_packet_l2,
    maps::{EDGE_SUBNETS, UEIP_TO_SESSION, UL_SESSIONS},
    parser::ParsedGtp,
};

/// Ethernet, outer IPv4 (without options, as parsed) and UDP headers of a GTP-U packet.
const OUTER_L3_L4_LEN: usize = EthHdr::LEN + Ipv4Hdr::LEN + UdpHdr::LEN;

#[inline(always)]
pub fn is_edge_address(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => EDGE_SUBNETS.get(&Key::new(32, ipv4.octets())).is_some(),
        IpAddr::V6(_) => false, // TODO: IPv6 edge subnets
    }
}

/// Uplink G-PDU from a gNB. Learns the UE address of known sessions, and decapsulates and
/// routes the packets addressed to an edge subnet. Everything else continues to the UPF.
pub fn handle_gpdu_message(ctx: &XdpContext, dst_ip: &IpAddr, gtp: &ParsedGtp) -> Result<u32, ()> {
    let Some(inner) = gtp.ip.as_ref() else {
        return Ok(xdp_action::XDP_PASS);
    };
    let (IpAddr::V4(upf_ip), IpAddr::V4(ue_ip)) = (dst_ip, inner.src_ip()) else {
        return Ok(xdp_action::XDP_PASS); // TODO: IPv6
    };

    let key = UlKey::new(upf_ip.to_bits(), gtp.gtpu.local_fteid.teid().value());
    let Some(session) = UL_SESSIONS.get_ptr_mut(&key) else {
        // Not (yet) known from N2: leave it to the UPF
        return Ok(xdp_action::XDP_PASS);
    };

    // SAFETY: the pointer comes from a successful map lookup.
    let session = unsafe { &mut *session };
    let ue_ip = ue_ip.to_bits();
    if session.ue_ip != ue_ip {
        debug!(ctx, "learned ue ip {:i} for ul teid {:x}", ue_ip, key.teid);
        if UEIP_TO_SESSION.insert(&ue_ip, &key, 0).is_err() {
            error!(ctx, "failed to store ue ip, not offloading");
            return Ok(xdp_action::XDP_PASS);
        }
        session.ue_ip = ue_ip;
    }

    if !is_edge_address(inner.dst_ip()) {
        return Ok(xdp_action::XDP_PASS);
    }

    let AdjustResult {
        src_ip,
        dst_ip,
        tot_len,
        proto,
    } = match decapsulate_gtpu(ctx, OUTER_L3_L4_LEN + gtp.header_len()) {
        Ok(res) => res,
        Err(_) => {
            error!(ctx, "failed to decapsulate gtp-u packet, dropping");
            return Ok(xdp_action::XDP_DROP);
        }
    };

    route_packet_l2(
        ctx,
        &src_ip,
        &dst_ip,
        proto,
        tot_len,
        ctx.ingress_ifindex() as u32,
    )
}

pub fn handle_echo_request(ctx: &XdpContext) -> Result<u32, ()> {
    debug!(ctx, "incoming echo request");
    Ok(xdp_action::XDP_PASS)
}

pub fn handle_echo_response(ctx: &XdpContext) -> Result<u32, ()> {
    debug!(ctx, "incoming echo response");
    Ok(xdp_action::XDP_PASS)
}

pub fn handle_error_indication(ctx: &XdpContext) -> Result<u32, ()> {
    debug!(ctx, "incoming error indication");
    Ok(xdp_action::XDP_PASS)
}

pub fn handle_end_marker(ctx: &XdpContext) -> Result<u32, ()> {
    debug!(ctx, "incoming end marker");
    Ok(xdp_action::XDP_PASS)
}
