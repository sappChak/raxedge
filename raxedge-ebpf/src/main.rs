#![no_std]
#![no_main]

use core::net::IpAddr;

use aya_ebpf::{bindings::xdp_action, macros::xdp, programs::XdpContext};
use aya_log_ebpf::{debug, error};
use network_types::{eth::EtherType, ip::IpProto};
use raxedge_common::{
    PROG_GTP, PROG_PLAIN,
    gtpu::{GTPU_PORT, GtpuMessageType},
    ue_session::UeSessionPod,
};
use raxedge_ebpf::{
    gtpu::{AdjustResult, encapsulate_into_gtpu},
    helpers::{parse_eth_hdr, parse_ip_header, parse_l4_header, route_packet_l2},
    maps::{JUMP_TABLE, UEIP_TO_SESSION, UL_SESSIONS},
    message_handlers::{
        handle_echo_request, handle_echo_response, handle_end_marker, handle_error_indication,
        handle_gpdu_message, is_edge_address,
    },
    parser::{ParsedIp, ParsedPorts, parse_gtp},
};

/// Entry program, attached to the RAN- and edge-facing interfaces: classify, then jump to a
/// target. Anything raxedge does not offload is passed to the kernel, which routes it as usual.
///
/// The targets parse the headers again rather than receiving them through a map: parsed
/// structs hold enums and options with undefined padding, which compilers may store from
/// registers the verifier considers unreadable.
#[xdp]
pub fn raxedge(ctx: XdpContext) -> u32 {
    match try_raxedge(&ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_PASS,
    }
}

/// Target 1: GTP-U packets (uplink from a gNB)
#[xdp]
pub fn raxedge_gtp(ctx: XdpContext) -> u32 {
    match handle_gtp_pkt(&ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_PASS,
    }
}

/// Target 2: plain IP packets (downlink from the edge)
#[xdp]
pub fn raxedge_plain(ctx: XdpContext) -> u32 {
    match handle_plain_pkt(&ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn jump(ctx: &XdpContext, idx: u32) -> Result<u32, ()> {
    unsafe { JUMP_TABLE.tail_call(ctx, idx) };
    error!(ctx, "tail call failed, passing");
    Ok(xdp_action::XDP_PASS)
}

/// Parses the Ethernet, IPv4 and L4 headers. Returns `None` for what raxedge never offloads.
#[inline(always)]
fn parse_outer(ctx: &XdpContext) -> Result<Option<(ParsedIp, Option<ParsedPorts>, usize)>, ()> {
    let Ok((ether_type, offset)) = parse_eth_hdr(ctx, 0) else {
        return Ok(None);
    };
    if ether_type != EtherType::Ipv4 {
        return Ok(None); // TODO: IPv6
    }
    let (parsed_ip, offset) = parse_ip_header(ctx, offset)?;
    match unsafe { parse_l4_header(ctx, parsed_ip.proto(), offset) } {
        Ok((ports, offset)) => Ok(Some((parsed_ip, ports, offset))),
        Err(_) => Ok(None),
    }
}

#[inline(always)]
fn is_gtpu(ip: &ParsedIp, ports: &Option<ParsedPorts>) -> bool {
    ip.proto() == IpProto::Udp && ports.as_ref().is_some_and(|p| p.dst_port() == GTPU_PORT)
}

#[inline(always)]
fn try_raxedge(ctx: &XdpContext) -> Result<u32, ()> {
    let Some((parsed_ip, ports, _)) = parse_outer(ctx)? else {
        return Ok(xdp_action::XDP_PASS);
    };
    if is_gtpu(&parsed_ip, &ports) {
        return jump(ctx, PROG_GTP);
    }
    jump(ctx, PROG_PLAIN)
}

fn handle_gtp_pkt(ctx: &XdpContext) -> Result<u32, ()> {
    let Some((parsed_ip, ports, offset)) = parse_outer(ctx)? else {
        return Ok(xdp_action::XDP_PASS);
    };
    if !is_gtpu(&parsed_ip, &ports) {
        return Ok(xdp_action::XDP_PASS);
    }
    let dst_ip = *parsed_ip.dst_ip();
    let Ok(gtp) = parse_gtp(ctx, dst_ip, offset) else {
        debug!(ctx, "failed to parse gtp-u packet, passing");
        return Ok(xdp_action::XDP_PASS);
    };

    match gtp.gtpu.message_type {
        GtpuMessageType::GPdu => handle_gpdu_message(ctx, &dst_ip, &gtp),
        GtpuMessageType::EchoRequest => handle_echo_request(ctx),
        GtpuMessageType::EchoResponse => handle_echo_response(ctx),
        GtpuMessageType::ErrorIndication => handle_error_indication(ctx),
        GtpuMessageType::EndMarker => handle_end_marker(ctx),
        _ => Ok(xdp_action::XDP_PASS),
    }
}

/// Plain IP packet. If it comes from an edge subnet and goes to a UE whose session is known,
/// encapsulate it into the session's downlink tunnel, as the UPF would, and send it to the gNB.
fn handle_plain_pkt(ctx: &XdpContext) -> Result<u32, ()> {
    let Some((parsed_ip, _, _)) = parse_outer(ctx)? else {
        return Ok(xdp_action::XDP_PASS);
    };
    let IpAddr::V4(ue_ip) = *parsed_ip.dst_ip() else {
        return Ok(xdp_action::XDP_PASS); // TODO: IPv6
    };
    if !is_edge_address(parsed_ip.src_ip()) {
        return Ok(xdp_action::XDP_PASS);
    }

    let ue_ip = ue_ip.to_bits();
    let Some(key) = (unsafe { UEIP_TO_SESSION.get(&ue_ip) }).copied() else {
        return Ok(xdp_action::XDP_PASS);
    };

    let session = match unsafe { UL_SESSIONS.get(&key) } {
        Some(session) if session.ue_ip == ue_ip => *session,
        _ => {
            // The session was released or the address moved to another session
            debug!(ctx, "stale ue ip {:i}, forgetting it", ue_ip);
            let _ = UEIP_TO_SESSION.remove(&ue_ip);
            return Ok(xdp_action::XDP_PASS);
        }
    };
    let UeSessionPod {
        gnb_ip,
        upf_ip,
        dl_teid,
        qfi,
        ..
    } = session;

    let dscp = 0; // TODO: derive from the QoS flow
    let AdjustResult {
        src_ip,
        dst_ip,
        tot_len,
        proto,
    } = match encapsulate_into_gtpu(
        ctx,
        &IpAddr::V4(upf_ip.into()),
        &IpAddr::V4(gnb_ip.into()),
        dscp,
        qfi,
        dl_teid,
    ) {
        Ok(result) => result,
        Err(_) => {
            error!(ctx, "failed to encapsulate into gtp-u, dropping");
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

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
