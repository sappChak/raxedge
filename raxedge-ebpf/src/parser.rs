use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aya_ebpf::programs::XdpContext;
use aya_log_ebpf::{debug, error};
use network_types::ip::IpProto;
use raxedge_common::{
    fteid::{FteidPod, Teid},
    gtpu::{
        DL_PDU_TYPE, DLPduSession, GTP_PROTOCOL_TYPE, GTP_VERSION, GtpuExtensionType, GtpuHdr,
        GtpuMessageType, GtpuOptFields, UL_PDU_TYPE, ULPduSession,
    },
};

use crate::{
    MAX_EXT_HDRS,
    helpers::{parse_ip_header, parse_l4_header, ptr_at},
};

#[derive(Debug)]
pub struct ParsedIp {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: IpProto,
    tot_len: usize,
}

impl ParsedIp {
    pub fn new(src_ip: IpAddr, dst_ip: IpAddr, proto: IpProto, tot_len: usize) -> Self {
        Self {
            src_ip,
            dst_ip,
            proto,
            tot_len,
        }
    }

    pub fn src_ip(&self) -> &IpAddr {
        &self.src_ip
    }

    pub fn dst_ip(&self) -> &IpAddr {
        &self.dst_ip
    }

    pub fn proto(&self) -> IpProto {
        self.proto
    }

    pub fn tot_len(&self) -> usize {
        self.tot_len
    }
}

#[derive(Debug, Default)]
pub struct ParsedPorts {
    src: u16,
    dst: u16,
}

impl ParsedPorts {
    pub fn new(src: u16, dst: u16) -> Self {
        Self { src, dst }
    }

    pub fn src_port(&self) -> u16 {
        self.src
    }

    pub fn dst_port(&self) -> u16 {
        self.dst
    }
}

#[derive(Debug)]
pub struct ParsedGtp {
    pub gtpu: ParsedGtpu,
    pub psc: Option<ParsedPsc>,
    pub ip: Option<ParsedIp>,
    pub ports: Option<ParsedPorts>, // it's Option because of ICMP
}

impl ParsedGtp {
    /// Length of the GTP-U header with its optional fields and extension headers.
    ///
    /// Computed from parsed values rather than kept as an offset: compilers may derive such an
    /// offset from packet pointers, and the verifier refuses to see a pointer stored in a map.
    #[inline(always)]
    pub fn header_len(&self) -> usize {
        let opt_len = if self.gtpu.has_flags {
            GtpuOptFields::LEN
        } else {
            0
        };
        let ext_len = match &self.psc {
            Some(psc) => psc.ext_tot_len(),
            None => 0,
        };
        GtpuHdr::LEN + opt_len + ext_len
    }
}

#[derive(Debug)]
pub struct ParsedGtpu {
    /// The F-TEID the packet is addressed to: the outer destination and the TEID.
    pub local_fteid: FteidPod,
    pub message_type: GtpuMessageType,
    pub has_flags: bool,
    pub has_extension_header: bool,
}

#[derive(Debug)]
pub struct ParsedPsc {
    ext_tot_len: usize,
    qfi: u8,
}

impl ParsedPsc {
    pub fn ext_tot_len(&self) -> usize {
        self.ext_tot_len
    }

    pub fn qfi(&self) -> u8 {
        self.qfi
    }
}

/// Parses a GTP-U packet whose header starts at `offset`. `dst_ip` is the outer destination.
pub fn parse_gtp(ctx: &XdpContext, dst_ip: IpAddr, offset: usize) -> Result<ParsedGtp, ()> {
    let (parsed_gtpu, offset) = parse_gtpu_header(ctx, dst_ip, offset)?;

    if parsed_gtpu.message_type != GtpuMessageType::GPdu {
        return Ok(ParsedGtp {
            gtpu: parsed_gtpu,
            psc: None,
            ip: None,
            ports: None,
        });
    }

    let (psc, offset) = if parsed_gtpu.has_extension_header {
        let (psc, offset) = parse_pdu_session_container(ctx, offset)?;
        (Some(psc), offset)
    } else if parsed_gtpu.has_flags {
        // S or PN without E: the optional fields are there, with no extension header
        (None, offset + GtpuOptFields::LEN)
    } else {
        (None, offset)
    };

    let (parsed_ip, offset) = parse_ip_header(ctx, offset)?;
    let (parsed_ports, _) = unsafe { parse_l4_header(ctx, parsed_ip.proto(), offset)? };

    Ok(ParsedGtp {
        gtpu: parsed_gtpu,
        psc,
        ip: Some(parsed_ip),
        ports: parsed_ports,
    })
}

pub fn parse_pdu_session_container(
    ctx: &XdpContext,
    mut offset: usize,
) -> Result<(ParsedPsc, usize), ()> {
    let gtpu_opt = unsafe { &*ptr_at::<GtpuOptFields>(ctx, offset)? };
    let mut exth_type = gtpu_opt.next_extension_header_type();

    let (mut ext_tot_len, mut qfi) = (0, None);
    offset += GtpuOptFields::LEN;
    let mut start = offset;
    let mut no_more = false;

    for _ in 0..MAX_EXT_HDRS {
        if let Ok(GtpuExtensionType::NoMoreExtensions) = exth_type {
            no_more = true;
            break;
        }
        let l = unsafe { *ptr_at::<u8>(ctx, start)? }; // the size of extension block in words
        let ext_hdr_length: usize = l as usize * 4;

        if ext_hdr_length == 0 {
            error!(ctx, "invalid extension header length");
            return Err(());
        }

        ext_tot_len += ext_hdr_length;
        match exth_type {
            Ok(GtpuExtensionType::PduSessionContainer) => {
                let pdu_type = unsafe { *ptr_at::<u8>(ctx, start + 1)? } >> 4;
                match pdu_type {
                    DL_PDU_TYPE => {
                        let dl_pdu = unsafe { &*ptr_at::<DLPduSession>(ctx, start + 1)? };
                        qfi = Some(dl_pdu.qfi());
                    }
                    UL_PDU_TYPE => {
                        let ul_pdu = unsafe { &*ptr_at::<ULPduSession>(ctx, start + 1)? };
                        qfi = Some(ul_pdu.qfi());
                    }
                    _ => {
                        error!(ctx, "unsupported pdu type: {}", pdu_type);
                        return Err(());
                    }
                }
            }
            Ok(_) => {
                // TODO: handle other supported containers
            }
            Err(_) => {
                // TODO: handle comprehensive bits
            }
        }
        start += ext_hdr_length;

        // TODO: figure out something more robust than black_box
        let next_ext_hdr_type = unsafe { *ptr_at::<u8>(ctx, core::hint::black_box(start - 1))? };
        exth_type = GtpuExtensionType::try_from(next_ext_hdr_type);
    }

    if !no_more {
        error!(ctx, "haven't seen no more extension gtpu type");
        return Err(());
    }

    let qfi = if let Some(qfi) = qfi {
        qfi
    } else {
        error!(ctx, "no qfi while parsing pdu session container");
        return Err(());
    };
    debug!(
        ctx,
        "parsed pdu session container: ext_tot_len={}, qfi={}", ext_tot_len, qfi
    );
    let parsed_psc = ParsedPsc { ext_tot_len, qfi };
    Ok((parsed_psc, start))
}

#[inline(always)]
pub fn parse_gtpu_header(
    ctx: &XdpContext,
    dst_ip: IpAddr,
    offset: usize,
) -> Result<(ParsedGtpu, usize), ()> {
    let gtpuh = unsafe { &*ptr_at::<GtpuHdr>(ctx, offset)? };

    match (gtpuh.protocol_type(), gtpuh.version()) {
        (GTP_PROTOCOL_TYPE, GTP_VERSION) => {}
        _ => return Err(()),
    }

    let message_type = gtpuh.message_type().map_err(|_| ())?;

    let local_fteid = match dst_ip {
        IpAddr::V4(ipv4_addr) => FteidPod::new(
            Teid::new(gtpuh.teid()),
            ipv4_addr.octets(),
            Ipv6Addr::UNSPECIFIED.octets(),
            true,
            false,
        ),
        IpAddr::V6(ipv6_addr) => FteidPod::new(
            Teid::new(gtpuh.teid()),
            Ipv4Addr::UNSPECIFIED.octets(),
            ipv6_addr.octets(),
            false,
            true,
        ),
    };

    Ok((
        ParsedGtpu {
            local_fteid,
            message_type,
            has_flags: gtpuh.has_flags(),
            has_extension_header: gtpuh.has_extension_header(),
        },
        offset + GtpuHdr::LEN,
    ))
}
