//! Passive N2 capture with pnet: raxedge is not an SCTP endpoint, it only watches the NGAP
//! messages that the gNB and the AMF exchange through it.

use std::net::Ipv4Addr;

use anyhow::{Context as _, bail};
use log::{debug, error, warn};
use pnet::{
    datalink::{self, Channel, NetworkInterface},
    packet::{
        Packet,
        ethernet::{EtherTypes, EthernetPacket},
        ip::IpNextHeaderProtocols,
        ipv4::Ipv4Packet,
    },
};
use tokio::sync::mpsc::UnboundedSender;

use crate::n2::sctp::ngap_payloads;

/// One NGAP message as captured.
#[derive(Debug, Clone)]
pub struct N2Message {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub ngap: Vec<u8>,
}

/// Returns the NGAP messages of one Ethernet frame (none for anything that is not SCTP).
pub fn parse_frame(frame: &[u8]) -> Vec<N2Message> {
    let Some(eth) = EthernetPacket::new(frame) else {
        return Vec::new();
    };
    if eth.get_ethertype() != EtherTypes::Ipv4 {
        return Vec::new(); // TODO: IPv6 and VLAN tagged N2
    }
    let Some(ip) = Ipv4Packet::new(eth.payload()) else {
        return Vec::new();
    };
    if ip.get_next_level_protocol() != IpNextHeaderProtocols::Sctp {
        return Vec::new();
    }
    if ip.get_flags() & 0x1 != 0 || ip.get_fragment_offset() != 0 {
        return Vec::new(); // IP fragments: not worth reassembling for NGAP
    }

    // The payload is bounded by the IP total length, so Ethernet padding is left out
    let (src, dst) = (ip.get_source(), ip.get_destination());
    ngap_payloads(ip.payload())
        .into_iter()
        .map(|ngap| N2Message {
            src,
            dst,
            ngap: ngap.to_vec(),
        })
        .collect()
}

pub fn find_interface(name: &str) -> anyhow::Result<NetworkInterface> {
    datalink::interfaces()
        .into_iter()
        .find(|iface| iface.name == name)
        .with_context(|| format!("no interface named {name}"))
}

/// Captures N2 on `iface` on a dedicated thread, as pnet's receiver blocks, and sends every
/// NGAP message to `tx`. Both directions are seen: frames received from the gNB, and frames
/// the kernel forwards to it.
pub fn spawn_capture(
    iface: &NetworkInterface,
    tx: UnboundedSender<N2Message>,
) -> anyhow::Result<std::thread::JoinHandle<()>> {
    // TODO: attach a socket filter (ip proto sctp). Without one, every frame of the
    // interface is copied to userspace, including the GTP-U that is not offloaded.
    let (_, mut rx) = match datalink::channel(iface, datalink::Config::default()) {
        Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => bail!("unsupported channel type on {}", iface.name),
        Err(e) => return Err(e).with_context(|| format!("failed to capture on {}", iface.name)),
    };

    let name = iface.name.clone();
    let handle = std::thread::Builder::new()
        .name("n2-capture".into())
        .spawn(move || {
            debug!("capturing N2 on {name}");
            loop {
                match rx.next() {
                    Ok(frame) => {
                        for message in parse_frame(frame) {
                            if tx.send(message).is_err() {
                                warn!("N2 consumer is gone, stopping the capture");
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        error!("N2 capture on {name} failed: {e}");
                        return;
                    }
                }
            }
        })?;
    Ok(handle)
}
