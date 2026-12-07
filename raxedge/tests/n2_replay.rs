//! Replays N2 captured on the testbed through the whole control path: Ethernet frames ->
//! SCTP -> NGAP -> session tracker -> dataplane. 

use std::{cell::RefCell, collections::HashMap, net::Ipv4Addr};

use raxedge::{
    dataplane::Dataplane,
    n2::{capture::parse_frame, ngap::parse_ngap},
    session::{SessionTracker, UeKey},
};
use raxedge_common::ue_session::{UeSessionPod, UlKey};

/// Open5GS AMF and PacketRusher: registration, then one PDU session.
const CAPTURE: &[u8] = include_bytes!("fixtures/pdu-session-setup.pcap");

const AMF_IP: Ipv4Addr = Ipv4Addr::new(172, 20, 0, 120);
const UPF_IP: Ipv4Addr = Ipv4Addr::new(172, 20, 0, 130);
const GNB_IP: Ipv4Addr = Ipv4Addr::new(172, 20, 0, 160);

/// The frames of a classic little-endian pcap file.
fn pcap_frames(pcap: &[u8]) -> Vec<&[u8]> {
    assert_eq!(
        &pcap[..4],
        &[0xd4, 0xc3, 0xb2, 0xa1],
        "not a little-endian pcap"
    );
    let mut frames = Vec::new();
    let mut rest = &pcap[24..];
    while rest.len() >= 16 {
        let incl_len = u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize;
        frames.push(&rest[16..16 + incl_len]);
        rest = &rest[16 + incl_len..];
    }
    frames
}

#[derive(Default)]
struct MockDataplane {
    sessions: RefCell<HashMap<UlKey, UeSessionPod>>,
}

impl Dataplane for MockDataplane {
    fn install(&self, key: UlKey, session: UeSessionPod) -> anyhow::Result<()> {
        self.sessions.borrow_mut().insert(key, session);
        Ok(())
    }

    fn remove(&self, key: UlKey) -> anyhow::Result<()> {
        self.sessions.borrow_mut().remove(&key);
        Ok(())
    }
}

#[test]
fn test_every_ngap_message_decodes() {
    let messages: Vec<_> = pcap_frames(CAPTURE)
        .into_iter()
        .flat_map(parse_frame)
        .collect();

    // 12 frames carry NGAP, one of them two bundled DATA chunks
    assert_eq!(messages.len(), 13);
    for message in &messages {
        parse_ngap(&message.ngap).unwrap();
    }
}

#[test]
fn test_pdu_session_from_capture() {
    let mut tracker = SessionTracker::new(MockDataplane::default());
    for frame in pcap_frames(CAPTURE) {
        for message in parse_frame(frame) {
            tracker.handle_message(&message);
        }
    }

    let key = UlKey::new(UPF_IP.to_bits(), 0x5c7e);
    let sessions = tracker.dataplane().sessions.borrow();
    assert_eq!(sessions.len(), 1);
    assert_eq!(
        sessions[&key],
        UeSessionPod::new(GNB_IP.to_bits(), UPF_IP.to_bits(), 4, 1)
    );

    let ue = UeKey {
        amf_ip: AMF_IP,
        amf_ue_ngap_id: 6,
    };
    assert_eq!(tracker.session(&ue, 1).unwrap().installed, Some(key));
}
