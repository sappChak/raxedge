//! Correlates N2 messages into PDU sessions, and installs a session into the dataplane once
//! both of its tunnel endpoints are known.

use std::{collections::HashMap, net::Ipv4Addr};

use log::{info, warn};
use raxedge_common::ue_session::{UeSessionPod, UlKey};

use crate::{
    dataplane::Dataplane,
    n2::{
        capture::N2Message,
        ngap::{Fteid, N2Event, parse_ngap},
    },
};

/// A UE, as seen from N2: the AMF that serves it and its AMF UE NGAP ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UeKey {
    pub amf_ip: Ipv4Addr,
    pub amf_ue_ngap_id: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PduSession {
    pub ul: Option<Fteid>,
    pub dl: Option<Fteid>,
    pub qfi: Option<u8>,
    /// The key the session is installed under in the dataplane, if it is.
    pub installed: Option<UlKey>,
}

pub struct SessionTracker<D> {
    dataplane: D,
    ues: HashMap<UeKey, HashMap<u8, PduSession>>,
}

impl<D: Dataplane> SessionTracker<D> {
    pub fn new(dataplane: D) -> Self {
        Self {
            dataplane,
            ues: HashMap::new(),
        }
    }

    pub fn dataplane(&self) -> &D {
        &self.dataplane
    }

    pub fn session(&self, ue: &UeKey, pdu_session_id: u8) -> Option<&PduSession> {
        self.ues.get(ue)?.get(&pdu_session_id)
    }

    pub fn ue_count(&self) -> usize {
        self.ues.len()
    }

    /// Handles one captured NGAP message. Errors are logged: one bad message must not stop
    /// the tracking of the others.
    pub fn handle_message(&mut self, message: &N2Message) {
        match parse_ngap(&message.ngap) {
            Ok(Some(event)) => {
                let amf_ip = if event.from_amf() {
                    message.src
                } else {
                    message.dst
                };
                self.handle_event(amf_ip, event);
            }
            Ok(None) => {}
            Err(e) => warn!("{} -> {}: {e:#}", message.src, message.dst),
        }
    }

    pub fn handle_event(&mut self, amf_ip: Ipv4Addr, event: N2Event) {
        let ue = UeKey {
            amf_ip,
            amf_ue_ngap_id: event.amf_ue_ngap_id(),
        };

        match event {
            N2Event::SetupRequest { tunnels, .. } => {
                for tunnel in tunnels {
                    // A (new) setup: the downlink endpoint of any previous setup is void
                    self.uninstall(&ue, tunnel.pdu_session_id);
                    let session = self
                        .ues
                        .entry(ue)
                        .or_default()
                        .entry(tunnel.pdu_session_id)
                        .or_default();
                    session.ul = Some(tunnel.fteid);
                    session.dl = None;
                    session.qfi = tunnel.qfis.first().copied();
                }
            }
            N2Event::SetupResponse { tunnels, .. } => {
                for tunnel in tunnels {
                    let Some(session) = self
                        .ues
                        .get_mut(&ue)
                        .and_then(|sessions| sessions.get_mut(&tunnel.pdu_session_id))
                    else {
                        warn!(
                            "setup response for unknown PDU session {} of {ue:?}",
                            tunnel.pdu_session_id
                        );
                        continue;
                    };
                    session.dl = Some(tunnel.fteid);
                    // The flows mapped onto the tunnel win over the requested ones
                    if let Some(&qfi) = tunnel.qfis.first() {
                        session.qfi = Some(qfi);
                    }
                    self.install(&ue, tunnel.pdu_session_id);
                }
            }
            N2Event::SessionsReleased {
                pdu_session_ids, ..
            } => {
                for pdu_session_id in pdu_session_ids {
                    self.uninstall(&ue, pdu_session_id);
                    if let Some(sessions) = self.ues.get_mut(&ue) {
                        sessions.remove(&pdu_session_id);
                    }
                }
                if self.ues.get(&ue).is_some_and(HashMap::is_empty) {
                    self.ues.remove(&ue);
                }
            }
            N2Event::UeContextReleased { .. } => {
                let ids: Vec<u8> = self
                    .ues
                    .get(&ue)
                    .map(|sessions| sessions.keys().copied().collect())
                    .unwrap_or_default();
                for pdu_session_id in ids {
                    self.uninstall(&ue, pdu_session_id);
                }
                self.ues.remove(&ue);
            }
            N2Event::PathSwitchRequest { tunnels, .. } => {
                for tunnel in tunnels {
                    let Some(session) = self
                        .ues
                        .get_mut(&ue)
                        .and_then(|session| session.get_mut(&tunnel.pdu_session_id))
                    else {
                        continue;
                    };
                    session.dl = Some(tunnel.fteid);
                    if let Some(&qfi) = tunnel.qfis.first() {
                        session.qfi = Some(qfi);
                    }
                    self.install(&ue, tunnel.pdu_session_id);
                }
            }
            N2Event::PathSwitchRequestAcknowledge { tunnels, .. } => {
                for tunnel in tunnels {
                    let Some(session) = self
                        .ues
                        .get_mut(&ue)
                        .and_then(|session| session.get_mut(&tunnel.pdu_session_id))
                    else {
                        continue;
                    };
                    // update with new UPF's F-TEID
                    session.ul = Some(tunnel.fteid);
                    self.install(&ue, tunnel.pdu_session_id);
                }
            }
        }
    }

    fn install(&mut self, ue: &UeKey, pdu_session_id: u8) {
        let Some(session) = self
            .ues
            .get_mut(ue)
            .and_then(|sessions| sessions.get_mut(&pdu_session_id))
        else {
            return;
        };
        let (Some(ul), Some(dl)) = (session.ul, session.dl) else {
            return;
        };

        let key = UlKey::new(ul.ip.to_bits(), ul.teid);
        let pod = UeSessionPod::new(
            dl.ip.to_bits(),
            ul.ip.to_bits(),
            dl.teid,
            session.qfi.unwrap_or(0),
        );

        if let Some(old) = session.installed.take()
            && old != key
            && let Err(e) = self.dataplane.remove(old)
        {
            warn!("failed to remove session {old:?}: {e:#}");
        }

        match self.dataplane.install(key, pod) {
            Ok(()) => {
                info!(
                    "offloading PDU session {pdu_session_id} of {ue:?}: UL {}/{:#x}, DL {}/{:#x}, QFI {}",
                    ul.ip, ul.teid, dl.ip, dl.teid, pod.qfi
                );
                session.installed = Some(key);
            }
            Err(e) => warn!("failed to install PDU session {pdu_session_id} of {ue:?}: {e:#}"),
        }
    }

    fn uninstall(&mut self, ue: &UeKey, pdu_session_id: u8) {
        let Some(session) = self
            .ues
            .get_mut(ue)
            .and_then(|sessions| sessions.get_mut(&pdu_session_id))
        else {
            return;
        };
        if let Some(key) = session.installed.take() {
            match self.dataplane.remove(key) {
                Ok(()) => info!("stopped offloading PDU session {pdu_session_id} of {ue:?}"),
                Err(e) => warn!("failed to remove PDU session {pdu_session_id} of {ue:?}: {e:#}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::HashMap};

    use super::*;
    use crate::n2::ngap::{DlTunnel, UlTunnel};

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

    const AMF: Ipv4Addr = Ipv4Addr::new(172, 20, 0, 120);
    const UPF: Ipv4Addr = Ipv4Addr::new(172, 20, 0, 130);
    const GNB: Ipv4Addr = Ipv4Addr::new(172, 21, 0, 160);
    const GNB2: Ipv4Addr = Ipv4Addr::new(172, 21, 0, 161);
    const UE: UeKey = UeKey {
        amf_ip: AMF,
        amf_ue_ngap_id: 6,
    };

    fn request(ul_teid: u32) -> N2Event {
        N2Event::SetupRequest {
            amf_ue_ngap_id: 6,
            tunnels: vec![UlTunnel {
                pdu_session_id: 1,
                fteid: Fteid {
                    ip: UPF,
                    teid: ul_teid,
                },
                qfis: vec![1],
            }],
        }
    }

    fn response(gnb: Ipv4Addr, dl_teid: u32) -> N2Event {
        N2Event::SetupResponse {
            amf_ue_ngap_id: 6,
            tunnels: vec![DlTunnel {
                pdu_session_id: 1,
                fteid: Fteid {
                    ip: gnb,
                    teid: dl_teid,
                },
                qfis: vec![9],
            }],
        }
    }

    fn installed(tracker: &SessionTracker<MockDataplane>) -> Vec<(UlKey, UeSessionPod)> {
        tracker
            .dataplane()
            .sessions
            .borrow()
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect()
    }

    #[test]
    fn test_installs_after_request_and_response() {
        let mut tracker = SessionTracker::new(MockDataplane::default());

        tracker.handle_event(AMF, request(0x5c7e));
        assert!(installed(&tracker).is_empty(), "no DL tunnel yet");

        tracker.handle_event(AMF, response(GNB, 4));
        let key = UlKey::new(UPF.to_bits(), 0x5c7e);
        assert_eq!(
            installed(&tracker),
            vec![(key, UeSessionPod::new(GNB.to_bits(), UPF.to_bits(), 4, 9))]
        );
        assert_eq!(tracker.session(&UE, 1).unwrap().installed, Some(key));
    }

    #[test]
    fn test_response_without_request_is_ignored() {
        let mut tracker = SessionTracker::new(MockDataplane::default());
        tracker.handle_event(AMF, response(GNB, 4));
        assert!(installed(&tracker).is_empty());
        assert_eq!(tracker.ue_count(), 0);
    }

    #[test]
    fn test_session_release() {
        let mut tracker = SessionTracker::new(MockDataplane::default());
        tracker.handle_event(AMF, request(0x5c7e));
        tracker.handle_event(AMF, response(GNB, 4));

        tracker.handle_event(
            AMF,
            N2Event::SessionsReleased {
                amf_ue_ngap_id: 6,
                pdu_session_ids: vec![1],
            },
        );
        assert!(installed(&tracker).is_empty());
        assert_eq!(tracker.ue_count(), 0);
    }

    #[test]
    fn test_idle_then_service_request() {
        let mut tracker = SessionTracker::new(MockDataplane::default());
        tracker.handle_event(AMF, request(0x5c7e));
        tracker.handle_event(AMF, response(GNB, 4));

        // UE goes idle: the DL tunnel is gone
        tracker.handle_event(AMF, N2Event::UeContextReleased { amf_ue_ngap_id: 6 });
        assert!(installed(&tracker).is_empty());
        assert_eq!(tracker.ue_count(), 0);

        // Service request through another gNB: Initial Context Setup with a new DL tunnel
        tracker.handle_event(AMF, request(0x5c7e));
        tracker.handle_event(AMF, response(GNB2, 7));
        let key = UlKey::new(UPF.to_bits(), 0x5c7e);
        assert_eq!(
            installed(&tracker),
            vec![(key, UeSessionPod::new(GNB2.to_bits(), UPF.to_bits(), 7, 9))]
        );
    }

    #[test]
    fn test_new_setup_replaces_previous_tunnel() {
        let mut tracker = SessionTracker::new(MockDataplane::default());
        tracker.handle_event(AMF, request(0x1111));
        tracker.handle_event(AMF, response(GNB, 4));

        // The same PDU session is set up again with another UL TEID: the old one is removed
        // right away, and the new one is installed once the gNB answers
        tracker.handle_event(AMF, request(0x2222));
        assert!(installed(&tracker).is_empty());
        tracker.handle_event(AMF, response(GNB, 5));
        let keys: Vec<UlKey> = installed(&tracker).into_iter().map(|(k, _)| k).collect();
        assert_eq!(keys, vec![UlKey::new(UPF.to_bits(), 0x2222)]);
    }

    #[test]
    fn test_ues_of_different_amfs_are_distinct() {
        let mut tracker = SessionTracker::new(MockDataplane::default());
        let other_amf = Ipv4Addr::new(172, 20, 0, 121);
        tracker.handle_event(AMF, request(0x1111));
        tracker.handle_event(other_amf, response(GNB, 4));
        assert!(installed(&tracker).is_empty());
        assert_eq!(tracker.ue_count(), 1);
    }
}
