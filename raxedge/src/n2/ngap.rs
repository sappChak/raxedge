//! Extraction of the tunnel information of PDU sessions from NGAP messages (TS 38.413).
//!
//! The UPF allocates the uplink F-TEID: the AMF passes it to the gNB in the
//! PDUSessionResourceSetupRequestTransfer of a PDU SESSION RESOURCE SETUP REQUEST or an
//! INITIAL CONTEXT SETUP REQUEST. The gNB allocates the downlink F-TEID and returns it in the
//! PDUSessionResourceSetupResponseTransfer of the matching response.

use std::net::Ipv4Addr;

use anyhow::{Context as _, bail};
use oxirush_ngap::{
    NgapPduKind, extract_ngap_ies,
    ngap::{
        AssociatedQosFlowList, NGAPPDU, PDUSessionResourceSetupRequestTransfer,
        PDUSessionResourceSetupResponseTransfer, PathSwitchRequestAcknowledgeTransfer,
        PathSwitchRequestTransfer, QosFlowAcceptedList, QosFlowSetupRequestList,
        TransportLayerAddress, UENGAPIDs, UPTransportLayerInformation,
    },
};

/// A GTP-U tunnel endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fteid {
    pub ip: Ipv4Addr,
    pub teid: u32,
}

/// The uplink side of a PDU session being set up (AMF -> gNB).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UlTunnel {
    pub pdu_session_id: u8,
    /// UPF N3 endpoint.
    pub fteid: Fteid,
    /// QoS flows to set up, the first one being the default flow.
    pub qfis: Vec<u8>,
}

/// The downlink side of a PDU session that the gNB set up (gNB -> AMF).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlTunnel {
    pub pdu_session_id: u8,
    /// gNB N3 endpoint.
    pub fteid: Fteid,
    /// QoS flows mapped onto the tunnel.
    pub qfis: Vec<u8>,
}

/// What raxedge needs to know from N2. UEs are identified by their AMF UE NGAP ID, which
/// is unique within an AMF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum N2Event {
    /// PDU SESSION RESOURCE SETUP REQUEST or INITIAL CONTEXT SETUP REQUEST.
    SetupRequest {
        amf_ue_ngap_id: u64,
        tunnels: Vec<UlTunnel>,
    },
    /// PDU SESSION RESOURCE SETUP RESPONSE or INITIAL CONTEXT SETUP RESPONSE.
    SetupResponse {
        amf_ue_ngap_id: u64,
        tunnels: Vec<DlTunnel>,
    },
    /// PDU SESSION RESOURCE RELEASE RESPONSE.
    SessionsReleased {
        amf_ue_ngap_id: u64,
        pdu_session_ids: Vec<u8>,
    },
    /// PATH SWITCH REQUEST.
    PathSwitchRequest {
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        tunnels: Vec<DlTunnel>,
    },
    /// PATH SWITCH REQUEST ACKNOWLEDGE.
    PathSwitchRequestAcknowledge {
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        tunnels: Vec<UlTunnel>,
    },
    /// UE CONTEXT RELEASE COMMAND: the UE goes idle or deregisters, and every user plane
    /// resource it has in the RAN, downlink tunnels included, goes away.
    UeContextReleased { amf_ue_ngap_id: u64 },
}

impl N2Event {
    /// Whether the message goes from the AMF to the gNB, i.e. the AMF is its source.
    pub fn from_amf(&self) -> bool {
        matches!(
            self,
            N2Event::SetupRequest { .. }
                | N2Event::UeContextReleased { .. }
                | N2Event::PathSwitchRequestAcknowledge { .. }
        )
    }

    pub fn amf_ue_ngap_id(&self) -> u64 {
        match self {
            N2Event::SetupRequest { amf_ue_ngap_id, .. }
            | N2Event::SetupResponse { amf_ue_ngap_id, .. }
            | N2Event::SessionsReleased { amf_ue_ngap_id, .. }
            | N2Event::UeContextReleased { amf_ue_ngap_id, .. }
            | N2Event::PathSwitchRequest { amf_ue_ngap_id, .. }
            | N2Event::PathSwitchRequestAcknowledge { amf_ue_ngap_id, .. } => *amf_ue_ngap_id,
        }
    }

    pub fn ran_ue_ngap_id(&self) -> Option<u32> {
        match self {
            N2Event::PathSwitchRequest { ran_ue_ngap_id, .. }
            | N2Event::PathSwitchRequestAcknowledge { ran_ue_ngap_id, .. } => Some(*ran_ue_ngap_id),
            _ => None,
        }
    }
}

/// Decodes one NGAP message. Returns `Ok(None)` for the messages raxedge does not need.
pub fn parse_ngap(octets: &[u8]) -> anyhow::Result<Option<N2Event>> {
    let pdu = NGAPPDU::decode(octets).context("failed to decode NGAP PDU")?;

    let event = match pdu.kind() {
        NgapPduKind::PDUSessionResourceSetupRequest => {
            extract_ngap_ies!(pdu, PDUSessionResourceSetupRequest,
                req amf_ue_ngap_id: u64 = AMF_UE_NGAP_ID(id),
                req items: Vec<(u8, Vec<u8>)> = PDUSessionResourceSetupListSUReq(list) =>
                    list.0.into_iter().map(|item| (
                        item.pdu_session_id.0,
                        item.pdu_session_resource_setup_request_transfer.to_vec(),
                    )).collect(),
            );
            N2Event::SetupRequest {
                amf_ue_ngap_id,
                tunnels: ul_tunnels(items)?,
            }
        }
        NgapPduKind::InitialContextSetupRequest => {
            extract_ngap_ies!(pdu, InitialContextSetupRequest,
                req amf_ue_ngap_id: u64 = AMF_UE_NGAP_ID(id),
                opt items: Vec<(u8, Vec<u8>)> = PDUSessionResourceSetupListCxtReq(list) =>
                    list.0.into_iter().map(|item| (
                        item.pdu_session_id.0,
                        item.pdu_session_resource_setup_request_transfer.to_vec(),
                    )).collect(),
            );
            let Some(items) = items else {
                return Ok(None); // a UE context without PDU sessions (registration)
            };
            N2Event::SetupRequest {
                amf_ue_ngap_id,
                tunnels: ul_tunnels(items)?,
            }
        }
        NgapPduKind::PDUSessionResourceSetupResponse => {
            extract_ngap_ies!(pdu, PDUSessionResourceSetupResponse,
                req amf_ue_ngap_id: u64 = AMF_UE_NGAP_ID(id),
                opt items: Vec<(u8, Vec<u8>)> = PDUSessionResourceSetupListSURes(list) =>
                    list.0.into_iter().map(|item| (
                        item.pdu_session_id.0,
                        item.pdu_session_resource_setup_response_transfer.to_vec(),
                    )).collect(),
            );
            N2Event::SetupResponse {
                amf_ue_ngap_id,
                tunnels: dl_tunnels(items.unwrap_or_default())?,
            }
        }
        NgapPduKind::InitialContextSetupResponse => {
            extract_ngap_ies!(pdu, InitialContextSetupResponse,
                req amf_ue_ngap_id: u64 = AMF_UE_NGAP_ID(id),
                opt items: Vec<(u8, Vec<u8>)> = PDUSessionResourceSetupListCxtRes(list) =>
                    list.0.into_iter().map(|item| (
                        item.pdu_session_id.0,
                        item.pdu_session_resource_setup_response_transfer.to_vec(),
                    )).collect(),
            );
            let Some(items) = items else {
                return Ok(None);
            };
            N2Event::SetupResponse {
                amf_ue_ngap_id,
                tunnels: dl_tunnels(items)?,
            }
        }
        NgapPduKind::PDUSessionResourceReleaseResponse => {
            extract_ngap_ies!(pdu, PDUSessionResourceReleaseResponse,
                req amf_ue_ngap_id: u64 = AMF_UE_NGAP_ID(id),
                req pdu_session_ids: Vec<u8> = PDUSessionResourceReleasedListRelRes(list) =>
                    list.0.iter().map(|item| item.pdu_session_id.0).collect(),
            );
            N2Event::SessionsReleased {
                amf_ue_ngap_id,
                pdu_session_ids,
            }
        }
        NgapPduKind::UEContextReleaseCommand => {
            extract_ngap_ies!(pdu, UEContextReleaseCommand,
                req ids: UENGAPIDs = UE_NGAP_IDs(ids) => ids,
            );
            let amf_ue_ngap_id = match ids {
                UENGAPIDs::uE_NGAP_ID_pair(pair) => pair.amf_ue_ngap_id.0,
                UENGAPIDs::aMF_UE_NGAP_ID(id) => id.0,
                UENGAPIDs::choice_Extensions(_) => bail!("unsupported UE-NGAP-IDs choice"),
            };
            N2Event::UeContextReleased { amf_ue_ngap_id }
        }
        NgapPduKind::PathSwitchRequest => {
            extract_ngap_ies!(pdu, PathSwitchRequest,
                req amf_ue_ngap_id: u64 = SourceAMF_UE_NGAP_ID(id),
                req ran_ue_ngap_id: u32 = RAN_UE_NGAP_ID(id),
                opt items: Vec<(u8, Vec<u8>)> = PDUSessionResourceToBeSwitchedDLList(list) =>
                    list.0.into_iter().map(|item| (item.pdu_session_id.0,
                                                   item.path_switch_request_transfer.to_vec(),
                )).collect(),
            );
            N2Event::PathSwitchRequest {
                amf_ue_ngap_id,
                ran_ue_ngap_id,
                tunnels: dl_tunnels_path(items.unwrap_or_default())?,
            }
        }
        NgapPduKind::PathSwitchRequestAcknowledge => {
            extract_ngap_ies!(pdu, PathSwitchRequestAcknowledge,
                req amf_ue_ngap_id: u64 = AMF_UE_NGAP_ID(id),
                req ran_ue_ngap_id: u32 = RAN_UE_NGAP_ID(id),
                opt items: Vec<(u8, Vec<u8>)> = PDUSessionResourceSwitchedList(list) =>
                    list.0.into_iter().map(|item| (item.pdu_session_id.0,
                                                   item.path_switch_request_acknowledge_transfer.to_vec(),
                )).collect(),
            );
            N2Event::PathSwitchRequestAcknowledge {
                amf_ue_ngap_id,
                ran_ue_ngap_id,
                tunnels: ul_tunnels_path_ack(items.unwrap_or_default())?,
            }
        }
        _ => return Ok(None),
    };

    Ok(Some(event))
}

fn ul_tunnels(items: Vec<(u8, Vec<u8>)>) -> anyhow::Result<Vec<UlTunnel>> {
    items
        .into_iter()
        .map(|(pdu_session_id, octets)| {
            let transfer: PDUSessionResourceSetupRequestTransfer = oxirush_ngap::decode(&octets)
                .with_context(|| {
                    format!("PDU session {pdu_session_id}: bad setup request transfer")
                })?;
            extract_ngap_ies!(transfer, PDUSessionResourceSetupRequestTransfer,
                req tnl: UPTransportLayerInformation<'_> = UL_NGU_UP_TNLInformation(tnl) => tnl,
                req flows: QosFlowSetupRequestList = QosFlowSetupRequestList(flows) => flows,
            );
            Ok(UlTunnel {
                pdu_session_id,
                fteid: fteid(&tnl)
                    .with_context(|| format!("PDU session {pdu_session_id}: UL tunnel"))?,
                qfis: flows
                    .0
                    .iter()
                    .map(|flow| flow.qos_flow_identifier.0 as u8)
                    .collect(),
            })
        })
        .collect()
}

fn dl_tunnels(items: Vec<(u8, Vec<u8>)>) -> anyhow::Result<Vec<DlTunnel>> {
    items
        .into_iter()
        .map(|(pdu_session_id, octets)| {
            let transfer: PDUSessionResourceSetupResponseTransfer = oxirush_ngap::decode(&octets)
                .with_context(|| {
                format!("PDU session {pdu_session_id}: bad setup response transfer")
            })?;
            let dl = &transfer.dl_qos_flow_per_tnl_information;
            Ok(DlTunnel {
                pdu_session_id,
                fteid: fteid(&dl.up_transport_layer_information)
                    .with_context(|| format!("PDU session {pdu_session_id}: DL tunnel"))?,
                qfis: qfis_associated(&dl.associated_qos_flow_list),
            })
        })
        .collect()
}

fn dl_tunnels_path(items: Vec<(u8, Vec<u8>)>) -> anyhow::Result<Vec<DlTunnel>> {
    items
        .into_iter()
        .map(|(pdu_session_id, octets)| {
            let transfer: PathSwitchRequestTransfer =
                oxirush_ngap::decode(&octets).with_context(|| {
                    format!("PDU session {pdu_session_id}: bad path switch request transfer")
                })?;
            let dl = &transfer.dl_ngu_up_tnl_information;
            Ok(DlTunnel {
                pdu_session_id,
                fteid: fteid(dl)
                    .with_context(|| format!("PDU session {pdu_session_id}: DL tunnel"))?,
                qfis: qfis_accepted(&transfer.qos_flow_accepted_list),
            })
        })
        .collect()
}

fn ul_tunnels_path_ack(items: Vec<(u8, Vec<u8>)>) -> anyhow::Result<Vec<UlTunnel>> {
    fn ul_tunnel_path_ack(pdu_session_id: u8, octets: &[u8]) -> anyhow::Result<Option<UlTunnel>> {
        let transfer: PathSwitchRequestAcknowledgeTransfer = oxirush_ngap::decode(octets)
            .with_context(|| {
                format!("PDU session {pdu_session_id}: bad path switch request ack transfer")
            })?;

        let Some(up_tnl) = transfer.ul_ngu_up_tnl_information.as_ref() else {
            return Ok(None); // IE absent → skip this session
        };

        let fteid =
            fteid(up_tnl).with_context(|| format!("PDU session {pdu_session_id}: UL tunnel"))?;

        Ok(Some(UlTunnel {
            pdu_session_id,
            fteid,
            qfis: Vec::new(),
        }))
    }

    items
        .into_iter()
        .filter_map(|(pdu_session_id, octets)| {
            ul_tunnel_path_ack(pdu_session_id, &octets).transpose()
        })
        .collect()
}

fn qfis_associated(flows: &AssociatedQosFlowList) -> Vec<u8> {
    flows
        .0
        .iter()
        .map(|flow| flow.qos_flow_identifier.0 as u8)
        .collect()
}

fn qfis_accepted(flows: &QosFlowAcceptedList) -> Vec<u8> {
    flows
        .0
        .iter()
        .map(|flow| flow.qos_flow_identifier.0 as u8)
        .collect()
}

fn fteid(tnl: &UPTransportLayerInformation) -> anyhow::Result<Fteid> {
    let UPTransportLayerInformation::gTPTunnel(tunnel) = tnl else {
        bail!("not a GTP tunnel");
    };
    Ok(Fteid {
        ip: ipv4_address(&tunnel.transport_layer_address)?,
        teid: u32::from_be_bytes(tunnel.gtp_teid.0),
    })
}

/// A Transport Layer Address (TS 38.414, 5.1) holds an IPv4 address (32 bits), an IPv6
/// address (128 bits) or both (160 bits, IPv4 first).
fn ipv4_address(address: &TransportLayerAddress) -> anyhow::Result<Ipv4Addr> {
    let bits = &address.0;
    match bits.len() {
        32 | 160 => {
            let octets: [u8; 4] = bits.as_octets()[..4].try_into()?;
            Ok(Ipv4Addr::from(octets))
        }
        128 => bail!("IPv6 transport layer addresses are not supported yet"),
        other => bail!("transport layer address of {other} bits"),
    }
}

#[cfg(test)]
mod tests {
    use oxirush_ngap::{build_ngap, helpers::s_nssai, ngap::*};

    use super::*;

    // From docs/testbeds/open5gs captures (Open5GS + PacketRusher): the transfers of a
    // PDU SESSION RESOURCE SETUP REQUEST and its RESPONSE.
    const SETUP_REQUEST_TRANSFER: &str = "0000040082000a0c3b9aca00303b9aca00008b000a01f0ac14008200005c7e00860001000088000700010000091c00";
    const SETUP_RESPONSE_TRANSFER: &str = "0003e0ac1400a0000000040001";
    const PATH_SWITCH_REQUEST_TRANSFER: &str = "001fac1500a1000000020002";
    const PATH_SWITCH_REQUEST_ACK_TRANSFER: &str = "00";

    const UPF: Fteid = Fteid {
        ip: Ipv4Addr::new(172, 20, 0, 130),
        teid: 0x5c7e,
    };
    const SRC_GNB: Fteid = Fteid {
        ip: Ipv4Addr::new(172, 20, 0, 160),
        teid: 4,
    };

    const TARGET_GNB: Fteid = Fteid {
        ip: Ipv4Addr::new(172, 21, 0, 161),
        teid: 2,
    };

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_ul_tunnel_from_transfer() {
        let tunnels = ul_tunnels(vec![(1, hex(SETUP_REQUEST_TRANSFER))]).unwrap();
        assert_eq!(
            tunnels,
            vec![UlTunnel {
                pdu_session_id: 1,
                fteid: UPF,
                qfis: vec![1],
            }]
        );
    }

    #[test]
    fn test_dl_tunnel_from_transfer() {
        let tunnels = dl_tunnels(vec![(1, hex(SETUP_RESPONSE_TRANSFER))]).unwrap();
        assert_eq!(
            tunnels,
            vec![DlTunnel {
                pdu_session_id: 1,
                fteid: SRC_GNB,
                qfis: vec![1],
            }]
        );
    }

    #[test]
    fn test_bad_transfer_is_an_error() {
        assert!(ul_tunnels(vec![(1, vec![0xff, 0x00])]).is_err());
    }

    #[test]
    fn test_initial_context_setup_request_with_session() {
        let pdu = build_ngap!(
            InitialContextSetupRequest,
            AMF_UE_NGAP_ID(42u64),
            RAN_UE_NGAP_ID(7u32),
            PDUSessionResourceSetupListCxtReq(PDUSessionResourceSetupListCxtReq(vec![
                PDUSessionResourceSetupItemCxtReq {
                    pdu_session_id: PDUSessionID(5),
                    nas_pdu: None,
                    s_nssai: s_nssai(1, None),
                    pdu_session_resource_setup_request_transfer: hex(SETUP_REQUEST_TRANSFER).into(),
                    ie_extensions: None,
                },
            ])),
        )
        .unwrap();
        let event = parse_ngap(&pdu.encode().unwrap()).unwrap();
        assert_eq!(
            event,
            Some(N2Event::SetupRequest {
                amf_ue_ngap_id: 42,
                tunnels: vec![UlTunnel {
                    pdu_session_id: 5,
                    fteid: UPF,
                    qfis: vec![1],
                }],
            })
        );
        assert!(event.unwrap().from_amf());
    }

    #[test]
    fn test_initial_context_setup_without_sessions_is_ignored() {
        let pdu = build_ngap!(
            InitialContextSetupRequest,
            AMF_UE_NGAP_ID(42u64),
            RAN_UE_NGAP_ID(7u32),
        )
        .unwrap();
        assert_eq!(parse_ngap(&pdu.encode().unwrap()).unwrap(), None);
    }

    #[test]
    fn test_initial_context_setup_response_with_session() {
        let pdu = build_ngap!(
            InitialContextSetupResponse,
            AMF_UE_NGAP_ID(42u64),
            RAN_UE_NGAP_ID(7u32),
            PDUSessionResourceSetupListCxtRes(PDUSessionResourceSetupListCxtRes(vec![
                PDUSessionResourceSetupItemCxtRes {
                    pdu_session_id: PDUSessionID(5),
                    pdu_session_resource_setup_response_transfer: hex(SETUP_RESPONSE_TRANSFER)
                        .into(),
                    ie_extensions: None,
                },
            ])),
        )
        .unwrap();
        let event = parse_ngap(&pdu.encode().unwrap()).unwrap().unwrap();
        assert_eq!(
            event,
            N2Event::SetupResponse {
                amf_ue_ngap_id: 42,
                tunnels: vec![DlTunnel {
                    pdu_session_id: 5,
                    fteid: SRC_GNB,
                    qfis: vec![1],
                }],
            }
        );
        assert!(!event.from_amf());
    }

    #[test]
    fn test_pdu_session_resource_release_response() {
        let pdu = build_ngap!(
            PDUSessionResourceReleaseResponse,
            AMF_UE_NGAP_ID(42u64),
            RAN_UE_NGAP_ID(7u32),
            PDUSessionResourceReleasedListRelRes(PDUSessionResourceReleasedListRelRes(vec![
                PDUSessionResourceReleasedItemRelRes {
                    pdu_session_id: PDUSessionID(5),
                    pdu_session_resource_release_response_transfer: vec![0x00].into(),
                    ie_extensions: None,
                },
            ])),
        )
        .unwrap();
        let event = parse_ngap(&pdu.encode().unwrap()).unwrap().unwrap();
        assert_eq!(
            event,
            N2Event::SessionsReleased {
                amf_ue_ngap_id: 42,
                pdu_session_ids: vec![5],
            }
        );
        assert!(!event.from_amf());
    }

    #[test]
    fn test_ue_context_release_command() {
        let pdu = build_ngap!(
            UEContextReleaseCommand,
            UE_NGAP_IDs(UENGAPIDs::uE_NGAP_ID_pair(UENGAPIDPair {
                amf_ue_ngap_id: AMFUENGAPID(42),
                ran_ue_ngap_id: RANUENGAPID(7),
                ie_extensions: None,
            })),
            Cause(Cause::radioNetwork(CauseRadioNetwork::user_inactivity)),
        )
        .unwrap();
        let event = parse_ngap(&pdu.encode().unwrap()).unwrap().unwrap();
        assert_eq!(event, N2Event::UeContextReleased { amf_ue_ngap_id: 42 });
        assert!(event.from_amf());

        let pdu = build_ngap!(
            UEContextReleaseCommand,
            UE_NGAP_IDs(UENGAPIDs::aMF_UE_NGAP_ID(AMFUENGAPID(43))),
            Cause(Cause::nas(CauseNas::deregister)),
        )
        .unwrap();
        assert_eq!(
            parse_ngap(&pdu.encode().unwrap()).unwrap(),
            Some(N2Event::UeContextReleased { amf_ue_ngap_id: 43 })
        );
    }

    #[test]
    fn test_other_messages_are_ignored() {
        let pdu = build_ngap!(
            UEContextReleaseRequest,
            AMF_UE_NGAP_ID(42u64),
            RAN_UE_NGAP_ID(7u32),
        )
        .unwrap();
        assert_eq!(parse_ngap(&pdu.encode().unwrap()).unwrap(), None);
        assert!(parse_ngap(&[0xde, 0xad]).is_err());
    }

    #[test]
    fn test_path_switch() {
        let pdu = build_ngap!(
            PathSwitchRequest,
            RAN_UE_NGAP_ID(43u32),
            SourceAMF_UE_NGAP_ID(53u64),
            PDUSessionResourceToBeSwitchedDLList(vec![PDUSessionResourceToBeSwitchedDLItem {
                pdu_session_id: PDUSessionID(1),
                path_switch_request_transfer: hex(PATH_SWITCH_REQUEST_TRANSFER).into(),
                ie_extensions: None
            },]),
        )
        .unwrap();

        let event = parse_ngap(&pdu.encode().unwrap()).unwrap();
        assert_eq!(
            event,
            Some(N2Event::PathSwitchRequest {
                amf_ue_ngap_id: 53,
                ran_ue_ngap_id: 43,
                tunnels: vec![DlTunnel {
                    pdu_session_id: 1,
                    fteid: TARGET_GNB,
                    qfis: vec![1],
                }]
            })
        );
    }

    #[test]
    fn path_switch_request_ack() {
        let pdu = build_ngap!(
            PathSwitchRequestAcknowledge,
            AMF_UE_NGAP_ID(53u64),
            RAN_UE_NGAP_ID(43u32),
            PDUSessionResourceSwitchedList(vec![PDUSessionResourceSwitchedItem {
                pdu_session_id: PDUSessionID(1),
                path_switch_request_acknowledge_transfer: hex(PATH_SWITCH_REQUEST_ACK_TRANSFER)
                    .into(),
                ie_extensions: None
            },]),
        )
        .unwrap();

        let event = parse_ngap(&pdu.encode().unwrap()).unwrap();
        assert_eq!(
            event,
            Some(N2Event::PathSwitchRequestAcknowledge {
                amf_ue_ngap_id: 53,
                ran_ue_ngap_id: 43,
                tunnels: vec![]
            })
        );
    }
}
