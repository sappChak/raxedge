//! Per PDU session state shared between the N2 tracker (userspace) and the dataplane.
//!
//! All IPv4 addresses are stored as `Ipv4Addr::to_bits()`, i.e. in host byte order.

/// Key of [`UeSessionPod`] in `UL_SESSIONS`: the uplink F-TEID allocated by the UPF.
///
/// The UL TEID is only unique per UPF, so the UPF N3 address is part of the key.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UlKey {
    pub upf_ip: u32,
    pub teid: u32,
}

crate::assert_no_padding!(UlKey: u32, u32);

impl UlKey {
    pub const fn new(upf_ip: u32, teid: u32) -> Self {
        Self { upf_ip, teid }
    }
}

/// What the dataplane needs to steer a PDU session.
///
/// Written by userspace once both F-TEIDs of the PDU session are known. `ue_ip` is the only
/// field the dataplane writes: it is learned from the inner source address of uplink G-PDUs,
/// because the UE address travels in (usually ciphered) NAS and cannot be read from N2.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UeSessionPod {
    /// gNB N3 address: destination of encapsulated downlink packets.
    pub gnb_ip: u32,
    /// UPF N3 address: source of encapsulated downlink packets, so the gNB accepts them.
    pub upf_ip: u32,
    /// Downlink TEID allocated by the gNB.
    pub dl_teid: u32,
    /// UE address learned from the uplink, 0 until the first uplink G-PDU.
    pub ue_ip: u32,
    /// QFI written into the PDU Session Container of downlink packets.
    pub qfi: u8,
    pub _pad: [u8; 3],
}

crate::assert_no_padding!(UeSessionPod: u32, u32, u32, u32, u8, [u8; 3]);

impl UeSessionPod {
    pub const fn new(gnb_ip: u32, upf_ip: u32, dl_teid: u32, qfi: u8) -> Self {
        Self {
            gnb_ip,
            upf_ip,
            dl_teid,
            ue_ip: 0,
            qfi,
            _pad: [0; 3],
        }
    }
}

// SAFETY: repr(C), no padding (checked by assert_no_padding!), and every
// field is valid for any bit pattern.
#[cfg(feature = "user")]
unsafe impl aya::Pod for UlKey {}

// SAFETY: repr(C), no padding (checked by assert_no_padding!), and every
// field is valid for any bit pattern.
#[cfg(feature = "user")]
unsafe impl aya::Pod for UeSessionPod {}
