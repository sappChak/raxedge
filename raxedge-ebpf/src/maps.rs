use aya_ebpf::{
    bindings::BPF_F_NO_PREALLOC,
    macros::map,
    maps::{HashMap, LpmTrie, ProgramArray},
};
use raxedge_common::{
    EDGE_SUBNETS_MAX, UE_SESSIONS_MAX,
    ue_session::{UeSessionPod, UlKey},
};

/// Edge subnets traffic is offloaded to. Key data is the IPv4 address in network byte order
/// (its octets), as LPM tries match prefixes from the first byte.
#[map(name = "EDGE_SUBNETS")]
pub static EDGE_SUBNETS: LpmTrie<[u8; 4], u8> =
    LpmTrie::with_max_entries(EDGE_SUBNETS_MAX, BPF_F_NO_PREALLOC);

/// PDU sessions by their uplink F-TEID, written by the N2 tracker.
#[map(name = "UL_SESSIONS")]
pub static UL_SESSIONS: HashMap<UlKey, UeSessionPod> =
    HashMap::with_max_entries(UE_SESSIONS_MAX, 0);

/// UE address (host order bits) -> uplink F-TEID, learned from uplink G-PDUs.
#[map(name = "UEIP_TO_SESSION")]
pub static UEIP_TO_SESSION: HashMap<u32, UlKey> = HashMap::with_max_entries(UE_SESSIONS_MAX, 0);

#[map(name = "JUMP_TABLE")]
pub static JUMP_TABLE: ProgramArray = ProgramArray::with_max_entries(2, 0);
