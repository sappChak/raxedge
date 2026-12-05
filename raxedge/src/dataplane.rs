//! The eBPF maps raxedge writes, behind a trait so the N2 logic can be tested without them.

use std::{net::Ipv4Addr, sync::Mutex};

use anyhow::{Context as _, bail};
use aya::maps::{
    MapData,
    lpm_trie::{Key, LpmTrie},
};
use raxedge_common::ue_session::{UeSessionPod, UlKey};

pub type AyaHashMap<K, V> = aya::maps::HashMap<MapData, K, V>;

pub trait Dataplane {
    /// Installs or replaces the session of an uplink F-TEID.
    fn install(&self, key: UlKey, session: UeSessionPod) -> anyhow::Result<()>;

    /// Removes the session of an uplink F-TEID, and the UE address learned for it.
    fn remove(&self, key: UlKey) -> anyhow::Result<()>;
}

pub struct BpfMaps {
    ul_sessions: Mutex<AyaHashMap<UlKey, UeSessionPod>>,
    ueip_to_session: Mutex<AyaHashMap<u32, UlKey>>,
}

impl BpfMaps {
    pub fn new(ebpf: &mut aya::Ebpf) -> anyhow::Result<Self> {
        let ul_sessions = AyaHashMap::try_from(take_map(ebpf, "UL_SESSIONS")?)?;
        let ueip_to_session = AyaHashMap::try_from(take_map(ebpf, "UEIP_TO_SESSION")?)?;
        Ok(Self {
            ul_sessions: Mutex::new(ul_sessions),
            ueip_to_session: Mutex::new(ueip_to_session),
        })
    }

    /// The UE address the dataplane learned for a session, if any.
    pub fn learned_ue_ip(&self, key: UlKey) -> Option<Ipv4Addr> {
        let sessions = self.ul_sessions.lock().unwrap();
        let session = sessions.get(&key, 0).ok()?;
        (session.ue_ip != 0).then(|| Ipv4Addr::from_bits(session.ue_ip))
    }
}

impl Dataplane for BpfMaps {
    fn install(&self, key: UlKey, mut session: UeSessionPod) -> anyhow::Result<()> {
        let mut sessions = self.ul_sessions.lock().unwrap();
        // Keep the UE address learned for the same F-TEID, e.g. when the DL tunnel changes
        if let Ok(previous) = sessions.get(&key, 0) {
            session.ue_ip = previous.ue_ip;
        }
        sessions.insert(&key, &session, 0)?;
        Ok(())
    }

    fn remove(&self, key: UlKey) -> anyhow::Result<()> {
        let mut sessions = self.ul_sessions.lock().unwrap();
        let Ok(previous) = sessions.get(&key, 0) else {
            return Ok(());
        };
        sessions.remove(&key)?;

        if previous.ue_ip != 0 {
            let mut ueips = self.ueip_to_session.lock().unwrap();
            // Only if the address was not learned by another session in the meantime
            if ueips
                .get(&previous.ue_ip, 0)
                .is_ok_and(|owner| owner == key)
            {
                ueips.remove(&previous.ue_ip)?;
            }
        }
        Ok(())
    }
}

/// An IPv4 subnet in CIDR notation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Subnet {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

impl std::str::FromStr for Ipv4Subnet {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let (addr, prefix_len) = s.split_once('/').unwrap_or((s, "32"));
        let addr: Ipv4Addr = addr
            .trim()
            .parse()
            .with_context(|| format!("bad subnet {s}"))?;
        let prefix_len: u8 = prefix_len
            .trim()
            .parse()
            .with_context(|| format!("bad prefix length in {s}"))?;
        if prefix_len > 32 {
            bail!("bad prefix length in {s}");
        }
        Ok(Self { addr, prefix_len })
    }
}

/// Fills `EDGE_SUBNETS`, the destinations whose uplink traffic is offloaded.
pub fn set_edge_subnets(ebpf: &mut aya::Ebpf, subnets: &[Ipv4Subnet]) -> anyhow::Result<()> {
    let mut trie: LpmTrie<_, [u8; 4], u8> = LpmTrie::try_from(take_map(ebpf, "EDGE_SUBNETS")?)?;
    for subnet in subnets {
        let key = Key::new(subnet.prefix_len as u32, subnet.addr.octets());
        trie.insert(&key, &1, 0)?;
    }
    Ok(())
}

fn take_map(ebpf: &mut aya::Ebpf, name: &str) -> anyhow::Result<aya::maps::Map> {
    ebpf.take_map(name)
        .with_context(|| format!("no map named {name} in the eBPF object"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_subnet() {
        let subnet: Ipv4Subnet = "172.22.0.0/24".parse().unwrap();
        assert_eq!(subnet.addr, Ipv4Addr::new(172, 22, 0, 0));
        assert_eq!(subnet.prefix_len, 24);

        let host: Ipv4Subnet = "10.0.0.1".parse().unwrap();
        assert_eq!(host.prefix_len, 32);

        assert!("10.0.0.0/33".parse::<Ipv4Subnet>().is_err());
        assert!("10.0.0/8".parse::<Ipv4Subnet>().is_err());
    }
}
