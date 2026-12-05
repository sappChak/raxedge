use std::net::Ipv4Addr;

use anyhow::Context as _;
use aya::{
    maps::ProgramArray,
    programs::{Xdp, XdpMode, xdp::XdpLinkId},
};
use log::warn;
use raxedge_common::{PROG_GTP, PROG_PLAIN};

/// The loaded XDP programs. Keep it alive while they run: the kernel empties a program array
/// (and the tail calls fail) once its last userspace file descriptor is closed.
pub struct XdpProgs {
    _jump_table: ProgramArray<aya::maps::MapData>,
}

impl XdpProgs {
    pub fn attach(
        &self,
        ebpf: &mut aya::Ebpf,
        iface: &str,
        mode: XdpMode,
    ) -> anyhow::Result<XdpLinkId> {
        let name = std::ffi::CString::new(iface)?;
        entry_prog(ebpf)?
            .attach(&name, mode)
            .with_context(|| format!("failed to attach the XDP program to {iface}"))
    }
}

/// The entry program, the one attached to interfaces.
pub fn entry_prog(ebpf: &mut aya::Ebpf) -> anyhow::Result<&mut Xdp> {
    Ok(ebpf
        .program_mut("raxedge")
        .context("no program raxedge")?
        .try_into()?)
}

/// Loads the tail call targets into the jump table, then the entry program.
pub fn load_xdp_progs(ebpf: &mut aya::Ebpf) -> anyhow::Result<XdpProgs> {
    let mut jump_table: ProgramArray<aya::maps::MapData> = ProgramArray::try_from(
        ebpf.take_map("JUMP_TABLE")
            .context("no JUMP_TABLE in the eBPF object")?,
    )?;

    for (name, slot) in [("raxedge_gtp", PROG_GTP), ("raxedge_plain", PROG_PLAIN)] {
        let prog: &mut Xdp = ebpf
            .program_mut(name)
            .with_context(|| format!("no program {name}"))?
            .try_into()?;
        prog.load()?;
        jump_table.set(slot, prog.fd()?, 0)?;
    }

    entry_prog(ebpf)?.load()?;

    Ok(XdpProgs {
        _jump_table: jump_table,
    })
}

pub fn load_ebpf() -> anyhow::Result<aya::Ebpf> {
    let ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/raxedge"
    )))?;
    Ok(ebpf)
}

/// Loads the eBPF object and forwards the logs of the eBPF programs to `log`. Must be called
/// inside a tokio runtime.
pub fn load_ebpf_with_logger() -> anyhow::Result<aya::Ebpf> {
    let mut ebpf = load_ebpf()?;

    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            // SAFETY: The logger owns its file descriptor, which stays open and unchanged
            // while the AsyncFd owns it. We only flush the logger, never replace it.
            let mut logger = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    logger,
                    tokio::io::Interest::READABLE,
                )
            }?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }

    Ok(ebpf)
}

pub fn parse_xdp_mode(mode: &str) -> anyhow::Result<XdpMode> {
    match mode {
        "skb" => Ok(XdpMode::Skb),
        "driver" => Ok(XdpMode::Driver),
        _ => anyhow::bail!("invalid mode, use either 'skb' or 'driver'"),
    }
}

/// Resolves an interface given by name, or by an IPv4 address assigned to it.
pub fn resolve_interface(spec: &str) -> anyhow::Result<String> {
    let Ok(addr) = spec.parse::<Ipv4Addr>() else {
        return Ok(spec.to_owned());
    };
    pnet::datalink::interfaces()
        .into_iter()
        .find(|iface| iface.ips.iter().any(|ip| ip.ip() == addr))
        .map(|iface| iface.name)
        .with_context(|| format!("no interface has the address {addr}"))
}
