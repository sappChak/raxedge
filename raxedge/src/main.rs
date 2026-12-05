use anyhow::Context as _;
use log::{debug, info};
use raxedge::{
    configuration::config::get_configuration,
    dataplane::{BpfMaps, Ipv4Subnet, set_edge_subnets},
    loader::{load_ebpf_with_logger, load_xdp_progs, parse_xdp_mode, resolve_interface},
    n2::capture::{find_interface, spawn_capture},
    session::SessionTracker,
};
use tokio::sync::mpsc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let configuration = get_configuration()?;
    debug!("configuration: {configuration:?}");

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    let ran_iface = resolve_interface(&configuration.interfaces.ran)?;
    let edge_iface = resolve_interface(&configuration.interfaces.edge)?;
    let subnets = configuration
        .edge
        .subnets
        .iter()
        .map(|s| s.parse::<Ipv4Subnet>())
        .collect::<anyhow::Result<Vec<_>>>()?;
    info!("RAN interface {ran_iface}, edge interface {edge_iface}, edge subnets {subnets:?}");

    let mut ebpf = load_ebpf_with_logger()?;
    // Load the programs before taking maps out of `ebpf`: a map taken out and dropped is
    // closed, and a program loaded afterwards could not reference it any more.
    let progs = load_xdp_progs(&mut ebpf)?;
    set_edge_subnets(&mut ebpf, &subnets)?;
    let maps = BpfMaps::new(&mut ebpf)?;

    let mode = parse_xdp_mode(&configuration.xdp.mode)?;
    progs.attach(&mut ebpf, &ran_iface, mode)?;
    progs.attach(&mut ebpf, &edge_iface, mode)?;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let capture = find_interface(&ran_iface)?;
    let _capture = spawn_capture(&capture, tx).context("failed to start the N2 capture")?;

    let mut tracker = SessionTracker::new(maps);
    let tracking = async move {
        while let Some(message) = rx.recv().await {
            tracker.handle_message(&message);
        }
    };

    tokio::select! {
        _ = tracking => anyhow::bail!("the N2 capture stopped"),
        res = tokio::signal::ctrl_c() => res?,
    }
    info!("exiting...");

    Ok(())
}
