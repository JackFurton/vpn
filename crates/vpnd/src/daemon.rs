//! `vpnd up`: config in, running tunnel out.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use tokio::sync::{mpsc, oneshot};
use vpn_proto::device::Device;
use vpn_proto::keys::PublicKey;

use crate::config::{self, Config};
use crate::event_loop::{self, Command};
use crate::resolve::{HostResolver, HostnameMap, resolve_peers, system_lookup};
use crate::tun::Tun;
use crate::udp::Udp;

pub async fn up(
    config: Config,
    interface: Option<&str>,
    user: Option<&str>,
    control: Option<&Path>,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let iface = &config.interface;
    let mtu = usize::from(iface.mtu);

    let lookup = system_lookup();
    let (initial_peers, initial_hostnames) =
        resolve_peers(&config.peers, &HashMap::new(), &lookup).await;
    let mut device = Device::new(iface.private_key.clone(), mtu);
    device.set_peers(initial_peers);

    let port = iface.listen_port.unwrap_or(0);
    let mut routes = crate::routes::plan(&config);
    // Include resolved hostname endpoints so macOS pins their host routes
    // before installing the default-route split.
    routes.endpoints = device.endpoints().map(|e| e.ip()).collect();
    // Linux steers around the tunnel by socket mark; macOS uses host routes.
    let mark = (cfg!(target_os = "linux") && routes.has_default()).then_some(crate::routes::FWMARK);
    let udp = Udp::bind(port, mark).with_context(|| format!("binding UDP port {port}"))?;
    let tun = Tun::create(interface, &iface.addresses, iface.mtu)
        .context("creating TUN device (needs root or CAP_NET_ADMIN)")?;
    let control_path = control.map_or_else(
        || crate::control::default_path(tun.name()),
        Path::to_path_buf,
    );
    let listener = crate::control::bind(&control_path).context("opening the control socket")?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut installed = crate::routes::apply(&routes, tun.name())
        .await
        .context("installing routes")?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let mut installed = crate::routes::Installed::default();

    let listen_addr = udp.local_addr()?;
    let interface_name = tun.name().to_string();
    tracing::info!(
        interface = tun.name(),
        listen = %listen_addr,
        public_key = %iface.private_key.public_key().to_base64(),
        peers = config.peers.len(),
        "tunnel up"
    );
    let (names_tx, names_rx) = tokio::sync::watch::channel(peer_names(&config.peers));
    let (metrics, metrics_task) = match iface.metrics {
        Some(addr) => {
            if !addr.ip().is_loopback() {
                tracing::warn!(%addr, "metrics are not on loopback; they expose peer keys and endpoints");
            }
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding metrics on {addr}"))?;
            let (tx, rx) = tokio::sync::watch::channel(String::new());
            let task = tokio::spawn(crate::metrics::serve(listener, rx));
            tracing::info!(%addr, "serving metrics at /metrics");
            (
                Some(crate::metrics::Publisher::new(tx, names_rx)),
                Some(task),
            )
        }
        None => (None, None),
    };
    // Everything privileged is open; nothing after this needs privilege.
    // Tearing the interface down on exit only needs the fd closed.
    let dns = crate::dns::apply(&iface.dns, &iface.dns_domains, tun.name())?;
    crate::privdrop::drop_privileges(user)?;

    let (commands, command_rx) = mpsc::channel(1);
    let mut running = config;
    for p in &running.peers {
        if let Some(name) = &p.name {
            tracing::info!(
                interface = %interface_name,
                peer = %p.public_key.to_base64(),
                name = %name,
                "configured peer"
            );
        }
    }
    let listen_port = listen_addr.port();
    let loop_lookup = Arc::clone(&lookup);
    let last_hostnames: Arc<Mutex<HostnameMap>> = Arc::new(Mutex::new(initial_hostnames.clone()));
    let control = move |req: crate::control::Request| {
        enum Action {
            Reload {
                checked: Result<Vec<String>, String>,
                new_peers: Vec<config::Peer>,
                renamed: Vec<(PublicKey, Option<String>, Option<String>)>,
            },
            ReloadDryRun(Result<Vec<String>, String>),
            Show(crate::control::ConfigSnapshot),
        }
        let action = match req {
            crate::control::Request::Reload(new) => {
                let checked = crate::control::check(&running, &routes, &new);
                let renamed = if checked.is_ok() {
                    let renamed = changed_names(&running.peers, &new.peers);
                    running.peers = new.peers.clone();
                    renamed
                } else {
                    Vec::new()
                };
                Action::Reload {
                    checked,
                    new_peers: new.peers,
                    renamed,
                }
            }
            crate::control::Request::ReloadDryRun(new) => {
                let checked = crate::control::check(&running, &routes, &new).map(|mut notes| {
                    let c = crate::control::peer_changes(&running, &new);
                    notes.insert(
                        0,
                        format!(
                            "dry run: peers: {} added, {} removed, {} kept",
                            c.added, c.removed, c.kept
                        ),
                    );
                    notes
                });
                Action::ReloadDryRun(checked)
            }
            crate::control::Request::Show => Action::Show(crate::control::ConfigSnapshot::new(
                interface_name.clone(),
                listen_port,
                &running,
            )),
        };
        let commands = commands.clone();
        let names_tx = names_tx.clone();
        let lookup = Arc::clone(&lookup);
        let last_hostnames = Arc::clone(&last_hostnames);
        async move {
            let gone = || "the tunnel is shutting down".to_string();
            match action {
                Action::Reload {
                    checked,
                    new_peers,
                    renamed,
                } => {
                    let mut notes = checked?;
                    // Preserve resolved addresses for unchanged hostnames so
                    // reload doesn't drop a live/roamed endpoint or stall.
                    let existing = {
                        let (reply, stats) = oneshot::channel();
                        commands
                            .send(Command::Stats(reply))
                            .await
                            .map_err(|_| gone())?;
                        let stats = stats.await.map_err(|_| gone())?;
                        let prev_hosts = last_hostnames.lock().unwrap().clone();
                        let mut map: HashMap<PublicKey, (String, u16, SocketAddr)> = HashMap::new();
                        for ps in stats.peers {
                            if let (Some((h, port)), Some(addr)) =
                                (prev_hosts.get(&ps.public_key), ps.endpoint)
                            {
                                map.insert(ps.public_key, (h.clone(), *port, addr));
                            }
                        }
                        map
                    };
                    let names = peer_names(&new_peers);
                    let (peers, hostnames) = resolve_peers(&new_peers, &existing, &lookup).await;
                    *last_hostnames.lock().unwrap() = hostnames.clone();
                    let (reply, changes) = oneshot::channel();
                    commands
                        .send(Command::SetPeers {
                            peers,
                            hostnames,
                            reply,
                        })
                        .await
                        .map_err(|_| gone())?;
                    let c = changes.await.map_err(|_| gone())?;
                    names_tx.send_replace(names);
                    for (pk, old_name, new_name) in renamed {
                        tracing::info!(
                            peer = %pk.to_base64(),
                            old_name = old_name.as_deref().unwrap_or(""),
                            name = new_name.as_deref().unwrap_or(""),
                            "renamed peer"
                        );
                    }
                    tracing::info!(
                        added = c.added,
                        removed = c.removed,
                        kept = c.kept,
                        "reloaded peers"
                    );
                    for note in &notes {
                        tracing::warn!("reload: {note}");
                    }
                    notes.insert(
                        0,
                        format!(
                            "peers: {} added, {} removed, {} kept",
                            c.added, c.removed, c.kept
                        ),
                    );
                    Ok(notes)
                }
                Action::ReloadDryRun(checked) => checked,
                Action::Show(snapshot) => {
                    let (reply, stats) = oneshot::channel();
                    commands
                        .send(Command::Stats(reply))
                        .await
                        .map_err(|_| gone())?;
                    let stats = stats.await.map_err(|_| gone())?;
                    let status = snapshot.into_status(&stats);
                    let json = serde_json::to_string(&status)
                        .map_err(|e| format!("encoding status: {e}"))?;
                    Ok(vec![json])
                }
            }
        }
    };
    tracing::info!(path = %control_path.display(), "control socket listening");
    let control_task = tokio::spawn(crate::control::serve(listener, control));
    crate::systemd::notify_ready();

    let on_endpoints = |eps| installed.update_endpoints(eps);
    // Crypto workers pay off where a wakeup brings tens of packets (Linux
    // offload). Elsewhere it's a few, and handing those to another thread
    // made macOS slower, so it keeps everything on one.
    let threads = if cfg!(target_os = "linux") {
        std::thread::available_parallelism().map_or(1, usize::from)
    } else {
        1
    };
    let resolver = HostResolver::new(initial_hostnames, loop_lookup);
    let result = event_loop::run(
        device,
        &tun,
        &udp,
        mtu,
        threads,
        metrics,
        resolver,
        command_rx,
        on_endpoints,
        shutdown,
    )
    .await;
    crate::systemd::notify_stopping();
    control_task.abort();
    if let Some(task) = metrics_task {
        task.abort();
    }
    // Fails once vpnd has dropped to a user that can't write the socket's
    // directory. The next start replaces it.
    let _ = std::fs::remove_file(&control_path);
    installed.remove();
    dns.remove();
    result?;
    // Dropping the TUN fd removes the interface and its routes.
    tracing::info!(interface = tun.name(), "tunnel down");
    Ok(())
}

fn peer_names(peers: &[config::Peer]) -> HashMap<PublicKey, String> {
    peers
        .iter()
        .filter_map(|p| p.name.as_ref().map(|n| (p.public_key.clone(), n.clone())))
        .collect()
}

fn changed_names(
    old: &[config::Peer],
    new: &[config::Peer],
) -> Vec<(PublicKey, Option<String>, Option<String>)> {
    new.iter()
        .filter_map(|np| {
            let op = old.iter().find(|op| op.public_key == np.public_key)?;
            (op.name != np.name).then(|| (np.public_key.clone(), op.name.clone(), np.name.clone()))
        })
        .collect()
}

/// Resolves on SIGINT, or SIGTERM where it exists (systemd and docker stop
/// send SIGTERM).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("installing SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
