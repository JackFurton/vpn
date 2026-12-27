//! The Unix control socket `vpnd reload` and `vpnd show` talk to.
//!
//! systemd gives the daemon a copy of its config that `systemctl reload`
//! doesn't refresh, and the dropped-privilege daemon can't read `/etc/vpnd`
//! itself, so a new config has to come from a root process rather than a
//! re-read. The same root-only socket answers read-only `show` requests with
//! live tunnel and peer state.
//!
//! One request per connection: the client writes `<command>\n<body>` (for
//! `reload`, the config file; for `show`, an empty body) and shuts down its
//! write half. The daemon answers `ok` or `error` on the first line, then the
//! response payload.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use vpn_proto::device::{PeerChanges, Stats};
use vpn_proto::keys::PublicKey;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::routes::Plan;

/// Bigger than any real config, small enough that a client can't make the
/// daemon buffer much.
const MAX_REQUEST: u64 = 1 << 20;
/// A client that connects and stalls only holds up other control requests,
/// but shouldn't do that for long.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

pub fn default_dir() -> PathBuf {
    let run = if cfg!(target_os = "macos") {
        "/var/run"
    } else {
        "/run"
    };
    Path::new(run).join("vpnd")
}

pub fn default_path(interface: &str) -> PathBuf {
    default_dir().join(format!("{interface}.sock"))
}

pub enum Request {
    Reload(Config),
    ReloadDryRun(Config),
    Show,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Status {
    pub interface: String,
    pub public_key: String,
    pub listen_port: u16,
    pub addresses: Vec<IpNet>,
    pub mtu: u16,
    pub under_load: bool,
    pub cookie_replies_sent: u64,
    pub drops: BTreeMap<String, u64>,
    pub peers: Vec<PeerStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PeerStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub public_key: String,
    #[serde(default)]
    pub has_preshared_key: bool,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<IpNet>,
    pub persistent_keepalive: Option<u16>,
    pub has_session: bool,
    #[serde(default)]
    pub expired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub last_handshake_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_rtt_ms: Option<f64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub handshakes: u64,
}

struct PeerMeta {
    public_key: PublicKey,
    name: Option<String>,
    has_preshared_key: bool,
    expires_at: Option<String>,
    allowed_ips: Vec<IpNet>,
    persistent_keepalive: Option<u16>,
}

/// Non-secret config metadata snapshotted for a `show` request so the
/// handler doesn't hold a borrow on `Config` across `.await` or clone the
/// private key.
pub struct ConfigSnapshot {
    interface: String,
    public_key: String,
    listen_port: u16,
    addresses: Vec<IpNet>,
    mtu: u16,
    peers: Vec<PeerMeta>,
}

impl ConfigSnapshot {
    pub fn new(interface: String, listen_port: u16, running: &Config) -> Self {
        Self {
            interface,
            public_key: running.interface.private_key.public_key().to_base64(),
            listen_port,
            addresses: running.interface.addresses.clone(),
            mtu: running.interface.mtu,
            peers: running
                .peers
                .iter()
                .map(|p| PeerMeta {
                    public_key: p.public_key.clone(),
                    name: p.name.clone(),
                    has_preshared_key: p.preshared_key.is_some(),
                    expires_at: p.expires_at.as_ref().map(ToString::to_string),
                    allowed_ips: p.allowed_ips.clone(),
                    persistent_keepalive: p.persistent_keepalive,
                })
                .collect(),
        }
    }

    pub fn into_status(self, stats: &Stats) -> Status {
        let drops = stats
            .drops
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(reason, n)| (reason.as_str().to_string(), *n))
            .collect();
        let peers = stats
            .peers
            .iter()
            .map(|p| {
                let configured = self.peers.iter().find(|m| m.public_key == p.public_key);
                PeerStatus {
                    name: configured.and_then(|m| m.name.clone()),
                    public_key: p.public_key.to_base64(),
                    has_preshared_key: configured.is_some_and(|m| m.has_preshared_key),
                    endpoint: p.endpoint,
                    allowed_ips: configured.map_or_else(Vec::new, |m| m.allowed_ips.clone()),
                    persistent_keepalive: configured.and_then(|m| m.persistent_keepalive),
                    has_session: p.has_session,
                    expired: p.expired,
                    expires_at: configured.and_then(|m| m.expires_at.clone()),
                    last_handshake_secs: p.since_handshake.map(|d| d.as_secs()),
                    handshake_rtt_ms: p.handshake_rtt.map(|d| d.as_secs_f64() * 1000.0),
                    rx_bytes: p.counters.rx_bytes,
                    tx_bytes: p.counters.tx_bytes,
                    rx_packets: p.counters.rx_packets,
                    tx_packets: p.counters.tx_packets,
                    handshakes: p.counters.handshakes,
                }
            })
            .collect();
        Status {
            interface: self.interface,
            public_key: self.public_key,
            listen_port: self.listen_port,
            addresses: self.addresses,
            mtu: self.mtu,
            under_load: stats.under_load,
            cookie_replies_sent: stats.cookie_replies_sent,
            drops,
            peers,
        }
    }
}

impl Status {
    /// Combines the daemon's running config with a live `Device::stats`
    /// snapshot. Config holds `allowed_ips` and `persistent_keepalive`; the
    /// device holds endpoints, sessions, and counters.
    pub fn from_parts(
        interface: String,
        listen_port: u16,
        running: &Config,
        stats: &Stats,
    ) -> Self {
        ConfigSnapshot::new(interface, listen_port, running).into_status(stats)
    }
}

pub struct Listener {
    inner: UnixListener,
    /// Who owned the socket when it was made. Read now, because after
    /// dropping privilege vpnd may not be able to look at it.
    owner: u32,
}

/// Binds `path`, owner-only. Call while still privileged: once vpnd drops
/// to its own user, the socket stays owned by root, so only root can
/// connect. A socket left by a vpnd that's gone is replaced; one that still
/// answers is an error, since two daemons can't share it.
pub fn bind(path: &Path) -> Result<Listener> {
    if let Some(dir) = path.parent()
        && !dir.exists()
    {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    if std::os::unix::net::UnixStream::connect(path).is_ok() {
        bail!("another vpnd is listening on {}", path.display());
    }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("removing stale {}", path.display()));
        }
        _ => {}
    }
    let inner = UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let owner = std::fs::metadata(path)?.uid();
    Ok(Listener { inner, owner })
}

/// Answers requests one at a time. `handle` gets each parsed request and
/// returns the lines to send back after `ok`, or the reason it refused.
pub async fn serve<F>(listener: Listener, mut handle: impl FnMut(Request) -> F)
where
    F: Future<Output = Result<Vec<String>, String>>,
{
    loop {
        let mut stream = match listener.inner.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                tracing::warn!(%e, "control socket accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let request = tokio::time::timeout(REQUEST_TIMEOUT, read(&mut stream, listener.owner))
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("timed out reading the request")));
        let answer = match request {
            Ok(text) => match parse(&text) {
                Ok(req) => handle(req).await,
                Err(e) => Err(e),
            },
            Err(e) => Err(format!("{e:#}")),
        };
        let text = match answer {
            Ok(lines) => std::iter::once("ok".to_string())
                .chain(lines)
                .collect::<Vec<_>>(),
            Err(why) => {
                tracing::warn!("control request refused: {why}");
                vec!["error".to_string(), why]
            }
        };
        let _ = stream.write_all((text.join("\n") + "\n").as_bytes()).await;
    }
}

async fn read(stream: &mut UnixStream, owner: u32) -> Result<Zeroizing<String>> {
    // The socket file's permissions already keep others out. This is in
    // case they're ever looser than intended.
    let uid = stream.peer_cred()?.uid();
    if uid != 0 && uid != owner {
        bail!("uid {uid} may not control vpnd");
    }
    let mut buf = Zeroizing::new(Vec::new());
    stream.take(MAX_REQUEST).read_to_end(&mut buf).await?;
    let text = String::from_utf8(std::mem::take(&mut *buf)).context("request isn't UTF-8")?;
    Ok(Zeroizing::new(text))
}

fn parse(text: &str) -> Result<Request, String> {
    if text == "show" || text == "show\n" {
        return Ok(Request::Show);
    }
    let Some((cmd, config)) = text.split_once('\n') else {
        return Err("unknown request".into());
    };
    match cmd {
        "reload" => Config::parse(config)
            .map(Request::Reload)
            .map_err(|e| e.to_string()),
        "reload-dry-run" => Config::parse(config)
            .map(Request::ReloadDryRun)
            .map_err(|e| e.to_string()),
        _ => Err("unknown request".into()),
    }
}

async fn exchange(path: &Path, request: &[u8]) -> Result<Vec<String>> {
    let mut stream = UnixStream::connect(path)
        .await
        .with_context(|| format!("connecting to {}", path.display()))?;
    exchange_stream(&mut stream, path, request).await
}

async fn exchange_stream(
    stream: &mut UnixStream,
    path: &Path,
    request: &[u8],
) -> Result<Vec<String>> {
    stream.write_all(request).await?;
    stream.shutdown().await?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await?;
    let mut lines = reply.lines().map(str::to_string);
    match lines.next().as_deref() {
        Some("ok") => Ok(lines.collect()),
        Some("error") => bail!("{}", lines.collect::<Vec<_>>().join("\n")),
        _ => bail!("no answer from vpnd at {}", path.display()),
    }
}

/// Sends `config` (the file's text) to the daemon at `path` and returns its
/// notes, or what it refused with.
pub async fn reload(path: &Path, config: &str) -> Result<Vec<String>> {
    let request = Zeroizing::new(format!("reload\n{config}"));
    exchange(path, request.as_bytes()).await
}

/// Sends `config` to the daemon at `path` and returns what a reload would
/// change without applying it.
pub async fn reload_dry_run(path: &Path, config: &str) -> Result<Vec<String>> {
    let request = Zeroizing::new(format!("reload-dry-run\n{config}"));
    exchange(path, request.as_bytes()).await
}

/// Counts peers added, removed, and kept between `running` and `new`,
/// matching `Device::set_peers` (peers are keyed by public key).
pub fn peer_changes(running: &Config, new: &Config) -> PeerChanges {
    use std::collections::HashSet;

    let old: HashSet<&PublicKey> = running.peers.iter().map(|p| &p.public_key).collect();
    let mut changes = PeerChanges::default();
    let mut kept = 0usize;
    for p in &new.peers {
        if old.contains(&p.public_key) {
            kept += 1;
        } else {
            changes.added += 1;
        }
    }
    changes.kept = kept;
    changes.removed = old.len() - kept;
    changes
}

/// Queries live tunnel and peer status from the daemon at `path`.
pub async fn show(path: &Path) -> Result<Status> {
    let lines = exchange(path, b"show\n").await?;
    decode_status(&lines, path)
}

fn decode_status(lines: &[String], path: &Path) -> Result<Status> {
    let body = lines.join("\n");
    serde_json::from_str(&body).with_context(|| format!("decoding status from {}", path.display()))
}

/// Queries every live tunnel whose socket lives in `dir`. Stale sockets left
/// behind by stopped daemons (which couldn't unlink them after dropping
/// privilege) are skipped; permission errors are still reported.
pub async fn show_all(dir: &Path) -> Result<Vec<Status>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
    };
    let mut sockets: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("sock") {
            sockets.push(path);
        }
    }
    sockets.sort();

    let mut out = Vec::new();
    for path in sockets {
        match UnixStream::connect(&path).await {
            Ok(mut stream) => {
                let lines = exchange_stream(&mut stream, &path, b"show\n").await?;
                out.push(decode_status(&lines, &path)?);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("connecting to {}", path.display())),
        }
    }
    Ok(out)
}

/// Per-peer throughput in bytes per second between two `Status` snapshots.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PeerRate {
    pub rx_bps: f64,
    pub tx_bps: f64,
}

/// Computes per-peer RX/TX rates from two snapshots of the same tunnel.
/// Peers absent from `prev` are omitted; counter resets saturate at 0.
pub fn compute_rates(
    prev: &Status,
    curr: &Status,
    elapsed: Duration,
) -> BTreeMap<String, PeerRate> {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 {
        return BTreeMap::new();
    }
    let mut rates = BTreeMap::new();
    for p in &curr.peers {
        let Some(old) = prev.peers.iter().find(|q| q.public_key == p.public_key) else {
            continue;
        };
        let rx_delta = p.rx_bytes.saturating_sub(old.rx_bytes) as f64;
        let tx_delta = p.tx_bytes.saturating_sub(old.tx_bytes) as f64;
        rates.insert(
            p.public_key.clone(),
            PeerRate {
                rx_bps: rx_delta / secs,
                tx_bps: tx_delta / secs,
            },
        );
    }
    rates
}

/// Renders one tunnel's status in a `wg show`-like text format.
pub fn format_status(status: &Status) -> String {
    format_status_with_rates(status, None)
}

/// Like `format_status`, appending live throughput rates when provided.
pub fn format_status_with_rates(
    status: &Status,
    rates: Option<&BTreeMap<String, PeerRate>>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "interface: {}", status.interface);
    let _ = writeln!(out, "  public key: {}", status.public_key);
    let _ = writeln!(out, "  listening port: {}", status.listen_port);
    let addrs = status
        .addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(out, "  addresses: {addrs}");
    let _ = writeln!(out, "  mtu: {}", status.mtu);
    if status.under_load {
        if status.cookie_replies_sent > 0 {
            let _ = writeln!(
                out,
                "  under load: yes ({} cookie replies)",
                status.cookie_replies_sent
            );
        } else {
            let _ = writeln!(out, "  under load: yes");
        }
    } else if status.cookie_replies_sent > 0 {
        let _ = writeln!(out, "  cookie replies sent: {}", status.cookie_replies_sent);
    }
    if !status.drops.is_empty() {
        let drops = status
            .drops
            .iter()
            .map(|(reason, n)| format!("{n} {reason}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "  dropped: {drops}");
    }

    for peer in &status.peers {
        let _ = writeln!(out);
        match &peer.name {
            Some(name) => {
                let _ = writeln!(out, "peer: {name} ({})", peer.public_key);
            }
            None => {
                let _ = writeln!(out, "peer: {}", peer.public_key);
            }
        }
        if peer.has_preshared_key {
            let _ = writeln!(out, "  preshared key: (hidden)");
        }
        if let Some(ep) = peer.endpoint {
            let _ = writeln!(out, "  endpoint: {ep}");
        }
        let allowed = if peer.allowed_ips.is_empty() {
            "(none)".to_string()
        } else {
            peer.allowed_ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(out, "  allowed ips: {allowed}");
        if peer.expired {
            match &peer.expires_at {
                Some(ts) => {
                    let _ = writeln!(out, "  expires: {ts} (expired)");
                }
                None => {
                    let _ = writeln!(out, "  status: expired");
                }
            }
        } else if let Some(ts) = &peer.expires_at {
            let _ = writeln!(out, "  expires: {ts}");
        }
        let _ = writeln!(
            out,
            "  session: {}",
            if peer.has_session { "up" } else { "down" }
        );
        if let Some(secs) = peer.last_handshake_secs {
            let _ = writeln!(out, "  latest handshake: {}", format_ago(secs));
        }
        if let Some(ms) = peer.handshake_rtt_ms {
            let _ = writeln!(out, "  handshake rtt: {ms:.2} ms");
        }
        let rate_suffix = rates
            .and_then(|m| m.get(&peer.public_key))
            .map(|r| {
                format!(
                    " [{}/s rx, {}/s tx]",
                    format_bytes(r.rx_bps.round() as u64),
                    format_bytes(r.tx_bps.round() as u64)
                )
            })
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  transfer: {} received, {} sent ({} rx, {} tx packets){rate_suffix}",
            format_bytes(peer.rx_bytes),
            format_bytes(peer.tx_bytes),
            peer.rx_packets,
            peer.tx_packets,
        );
        if let Some(ka) = peer.persistent_keepalive {
            let _ = writeln!(
                out,
                "  persistent keepalive: every {}",
                plural(u64::from(ka), "second")
            );
        }
    }
    out
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.2} {}", UNITS[unit])
}

fn format_ago(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem_secs = secs % 60;

    let mut parts = Vec::new();
    if days > 0 {
        parts.push(plural(days, "day"));
    }
    if hours > 0 {
        parts.push(plural(hours, "hour"));
    }
    if mins > 0 && days == 0 {
        parts.push(plural(mins, "minute"));
    }
    if (rem_secs > 0 && days == 0 && hours == 0) || parts.is_empty() {
        parts.push(plural(rem_secs, "second"));
    }
    format!("{} ago", parts.join(", "))
}

fn plural(n: u64, unit: &str) -> String {
    if n == 1 {
        format!("1 {unit}")
    } else {
        format!("{n} {unit}s")
    }
}

/// What applying `new` over `running` can't do live, as notes for the
/// operator. Peers always apply. Refuses a different private key, which is
/// more likely the wrong file than a key rotation.
pub fn check(running: &Config, installed: &Plan, new: &Config) -> Result<Vec<String>, String> {
    let (old, i) = (&running.interface, &new.interface);
    if old.private_key.public_key() != i.private_key.public_key() {
        return Err("private_key differs from the running one; restart to change it".into());
    }
    let mut notes = Vec::new();
    let mut changed = |field: &str, differs: bool| {
        if differs {
            notes.push(format!("{field} changed; restart to apply"));
        }
    };
    changed("listen_port", old.listen_port != i.listen_port);
    changed("addresses", old.addresses != i.addresses);
    changed("mtu", old.mtu != i.mtu);
    changed("metrics", old.metrics != i.metrics);
    changed("dns", old.dns != i.dns);
    changed("dns_domains", old.dns_domains != i.dns_domains);

    let plan = crate::routes::plan(new);
    if (plan.default_v4, plan.default_v6) != (installed.default_v4, installed.default_v6) {
        notes.push("default route changed; restart to apply".into());
    }
    for net in plan.routes.iter().filter(|n| !installed.routes.contains(n)) {
        notes.push(format!("{net} has no route into the tunnel until restart"));
    }
    for net in installed.routes.iter().filter(|n| !plan.routes.contains(n)) {
        notes.push(format!(
            "{net} keeps its route into the tunnel until restart"
        ));
    }
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vpn_proto::device::{DropReason, PeerCounters, PeerStats};
    use vpn_proto::keys::KeyPair;

    fn config(private: &str, extra: &str) -> Config {
        Config::parse(&format!(
            "[interface]\nprivate_key = \"{private}\"\naddresses = [\"10.9.0.1/24\"]\n{extra}"
        ))
        .unwrap()
    }

    fn peer(allowed: &str) -> String {
        let public = KeyPair::generate().unwrap().public.to_base64();
        format!("[[peer]]\npublic_key = \"{public}\"\nallowed_ips = [\"{allowed}\"]\n")
    }

    fn sample_status(iface: &str) -> Status {
        let server = KeyPair::generate().unwrap();
        let client = KeyPair::generate().unwrap();
        let running = config(
            &server.private.to_base64(),
            &format!(
                "listen_port = 51820\n\n[[peer]]\npublic_key = \"{}\"\nallowed_ips = [\"10.9.0.2/32\"]\npersistent_keepalive = 25\n",
                client.public.to_base64()
            ),
        );
        let stats = Stats {
            peers: vec![PeerStats {
                public_key: client.public,
                endpoint: Some("203.0.113.5:51820".parse().unwrap()),
                counters: PeerCounters {
                    rx_bytes: 2048,
                    rx_packets: 10,
                    tx_bytes: 1_572_864,
                    tx_packets: 20,
                    handshakes: 2,
                },
                since_handshake: Some(Duration::from_secs(75)),
                handshake_rtt: Some(Duration::from_micros(12_340)),
                has_session: true,
                expired: false,
            }],
            drops: vec![(DropReason::BadMac1, 3), (DropReason::Replay, 0)],
            cookie_replies_sent: 1,
            under_load: false,
        };
        Status::from_parts(iface.into(), 51820, &running, &stats)
    }

    #[test]
    fn peers_inside_the_subnet_reload_cleanly() {
        let key = KeyPair::generate().unwrap().private.to_base64();
        let running = config(&key, &peer("10.9.0.2/32"));
        let installed = crate::routes::plan(&running);
        let new = config(&key, &(peer("10.9.0.2/32") + &peer("10.9.0.3/32")));
        assert_eq!(check(&running, &installed, &new), Ok(vec![]));
    }

    #[test]
    fn notes_what_needs_a_restart() {
        let key = KeyPair::generate().unwrap().private.to_base64();
        let running = config(&key, &peer("10.50.0.0/16"));
        let installed = crate::routes::plan(&running);
        let new = config(&key, &format!("mtu = 1380\n{}", peer("10.60.0.0/16")));
        assert_eq!(
            check(&running, &installed, &new),
            Ok(vec![
                "mtu changed; restart to apply".to_string(),
                "10.60.0.0/16 has no route into the tunnel until restart".to_string(),
                "10.50.0.0/16 keeps its route into the tunnel until restart".to_string(),
            ])
        );
    }

    #[test]
    fn refuses_another_private_key() {
        let running = config(&KeyPair::generate().unwrap().private.to_base64(), "");
        let installed = crate::routes::plan(&running);
        let new = config(&KeyPair::generate().unwrap().private.to_base64(), "");
        assert!(check(&running, &installed, &new).is_err());
    }

    #[tokio::test]
    async fn round_trip_over_the_socket() {
        let dir = std::env::temp_dir().join(format!("vpnd-control-{}", std::process::id()));
        let path = dir.join("test.sock");
        let listener = bind(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(bind(&path).is_err(), "a live socket isn't replaced");

        let expected = sample_status("vpn0");
        let expected_clone = expected.clone();
        let server = tokio::spawn(serve(listener, move |req: Request| {
            let expected = expected_clone.clone();
            async move {
                match req {
                    Request::Reload(c) => Ok(vec![format!("{} peers", c.peers.len())]),
                    Request::ReloadDryRun(c) => {
                        Ok(vec![format!("dry run: {} peers", c.peers.len())])
                    }
                    Request::Show => Ok(vec![serde_json::to_string(&expected).unwrap()]),
                }
            }
        }));
        let key = KeyPair::generate().unwrap().private.to_base64();
        let text = format!(
            "[interface]\nprivate_key = \"{key}\"\naddresses = [\"10.9.0.1/24\"]\n{}",
            peer("10.9.0.2/32")
        );
        assert_eq!(reload(&path, &text).await.unwrap(), ["1 peers"]);
        assert_eq!(
            reload_dry_run(&path, &text).await.unwrap(),
            ["dry run: 1 peers"]
        );
        assert_eq!(show(&path).await.unwrap(), expected);
        let bad = reload(&path, "[interface]\n").await.unwrap_err();
        assert!(bad.to_string().contains("private_key"), "{bad}");

        server.abort();
        let _ = server.await;
        bind(&path).expect("a dead socket is replaced");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn show_all_discovers_live_sockets_and_skips_stale_ones() {
        let dir = std::env::temp_dir().join(format!("vpnd-discover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(show_all(&dir).await.unwrap(), vec![]);

        let live_path = dir.join("vpn0.sock");
        let stale_path = dir.join("stale.sock");
        let listener = bind(&live_path).unwrap();
        let stale = bind(&stale_path).unwrap();
        drop(stale);

        let expected = sample_status("vpn0");
        let expected_clone = expected.clone();
        let server = tokio::spawn(serve(listener, move |req: Request| {
            let expected = expected_clone.clone();
            async move {
                match req {
                    Request::Reload(_) | Request::ReloadDryRun(_) => Ok(vec![]),
                    Request::Show => Ok(vec![serde_json::to_string(&expected).unwrap()]),
                }
            }
        }));

        let found = show_all(&dir).await.unwrap();
        assert_eq!(found, vec![expected]);

        server.abort();
        let _ = server.await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// After dropping privilege vpnd may be locked out of the socket's
    /// directory (in Docker it made it 0700 as root), and must still answer.
    #[tokio::test]
    async fn answers_without_access_to_the_socket_directory() {
        let dir = std::env::temp_dir().join(format!("vpnd-locked-{}", std::process::id()));
        let path = dir.join("test.sock");
        let listener = bind(&path).unwrap();
        let client = std::os::unix::net::UnixStream::connect(&path).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let server = tokio::spawn(serve(listener, |_: Request| async { Ok(vec![]) }));
        client.set_nonblocking(true).unwrap();
        let mut client = UnixStream::from_std(client).unwrap();
        let key = KeyPair::generate().unwrap().private.to_base64();
        let request = format!(
            "reload\n[interface]\nprivate_key = \"{key}\"\naddresses = [\"10.9.0.1/24\"]\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = String::new();
        let read = client.read_to_string(&mut reply).await;

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        server.abort();
        let _ = server.await;
        std::fs::remove_dir_all(&dir).unwrap();
        read.unwrap();
        assert_eq!(reply, "ok\n");
    }

    #[test]
    fn formats_status_bytes_and_ages() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.00 KiB");
        assert_eq!(format_bytes(1_572_864), "1.50 MiB");

        assert_eq!(format_ago(0), "0 seconds ago");
        assert_eq!(format_ago(1), "1 second ago");
        assert_eq!(format_ago(75), "1 minute, 15 seconds ago");
        assert_eq!(format_ago(120), "2 minutes ago");
        assert_eq!(format_ago(3665), "1 hour, 1 minute ago");
        assert_eq!(format_ago(90_000), "1 day, 1 hour ago");

        let rendered = format_status(&sample_status("vpn0"));
        assert!(rendered.contains("interface: vpn0"));
        assert!(rendered.contains("listening port: 51820"));
        assert!(rendered.contains("cookie replies sent: 1"));
        assert!(rendered.contains("dropped: 3 bad_mac1"));
        assert!(!rendered.contains("replay"), "zero drops are omitted");
        assert!(rendered.contains("endpoint: 203.0.113.5:51820"));
        assert!(rendered.contains("allowed ips: 10.9.0.2/32"));
        assert!(rendered.contains("session: up"));
        assert!(rendered.contains("latest handshake: 1 minute, 15 seconds ago"));
        assert!(rendered.contains("handshake rtt: 12.34 ms"), "{rendered}");
        assert!(
            rendered.contains("transfer: 2.00 KiB received, 1.50 MiB sent (10 rx, 20 tx packets)")
        );
        assert!(rendered.contains("persistent keepalive: every 25 seconds"));

        let mut named = sample_status("vpn0");
        named.peers[0].name = Some("laptop".into());
        let rendered_named = format_status(&named);
        assert!(
            rendered_named.contains(&format!("peer: laptop ({})", named.peers[0].public_key)),
            "{rendered_named}"
        );
    }

    #[test]
    fn counts_peer_changes() {
        let key = KeyPair::generate().unwrap().private.to_base64();
        let a = KeyPair::generate().unwrap().public.to_base64();
        let b = KeyPair::generate().unwrap().public.to_base64();
        let c = KeyPair::generate().unwrap().public.to_base64();
        let p = |pk: &str, ip: &str| {
            format!("[[peer]]\npublic_key = \"{pk}\"\nallowed_ips = [\"{ip}\"]\n")
        };

        let running = config(
            &key,
            &format!("{}{}", p(&a, "10.9.0.2/32"), p(&b, "10.9.0.3/32")),
        );
        let next = config(
            &key,
            &format!("{}{}", p(&b, "10.9.0.3/32"), p(&c, "10.9.0.4/32")),
        );
        let changes = peer_changes(&running, &next);
        assert_eq!(changes.added, 1);
        assert_eq!(changes.removed, 1);
        assert_eq!(changes.kept, 1);
    }

    #[test]
    fn computes_and_formats_rates_without_underflow() {
        let prev = sample_status("vpn0");
        let mut curr = prev.clone();
        curr.peers[0].rx_bytes += 4096;
        curr.peers[0].tx_bytes += 2048;
        let rates = compute_rates(&prev, &curr, Duration::from_secs(2));
        let rendered = format_status_with_rates(&curr, Some(&rates));
        assert!(
            rendered.contains("[2.00 KiB/s rx, 1.00 KiB/s tx]"),
            "{rendered}"
        );

        // Counter reset (daemon restart) must saturate to 0 rather than underflow.
        let mut reset = curr.clone();
        reset.peers[0].rx_bytes = 10;
        reset.peers[0].tx_bytes = 0;
        let rates = compute_rates(&curr, &reset, Duration::from_secs(1));
        let rendered = format_status_with_rates(&reset, Some(&rates));
        assert!(rendered.contains("[0 B/s rx, 0 B/s tx]"), "{rendered}");

        assert!(compute_rates(&prev, &curr, Duration::ZERO).is_empty());
    }
}
