//! Asynchronous DNS resolution for hostname peer endpoints.
//!
//! Resolution always runs off the packet event loop (via `tokio::net::lookup_host`
//! with a timeout and per-peer in-flight cap), so a dead full-tunnel DNS server
//! can neither stall forwarding nor spawn unbounded blocking lookups.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use vpn_proto::device::PeerConfig;
use vpn_proto::keys::PublicKey;

use crate::config::{self, Endpoint};

/// Bounds how long we wait for a single DNS lookup.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
/// Re-resolve a hostname endpoint once a handshake attempt stalls this long
/// (3 x `REKEY_TIMEOUT`).
pub const STALL_AFTER: Duration = Duration::from_secs(15);
/// Minimum wait between resolution attempts for the same peer.
pub const RERESOLVE_COOLDOWN: Duration = Duration::from_secs(30);

pub type HostnameMap = HashMap<PublicKey, (String, u16)>;
pub type LookupFn = Arc<
    dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>>
        + Send
        + Sync,
>;

/// Default OS resolver using Tokio's blocking thread pool with a timeout.
pub fn system_lookup() -> LookupFn {
    Arc::new(|host, port| Box::pin(resolve_host(host, port, RESOLVE_TIMEOUT)))
}

pub async fn resolve_host(host: String, port: u16, timeout: Duration) -> io::Result<SocketAddr> {
    let lookup = tokio::net::lookup_host((host.as_str(), port));
    let mut addrs = tokio::time::timeout(timeout, lookup).await.map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("DNS lookup timed out for {host}:{port}"),
        )
    })??;
    addrs.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no addresses found for {host}:{port}"),
        )
    })
}

/// Converts config peers into `PeerConfig`s, resolving hostname endpoints
/// concurrently off the event loop. Any lookup failure logs a warning and
/// leaves the peer's endpoint `None` (or its `existing` address on reload, when
/// the hostname didn't change) so the background resolver can retry later.
pub async fn resolve_peers(
    peers: &[config::Peer],
    existing: &HashMap<PublicKey, (String, u16, SocketAddr)>,
    lookup: &LookupFn,
) -> (Vec<PeerConfig>, HostnameMap) {
    let mut resolved = Vec::with_capacity(peers.len());
    let mut hostnames = HashMap::new();

    for p in peers {
        let endpoint = match &p.endpoint {
            None => None,
            Some(Endpoint::Addr(addr)) => Some(*addr),
            Some(Endpoint::Host { host, port }) => {
                hostnames.insert(p.public_key.clone(), (host.clone(), *port));
                if let Some((prev_host, prev_port, prev_addr)) = existing.get(&p.public_key)
                    && prev_host == host
                    && prev_port == port
                {
                    Some(*prev_addr)
                } else {
                    match lookup(host.clone(), *port).await {
                        Ok(addr) => {
                            tracing::info!(
                                peer = %p.public_key.to_base64(),
                                name = p.name.as_deref().unwrap_or(""),
                                host = %host,
                                port,
                                endpoint = %addr,
                                "resolved peer endpoint"
                            );
                            Some(addr)
                        }
                        Err(e) => {
                            tracing::warn!(
                                peer = %p.public_key.to_base64(),
                                name = p.name.as_deref().unwrap_or(""),
                                host = %host,
                                port,
                                %e,
                                "failed to resolve peer endpoint; will retry"
                            );
                            None
                        }
                    }
                }
            }
        };
        resolved.push(PeerConfig {
            public_key: p.public_key.clone(),
            preshared_key: p.preshared_key.clone(),
            endpoint,
            allowed_ips: p.allowed_ips.clone(),
            persistent_keepalive: p
                .persistent_keepalive
                .map(|s| Duration::from_secs(s.into())),
            expires_at: p.expires_at.as_ref().map(|e| e.at()),
        });
    }

    (resolved, hostnames)
}

/// Tracks hostname endpoints for background re-resolution on handshake stall,
/// enforcing per-peer cooldowns and at most one in-flight lookup per peer.
pub struct HostResolver {
    hostnames: HostnameMap,
    in_flight: HashSet<PublicKey>,
    last_attempt: HashMap<PublicKey, Instant>,
    cooldown: Duration,
    lookup: LookupFn,
    tx: mpsc::UnboundedSender<(PublicKey, String, u16, io::Result<SocketAddr>)>,
    rx: mpsc::UnboundedReceiver<(PublicKey, String, u16, io::Result<SocketAddr>)>,
}

impl HostResolver {
    pub fn new(hostnames: HostnameMap, lookup: LookupFn) -> Self {
        Self::with_cooldown(hostnames, lookup, RERESOLVE_COOLDOWN)
    }

    pub fn with_cooldown(hostnames: HostnameMap, lookup: LookupFn, cooldown: Duration) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            hostnames,
            in_flight: HashSet::new(),
            last_attempt: HashMap::new(),
            cooldown,
            lookup,
            tx,
            rx,
        }
    }

    pub fn set_hostnames(&mut self, hostnames: HostnameMap) {
        self.last_attempt.retain(|k, _| hostnames.contains_key(k));
        self.hostnames = hostnames;
    }

    /// Spawns background lookups for any `stalled` peers that have a hostname
    /// endpoint, no lookup currently in flight, and whose cooldown elapsed.
    pub fn check_stalled(&mut self, stalled: impl IntoIterator<Item = PublicKey>, now: Instant) {
        for key in stalled {
            let Some((host, port)) = self.hostnames.get(&key).cloned() else {
                continue;
            };
            if self.in_flight.contains(&key) {
                continue;
            }
            if self
                .last_attempt
                .get(&key)
                .is_some_and(|t| now.saturating_duration_since(*t) < self.cooldown)
            {
                continue;
            }
            self.in_flight.insert(key.clone());
            self.last_attempt.insert(key.clone(), now);
            let lookup = Arc::clone(&self.lookup);
            let tx = self.tx.clone();
            tokio::spawn(async move {
                let res = lookup(host.clone(), port).await;
                let _ = tx.send((key, host, port, res));
            });
        }
    }

    /// Waits for the next completed lookup. Cancel-safe for `tokio::select!`.
    pub async fn recv(&mut self) -> (PublicKey, String, u16, io::Result<SocketAddr>) {
        // `tx` is held by `self`, so this channel never closes while `self` lives.
        self.rx.recv().await.expect("resolver channel open")
    }

    /// Marks a lookup as finished and returns `Some((key, addr))` if the peer
    /// still tracks that same hostname and resolution succeeded.
    pub fn finish(
        &mut self,
        key: PublicKey,
        host: &str,
        port: u16,
        res: io::Result<SocketAddr>,
    ) -> Option<(PublicKey, SocketAddr)> {
        self.in_flight.remove(&key);
        let current = self.hostnames.get(&key)?;
        if current.0 != host || current.1 != port {
            return None;
        }
        match res {
            Ok(addr) => Some((key, addr)),
            Err(e) => {
                tracing::warn!(
                    peer = %key.to_base64(),
                    host,
                    port,
                    %e,
                    "failed to re-resolve peer endpoint"
                );
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use vpn_proto::keys::KeyPair;

    use super::*;

    #[tokio::test]
    async fn resolves_localhost_with_timeout() {
        let addr = resolve_host("localhost".into(), 51820, RESOLVE_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(addr.port(), 51820);
        assert!(addr.ip().is_loopback(), "{addr}");
    }

    #[tokio::test]
    async fn timeout_fails_cleanly() {
        let err = resolve_host("example.com".into(), 51820, Duration::from_nanos(1))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn respects_in_flight_cap_and_cooldown() {
        let key = KeyPair::generate().unwrap().public;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let lookup: LookupFn = Arc::new(move |_host, port| {
            let n = calls_ref.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if n == 0 {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "dead dns"))
                } else {
                    Ok(SocketAddr::from(([198, 51, 100, 9], port)))
                }
            })
        });

        let mut hostnames = HashMap::new();
        hostnames.insert(key.clone(), ("vpn.example.test".into(), 51820));
        let mut resolver = HostResolver::with_cooldown(hostnames, lookup, Duration::from_secs(10));

        let t0 = Instant::now();
        resolver.check_stalled([key.clone()], t0);
        // Duplicate call while in flight must not spawn a second lookup.
        resolver.check_stalled([key.clone()], t0);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let (pk, host, port, res) = resolver.recv().await;
        assert!(resolver.finish(pk, &host, port, res).is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Still inside cooldown.
        resolver.check_stalled([key.clone()], t0 + Duration::from_secs(5));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Past cooldown: retries and succeeds.
        resolver.check_stalled([key.clone()], t0 + Duration::from_secs(11));
        let (pk, host, port, res) = resolver.recv().await;
        assert_eq!(
            resolver.finish(pk, &host, port, res),
            Some((key, SocketAddr::from(([198, 51, 100, 9], 51820))))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn resolve_peers_preserves_existing_addr_when_hostname_unchanged() {
        let pk = KeyPair::generate().unwrap().public;
        let peer = config::Peer {
            name: Some("srv".into()),
            public_key: pk.clone(),
            preshared_key: None,
            endpoint: Some(Endpoint::Host {
                host: "vpn.example.test".into(),
                port: 51820,
            }),
            allowed_ips: vec![],
            persistent_keepalive: None,
            expires_at: None,
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let lookup: LookupFn = Arc::new(move |_, _| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(io::Error::other("should not be called")) })
        });
        let prev = SocketAddr::from(([203, 0, 113, 10], 51820));
        let mut existing = HashMap::new();
        existing.insert(pk, ("vpn.example.test".into(), 51820, prev));

        let (peers, hostnames) = resolve_peers(&[peer], &existing, &lookup).await;
        assert_eq!(peers[0].endpoint, Some(prev));
        assert_eq!(hostnames.len(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
