//! The whole tunnel as a sans-IO state machine: feed it packets from the TUN
//! device, datagrams from the UDP socket, and the time; it fills an `Outbox`
//! with what to send where. The event loop in vpnd only moves bytes.
//!
//! Session lifetimes and timers follow WireGuard (whitepaper section 6).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::time::{Duration, Instant, SystemTime};

use ipnet::IpNet;
use tracing::{debug, trace};

use crate::allowed_ips::AllowedIps;
use crate::cookie::{COOKIE_USE_LIFETIME, Cookie, CookieJar, MacKeys};
use crate::crypt::Crypt;
use crate::handshake::{HandshakeError, InitReceived, Initiator, Tai64N, read_init};
use crate::ip::IpHeader;
use crate::keys::{PresharedKey, PrivateKey, PublicKey};
use crate::ratelimit::{COOKIE_REPLIES_PER_SEC, COOKIE_REPLY_BURST, GlobalLimiter, SourceLimiter};
use crate::session::{Session, TransportError};
use crate::wire::{
    COOKIE_REPLY_LEN, CookieReply, DATA_HEADER_LEN, DATA_MIN_LEN, Data, HANDSHAKE_INIT_LEN,
    HANDSHAKE_RESPONSE_LEN, HandshakeInit, HandshakeResponse, Message, TAG_LEN,
};

/// Start a new handshake once a session has carried this many messages.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// The side that started a session starts a new one after this long.
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
/// Never send or accept on a session older than this.
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
/// Resend an unanswered initiation after this long.
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// Stop retrying a handshake (and drop queued packets) after this long.
pub const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
/// Reply with a keepalive if we received data and sent nothing for this long.
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Packets held per peer while a handshake is in flight.
pub const MAX_QUEUED: usize = 128;
/// Past this many valid initiations in one second we're under load, and
/// demand a cookie (mac2) before spending DH on an initiation. Each costs the
/// responder four X25519 operations, so this is far below what one core can
/// do; the point is to stop a flood before it gets anywhere near that.
pub const UNDER_LOAD_INITS_PER_SEC: u32 = 128;
const LOAD_WINDOW: Duration = Duration::from_secs(1);

/// If we sent data and heard nothing back for this long, the peer probably
/// lost our session (a restart, say), so start a new one. Longer than
/// KEEPALIVE_TIMEOUT so a live peer's passive keepalive always gets here first.
const DEAD_PEER_TIMEOUT: Duration = Duration::from_secs(15);
/// The initiator rekeys this early on receive, so a session that only carries
/// traffic towards us is replaced before the responder hits REJECT_AFTER_TIME.
const REKEY_ON_RECEIVE_AGE: Duration = Duration::from_secs(165);

const _: () =
    assert!(DEAD_PEER_TIMEOUT.as_secs() == KEEPALIVE_TIMEOUT.as_secs() + REKEY_TIMEOUT.as_secs());
const _: () = assert!(
    REKEY_ON_RECEIVE_AGE.as_secs()
        == REJECT_AFTER_TIME.as_secs() - KEEPALIVE_TIMEOUT.as_secs() - REKEY_TIMEOUT.as_secs()
);

/// Why a packet or message was discarded. Exposed as metrics labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    NotIp,
    NoRoute,
    QueueFull,
    NoEndpoint,
    HandshakeTimeout,
    Malformed,
    BadMac1,
    CookieBudget,
    RateLimited,
    BadInitiation,
    UnknownPeer,
    StaleInitiation,
    UnmatchedResponse,
    BadResponse,
    BadCookieReply,
    UnknownSession,
    ExpiredSession,
    Replay,
    AuthFailed,
    InvalidInnerPacket,
    SourceNotAllowed,
}

impl DropReason {
    pub const ALL: [Self; 21] = [
        Self::NotIp,
        Self::NoRoute,
        Self::QueueFull,
        Self::NoEndpoint,
        Self::HandshakeTimeout,
        Self::Malformed,
        Self::BadMac1,
        Self::CookieBudget,
        Self::RateLimited,
        Self::BadInitiation,
        Self::UnknownPeer,
        Self::StaleInitiation,
        Self::UnmatchedResponse,
        Self::BadResponse,
        Self::BadCookieReply,
        Self::UnknownSession,
        Self::ExpiredSession,
        Self::Replay,
        Self::AuthFailed,
        Self::InvalidInnerPacket,
        Self::SourceNotAllowed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotIp => "not_ip",
            Self::NoRoute => "no_route",
            Self::QueueFull => "queue_full",
            Self::NoEndpoint => "no_endpoint",
            Self::HandshakeTimeout => "handshake_timeout",
            Self::Malformed => "malformed",
            Self::BadMac1 => "bad_mac1",
            Self::CookieBudget => "cookie_budget",
            Self::RateLimited => "rate_limited",
            Self::BadInitiation => "bad_initiation",
            Self::UnknownPeer => "unknown_peer",
            Self::StaleInitiation => "stale_initiation",
            Self::UnmatchedResponse => "unmatched_response",
            Self::BadResponse => "bad_response",
            Self::BadCookieReply => "bad_cookie_reply",
            Self::UnknownSession => "unknown_session",
            Self::ExpiredSession => "expired_session",
            Self::Replay => "replay",
            Self::AuthFailed => "auth_failed",
            Self::InvalidInnerPacket => "invalid_inner_packet",
            Self::SourceNotAllowed => "source_not_allowed",
        }
    }
}

#[derive(Default)]
struct Drops([u64; DropReason::ALL.len()]);

impl Drops {
    fn add(&mut self, r: DropReason, n: usize) {
        self.0[r as usize] += n as u64;
    }
}

/// Transport traffic with one peer. Bytes are UDP payload on the wire.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerCounters {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub handshakes: u64,
}

#[derive(Debug, Clone)]
pub struct PeerStats {
    pub public_key: PublicKey,
    pub endpoint: Option<SocketAddr>,
    pub counters: PeerCounters,
    pub since_handshake: Option<Duration>,
    pub handshake_rtt: Option<Duration>,
    pub has_session: bool,
    pub expired: bool,
}

#[derive(Debug, Clone)]
pub struct Stats {
    pub peers: Vec<PeerStats>,
    pub drops: Vec<(DropReason, u64)>,
    pub cookie_replies_sent: u64,
    pub under_load: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dest {
    Udp(SocketAddr),
    Tun,
}

/// Output of one `Device` call. Bytes live in one reusable buffer, so a
/// steady-state loop that clears it each iteration doesn't allocate.
#[derive(Default)]
pub struct Outbox {
    buf: Vec<u8>,
    items: Vec<(Dest, Range<usize>)>,
    /// Work `Device::finish` still has to do, in arrival order. Empty
    /// after `finish`, and always empty from `handle_*` and `tick`.
    pending: Vec<Pending>,
    /// Whether `run_crypto` has run over `pending`.
    crypto_done: bool,
    /// Counted in `Device::unfinished`.
    counted: bool,
    /// Bytes of held-back messages.
    held: Vec<u8>,
}

enum Pending {
    /// The cipher work for an item. `open` is set for received data.
    Crypto {
        item: usize,
        crypt: Crypt,
        ok: bool,
        open: Option<Received>,
    },
    /// A handshake or cookie message that arrived while data was still
    /// waiting on crypto, held so it's handled in arrival order.
    Message {
        from: SocketAddr,
        bytes: Range<usize>,
    },
}

struct Received {
    index: u32,
    from: SocketAddr,
    wire_len: usize,
}

impl Outbox {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn iter(&self) -> impl Iterator<Item = (Dest, &[u8])> {
        assert!(self.pending.is_empty(), "output before Device::finish");
        self.items.iter().map(|(d, r)| (*d, &self.buf[r.clone()]))
    }

    /// UDP datagrams grouped for segmentation offload (Linux UDP_SEGMENT):
    /// each run is up to `max_segments` adjacent datagrams to one address,
    /// all `segment` bytes except a possibly shorter last one, as one slice.
    pub fn udp_runs(
        &self,
        max_segments: usize,
    ) -> impl Iterator<Item = (SocketAddr, &[u8], usize)> {
        assert!(self.pending.is_empty(), "output before Device::finish");
        let mut items = self.items.iter().peekable();
        std::iter::from_fn(move || {
            let (to, first) = loop {
                match items.next()? {
                    (Dest::Udp(to), r) => break (*to, r.clone()),
                    (Dest::Tun, _) => {}
                }
            };
            let segment = first.len();
            let mut end = first.end;
            let mut count = 1;
            // Only the last segment may be short, so a short one ends the run.
            let mut all_full = true;
            while all_full && count < max_segments {
                let Some((Dest::Udp(next_to), r)) = items.peek() else {
                    break;
                };
                if *next_to != to || r.start != end || r.len() > segment {
                    break;
                }
                all_full = r.len() == segment;
                end = r.end;
                count += 1;
                items.next();
            }
            Some((to, &self.buf[first.start..end], segment))
        })
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.items.clear();
        self.pending.clear();
        self.held.clear();
        self.crypto_done = false;
        assert!(!self.counted, "cleared an Outbox that was never finished");
    }

    /// Whether `Device::finish` has work here. When it doesn't, the output
    /// is ready as it is.
    pub fn needs_finish(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Bytes waiting on encryption or decryption.
    pub fn crypto_bytes(&self) -> usize {
        self.pending
            .iter()
            .map(|p| match p {
                Pending::Crypto { item, .. } => self.items[*item].1.len(),
                Pending::Message { .. } => 0,
            })
            .sum()
    }

    /// Does every encryption and decryption `Device` left here. Touches
    /// nothing but this `Outbox`, so it can run on any thread.
    pub fn run_crypto(&mut self) {
        for p in &mut self.pending {
            if let Pending::Crypto {
                item, crypt, ok, ..
            } = p
            {
                *ok = crypt.run(&mut self.buf[self.items[*item].1.clone()]);
            }
        }
        self.crypto_done = true;
    }

    /// Reserves `max` bytes, lets `write` fill a prefix of them, and keeps
    /// the item only if it succeeds.
    fn push<E>(
        &mut self,
        dest: Dest,
        max: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Result<&[u8], E> {
        let start = self.buf.len();
        self.buf.resize(start + max, 0);
        match write(&mut self.buf[start..]) {
            Ok(n) => {
                self.buf.truncate(start + n);
                self.items.push((dest, start..start + n));
                Ok(&self.buf[start..])
            }
            Err(e) => {
                self.buf.truncate(start);
                Err(e)
            }
        }
    }

    /// Leaves `crypt` to run over the item just pushed.
    fn defer(&mut self, crypt: Crypt, open: Option<Received>) {
        self.crypto_done = false;
        self.pending.push(Pending::Crypto {
            item: self.items.len() - 1,
            crypt,
            ok: false,
            open,
        });
    }

    fn hold(&mut self, datagram: &[u8], from: SocketAddr) {
        let start = self.held.len();
        self.held.extend_from_slice(datagram);
        self.pending.push(Pending::Message {
            from,
            bytes: start..self.held.len(),
        });
    }

    /// Marks an item dropped; `compact` removes it.
    fn discard(&mut self, item: usize) {
        let r = &mut self.items[item].1;
        r.end = r.start;
    }

    fn compact(&mut self) {
        self.items.retain(|(_, r)| !r.is_empty());
    }
}

pub struct PeerConfig {
    pub public_key: PublicKey,
    pub preshared_key: Option<PresharedKey>,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<IpNet>,
    /// Send a keepalive this often when idle, to hold NAT mappings open.
    pub persistent_keepalive: Option<Duration>,
    /// Optional wall-clock expiry after which handshakes are refused and
    /// live sessions are dropped.
    pub expires_at: Option<SystemTime>,
}

/// What `Device::set_peers` did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PeerChanges {
    pub added: usize,
    pub removed: usize,
    pub kept: usize,
}

struct Attempt {
    /// None after a response failed to authenticate; `tick` retries.
    initiator: Option<Initiator>,
    first_sent: Instant,
    last_sent: Instant,
    /// mac1 of the last initiation sent. A cookie reply is bound to it.
    sent_mac1: [u8; 16],
}

/// A session plus the timing the device needs to retire it.
struct Slot {
    session: Session,
    born: Instant,
    we_initiated: bool,
}

impl Slot {
    fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.born)
    }

    fn expired(&self, now: Instant) -> bool {
        self.age(now) >= REJECT_AFTER_TIME
    }
}

#[derive(Clone, Copy)]
enum Which {
    Current,
    Previous,
    Next,
}

struct Peer {
    public_key: PublicKey,
    preshared_key: Option<PresharedKey>,
    endpoint: Option<SocketAddr>,
    /// The endpoint the config gave, which `endpoint` roams away from.
    configured_endpoint: Option<SocketAddr>,
    allowed_ips: Vec<IpNet>,
    persistent_keepalive: Option<Duration>,
    expires_at: Option<SystemTime>,
    /// Confirmed session we send on.
    current: Option<Slot>,
    /// The session `current` replaced. Receive-only, so packets the peer sent
    /// before it switched still decrypt.
    previous: Option<Slot>,
    /// Session we accepted as responder, waiting for the initiator's first
    /// packet before we may send on it.
    next: Option<Slot>,
    attempt: Option<Attempt>,
    last_init: Option<Tai64N>,
    queue: VecDeque<Vec<u8>>,
    /// When we last sent a transport packet, data or keepalive.
    last_sent: Option<Instant>,
    /// First data we sent since we last heard anything from the peer.
    awaiting_reply: Option<Instant>,
    /// First data we received since we last sent anything.
    owe_keepalive: Option<Instant>,
    /// For stamping mac1 on what we send this peer.
    keys: MacKeys,
    /// Cookie the peer gave us while under load, and when.
    cookie: Option<(Cookie, Instant)>,
    counters: PeerCounters,
    last_handshake: Option<Instant>,
    handshake_rtt: Option<Duration>,
}

impl Peer {
    fn new(c: PeerConfig) -> Self {
        Self {
            keys: MacKeys::new(&c.public_key),
            cookie: None,
            counters: PeerCounters::default(),
            last_handshake: None,
            handshake_rtt: None,
            public_key: c.public_key,
            preshared_key: c.preshared_key,
            endpoint: c.endpoint,
            configured_endpoint: c.endpoint,
            allowed_ips: c.allowed_ips,
            persistent_keepalive: c.persistent_keepalive,
            expires_at: c.expires_at,
            current: None,
            previous: None,
            next: None,
            attempt: None,
            last_init: None,
            queue: VecDeque::new(),
            last_sent: None,
            awaiting_reply: None,
            owe_keepalive: None,
        }
    }

    fn is_expired(&self, wall_now: SystemTime) -> bool {
        self.expires_at.is_some_and(|at| wall_now >= at)
    }

    fn clear_sessions(&mut self) {
        self.current = None;
        self.previous = None;
        self.next = None;
        self.attempt = None;
        self.queue.clear();
        self.awaiting_reply = None;
        self.owe_keepalive = None;
    }

    fn slot(&mut self, which: Which) -> &mut Option<Slot> {
        match which {
            Which::Current => &mut self.current,
            Which::Previous => &mut self.previous,
            Which::Next => &mut self.next,
        }
    }

    fn find(&self, index: u32) -> Option<Which> {
        [
            (Which::Current, &self.current),
            (Which::Previous, &self.previous),
            (Which::Next, &self.next),
        ]
        .into_iter()
        .find_map(|(w, s)| {
            s.as_ref()
                .is_some_and(|s| s.session.local_index == index)
                .then_some(w)
        })
    }

    fn pending_index(&self) -> Option<u32> {
        self.attempt
            .as_ref()
            .and_then(|a| a.initiator.as_ref())
            .map(Initiator::sender_index)
    }

    fn owns_index(&self, index: u32) -> bool {
        self.find(index).is_some() || self.pending_index() == Some(index)
    }

    fn mark_sent(&mut self, now: Instant, data: bool) {
        self.last_sent = Some(now);
        self.owe_keepalive = None;
        if data && self.awaiting_reply.is_none() {
            self.awaiting_reply = Some(now);
        }
    }

    fn mark_received(&mut self, now: Instant, data: bool) {
        self.awaiting_reply = None;
        if data && self.owe_keepalive.is_none() {
            self.owe_keepalive = Some(now);
        }
    }

    fn promote(&mut self, slot: Slot) {
        self.previous = self.current.replace(slot);
    }
}

pub struct Device {
    private: PrivateKey,
    /// For checking mac1 on what peers send us.
    keys: MacKeys,
    mtu: usize,
    peers: Vec<Peer>,
    jar: Option<CookieJar>,
    load_window: Option<(Instant, u32)>,
    under_load_until: Option<Instant>,
    pub(crate) load_threshold: u32,
    source_limit: SourceLimiter,
    cookie_limit: GlobalLimiter,
    drops: Drops,
    cookie_replies_sent: u64,
    /// Every peer's allowed_ips, to peer index.
    routes: AllowedIps<usize>,
    /// Peer by static key, for initiations.
    by_key: HashMap<PublicKey, usize>,
    /// Peer by an index we chose (live session or in-flight initiation), so
    /// an incoming datagram finds its peer without scanning them all.
    /// Entries go stale when sessions expire and `tick` sweeps them.
    by_index: HashMap<u32, usize>,
    /// Set when any peer's endpoint moves, for `take_endpoints_changed`.
    endpoints_changed: bool,
    /// Reused by `finish` so steady state doesn't allocate.
    settling: Vec<Pending>,
    /// Outboxes prepared but not yet finished. While there are any, a
    /// handshake message waits its turn behind them.
    unfinished: usize,
}

/// Points `endpoint` at `to`, returning whether it moved.
fn move_endpoint(endpoint: &mut Option<SocketAddr>, to: SocketAddr) -> bool {
    let moved = *endpoint != Some(to);
    *endpoint = Some(to);
    moved
}

impl Device {
    pub fn new(private: PrivateKey, mtu: usize) -> Self {
        Self {
            keys: MacKeys::new(&private.public_key()),
            private,
            mtu,
            peers: Vec::new(),
            jar: None,
            load_window: None,
            under_load_until: None,
            load_threshold: UNDER_LOAD_INITS_PER_SEC,
            source_limit: SourceLimiter::default(),
            cookie_limit: GlobalLimiter::new(COOKIE_REPLIES_PER_SEC, COOKIE_REPLY_BURST),
            drops: Drops::default(),
            cookie_replies_sent: 0,
            routes: AllowedIps::new(),
            by_key: HashMap::new(),
            by_index: HashMap::new(),
            endpoints_changed: false,
            settling: Vec::new(),
            unfinished: 0,
        }
    }

    pub fn add_peer(&mut self, c: PeerConfig) {
        let i = self.peers.len();
        for net in &c.allowed_ips {
            self.routes.insert(*net, i);
        }
        self.by_key.insert(c.public_key.clone(), i);
        self.peers.push(Peer::new(c));
    }

    /// Makes the peer list match `peers`, by public key. Peers that stay
    /// keep their sessions and queues and take the new allowed_ips and
    /// keepalive. Their endpoint only changes if the configured one did, so
    /// a reload doesn't undo roaming. Removed peers' sessions are dropped.
    pub fn set_peers(&mut self, peers: Vec<PeerConfig>) -> PeerChanges {
        let mut old: HashMap<PublicKey, Peer> = std::mem::take(&mut self.peers)
            .into_iter()
            .map(|p| (p.public_key.clone(), p))
            .collect();
        let mut changes = PeerChanges::default();
        for c in peers {
            let Some(mut peer) = old.remove(&c.public_key) else {
                changes.added += 1;
                self.endpoints_changed |= c.endpoint.is_some();
                self.peers.push(Peer::new(c));
                continue;
            };
            if c.endpoint != peer.configured_endpoint {
                match c.endpoint {
                    Some(to) => self.endpoints_changed |= move_endpoint(&mut peer.endpoint, to),
                    None => {
                        self.endpoints_changed |= peer.endpoint.is_some();
                        peer.endpoint = None;
                    }
                }
                peer.configured_endpoint = c.endpoint;
            }
            if c.preshared_key != peer.preshared_key {
                // Drop sessions derived with the old PSK so a rotation or
                // revocation takes effect immediately on the next handshake.
                peer.preshared_key = c.preshared_key;
                peer.current = None;
                peer.previous = None;
                peer.next = None;
                peer.attempt = None;
                peer.awaiting_reply = None;
                peer.owe_keepalive = None;
            }
            peer.persistent_keepalive = c.persistent_keepalive;
            peer.allowed_ips = c.allowed_ips;
            peer.expires_at = c.expires_at;
            if peer.is_expired(SystemTime::now()) {
                peer.clear_sessions();
            }
            changes.kept += 1;
            self.peers.push(peer);
        }
        changes.removed = old.len();
        self.endpoints_changed |= old.values().any(|p| p.endpoint.is_some());

        self.routes = AllowedIps::new();
        self.by_key.clear();
        self.by_index.clear();
        for (i, p) in self.peers.iter().enumerate() {
            for net in &p.allowed_ips {
                self.routes.insert(*net, i);
            }
            self.by_key.insert(p.public_key.clone(), i);
            let sessions = [&p.current, &p.previous, &p.next]
                .into_iter()
                .flatten()
                .map(|s| s.session.local_index);
            for index in sessions.chain(p.pending_index()) {
                self.by_index.insert(index, i);
            }
        }
        changes
    }

    /// Whether any peer's endpoint changed since the last call. The host
    /// uses this to keep routes to peers out of the tunnel (macOS).
    pub fn take_endpoints_changed(&mut self) -> bool {
        std::mem::take(&mut self.endpoints_changed)
    }

    /// Every peer endpoint currently known.
    pub fn endpoints(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.peers.iter().filter_map(|p| p.endpoint)
    }

    /// Updates a peer's endpoint (for example after re-resolving a hostname).
    /// Returns whether the endpoint changed.
    pub fn set_peer_endpoint(&mut self, key: &PublicKey, endpoint: SocketAddr) -> bool {
        let Some(&i) = self.by_key.get(key) else {
            return false;
        };
        let peer = &mut self.peers[i];
        if peer.endpoint == Some(endpoint) {
            peer.configured_endpoint = Some(endpoint);
            return false;
        }
        self.endpoints_changed |= move_endpoint(&mut peer.endpoint, endpoint);
        peer.configured_endpoint = Some(endpoint);
        true
    }

    /// Peers whose current handshake attempt has been running for at least
    /// `after` without completing, plus peers with no endpoint yet.
    pub fn stalled_peers(&self, now: Instant, after: Duration) -> Vec<PublicKey> {
        self.peers
            .iter()
            .filter(|p| {
                p.endpoint.is_none()
                    || p.attempt
                        .as_ref()
                        .is_some_and(|a| now.saturating_duration_since(a.first_sent) >= after)
            })
            .map(|p| p.public_key.clone())
            .collect()
    }

    pub fn stats(&self, now: Instant) -> Stats {
        let wall_now = SystemTime::now();
        Stats {
            peers: self
                .peers
                .iter()
                .map(|p| PeerStats {
                    public_key: p.public_key.clone(),
                    endpoint: p.endpoint,
                    counters: p.counters,
                    since_handshake: p.last_handshake.map(|t| now.saturating_duration_since(t)),
                    handshake_rtt: p.handshake_rtt,
                    has_session: p.current.as_ref().is_some_and(|s| !s.expired(now)),
                    expired: p.is_expired(wall_now),
                })
                .collect(),
            drops: DropReason::ALL
                .iter()
                .map(|&r| (r, self.drops.0[r as usize]))
                .collect(),
            cookie_replies_sent: self.cookie_replies_sent,
            under_load: self.under_load_until.is_some_and(|t| now < t),
        }
    }

    /// An outbound IP packet the kernel routed into the tunnel.
    pub fn handle_tun(&mut self, packet: &[u8], now: Instant, out: &mut Outbox) {
        self.prepare_tun([packet], now, out);
        out.run_crypto();
        self.finish(now, out);
    }

    /// Like `handle_tun` for many packets, but leaves the encryption in
    /// `out` for `Outbox::run_crypto` and the rest for `finish`.
    pub fn prepare_tun<'a>(
        &mut self,
        packets: impl IntoIterator<Item = &'a [u8]>,
        now: Instant,
        out: &mut Outbox,
    ) {
        for packet in packets {
            self.tun_packet(packet, now, out);
        }
        self.count(out);
    }

    fn tun_packet(&mut self, packet: &[u8], now: Instant, out: &mut Outbox) {
        let Some(h) = IpHeader::parse(packet) else {
            debug!(len = packet.len(), "dropping non-IP packet from TUN");
            self.drops.add(DropReason::NotIp, 1);
            return;
        };
        // The kernel sends its own traffic (IPv6 router solicitations, for
        // one) into any interface that's up, so this is routine.
        let Some(i) = self.route(h.dst) else {
            trace!(dst = %h.dst, "no peer for destination");
            self.drops.add(DropReason::NoRoute, 1);
            return;
        };
        self.send_or_queue(i, packet, now, out);
    }

    /// A datagram that arrived on the UDP socket.
    pub fn handle_udp(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        now: Instant,
        out: &mut Outbox,
    ) {
        self.prepare_udp([(from, datagram)], now, out);
        out.run_crypto();
        self.finish(now, out);
    }

    /// Like `handle_udp` for many datagrams, but leaves the decryption in
    /// `out` for `Outbox::run_crypto` and the rest for `finish`.
    pub fn prepare_udp<'a>(
        &mut self,
        datagrams: impl IntoIterator<Item = (SocketAddr, &'a [u8])>,
        now: Instant,
        out: &mut Outbox,
    ) {
        for (from, datagram) in datagrams {
            match Message::parse(datagram) {
                Ok(Message::Data(d)) => self.on_data(&d, from, now, out),
                // Data ahead of this one, here or in another Outbox, is
                // finished first, so a handshake sees the state it would
                // if every datagram ran start to end.
                _ if self.unfinished > 0 || out.needs_finish() => out.hold(datagram, from),
                _ => self.udp_datagram(datagram, from, now, out),
            }
        }
        self.count(out);
    }

    fn count(&mut self, out: &mut Outbox) {
        if out.needs_finish() && !out.counted {
            out.counted = true;
            self.unfinished += 1;
        }
    }

    /// Completes what `prepare_*` left in `out`, once `run_crypto` has run:
    /// received data is checked and delivered, held messages are handled,
    /// all in arrival order. Anything that queues more to encrypt (a
    /// handshake completing flushes its queue) is encrypted here.
    pub fn finish(&mut self, now: Instant, out: &mut Outbox) {
        while out.needs_finish() {
            assert!(out.crypto_done, "Device::finish before Outbox::run_crypto");
            let mut done = std::mem::take(&mut self.settling);
            std::mem::swap(&mut done, &mut out.pending);
            for p in done.drain(..) {
                match p {
                    Pending::Crypto {
                        item,
                        crypt,
                        ok,
                        open: Some(received),
                    } => self.finish_data(item, &crypt, ok, &received, now, out),
                    Pending::Crypto { open: None, .. } => {}
                    Pending::Message { from, bytes } => {
                        let datagram = out.held[bytes].to_vec();
                        self.udp_datagram(&datagram, from, now, out);
                    }
                }
            }
            self.settling = done;
            out.run_crypto();
        }
        out.compact();
        if std::mem::take(&mut out.counted) {
            self.unfinished -= 1;
        }
    }

    fn udp_datagram(&mut self, datagram: &[u8], from: SocketAddr, now: Instant, out: &mut Outbox) {
        match Message::parse(datagram) {
            // mac1 is one cheap hash, so junk dies here before any DH.
            Ok(Message::HandshakeInit(_) | Message::HandshakeResponse(_))
                if !self.keys.verify_mac1(datagram) =>
            {
                trace!(%from, "dropping handshake message with bad mac1");
                self.drops.add(DropReason::BadMac1, 1);
            }
            Ok(Message::HandshakeInit(m)) => {
                if self.under_load(now) {
                    if !self.jar(now).verify_mac2(datagram, from, now) {
                        if !self.cookie_limit.allow(now) {
                            trace!(%from, "cookie reply budget spent, dropping");
                            self.drops.add(DropReason::CookieBudget, 1);
                            return;
                        }
                        debug!(%from, "under load, replying with a cookie");
                        self.cookie_replies_sent += 1;
                        let jar = self.jar.as_mut().expect("created above");
                        let _ = out.push(Dest::Udp(from), COOKIE_REPLY_LEN, |b| {
                            let b = b.try_into().expect("push reserved exactly this many bytes");
                            jar.reply(datagram, m.sender_index, from, now, b);
                            Ok::<_, ()>(COOKIE_REPLY_LEN)
                        });
                        return;
                    }
                    // mac2 proved `from` is real, so limiting by it is fair.
                    if !self.source_limit.allow(from.ip(), now) {
                        debug!(%from, "rate limiting handshakes from this source");
                        self.drops.add(DropReason::RateLimited, 1);
                        return;
                    }
                }
                self.on_init(&m, from, now, out);
            }
            Ok(Message::HandshakeResponse(m)) => self.on_response(&m, from, now, out),
            Ok(Message::CookieReply(c)) => self.on_cookie_reply(&c, now),
            Ok(Message::Data(d)) => self.on_data(&d, from, now, out),
            Err(e) => {
                trace!(%from, %e, "dropping datagram");
                self.drops.add(DropReason::Malformed, 1);
            }
        }
    }

    /// Drives every timer. Call a few times a second.
    /// Drops sessions, pending attempts, and queued packets for any peer whose
    /// `expires_at` has passed.
    pub fn expire_peers(&mut self, wall_now: SystemTime) {
        let mut dropped = false;
        for peer in &mut self.peers {
            if peer.is_expired(wall_now)
                && (peer.current.is_some()
                    || peer.previous.is_some()
                    || peer.next.is_some()
                    || peer.attempt.is_some()
                    || !peer.queue.is_empty())
            {
                debug!(peer = ?peer.public_key, "peer expired, dropping sessions");
                peer.clear_sessions();
                dropped = true;
            }
        }
        if dropped {
            let peers = &self.peers;
            self.by_index
                .retain(|&index, &mut i| peers[i].owns_index(index));
        }
    }

    pub fn tick(&mut self, now: Instant, out: &mut Outbox) {
        let wall_now = SystemTime::now();
        self.expire_peers(wall_now);
        self.source_limit.forget_idle(now);
        for i in 0..self.peers.len() {
            let peer = &mut self.peers[i];
            if peer.is_expired(wall_now) {
                continue;
            }
            for which in [Which::Current, Which::Previous, Which::Next] {
                let slot = peer.slot(which);
                if slot.as_ref().is_some_and(|s| s.expired(now)) {
                    *slot = None;
                }
            }

            if let Some(a) = &peer.attempt {
                if now.saturating_duration_since(a.first_sent) >= REKEY_ATTEMPT_TIME {
                    debug!(peer = ?peer.public_key, dropped = peer.queue.len(), "handshake timed out");
                    self.drops
                        .add(DropReason::HandshakeTimeout, peer.queue.len());
                    peer.attempt = None;
                    peer.queue.clear();
                } else if now.saturating_duration_since(a.last_sent) >= REKEY_TIMEOUT {
                    self.initiate(i, now, out);
                }
                continue;
            }

            if peer
                .awaiting_reply
                .is_some_and(|t| now.saturating_duration_since(t) >= DEAD_PEER_TIMEOUT)
            {
                debug!(peer = ?peer.public_key, "no reply to our data, starting a new handshake");
                peer.awaiting_reply = None;
                self.initiate(i, now, out);
                continue;
            }

            if peer
                .owe_keepalive
                .is_some_and(|t| now.saturating_duration_since(t) >= KEEPALIVE_TIMEOUT)
            {
                self.send_keepalive(i, now, out);
            }

            let peer = &self.peers[i];
            if let Some(interval) = peer.persistent_keepalive {
                if peer.current.is_some() {
                    if peer
                        .last_sent
                        .is_none_or(|t| now.saturating_duration_since(t) >= interval)
                    {
                        self.send_keepalive(i, now, out);
                    }
                } else if peer.endpoint.is_some() {
                    // Bring the session up without waiting for traffic, so
                    // a peer behind NAT is reachable from the other side.
                    self.initiate(i, now, out);
                }
            }
        }
        // Last, so sessions this tick expired are already gone.
        let peers = &self.peers;
        self.by_index
            .retain(|&index, &mut i| peers[i].owns_index(index));
        out.run_crypto();
        self.finish(now, out);
    }

    fn route(&self, dst: IpAddr) -> Option<usize> {
        self.routes.lookup(dst).copied()
    }

    fn send_or_queue(&mut self, i: usize, packet: &[u8], now: Instant, out: &mut Outbox) {
        let mtu = self.mtu;
        let peer = &mut self.peers[i];
        if peer.is_expired(SystemTime::now()) {
            debug!(peer = ?peer.public_key, "peer expired, dropping outbound packet");
            return;
        }
        let usable = peer.current.as_mut().filter(|s| !s.expired(now));
        if let (Some(slot), Some(ep)) = (usable, peer.endpoint) {
            let max = Session::encrypted_len(packet.len(), mtu);
            let mut seal = None;
            let pushed = out.push(Dest::Udp(ep), max, |b| {
                let (n, s) = slot.session.prepare_seal(packet, mtu, b)?;
                seal = Some(s);
                Ok::<_, TransportError>(n)
            });
            match pushed.map(<[u8]>::len) {
                Ok(sent) => {
                    out.defer(seal.expect("set on success"), None);
                    peer.counters.tx_bytes += sent as u64;
                    peer.counters.tx_packets += 1;
                    let rekey = (slot.we_initiated && slot.age(now) >= REKEY_AFTER_TIME)
                        || slot.session.send_counter >= REKEY_AFTER_MESSAGES;
                    peer.mark_sent(now, true);
                    if rekey && peer.attempt.is_none() {
                        self.initiate(i, now, out);
                    }
                    return;
                }
                Err(TransportError::CounterExhausted) => {}
                Err(e) => {
                    debug!(%e, "dropping outbound packet");
                    return;
                }
            }
        }
        if peer.queue.len() < MAX_QUEUED {
            peer.queue.push_back(packet.to_vec());
        } else {
            debug!(peer = ?peer.public_key, "handshake queue full, dropping packet");
            self.drops.add(DropReason::QueueFull, 1);
        }
        if peer.attempt.is_none() {
            self.initiate(i, now, out);
        }
    }

    fn send_keepalive(&mut self, i: usize, now: Instant, out: &mut Outbox) {
        let peer = &mut self.peers[i];
        // With no usable session there's nothing to keep alive; settle the
        // debt either way so the timer doesn't fire every tick.
        peer.owe_keepalive = None;
        let usable = peer.current.as_mut().filter(|s| !s.expired(now));
        let mut seal = None;
        if let (Some(slot), Some(ep)) = (usable, peer.endpoint)
            && out
                .push(Dest::Udp(ep), DATA_MIN_LEN, |b| {
                    let (n, s) = slot.session.prepare_seal(&[], 0, b)?;
                    seal = Some(s);
                    Ok::<_, TransportError>(n)
                })
                .is_ok()
        {
            out.defer(seal.expect("set on success"), None);
            peer.counters.tx_bytes += DATA_MIN_LEN as u64;
            peer.counters.tx_packets += 1;
            peer.mark_sent(now, false);
        }
    }

    fn initiate(&mut self, i: usize, now: Instant, out: &mut Outbox) {
        let index = self.fresh_index();
        let Self {
            private,
            peers,
            drops,
            by_index,
            ..
        } = self;
        let peer = &mut peers[i];
        let Some(ep) = peer.endpoint else {
            debug!(peer = ?peer.public_key, "no endpoint known, can't start handshake");
            drops.add(DropReason::NoEndpoint, peer.queue.len());
            peer.queue.clear();
            return;
        };
        let first_sent = peer.attempt.as_ref().map_or(now, |a| a.first_sent);
        let cookie = peer
            .cookie
            .filter(|(_, at)| now.saturating_duration_since(*at) < COOKIE_USE_LIFETIME)
            .map(|(c, _)| c);
        let mut initiator = None;
        let mut sent_mac1 = [0; 16];
        let res = out.push(Dest::Udp(ep), HANDSHAKE_INIT_LEN, |b| {
            let msg = b.try_into().expect("push reserved exactly this many bytes");
            initiator = Some(Initiator::start(
                private,
                &peer.public_key,
                peer.preshared_key.as_ref(),
                index,
                Tai64N::now(),
                msg,
            )?);
            sent_mac1 = peer.keys.stamp(b, cookie.as_ref());
            Ok::<_, HandshakeError>(HANDSHAKE_INIT_LEN)
        });
        if let Err(e) = res {
            debug!(%e, "failed to build initiation");
        }
        // Record the attempt even on failure so `tick` retries instead of
        // every outbound packet trying again immediately.
        if initiator.is_some() {
            by_index.insert(index, i);
        }
        peer.attempt = Some(Attempt {
            initiator,
            first_sent,
            last_sent: now,
            sent_mac1,
        });
    }

    fn jar(&mut self, now: Instant) -> &mut CookieJar {
        let keys = &self.keys;
        self.jar.get_or_insert_with(|| CookieJar::new(keys, now))
    }

    /// Counts one mac1-valid initiation and says whether we're under load.
    fn under_load(&mut self, now: Instant) -> bool {
        let (start, count) = match self.load_window {
            Some((start, count)) if now.saturating_duration_since(start) < LOAD_WINDOW => {
                (start, count + 1)
            }
            _ => (now, 1),
        };
        self.load_window = Some((start, count));
        if count > self.load_threshold {
            self.under_load_until = Some(now + LOAD_WINDOW);
        }
        self.under_load_until.is_some_and(|t| now < t)
    }

    fn on_cookie_reply(&mut self, c: &CookieReply, now: Instant) {
        let Some(i) = self.pending_peer(c.receiver_index) else {
            trace!("cookie reply for no pending handshake");
            self.drops.add(DropReason::BadCookieReply, 1);
            return;
        };
        let peer = &mut self.peers[i];
        let sent_mac1 = peer.attempt.as_ref().expect("found above").sent_mac1;
        match peer.keys.open_reply(c, &sent_mac1) {
            // Don't resend now: the retry timer does, so a flood of cookie
            // replies can't make us flood initiations.
            Some(cookie) => peer.cookie = Some((cookie, now)),
            None => {
                debug!(peer = ?peer.public_key, "dropping cookie reply that didn't open");
                self.drops.add(DropReason::BadCookieReply, 1);
            }
        }
    }

    fn fresh_index(&self) -> u32 {
        loop {
            let candidate = getrandom::u32().expect("OS random source failed");
            // Stale entries count as taken until the next sweep, which only
            // makes this more conservative.
            if !self.by_index.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    /// The peer whose in-flight initiation used `index`.
    fn pending_peer(&self, index: u32) -> Option<usize> {
        let &i = self.by_index.get(&index)?;
        self.peers[i]
            .pending_index()
            .is_some_and(|x| x == index)
            .then_some(i)
    }

    fn on_init(&mut self, m: &HandshakeInit, from: SocketAddr, now: Instant, out: &mut Outbox) {
        let received = match read_init(&self.private, m) {
            Ok(r) => r,
            Err(e) => {
                debug!(%from, %e, "dropping initiation");
                self.drops.add(DropReason::BadInitiation, 1);
                return;
            }
        };
        let Some(&i) = self.by_key.get(received.peer()) else {
            debug!(%from, peer = ?received.peer(), "initiation from unknown key");
            self.drops.add(DropReason::UnknownPeer, 1);
            return;
        };
        let index = self.fresh_index();
        let peer = &mut self.peers[i];
        if peer.is_expired(SystemTime::now()) {
            debug!(%from, peer = ?peer.public_key, "ignoring initiation from expired peer");
            self.drops.add(DropReason::UnknownPeer, 1);
            return;
        }
        let timestamp = received.timestamp();
        match respond(
            received,
            peer.preshared_key.as_ref(),
            peer.last_init,
            index,
            &peer.keys,
            from,
            out,
        ) {
            Ok(session) => {
                peer.last_init = Some(timestamp);
                // The initiation proved the sender holds the peer's key and
                // the timestamp proved it's fresh, so this is where it lives now.
                self.endpoints_changed |= move_endpoint(&mut peer.endpoint, from);
                self.by_index.insert(index, i);
                peer.next = Some(Slot {
                    session,
                    born: now,
                    we_initiated: false,
                });
                peer.mark_received(now, false);
            }
            Err(e) => {
                debug!(%from, %e, "rejecting initiation");
                self.drops.add(DropReason::StaleInitiation, 1);
            }
        }
    }

    fn on_response(
        &mut self,
        m: &HandshakeResponse,
        from: SocketAddr,
        now: Instant,
        out: &mut Outbox,
    ) {
        let Some(i) = self.pending_peer(m.receiver_index) else {
            trace!(%from, "response for no pending handshake");
            self.drops.add(DropReason::UnmatchedResponse, 1);
            return;
        };
        let peer = &mut self.peers[i];
        if peer.is_expired(SystemTime::now()) {
            debug!(%from, peer = ?peer.public_key, "ignoring response for expired peer");
            peer.clear_sessions();
            self.drops.add(DropReason::ExpiredSession, 1);
            return;
        }
        let attempt = peer.attempt.as_mut().expect("found above");
        let sent_at = attempt.last_sent;
        let initiator = attempt.initiator.as_mut().expect("found above");
        match initiator.try_finish(m) {
            Ok(session) => {
                peer.attempt = None;
                peer.counters.handshakes += 1;
                peer.last_handshake = Some(now);
                peer.handshake_rtt = Some(now.saturating_duration_since(sent_at));
                peer.promote(Slot {
                    session,
                    born: now,
                    we_initiated: true,
                });
                self.endpoints_changed |= move_endpoint(&mut peer.endpoint, from);
                peer.mark_received(now, false);
                self.flush(i, true, now, out);
            }
            // The index is visible on the wire, so anyone can send a bogus
            // response (even with a valid mac1). `try_finish` leaves the
            // initiator intact so the genuine response still completes the
            // handshake immediately.
            Err(e) => {
                debug!(%from, %e, "dropping response");
                self.drops.add(DropReason::BadResponse, 1);
            }
        }
    }

    /// Copies a data message into `out` for decryption. `finish_data` does
    /// the rest once the batch is decrypted.
    fn on_data(&mut self, d: &Data, from: SocketAddr, now: Instant, out: &mut Outbox) {
        let Some((i, which)) = self.find_session(d.receiver_index) else {
            trace!(index = d.receiver_index, "data for unknown session");
            self.drops.add(DropReason::UnknownSession, 1);
            return;
        };
        if self.peers[i].is_expired(SystemTime::now()) {
            trace!(index = d.receiver_index, "data for expired peer");
            self.peers[i].clear_sessions();
            self.drops.add(DropReason::ExpiredSession, 1);
            return;
        }
        let slot = self.peers[i].slot(which).as_ref().expect("found above");
        if slot.expired(now) {
            trace!("data for expired session");
            self.drops.add(DropReason::ExpiredSession, 1);
            return;
        }
        let open = match slot.session.prepare_open(d) {
            Ok(open) => open,
            Err(e) => return self.drop_data(e),
        };
        let _ = out.push(Dest::Tun, d.ciphertext.len(), |b| {
            b.copy_from_slice(d.ciphertext);
            Ok::<_, ()>(b.len())
        });
        let received = Received {
            index: d.receiver_index,
            from,
            wire_len: DATA_HEADER_LEN + d.ciphertext.len(),
        };
        out.defer(open, Some(received));
    }

    fn find_session(&self, index: u32) -> Option<(usize, Which)> {
        let &i = self.by_index.get(&index)?;
        Some((i, self.peers[i].find(index)?))
    }

    fn drop_data(&mut self, e: TransportError) {
        trace!(%e, "dropping data");
        self.drops.add(
            match e {
                TransportError::Replay => DropReason::Replay,
                TransportError::InvalidInnerPacket => DropReason::InvalidInnerPacket,
                _ => DropReason::AuthFailed,
            },
            1,
        );
    }

    fn finish_data(
        &mut self,
        item: usize,
        crypt: &Crypt,
        ok: bool,
        received: &Received,
        now: Instant,
        out: &mut Outbox,
    ) {
        let Received {
            index,
            from,
            wire_len,
        } = *received;
        // The session can be gone or replaced if a handshake in the same
        // batch rotated it.
        let found = self.find_session(index).filter(|&(i, which)| {
            self.peers[i]
                .slot(which)
                .as_ref()
                .is_some_and(|slot| slot.session.issued(crypt))
        });
        let Some((i, which)) = found else {
            trace!(index, "data for a session replaced mid-batch");
            self.drops.add(DropReason::UnknownSession, 1);
            return out.discard(item);
        };
        if !ok {
            self.drop_data(TransportError::Decrypt);
            return out.discard(item);
        }
        let peer = &mut self.peers[i];
        if peer.is_expired(SystemTime::now()) {
            peer.clear_sessions();
            self.drops.add(DropReason::ExpiredSession, 1);
            return out.discard(item);
        }
        let slot = peer.slot(which).as_mut().expect("found above");
        let rekey_on_receive = matches!(which, Which::Current)
            && slot.we_initiated
            && slot.age(now) >= REKEY_ON_RECEIVE_AGE;
        let r = out.items[item].1.clone();
        let plaintext = &out.buf[r.start..r.end - TAG_LEN];
        let len = match slot.session.finish_open(crypt, plaintext) {
            Ok(packet) => packet.len(),
            Err(e) => {
                self.drop_data(e);
                return out.discard(item);
            }
        };
        out.items[item].1.end = r.start + len;
        let packet = &out.buf[r.start..r.start + len];
        peer.counters.rx_bytes += wire_len as u64;
        peer.counters.rx_packets += 1;
        let is_data = !packet.is_empty();
        // Cryptokey routing: the source must be an address we'd route back
        // to this same peer.
        let allowed =
            IpHeader::parse(packet).is_some_and(|h| self.routes.lookup(h.src) == Some(&i));
        if is_data && !allowed {
            debug!(peer = ?peer.public_key, "dropping packet from a source outside allowed_ips");
            self.drops.add(DropReason::SourceNotAllowed, 1);
        }
        if !is_data || !allowed {
            out.discard(item);
        }
        peer.mark_received(now, is_data);
        // Roaming: the packet authenticated and passed the replay window, so
        // the peer really is at `from` now (a laptop changing networks, a
        // NAT rebinding). Only the first copy of a packet gets this far.
        if peer.endpoint != Some(from) {
            debug!(peer = ?peer.public_key, old = ?peer.endpoint, new = %from, "peer roamed");
            self.endpoints_changed |= move_endpoint(&mut peer.endpoint, from);
        }

        if matches!(which, Which::Next) {
            let slot = peer.next.take().expect("found above");
            peer.counters.handshakes += 1;
            peer.last_handshake = Some(now);
            peer.promote(slot);
            self.flush(i, false, now, out);
        } else if rekey_on_receive && peer.attempt.is_none() {
            self.initiate(i, now, out);
        }
    }

    /// Sends everything queued for peer `i` on its new session. The
    /// initiator sends a keepalive if nothing is queued, since the responder
    /// can't send until it hears from us.
    fn flush(&mut self, i: usize, initiator: bool, now: Instant, out: &mut Outbox) {
        let queued = std::mem::take(&mut self.peers[i].queue);
        let had_queued = !queued.is_empty();
        for packet in queued {
            self.send_or_queue(i, &packet, now, out);
        }
        if initiator && !had_queued {
            self.send_keepalive(i, now, out);
        }
    }
}

fn respond(
    received: InitReceived,
    psk: Option<&PresharedKey>,
    last_init: Option<Tai64N>,
    index: u32,
    keys: &MacKeys,
    to: SocketAddr,
    out: &mut Outbox,
) -> Result<Session, HandshakeError> {
    let mut session = None;
    out.push(Dest::Udp(to), HANDSHAKE_RESPONSE_LEN, |b| {
        let msg = b.try_into().expect("push reserved exactly this many bytes");
        session = Some(received.accept(psk, last_init, index, msg)?);
        keys.stamp(b, None);
        Ok::<_, HandshakeError>(HANDSHAKE_RESPONSE_LEN)
    })?;
    Ok(session.expect("set on success"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;

    const A: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)), 1000);
    const B: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2)), 2000);

    fn ipv4(src: [u8; 4], dst: [u8; 4], body: u8) -> Vec<u8> {
        let mut p = vec![body; 28];
        p[..20].fill(0);
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p
    }

    fn to_b(body: u8) -> Vec<u8> {
        ipv4([10, 0, 0, 1], [10, 0, 0, 2], body)
    }

    fn to_a(body: u8) -> Vec<u8> {
        ipv4([10, 0, 0, 2], [10, 0, 0, 1], body)
    }

    /// A at 10.0.0.1 knows B's endpoint; B learns A's from the handshake.
    struct Net {
        a: Device,
        b: Device,
        now: Instant,
        /// Datagrams the network should drop, by message type byte.
        drop_types: Vec<u8>,
        sent: Vec<u8>,
        b_private: PrivateKey,
        a_public: PublicKey,
    }

    impl Net {
        fn new() -> Self {
            Self::with_keepalive(None)
        }

        fn with_keepalive(persistent_keepalive: Option<Duration>) -> Self {
            let (ka, kb) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
            let (b_private, a_public) = (kb.private.clone(), ka.public.clone());
            let mut a = Device::new(ka.private, 1420);
            a.add_peer(PeerConfig {
                public_key: kb.public,
                preshared_key: None,
                endpoint: Some(B),
                allowed_ips: vec!["10.0.0.2/32".parse().unwrap()],
                persistent_keepalive,
                expires_at: None,
            });
            let b = Self::fresh_b(kb.private.clone(), ka.public.clone());
            Self {
                a,
                b,
                now: Instant::now(),
                drop_types: vec![],
                sent: vec![],
                b_private,
                a_public,
            }
        }

        fn fresh_b(private: PrivateKey, a_public: PublicKey) -> Device {
            let mut b = Device::new(private, 1420);
            b.add_peer(PeerConfig {
                public_key: a_public,
                preshared_key: None,
                endpoint: None,
                allowed_ips: vec!["10.0.0.1/32".parse().unwrap()],
                persistent_keepalive: None,
                expires_at: None,
            });
            b
        }

        /// B loses all state, as if the process restarted.
        fn restart_b(&mut self) {
            self.b = Self::fresh_b(self.b_private.clone(), self.a_public.clone());
        }

        /// Delivers everything in `out` (emitted by the device at `from`)
        /// and whatever that triggers, until the network is quiet. Returns
        /// packets written to (A's TUN, B's TUN).
        fn pump(&mut self, from: SocketAddr, out: Outbox) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
            let mut tun = (vec![], vec![]);
            let mut pending = VecDeque::from([(from, out)]);
            while let Some((src, out)) = pending.pop_front() {
                for (dest, bytes) in out.iter() {
                    match dest {
                        Dest::Tun if src == A => tun.0.push(bytes.to_vec()),
                        Dest::Tun => tun.1.push(bytes.to_vec()),
                        Dest::Udp(to) => {
                            self.sent.push(bytes[0]);
                            if self.drop_types.contains(&bytes[0]) {
                                continue;
                            }
                            let mut next = Outbox::new();
                            let dev = if to == A { &mut self.a } else { &mut self.b };
                            dev.handle_udp(bytes, src, self.now, &mut next);
                            pending.push_back((to, next));
                        }
                    }
                }
            }
            tun
        }

        fn send_a(&mut self, packet: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
            let mut out = Outbox::new();
            self.a.handle_tun(packet, self.now, &mut out);
            self.pump(A, out)
        }

        fn send_b(&mut self, packet: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
            let mut out = Outbox::new();
            self.b.handle_tun(packet, self.now, &mut out);
            self.pump(B, out)
        }

        fn tick_a(&mut self, after: Duration) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
            self.now += after;
            let mut out = Outbox::new();
            self.a.tick(self.now, &mut out);
            self.pump(A, out)
        }

        fn tick_b(&mut self, after: Duration) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
            self.now += after;
            let mut out = Outbox::new();
            self.b.tick(self.now, &mut out);
            self.pump(B, out)
        }

        fn a_index(&self) -> u32 {
            self.a.peers[0]
                .current
                .as_ref()
                .unwrap()
                .session
                .local_index
        }
    }

    #[test]
    fn udp_runs_group_what_one_gso_send_can_carry() {
        let mut out = Outbox::new();
        let push = |out: &mut Outbox, dest, len: usize, byte: u8| {
            out.push(dest, len, |b| {
                b.fill(byte);
                Ok::<_, ()>(len)
            })
            .unwrap();
        };
        for (dest, len, byte) in [
            (Dest::Udp(A), 100, 1),
            (Dest::Udp(A), 100, 2),
            (Dest::Udp(A), 60, 3), // short, so it ends the run
            (Dest::Udp(A), 100, 4),
            (Dest::Udp(B), 100, 5), // new address
            (Dest::Tun, 50, 6),     // not UDP, and breaks adjacency
            (Dest::Udp(B), 100, 7),
            (Dest::Udp(B), 120, 8), // longer than the segment
        ] {
            push(&mut out, dest, len, byte);
        }
        let runs: Vec<_> = out
            .udp_runs(64)
            .map(|(to, bytes, seg)| (to, bytes.len(), seg, bytes[0], bytes[bytes.len() - 1]))
            .collect();
        assert_eq!(
            runs,
            [
                (A, 260, 100, 1, 3),
                (A, 100, 100, 4, 4),
                (B, 100, 100, 5, 5),
                (B, 100, 100, 7, 7),
                (B, 120, 120, 8, 8),
            ]
        );
        let capped: Vec<_> = out.udp_runs(2).map(|(_, b, _)| b.len()).collect();
        assert_eq!(capped, [200, 60, 100, 100, 100, 120]);
    }

    #[test]
    fn handshake_then_traffic_both_ways() {
        let mut net = Net::new();
        let (_, at_b) = net.send_a(&to_b(1));
        assert_eq!(at_b, vec![to_b(1)]);
        // init, response, then the queued packet. No keepalive needed.
        assert_eq!(net.sent, [1, 2, 4]);

        let (at_a, _) = net.send_b(&to_a(2));
        assert_eq!(at_a, vec![to_a(2)]);
        let (_, at_b) = net.send_a(&to_b(3));
        assert_eq!(at_b, vec![to_b(3)]);
        assert_eq!(net.sent, [1, 2, 4, 4, 4]);
    }

    #[test]
    fn queued_packets_arrive_in_order() {
        let mut net = Net::new();
        net.drop_types = vec![1];
        for body in 1..=3 {
            net.send_a(&to_b(body));
        }
        net.drop_types.clear();
        let (_, at_b) = net.tick_a(REKEY_TIMEOUT);
        assert_eq!(at_b, vec![to_b(1), to_b(2), to_b(3)]);
    }

    #[test]
    fn retries_lost_initiation_then_gives_up() {
        let mut net = Net::new();
        net.drop_types = vec![1];
        net.send_a(&to_b(1));
        net.tick_a(REKEY_TIMEOUT - Duration::from_millis(1));
        assert_eq!(net.sent, [1], "no retry before REKEY_TIMEOUT");
        net.tick_a(Duration::from_millis(1));
        assert_eq!(net.sent, [1, 1]);

        net.tick_a(REKEY_ATTEMPT_TIME);
        net.drop_types.clear();
        // The attempt was abandoned with its queue, so the next tick is quiet.
        let (_, at_b) = net.tick_a(REKEY_TIMEOUT);
        assert!(at_b.is_empty());
        assert_eq!(net.sent, [1, 1]);
    }

    #[test]
    fn initiator_sends_keepalive_when_nothing_queued() {
        let mut net = Net::new();
        net.drop_types = vec![1];
        net.send_a(&to_b(1));
        // Queue is dropped by the give-up; the next attempt has nothing queued.
        net.tick_a(REKEY_ATTEMPT_TIME);
        net.drop_types.clear();
        net.sent.clear();
        net.a.peers[0].attempt = None;
        let mut out = Outbox::new();
        net.a.initiate(0, net.now, &mut out);
        net.pump(A, out);
        assert_eq!(net.sent, [1, 2, 4]);
        assert!(
            net.b.peers[0].current.is_some(),
            "keepalive confirmed B's session"
        );
    }

    #[test]
    fn forged_response_does_not_stall_handshake() {
        let mut net = Net::new();
        net.drop_types = vec![1];
        net.send_a(&to_b(1));
        let index = net.a.peers[0]
            .attempt
            .as_ref()
            .unwrap()
            .initiator
            .as_ref()
            .unwrap()
            .sender_index();

        // Stamp a valid mac1 (anyone knowing A's public key can compute it)
        // so the forged response actually reaches `on_response`.
        let mut forged = [0u8; HANDSHAKE_RESPONSE_LEN];
        forged[0] = 2;
        forged[8..12].copy_from_slice(&index.to_le_bytes());
        MacKeys::new(&net.a_public).stamp(&mut forged, None);
        net.a.handle_udp(&forged, B, net.now, &mut Outbox::new());
        assert_eq!(drops(&net.a, DropReason::BadResponse), 1);

        // Even before REKEY_TIMEOUT, the genuine response must still finish
        // the pending handshake without stalling.
        let mut init_out = Outbox::new();
        net.drop_types.clear();
        let (_, at_b) = net.tick_a(REKEY_TIMEOUT);
        assert_eq!(at_b, vec![to_b(1)]);

        // Now verify the exact race: real initiation -> forged response with
        // valid mac1 -> real response arrives immediately -> succeeds with no retry.
        net.now += REKEY_AFTER_TIME;
        net.a.handle_tun(&to_b(2), net.now, &mut init_out);
        let init_wire = init_out.iter().find(|(_, b)| b[0] == 1).unwrap().1.to_vec();
        let mut resp_out = Outbox::new();
        net.b.handle_udp(&init_wire, A, net.now, &mut resp_out);
        let real_resp = resp_out.iter().find(|(_, b)| b[0] == 2).unwrap().1.to_vec();

        let pending_idx = net.a.peers[0].pending_index().unwrap();
        let mut forged2 = [0u8; HANDSHAKE_RESPONSE_LEN];
        forged2[0] = 2;
        forged2[8..12].copy_from_slice(&pending_idx.to_le_bytes());
        MacKeys::new(&net.a_public).stamp(&mut forged2, None);
        net.a.handle_udp(&forged2, B, net.now, &mut Outbox::new());
        assert_eq!(drops(&net.a, DropReason::BadResponse), 2);
        assert!(net.a.peers[0].pending_index().is_some());

        let mut finish_out = Outbox::new();
        net.a.handle_udp(&real_resp, B, net.now, &mut finish_out);
        assert!(net.a.peers[0].pending_index().is_none());
        assert_eq!(net.a.stats(net.now).peers[0].counters.handshakes, 2);
    }

    #[test]
    fn drops_spoofed_source_and_unrouted_packets() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        let (_, at_b) = net.send_a(&ipv4([10, 0, 0, 99], [10, 0, 0, 2], 5));
        assert!(
            at_b.is_empty(),
            "B must reject a source outside A's allowed_ips"
        );

        let before = net.sent.len();
        net.send_a(&ipv4([10, 0, 0, 1], [8, 8, 8, 8], 6));
        assert_eq!(net.sent.len(), before, "no peer routes 8.8.8.8");
    }

    #[test]
    fn ignores_initiation_from_unknown_key() {
        let mut net = Net::new();
        let stranger = KeyPair::generate().unwrap();
        let b_public = net.a.peers[0].public_key.clone();
        let mut c = Device::new(stranger.private, 1420);
        c.add_peer(PeerConfig {
            public_key: b_public,
            preshared_key: None,
            endpoint: Some(B),
            allowed_ips: vec!["10.0.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
            expires_at: None,
        });
        let mut out = Outbox::new();
        c.handle_tun(&to_b(1), net.now, &mut out);
        net.pump(A, out);
        assert_eq!(net.sent, [1], "B must not answer");
    }

    #[test]
    fn responder_without_endpoint_drops() {
        let mut net = Net::new();
        net.send_b(&to_a(1));
        assert!(net.sent.is_empty());
        assert!(net.b.peers[0].queue.is_empty());
    }

    #[test]
    fn initiator_rekeys_after_rekey_after_time() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        let old = net.a_index();
        net.now += REKEY_AFTER_TIME;

        // B is the responder for this session, so its traffic doesn't rekey.
        let (at_a, _) = net.send_b(&to_a(2));
        assert_eq!(at_a, vec![to_a(2)]);
        assert_eq!(net.sent, [1, 2, 4, 4]);

        // A's next send goes out on the old session, then starts a new one.
        let (_, at_b) = net.send_a(&to_b(3));
        assert_eq!(at_b, vec![to_b(3)]);
        assert_eq!(net.sent, [1, 2, 4, 4, 4, 1, 2, 4]);
        assert_ne!(net.a_index(), old);
        assert_eq!(
            net.a.peers[0]
                .previous
                .as_ref()
                .unwrap()
                .session
                .local_index,
            old
        );
        assert!(
            net.b.peers[0].next.is_none(),
            "keepalive promoted B's new session"
        );
    }

    #[test]
    fn rekeys_after_rekey_after_messages() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        net.a.peers[0]
            .current
            .as_mut()
            .unwrap()
            .session
            .send_counter = REKEY_AFTER_MESSAGES;
        net.send_a(&to_b(2));
        assert_eq!(net.sent, [1, 2, 4, 4, 1, 2, 4]);
    }

    #[test]
    fn previous_session_still_decrypts_in_flight_packets() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        net.send_b(&to_a(2));

        let mut in_flight = Outbox::new();
        net.b.handle_tun(&to_a(9), net.now, &mut in_flight);

        net.now += REKEY_AFTER_TIME;
        net.send_a(&to_b(3));
        assert!(net.a.peers[0].previous.is_some());

        let (at_a, _) = net.pump(B, in_flight);
        assert_eq!(at_a, vec![to_a(9)]);
    }

    #[test]
    fn idle_sessions_expire_on_tick() {
        let mut net = Net::new();
        let mut out = Outbox::new();
        net.a.initiate(0, net.now, &mut out);
        net.pump(A, out);
        assert!(net.b.peers[0].current.is_some());

        net.tick_a(REJECT_AFTER_TIME);
        net.tick_b(Duration::ZERO);
        assert!(net.a.peers[0].current.is_none());
        assert!(net.b.peers[0].current.is_none());
    }

    #[test]
    fn expired_session_is_refused_before_any_tick() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        net.send_b(&to_a(2));
        let old = net.a_index();
        let mut held = Outbox::new();
        net.a.handle_tun(&to_b(3), net.now, &mut held);

        net.now += REJECT_AFTER_TIME;
        let (_, at_b) = net.pump(A, held);
        assert!(at_b.is_empty(), "B refuses a packet on an expired session");

        let (_, at_b) = net.send_a(&to_b(4));
        assert_eq!(at_b, vec![to_b(4)]);
        assert_ne!(net.a_index(), old);
    }

    #[test]
    fn passive_keepalive_after_receiving_data() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        net.send_b(&to_a(2));
        let before = net.sent.len();

        net.tick_a(KEEPALIVE_TIMEOUT - Duration::from_millis(1));
        assert_eq!(net.sent.len(), before);
        net.tick_a(Duration::from_millis(1));
        assert_eq!(net.sent[before..], [4]);
        // Paid once; no further keepalives without new data.
        net.tick_a(KEEPALIVE_TIMEOUT);
        assert_eq!(net.sent.len(), before + 1);
    }

    #[test]
    fn replying_with_data_cancels_keepalive() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        net.send_b(&to_a(2));
        net.send_a(&to_b(3));
        let before = net.sent.len();
        net.tick_a(KEEPALIVE_TIMEOUT);
        assert_eq!(net.sent.len(), before);
    }

    #[test]
    fn recovers_when_peer_restarts() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        net.send_b(&to_a(2));

        net.restart_b();
        let (_, at_b) = net.send_a(&to_b(3));
        assert!(at_b.is_empty(), "restarted B doesn't know the old session");

        let before = net.sent.len();
        net.tick_a(DEAD_PEER_TIMEOUT - Duration::from_millis(1));
        assert_eq!(net.sent.len(), before);
        net.tick_a(Duration::from_millis(1));
        assert_eq!(net.sent[before..], [1, 2, 4]);

        let (_, at_b) = net.send_a(&to_b(4));
        assert_eq!(at_b, vec![to_b(4)]);
    }

    #[test]
    fn persistent_keepalive_brings_session_up_and_holds_it() {
        let mut net = Net::with_keepalive(Some(Duration::from_secs(25)));
        net.tick_a(Duration::ZERO);
        assert_eq!(net.sent, [1, 2, 4], "handshake without any traffic");
        assert!(net.b.peers[0].current.is_some());

        net.tick_a(Duration::from_secs(24));
        assert_eq!(net.sent.len(), 3);
        net.tick_a(Duration::from_secs(1));
        assert_eq!(net.sent, [1, 2, 4, 4]);
    }

    #[test]
    fn drops_initiation_with_bad_mac1() {
        let mut net = Net::new();
        let mut out = Outbox::new();
        net.a.initiate(0, net.now, &mut out);
        let (_, bytes) = out.iter().next().unwrap();
        let mut forged = bytes.to_vec();
        forged[HANDSHAKE_INIT_LEN - 20] ^= 1;
        let mut reply = Outbox::new();
        net.b.handle_udp(&forged, A, net.now, &mut reply);
        assert!(reply.is_empty());
        assert!(net.b.peers[0].next.is_none());
    }

    #[test]
    fn under_load_demands_a_cookie_first() {
        let mut net = Net::new();
        net.b.load_threshold = 0;
        let (_, at_b) = net.send_a(&to_b(1));
        assert!(at_b.is_empty());
        assert_eq!(net.sent, [1, 3], "cookie reply instead of a response");
        assert!(net.a.peers[0].cookie.is_some());

        // The retry carries mac2, so B does the DH even though still loaded.
        let (_, at_b) = net.tick_a(REKEY_TIMEOUT);
        assert_eq!(at_b, vec![to_b(1)]);
        assert_eq!(net.sent, [1, 3, 1, 2, 4]);
    }

    #[test]
    fn load_window_resets() {
        let mut net = Net::new();
        net.b.load_threshold = 2;
        let t = net.now;
        assert!(!net.b.under_load(t));
        assert!(!net.b.under_load(t));
        assert!(net.b.under_load(t), "third in a second tips it over");
        assert!(net.b.under_load(t + Duration::from_millis(999)));
        assert!(!net.b.under_load(t + Duration::from_secs(2)));
    }

    #[test]
    fn follows_peer_to_new_address() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        assert_eq!(net.b.peers[0].endpoint, Some(A));
        assert!(net.b.take_endpoints_changed(), "learned from the handshake");
        assert!(!net.b.take_endpoints_changed(), "reported once");

        let moved: SocketAddr = "198.51.100.9:3000".parse().unwrap();
        let mut out = Outbox::new();
        net.a.handle_tun(&to_b(2), net.now, &mut out);
        let (_, wire) = out.iter().next().unwrap();
        let mut at_b = Outbox::new();
        net.b.handle_udp(wire, moved, net.now, &mut at_b);
        assert_eq!(at_b.iter().count(), 1, "packet delivered");
        assert_eq!(net.b.peers[0].endpoint, Some(moved));
        assert!(net.b.take_endpoints_changed());
        assert_eq!(net.b.endpoints().collect::<Vec<_>>(), [moved]);

        // B now answers at the new address.
        let mut reply = Outbox::new();
        net.b.handle_tun(&to_a(3), net.now, &mut reply);
        assert_eq!(reply.iter().next().unwrap().0, Dest::Udp(moved));
    }

    #[test]
    fn forged_or_replayed_packets_do_not_move_the_endpoint() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        let attacker: SocketAddr = "203.0.113.66:6666".parse().unwrap();

        let mut out = Outbox::new();
        net.a.handle_tun(&to_b(2), net.now, &mut out);
        let (_, wire) = out.iter().next().unwrap();
        let wire = wire.to_vec();
        net.pump(A, out);
        net.b.take_endpoints_changed();

        let mut sink = Outbox::new();
        net.b.handle_udp(&wire, attacker, net.now, &mut sink);
        assert_eq!(
            net.b.peers[0].endpoint,
            Some(A),
            "replay of a delivered packet"
        );

        let mut forged = wire.clone();
        forged[8..16].copy_from_slice(&999u64.to_le_bytes());
        net.b.handle_udp(&forged, attacker, net.now, &mut sink);
        assert_eq!(
            net.b.peers[0].endpoint,
            Some(A),
            "forged counter fails auth"
        );
        assert!(sink.is_empty());
        assert!(!net.b.take_endpoints_changed());
    }

    #[test]
    fn rate_limits_proven_sources_under_load() {
        let mut net = Net::new();
        net.b.load_threshold = 0;
        net.drop_types = vec![2];
        net.send_a(&to_b(1));
        assert!(net.a.peers[0].cookie.is_some());

        // Ten initiations in the same instant, all carrying a valid mac2.
        let mut responses = 0;
        for _ in 0..10 {
            let mut out = Outbox::new();
            net.a.peers[0].attempt = None;
            net.a.initiate(0, net.now, &mut out);
            let (_, init) = out.iter().next().unwrap();
            let mut reply = Outbox::new();
            net.b.handle_udp(init, A, net.now, &mut reply);
            responses += reply.iter().filter(|(_, b)| b[0] == 2).count();
        }
        assert_eq!(responses, crate::ratelimit::HANDSHAKE_BURST as usize);
    }

    fn drops(d: &Device, r: DropReason) -> u64 {
        d.drops.0[r as usize]
    }

    #[test]
    fn counts_traffic_handshakes_and_drops() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        net.send_b(&to_a(2));
        let a = net.a.stats(net.now);
        let p = &a.peers[0];
        assert!(p.has_session);
        assert_eq!(p.since_handshake, Some(Duration::ZERO));
        assert_eq!(p.counters.handshakes, 1);
        assert_eq!((p.counters.tx_packets, p.counters.rx_packets), (1, 1));
        // 28-byte packet padded to 32, plus 16 header and 16 tag.
        assert_eq!((p.counters.tx_bytes, p.counters.rx_bytes), (64, 64));
        let b = net.b.stats(net.now);
        assert_eq!(
            b.peers[0].counters.handshakes, 1,
            "responder counts on promotion"
        );

        net.send_a(&ipv4([10, 0, 0, 1], [8, 8, 8, 8], 0));
        net.send_a(&ipv4([10, 0, 0, 99], [10, 0, 0, 2], 0));
        net.b.handle_udp(&[9, 9, 9], A, net.now, &mut Outbox::new());
        assert_eq!(drops(&net.a, DropReason::NoRoute), 1);
        assert_eq!(drops(&net.b, DropReason::SourceNotAllowed), 1);
        assert_eq!(drops(&net.b, DropReason::Malformed), 1);

        net.now += Duration::from_secs(7);
        assert_eq!(
            net.a.stats(net.now).peers[0].since_handshake,
            Some(Duration::from_secs(7))
        );
    }

    #[test]
    fn index_table_tracks_live_sessions_only() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        // A: the session it initiated. B: the session it accepted.
        assert_eq!(net.a.by_index.len(), 1);
        assert_eq!(net.b.by_index.len(), 1);

        net.now += REKEY_AFTER_TIME;
        net.send_a(&to_b(2));
        assert_eq!(net.a.by_index.len(), 2, "current and previous");

        net.tick_a(REJECT_AFTER_TIME);
        assert!(net.a.by_index.is_empty(), "expired sessions swept");
    }

    /// A's encrypted datagrams for `packets`, not delivered.
    fn seal_batch(net: &mut Net, packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut out = Outbox::new();
        net.a
            .prepare_tun(packets.iter().map(Vec::as_slice), net.now, &mut out);
        out.run_crypto();
        net.a.finish(net.now, &mut out);
        out.iter().map(|(_, b)| b.to_vec()).collect()
    }

    /// Delivers `batches` to B the way a pipeline would: every batch
    /// prepared before any crypto runs, crypto run last batch first, then
    /// finished in order. Returns what reached B's TUN.
    fn open_pipelined(net: &mut Net, batches: &[&[Vec<u8>]]) -> Vec<Vec<u8>> {
        let mut outs: Vec<Outbox> = batches.iter().map(|_| Outbox::new()).collect();
        for (batch, out) in batches.iter().zip(&mut outs) {
            let datagrams = batch.iter().map(|d| (A, d.as_slice()));
            net.b.prepare_udp(datagrams, net.now, out);
        }
        outs.iter_mut().rev().for_each(Outbox::run_crypto);
        let mut tun = vec![];
        for out in &mut outs {
            net.b.finish(net.now, out);
            tun.extend(
                out.iter()
                    .filter(|&(d, _)| d == Dest::Tun)
                    .map(|(_, b)| b.to_vec()),
            );
        }
        tun
    }

    #[test]
    fn batches_finish_in_order_whatever_order_the_crypto_runs() {
        let mut net = Net::new();
        net.send_a(&to_b(0));
        let packets: Vec<_> = (1..=20).map(to_b).collect();
        let wire = seal_batch(&mut net, &packets);
        assert_eq!(wire.len(), 20);
        let batches: Vec<&[Vec<u8>]> = wire.chunks(7).collect();
        assert_eq!(open_pipelined(&mut net, &batches), packets);
    }

    #[test]
    fn duplicates_and_forgeries_in_flight_drop_alone() {
        let mut net = Net::new();
        net.send_a(&to_b(0));
        let mut wire = seal_batch(&mut net, &[to_b(1), to_b(2), to_b(3)]);
        let mut forged = wire[1].clone();
        *forged.last_mut().unwrap() ^= 1;
        wire.insert(1, forged);
        // A duplicate in the same batch, and one in a later batch.
        wire.push(wire[0].clone());
        let later = [wire[2].clone()];
        let tun = open_pipelined(&mut net, &[&wire, &later]);
        assert_eq!(tun, [to_b(1), to_b(2), to_b(3)]);
        assert_eq!(drops(&net.b, DropReason::AuthFailed), 1);
        assert_eq!(drops(&net.b, DropReason::Replay), 2);
    }

    #[test]
    fn first_batch_on_a_new_session_all_arrives() {
        let mut net = Net::new();
        // Handshake completes but A's data is lost, so B's session is still
        // waiting for confirmation.
        net.drop_types = vec![4];
        net.send_a(&to_b(0));
        net.drop_types.clear();
        let packets: Vec<_> = (1..=5).map(to_b).collect();
        let wire = seal_batch(&mut net, &packets);
        // The first packet promotes the session, which moves it to another
        // slot before the rest are finished.
        assert_eq!(open_pipelined(&mut net, &[&wire[..2], &wire[2..]]), packets);
        assert_eq!(net.b.stats(net.now).peers[0].counters.handshakes, 1);
    }

    /// B's session is still unconfirmed (A's data got lost), and A has data
    /// for it plus a fresh initiation. Handled out of order, the init would
    /// replace that session before the data confirms it.
    fn data_then_init() -> (Net, Vec<u8>, Vec<u8>) {
        let mut net = Net::new();
        net.drop_types = vec![4];
        net.send_a(&to_b(0));
        net.drop_types.clear();
        let data = seal_batch(&mut net, &[to_b(1)]).remove(0);
        let mut out = Outbox::new();
        net.a.initiate(0, net.now, &mut out);
        let init = out.iter().next().unwrap().1.to_vec();
        (net, data, init)
    }

    #[test]
    fn a_handshake_waits_for_data_ahead_of_it() {
        let (mut net, data, init) = data_then_init();
        assert_eq!(open_pipelined(&mut net, &[&[data, init]]), [to_b(1)]);
        // Same, with the init in the next batch while the first is in flight.
        let (mut net, data, init) = data_then_init();
        assert_eq!(open_pipelined(&mut net, &[&[data], &[init]]), [to_b(1)]);
    }

    /// A's config for B, as `Net::new` sets it up.
    fn b_at_a(net: &Net) -> PeerConfig {
        PeerConfig {
            public_key: net.b_private.public_key(),
            preshared_key: None,
            endpoint: Some(B),
            allowed_ips: vec!["10.0.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
            expires_at: None,
        }
    }

    fn other_peer() -> PeerConfig {
        PeerConfig {
            public_key: KeyPair::generate().unwrap().public,
            preshared_key: None,
            endpoint: Some("192.0.2.3:3000".parse().unwrap()),
            allowed_ips: vec!["10.0.0.3/32".parse().unwrap()],
            persistent_keepalive: None,
            expires_at: None,
        }
    }

    #[test]
    fn reload_keeps_sessions_of_peers_that_stay() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        // The new peer goes first, so B's position in the list moves.
        let changes = net.a.set_peers(vec![other_peer(), b_at_a(&net)]);
        assert_eq!(
            changes,
            PeerChanges {
                added: 1,
                removed: 0,
                kept: 1
            }
        );

        let (_, at_b) = net.send_a(&to_b(2));
        assert_eq!(at_b, vec![to_b(2)]);
        let (at_a, _) = net.send_b(&to_a(3));
        assert_eq!(at_a, vec![to_a(3)], "B's index and source still map to B");
        assert_eq!(net.sent, [1, 2, 4, 4, 4], "no new handshake");
    }

    #[test]
    fn removed_peer_is_forgotten() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        net.a.take_endpoints_changed();
        let changes = net.a.set_peers(vec![]);
        assert_eq!(changes.removed, 1);
        assert!(net.a.by_index.is_empty());
        assert!(net.a.take_endpoints_changed(), "B's endpoint is gone");
        assert_eq!(net.a.endpoints().count(), 0);

        let (at_a, _) = net.send_b(&to_a(2));
        assert!(at_a.is_empty(), "B's session went with it");
        assert_eq!(drops(&net.a, DropReason::UnknownSession), 1);
    }

    #[test]
    fn reload_applies_new_allowed_ips() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        let mut b = b_at_a(&net);
        b.allowed_ips = vec!["10.0.0.9/32".parse().unwrap()];
        net.a.set_peers(vec![b]);

        net.send_a(&to_b(2));
        assert_eq!(drops(&net.a, DropReason::NoRoute), 1);
        let (at_a, _) = net.send_b(&to_a(3));
        assert!(at_a.is_empty());
        assert_eq!(drops(&net.a, DropReason::SourceNotAllowed), 1);
    }

    #[test]
    fn reload_keeps_a_roamed_endpoint_unless_the_config_moved() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        let moved: SocketAddr = "198.51.100.9:3000".parse().unwrap();
        let mut out = Outbox::new();
        net.b.handle_tun(&to_a(2), net.now, &mut out);
        let (_, wire) = out.iter().next().unwrap();
        net.a.handle_udp(wire, moved, net.now, &mut Outbox::new());
        assert_eq!(net.a.peers[0].endpoint, Some(moved));
        net.a.take_endpoints_changed();

        net.a.set_peers(vec![b_at_a(&net)]);
        assert_eq!(
            net.a.peers[0].endpoint,
            Some(moved),
            "same config, B is still where it roamed"
        );
        assert!(!net.a.take_endpoints_changed());

        let elsewhere: SocketAddr = "192.0.2.50:2000".parse().unwrap();
        let mut b = b_at_a(&net);
        b.endpoint = Some(elsewhere);
        net.a.set_peers(vec![b]);
        let mut elsewhere_removed = b_at_a(&net);
        elsewhere_removed.endpoint = None;
        net.a.set_peers(vec![elsewhere_removed]);
        assert_eq!(net.a.peers[0].endpoint, None);
        assert!(net.a.take_endpoints_changed());
    }

    #[test]
    fn stalled_peers_and_set_peer_endpoint() {
        let mut net = Net::new();
        let b_key = net.a.peers[0].public_key.clone();
        net.a.handle_tun(&to_b(1), net.now, &mut Outbox::new());
        assert!(
            net.a
                .stalled_peers(net.now + Duration::from_secs(10), Duration::from_secs(15))
                .is_empty()
        );
        assert_eq!(
            net.a
                .stalled_peers(net.now + Duration::from_secs(15), Duration::from_secs(15)),
            vec![b_key.clone()]
        );

        let moved = SocketAddr::from(([198, 51, 100, 2], 51821));
        assert!(net.a.set_peer_endpoint(&b_key, moved));
        assert!(net.a.take_endpoints_changed());
        assert_eq!(net.a.endpoints().collect::<Vec<_>>(), vec![moved]);
        assert!(!net.a.set_peer_endpoint(&b_key, moved));
        assert!(!net.a.take_endpoints_changed());
    }

    #[test]
    fn reload_with_changed_psk_drops_old_session() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        assert!(net.a.peers[0].current.is_some());

        // Same PSK (None) preserves the live session.
        net.a.set_peers(vec![b_at_a(&net)]);
        assert!(net.a.peers[0].current.is_some());

        // New PSK drops old sessions immediately so a fresh handshake uses it.
        let psk = PresharedKey::generate().unwrap();
        let mut updated = b_at_a(&net);
        updated.preshared_key = Some(psk.clone());
        net.a.set_peers(vec![updated]);
        assert!(net.a.peers[0].current.is_none());

        // Until B has the matching PSK, traffic can't re-establish.
        let (to_b_pkts, _) = net.send_a(&to_b(2));
        assert!(to_b_pkts.is_empty());

        // Once B gets the same PSK, handshake and traffic succeed.
        let a_at_b = PeerConfig {
            public_key: net.b.peers[0].public_key.clone(),
            preshared_key: Some(psk),
            endpoint: None,
            allowed_ips: vec!["10.0.0.1/32".parse().unwrap()],
            persistent_keepalive: None,
            expires_at: None,
        };
        net.b.set_peers(vec![a_at_b]);
        net.now += REKEY_TIMEOUT;
        let mut out = Outbox::new();
        net.a.tick(net.now, &mut out);
        net.pump(A, out);
        let (_, delivered) = net.send_a(&to_b(3));
        assert_eq!(delivered, vec![to_b(3)]);
    }

    #[test]
    fn records_handshake_rtt() {
        let mut net = Net::new();
        let mut out = Outbox::new();
        net.a.handle_tun(&to_b(1), net.now, &mut out);
        // Simulate 42ms round-trip time between initiation and response.
        let rtt = Duration::from_millis(42);
        net.now += rtt;
        net.pump(A, out);
        let stats = net.a.stats(net.now);
        assert_eq!(stats.peers[0].handshake_rtt, Some(rtt));
    }

    #[test]
    fn expired_peer_drops_session_and_refuses_handshake() {
        let mut net = Net::new();
        net.send_a(&to_b(1));
        assert!(net.a.peers[0].current.is_some());

        let mut expiring = b_at_a(&net);
        expiring.expires_at = Some(SystemTime::now() - Duration::from_secs(10));
        net.a.set_peers(vec![expiring]);
        assert!(net.a.peers[0].current.is_none());
        assert!(net.a.stats(net.now).peers[0].expired);

        let (to_b_pkts, _) = net.send_a(&to_b(2));
        assert!(to_b_pkts.is_empty(), "expired peer must not initiate");

        // Responder side also ignores initiations from an expired peer.
        let mut net2 = Net::new();
        let expired_a = PeerConfig {
            public_key: net2.b.peers[0].public_key.clone(),
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.0.0.1/32".parse().unwrap()],
            persistent_keepalive: None,
            expires_at: Some(SystemTime::now() - Duration::from_secs(1)),
        };
        net2.b.set_peers(vec![expired_a]);
        let (_, delivered) = net2.send_a(&to_b(1));
        assert!(delivered.is_empty(), "expired peer must not connect");

        // Even before any `tick()` runs, data arriving for a peer whose
        // expires_at just passed must be dropped immediately.
        let mut net3 = Net::new();
        net3.send_a(&to_b(1));
        let wire = seal_batch(&mut net3, &[to_b(2)]).remove(0);
        net3.b.peers[0].expires_at = Some(SystemTime::now() - Duration::from_secs(1));
        let mut out = Outbox::new();
        net3.b.handle_udp(&wire, A, net3.now, &mut out);
        assert!(
            out.is_empty(),
            "expired peer data must be dropped before tick"
        );
        assert!(net3.b.peers[0].current.is_none());
        assert_eq!(drops(&net3.b, DropReason::ExpiredSession), 1);

        // Similarly, an in-flight handshake response arriving after the peer
        // expired must not establish a session.
        let mut net4 = Net::new();
        let mut init_out = Outbox::new();
        net4.a.handle_tun(&to_b(1), net4.now, &mut init_out);
        let init_wire = init_out.iter().next().unwrap().1.to_vec();
        let mut resp_out = Outbox::new();
        net4.b.handle_udp(&init_wire, A, net4.now, &mut resp_out);
        let resp_wire = resp_out.iter().next().unwrap().1.to_vec();
        net4.a.peers[0].expires_at = Some(SystemTime::now() - Duration::from_secs(1));
        let mut done_out = Outbox::new();
        net4.a.handle_udp(&resp_wire, B, net4.now, &mut done_out);
        assert!(done_out.is_empty());
        assert!(net4.a.peers[0].current.is_none());
        assert_eq!(drops(&net4.a, DropReason::ExpiredSession), 1);
    }
}
