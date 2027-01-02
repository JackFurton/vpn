//! Noise IK handshake, from the first message to an established `Session`.
//! See the handshake flow in docs/protocol.md.
//!
//! The responder side is split in two (`read_init`, then
//! `InitReceived::accept`) because it needs the initiator's static key to
//! look up per-peer state, and that key only exists after decrypting.

use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use snow::params::NoiseParams;
use snow::{Builder, HandshakeState};

use crate::NOISE_PARAMS;
use crate::keys::{KEY_LEN, PresharedKey, PrivateKey, PublicKey};
use crate::session::{Keys, Role, Session};
use crate::wire::{
    HANDSHAKE_INIT_LEN, HANDSHAKE_INIT_NOISE_LEN, HANDSHAKE_RESPONSE_LEN,
    HANDSHAKE_RESPONSE_NOISE_LEN, HandshakeInit, HandshakeResponse, MAC_LEN, Message,
};
use zeroize::Zeroizing;

const PROLOGUE: &[u8] = b"JackFurton/vpn v2";
const TIMESTAMP_LEN: usize = 12;
const NO_MAC: [u8; MAC_LEN] = [0; MAC_LEN];
/// Token position of `psk` in `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` (mixed
/// at the end of message 2, after the responder knows who is initiating).
const PSK_LOCATION: u8 = 2;
const ZERO_PSK: [u8; KEY_LEN] = [0; KEY_LEN];

static PARAMS: LazyLock<NoiseParams> = LazyLock::new(|| {
    NOISE_PARAMS
        .parse()
        .expect("NOISE_PARAMS is a valid pattern")
});

#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error("noise: {0}")]
    Noise(#[from] snow::Error),
    #[error("handshake payload has unexpected length {0}")]
    BadPayload(usize),
    #[error("handshake isn't finished")]
    Unfinished,
    #[error("initiation timestamp is not newer than the last accepted one")]
    StaleTimestamp,
    #[error("response is addressed to index {got}, expected {expected}")]
    IndexMismatch { expected: u32, got: u32 },
}

/// TAI64N label (https://cr.yp.to/libtai/tai64.html). Big-endian by
/// definition, so the derived byte-wise ordering is chronological.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tai64N([u8; TIMESTAMP_LEN]);

impl Tai64N {
    // 2^62 marks the TAI64 epoch; the extra 10 is the TAI-UTC offset in 1970,
    // matching what WireGuard sends.
    const EPOCH: u64 = (1 << 62) + 10;

    pub fn from_unix(secs: u64, nanos: u32) -> Self {
        let mut b = [0; TIMESTAMP_LEN];
        b[..8].copy_from_slice(&(Self::EPOCH + secs).to_be_bytes());
        b[8..].copy_from_slice(&nanos.to_be_bytes());
        Self(b)
    }

    pub fn now() -> Self {
        let d = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self::from_unix(d.as_secs(), d.subsec_nanos())
    }
}

/// Takes the transport keys out of a finished handshake, so they live in
/// ciphers that wipe them rather than in snow's transport state, which
/// doesn't.
fn split(state: &mut HandshakeState, role: Role) -> Result<Keys, HandshakeError> {
    if !state.is_handshake_finished() {
        return Err(HandshakeError::Unfinished);
    }
    let (i2r, r2i) = state.dangerously_get_raw_split();
    let (i2r, r2i) = (Zeroizing::new(i2r), Zeroizing::new(r2i));
    Ok(match role {
        Role::Initiator => Keys {
            send: i2r,
            recv: r2i,
        },
        Role::Responder => Keys {
            send: r2i,
            recv: i2r,
        },
    })
}

fn builder(local: &PrivateKey) -> Result<Builder<'_>, snow::Error> {
    // snow 0.10.3 has no zeroize or Drop impls, so its handshake-time state
    // (this static private key copy, chaining key, and ephemerals) stays in
    // freed memory until overwritten. Long-lived transport keys are extracted
    // in `split` above into `Zeroizing` and held by aws-lc-rs, which cleanses
    // them on free.
    Builder::new(PARAMS.clone())
        .prologue(PROLOGUE)?
        .local_private_key(local.as_bytes())
}

pub struct Initiator {
    state: HandshakeState,
    sender_index: u32,
}

impl Initiator {
    /// Starts a handshake with `peer` and writes the initiation into `out`.
    /// `sender_index` must be random and unused by our other live sessions.
    /// When `psk` is `None`, an all-zero PSK is used (matching WireGuard).
    pub fn start(
        local: &PrivateKey,
        peer: &PublicKey,
        psk: Option<&PresharedKey>,
        sender_index: u32,
        now: Tai64N,
        out: &mut [u8; HANDSHAKE_INIT_LEN],
    ) -> Result<Self, HandshakeError> {
        let mut state = builder(local)?
            .remote_public_key(peer.as_bytes())?
            .psk(PSK_LOCATION, psk.map_or(&ZERO_PSK, PresharedKey::as_bytes))?
            .build_initiator()?;
        let mut noise = [0; HANDSHAKE_INIT_NOISE_LEN];
        let n = state.write_message(&now.0, &mut noise)?;
        debug_assert_eq!(n, HANDSHAKE_INIT_NOISE_LEN);

        Message::HandshakeInit(HandshakeInit {
            sender_index,
            noise: &noise,
            mac1: &NO_MAC,
            mac2: &NO_MAC,
        })
        .encode(out)
        .expect("buffer is exactly HANDSHAKE_INIT_LEN");
        Ok(Self {
            state,
            sender_index,
        })
    }

    pub fn sender_index(&self) -> u32 {
        self.sender_index
    }

    pub fn finish(mut self, msg: &HandshakeResponse) -> Result<Session, HandshakeError> {
        self.try_finish(msg)
    }

    /// Like `finish`, but keeps the `Initiator` intact if the response fails
    /// to authenticate or targets another index, since `snow` restores its
    /// handshake checkpoint on error.
    pub fn try_finish(&mut self, msg: &HandshakeResponse) -> Result<Session, HandshakeError> {
        if msg.receiver_index != self.sender_index {
            return Err(HandshakeError::IndexMismatch {
                expected: self.sender_index,
                got: msg.receiver_index,
            });
        }
        let mut payload = [0; HANDSHAKE_RESPONSE_NOISE_LEN];
        let n = self.state.read_message(msg.noise, &mut payload)?;
        if n != 0 {
            return Err(HandshakeError::BadPayload(n));
        }
        Ok(Session::new(
            self.sender_index,
            msg.sender_index,
            split(&mut self.state, Role::Initiator)?,
            Role::Initiator,
        ))
    }
}

/// An initiation that decrypted correctly but isn't accepted yet. The caller
/// must check `peer` against its configuration before calling `accept`.
pub struct InitReceived {
    state: HandshakeState,
    peer: PublicKey,
    timestamp: Tai64N,
    initiator_index: u32,
}

/// Decrypts an initiation addressed to `local`. Succeeding only proves the
/// sender holds the private key for `peer()`, not that we know that peer.
pub fn read_init(local: &PrivateKey, msg: &HandshakeInit) -> Result<InitReceived, HandshakeError> {
    let mut state = builder(local)?.build_responder()?;
    let mut payload = [0; HANDSHAKE_INIT_NOISE_LEN];
    let n = state.read_message(msg.noise, &mut payload)?;
    let timestamp = payload[..n]
        .try_into()
        .map(Tai64N)
        .map_err(|_| HandshakeError::BadPayload(n))?;
    let peer: [u8; KEY_LEN] = state
        .get_remote_static()
        .and_then(|k| k.try_into().ok())
        .expect("IK always transmits the initiator's static key");
    Ok(InitReceived {
        state,
        peer: PublicKey::from_bytes(peer),
        timestamp,
        initiator_index: msg.sender_index,
    })
}

impl InitReceived {
    pub fn peer(&self) -> &PublicKey {
        &self.peer
    }

    pub fn timestamp(&self) -> Tai64N {
        self.timestamp
    }

    /// Writes the response into `out`. `last_accepted` is the timestamp of
    /// the last initiation accepted from this peer; anything not strictly
    /// newer is a replay. Store `timestamp()` as the new value on success.
    /// When `psk` is `None`, an all-zero PSK is used (matching WireGuard).
    pub fn accept(
        mut self,
        psk: Option<&PresharedKey>,
        last_accepted: Option<Tai64N>,
        sender_index: u32,
        out: &mut [u8; HANDSHAKE_RESPONSE_LEN],
    ) -> Result<Session, HandshakeError> {
        if last_accepted.is_some_and(|last| self.timestamp <= last) {
            return Err(HandshakeError::StaleTimestamp);
        }
        self.state.set_psk(
            usize::from(PSK_LOCATION),
            psk.map_or(&ZERO_PSK[..], |k| k.as_bytes()),
        )?;
        let mut noise = [0; HANDSHAKE_RESPONSE_NOISE_LEN];
        let n = self.state.write_message(&[], &mut noise)?;
        debug_assert_eq!(n, HANDSHAKE_RESPONSE_NOISE_LEN);

        Message::HandshakeResponse(HandshakeResponse {
            sender_index,
            receiver_index: self.initiator_index,
            noise: &noise,
            mac1: &NO_MAC,
            mac2: &NO_MAC,
        })
        .encode(out)
        .expect("buffer is exactly HANDSHAKE_RESPONSE_LEN");
        Ok(Session::new(
            sender_index,
            self.initiator_index,
            split(&mut self.state, Role::Responder)?,
            Role::Responder,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;

    fn parse_init(buf: &[u8]) -> HandshakeInit<'_> {
        match Message::parse(buf).unwrap() {
            Message::HandshakeInit(m) => m,
            other => panic!("expected init, got {other:?}"),
        }
    }

    fn parse_response(buf: &[u8]) -> HandshakeResponse<'_> {
        match Message::parse(buf).unwrap() {
            Message::HandshakeResponse(m) => m,
            other => panic!("expected response, got {other:?}"),
        }
    }

    struct Pair {
        i: KeyPair,
        r: KeyPair,
    }

    impl Pair {
        fn new() -> Self {
            Self {
                i: KeyPair::generate().unwrap(),
                r: KeyPair::generate().unwrap(),
            }
        }

        fn init(&self, now: Tai64N) -> (Initiator, [u8; HANDSHAKE_INIT_LEN]) {
            self.init_with_psk(None, now)
        }

        fn init_with_psk(
            &self,
            psk: Option<&PresharedKey>,
            now: Tai64N,
        ) -> (Initiator, [u8; HANDSHAKE_INIT_LEN]) {
            let mut buf = [0; HANDSHAKE_INIT_LEN];
            let i =
                Initiator::start(&self.i.private, &self.r.public, psk, 11, now, &mut buf).unwrap();
            (i, buf)
        }
    }

    const PING: [u8; 20] = [
        0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ];

    fn round_trip(s: &mut Session, to: &mut Session) {
        let mut wire = [0; 64];
        let n = s.encrypt(&PING, 1420, &mut wire).unwrap();
        let Ok(Message::Data(d)) = Message::parse(&wire[..n]) else {
            panic!("not data")
        };
        let mut pt = [0; 64];
        assert_eq!(to.decrypt(&d, &mut pt).unwrap(), PING);
    }

    #[test]
    fn completes_and_keys_match() {
        let p = Pair::new();
        let (initiator, init) = p.init(Tai64N::now());

        let received = read_init(&p.r.private, &parse_init(&init)).unwrap();
        assert_eq!(received.peer(), &p.i.public);
        let mut resp = [0; HANDSHAKE_RESPONSE_LEN];
        let r_session = received.accept(None, None, 22, &mut resp).unwrap();
        let i_session = initiator.finish(&parse_response(&resp)).unwrap();

        assert_eq!((i_session.local_index, i_session.remote_index), (11, 22));
        assert_eq!((r_session.local_index, r_session.remote_index), (22, 11));
        let (mut i_session, mut r_session) = (i_session, r_session);
        round_trip(&mut i_session, &mut r_session);
        round_trip(&mut r_session, &mut i_session);
    }

    #[test]
    fn wrong_responder_key_fails() {
        let p = Pair::new();
        let (_, init) = p.init(Tai64N::now());
        let other = KeyPair::generate().unwrap();
        assert!(matches!(
            read_init(&other.private, &parse_init(&init)),
            Err(HandshakeError::Noise(_))
        ));
    }

    #[test]
    fn replayed_or_older_timestamp_is_rejected() {
        let p = Pair::new();
        let t = Tai64N::from_unix(1_700_000_000, 500);
        let (_, init) = p.init(t);
        let mut resp = [0; HANDSHAKE_RESPONSE_LEN];
        for last in [t, Tai64N::from_unix(1_700_000_000, 501)] {
            let received = read_init(&p.r.private, &parse_init(&init)).unwrap();
            assert!(matches!(
                received.accept(None, Some(last), 22, &mut resp),
                Err(HandshakeError::StaleTimestamp)
            ));
        }
        let received = read_init(&p.r.private, &parse_init(&init)).unwrap();
        let older = Tai64N::from_unix(1_699_999_999, 999_999_999);
        assert!(received.accept(None, Some(older), 22, &mut resp).is_ok());
    }

    #[test]
    fn tampered_messages_fail() {
        let p = Pair::new();
        let (initiator, mut init) = p.init(Tai64N::now());
        let good = init;
        init[60] ^= 1;
        assert!(read_init(&p.r.private, &parse_init(&init)).is_err());

        let received = read_init(&p.r.private, &parse_init(&good)).unwrap();
        let mut resp = [0; HANDSHAKE_RESPONSE_LEN];
        received.accept(None, None, 22, &mut resp).unwrap();
        resp[20] ^= 1;
        assert!(matches!(
            initiator.finish(&parse_response(&resp)),
            Err(HandshakeError::Noise(_))
        ));
    }

    #[test]
    fn response_for_other_index_is_rejected() {
        let p = Pair::new();
        let (initiator, init) = p.init(Tai64N::now());
        let received = read_init(&p.r.private, &parse_init(&init)).unwrap();
        let mut resp = [0; HANDSHAKE_RESPONSE_LEN];
        received.accept(None, None, 22, &mut resp).unwrap();
        resp[8..12].copy_from_slice(&99u32.to_le_bytes());
        assert!(matches!(
            initiator.finish(&parse_response(&resp)),
            Err(HandshakeError::IndexMismatch {
                expected: 11,
                got: 99
            })
        ));
    }

    #[test]
    fn timestamps_order_chronologically() {
        let a = Tai64N::from_unix(100, 999_999_999);
        let b = Tai64N::from_unix(101, 0);
        assert!(a < b);
        assert!(Tai64N::from_unix(100, 1) > Tai64N::from_unix(100, 0));
    }

    #[test]
    fn psk_must_match_and_none_matches_zero() {
        let p = Pair::new();
        let psk = PresharedKey::generate().unwrap();
        let other = PresharedKey::generate().unwrap();

        // Matching non-zero PSK succeeds.
        let (initiator, init) = p.init_with_psk(Some(&psk), Tai64N::now());
        let received = read_init(&p.r.private, &parse_init(&init)).unwrap();
        let mut resp = [0; HANDSHAKE_RESPONSE_LEN];
        let mut r_session = received.accept(Some(&psk), None, 22, &mut resp).unwrap();
        let mut i_session = initiator.finish(&parse_response(&resp)).unwrap();
        round_trip(&mut i_session, &mut r_session);

        // Mismatched PSK fails authentication of response.
        let (initiator, init) = p.init_with_psk(Some(&psk), Tai64N::now());
        let received = read_init(&p.r.private, &parse_init(&init)).unwrap();
        received.accept(Some(&other), None, 22, &mut resp).unwrap();
        assert!(matches!(
            initiator.finish(&parse_response(&resp)),
            Err(HandshakeError::Noise(_))
        ));

        // One side set, other side unset fails.
        let (initiator, init) = p.init_with_psk(Some(&psk), Tai64N::now());
        let received = read_init(&p.r.private, &parse_init(&init)).unwrap();
        received.accept(None, None, 22, &mut resp).unwrap();
        assert!(matches!(
            initiator.finish(&parse_response(&resp)),
            Err(HandshakeError::Noise(_))
        ));

        // None matches explicit all-zero PSK.
        let (initiator, init) = p.init_with_psk(None, Tai64N::now());
        let received = read_init(&p.r.private, &parse_init(&init)).unwrap();
        let mut r_session = received
            .accept(Some(&PresharedKey::ZERO), None, 22, &mut resp)
            .unwrap();
        let mut i_session = initiator.finish(&parse_response(&resp)).unwrap();
        round_trip(&mut i_session, &mut r_session);
    }

    // Our transport must stay byte-compatible with snow's, which is what the
    // wire format in docs/protocol.md was specified against.
    #[test]
    fn transport_matches_snow_on_the_wire() {
        let p = Pair::new();
        let psk = PresharedKey::generate().unwrap();
        let mut i = builder(&p.i.private)
            .unwrap()
            .remote_public_key(p.r.public.as_bytes())
            .unwrap()
            .psk(PSK_LOCATION, psk.as_bytes())
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut r = builder(&p.r.private)
            .unwrap()
            .psk(PSK_LOCATION, psk.as_bytes())
            .unwrap()
            .build_responder()
            .unwrap();
        let (mut m1, mut m2, mut scratch) = ([0u8; 256], [0u8; 256], [0u8; 256]);
        let n = i.write_message(&[0; 12], &mut m1).unwrap();
        r.read_message(&m1[..n], &mut scratch).unwrap();
        let n = r.write_message(&[], &mut m2).unwrap();
        i.read_message(&m2[..n], &mut scratch).unwrap();

        let mut ours = Session::new(
            1,
            2,
            split(&mut i, Role::Initiator).unwrap(),
            Role::Initiator,
        );
        let snow_r = r.into_stateless_transport_mode().unwrap();

        // Non-zero counters: at 0 every nonce layout is all zeros.
        ours.send_counter = 0x0102_0304_0506;
        // Ours encrypts, snow decrypts.
        let mut wire = [0u8; 64];
        let n = ours.encrypt(&PING, 1420, &mut wire).unwrap();
        let counter = u64::from_le_bytes(wire[8..16].try_into().unwrap());
        let mut pt = [0u8; 64];
        let m = snow_r.read_message(counter, &wire[16..n], &mut pt).unwrap();
        assert_eq!(&pt[..PING.len()], PING);
        assert!(pt[PING.len()..m].iter().all(|&b| b == 0), "zero padding");

        // Snow encrypts, ours decrypts.
        let mut ct = [0u8; 64];
        let n = snow_r.write_message(0x0a0b_0c0d, &PING, &mut ct).unwrap();
        let mut msg = vec![4, 0, 0, 0];
        msg.extend_from_slice(&1u32.to_le_bytes());
        msg.extend_from_slice(&0x0a0b_0c0du64.to_le_bytes());
        msg.extend_from_slice(&ct[..n]);
        let Ok(Message::Data(d)) = Message::parse(&msg) else {
            panic!("not data")
        };
        assert_eq!(ours.decrypt(&d, &mut pt).unwrap(), PING);
    }
}
