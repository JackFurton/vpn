//! Sans-IO protocol core: wire format, handshake and transport state.
//! Nothing in this crate touches sockets or TUN devices.

pub mod allowed_ips;
pub mod cookie;
pub mod crypt;
pub mod device;
pub mod handshake;
pub mod ip;
pub mod keys;
pub mod ratelimit;
pub mod replay;
pub mod session;
pub mod wire;

/// Same primitives WireGuard uses (v2: `IKpsk2` with optional per-peer PSK).
/// Changing this breaks wire compatibility.
pub const NOISE_PARAMS: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
