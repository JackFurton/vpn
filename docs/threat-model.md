# Threat model

This describes what `vpnd` protects against, what it does **not** protect
against, and the known gaps in protocol v2 (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`).

## Security goals & guarantees

- **Confidentiality & integrity of tunnel traffic**: every inner IP packet is
  authenticated and encrypted with ChaCha20-Poly1305 (`aws-lc-rs`) under keys
  derived from a Noise `IKpsk2` handshake with prologue `JackFurton/vpn v2`.
- **Mutual peer authentication**: both ends hold static X25519 keys. The
  initiator's static key is encrypted in message 1, so passive observers cannot
  identify which configured peer is connecting.
- **Post-quantum symmetric hedging (optional)**: per-peer 32-byte
  `preshared_key` values are mixed into the handshake at `psk2` (defaulting to
  all zeros when omitted). Rotating a PSK drops existing sessions immediately
  and forces a fresh handshake.
- **Forward secrecy & rekeying**: ephemeral X25519 keys per handshake, automatic
  rekeying at `REKEY_AFTER_TIME` (120 s) / `REKEY_AFTER_MESSAGES` (2^60), and
  hard expiry at `REJECT_AFTER_TIME` (180 s).
- **Replay protection**:
  - Handshake initiations carry a TAI64N timestamp that must strictly increase
    per peer.
  - Transport packets use a WireGuard-style sliding replay window updated only
    *after* AEAD authentication succeeds (so forged packets cannot poison it).
- **Cryptokey routing (anti-spoofing)**: decrypted inner packets are dropped
  unless their source IP matches the sending peer's `allowed_ips`.
- **Stealth & DoS resistance**: invalid, unauthenticated, or unknown-peer
  datagrams get silence. `mac1` gates expensive DH work; under load (>128 valid
  initiations/s), `mac2` cookie replies (64 B, smaller than 148 B initiations)
  require source-address proof without amplification.
- **No protocol downgrade**: v2 uses a distinct prologue (`JackFurton/vpn v2`)
  and `IKpsk2`, so v1 handshakes fail cleanly.
- **Least privilege (Linux)**: after opening the TUN device, UDP/control
  sockets, routes, and DNS, `vpnd` drops to the unprivileged `vpnd` user,
  clears all capability sets, and sets `no_new_privs`.

## Non-goals & metadata exposure

- **Traffic analysis**: outer IP addresses, UDP ports, packet timing, and
  (16-byte-rounded) packet sizes are visible to network observers.
- **Anonymity**: this is a point-to-point / hub-and-spoke VPN, not Tor.
- **Endpoint compromise**: if a host holding a live private key is compromised,
  the attacker can impersonate that peer (though past sessions remain protected
  by ephemeral DH keys, and an independent PSK protects against harvest-now-
  decrypt-later attacks on the handshake's asymmetric exchange).

## Known gaps

- **No independent audit**: the implementation has unit tests, end-to-end
  namespace/systemd/macOS tests, and four nightly fuzz targets, but has not
  undergone a third-party cryptography or code review.
- **Unwiped `snow` handshake-time memory (#43)**: long-lived transport keys are
  extracted via `dangerously_get_raw_split()` into `Zeroizing` and held by
  `aws-lc-rs` (which cleanses memory on free). However, `snow 0.10.3` has no
  `zeroize` or `Drop` impls, so its temporary handshake-time copy of the static
  private key, chaining key, and ephemerals stays in freed memory until
  overwritten.
- **Shared UDP/control socket security**: `vpnd show` / `vpnd reload` rely on
  Unix socket permissions (`0600`) and `peer_cred` UID checks. Keep `/run/vpnd`
  root-owned.
- **Metrics endpoint**: `/metrics` is unauthenticated HTTP. Never bind it to a
  non-loopback address unless protected by a firewall or reverse proxy.
- **macOS privilege model**: `vpnd` remains root on macOS to manage `utun` and
  routes/DNS on exit.

## Operator hardening checklist

1. Keep every config containing a `private_key` or `preshared_key` at mode
   `0600` (`vpnd init`, `peer add`, `peer rm`, and `rotate-psk` enforce this).
2. Enable per-peer PSKs (`vpnd peer add --psk`) and rotate them periodically
   (`vpnd peer rotate-psk`).
3. On Linux, run under `packaging/systemd/vpnd@.service` so `vpnd` drops to an
   unprivileged user with empty capability sets and systemd sandboxing.
4. Bind `metrics` to `127.0.0.1` (or omit it and use `vpnd show`).
5. Validate edits with `vpnd check -c FILE` and `vpnd reload --dry-run`.
6. Verify downloaded release tarballs with `gh attestation verify` and
   `SHA256SUMS`.
