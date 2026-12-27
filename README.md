# vpn

A layer 3 VPN written in Rust. Own UDP wire protocol (`v2`), Noise `IKpsk2`
handshake with optional per-peer pre-shared keys (via
[`snow`](https://crates.io/crates/snow)), `aws-lc-rs` ChaCha20-Poly1305
transport, TUN device on each end.

Not independently audited yet. The roadmap lives in the
[milestones](https://github.com/JackFurton/vpn/milestones).

## Quick start

```sh
vpnd init -o server.toml --address 10.8.0.1/24 --listen-port 51820
vpnd peer add -c server.toml --name laptop --endpoint vpn.example.com:51820 \
  --full-tunnel --psk --out laptop.toml
vpnd check -c server.toml
sudo vpnd up -c server.toml -i vpn0
```

Other handy commands: `vpnd show [--watch]`, `vpnd reload [--dry-run]`,
`vpnd peer rm`, `vpnd keygen`, `vpnd pskgen`, `vpnd completions <bash|zsh|fish>`.

## Install

Prebuilt binaries are on the [releases page](https://github.com/JackFurton/vpn/releases):
static Linux builds for x86_64 and aarch64 that run on any distro, plus
macOS on Apple silicon. Each tarball carries signed build provenance, so you
can check it was built by this repo's release workflow:

```sh
gh attestation verify vpnd-*.tar.gz -R JackFurton/vpn
sha256sum -c SHA256SUMS --ignore-missing
```

The macOS binary isn't notarized. If you downloaded it with a browser, clear
the quarantine flag first: `xattr -d com.apple.quarantine vpnd`.

Or build it yourself: `cargo build --release -p vpnd`.

Setting up a server: [docs/server-setup.md](docs/server-setup.md). Running on macOS: [docs/macos-setup.md](docs/macos-setup.md). How fast it is: [docs/benchmarks.md](docs/benchmarks.md).

## License

MIT
