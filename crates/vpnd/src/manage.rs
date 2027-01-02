//! Config creation and peer management helpers for `vpnd init`, `vpnd peer add`,
//! and `vpnd peer rm`.
//!
//! Every write validates the resulting TOML through `Config::parse` first and
//! replaces the target atomically with mode `0600` (on Unix), so configs with
//! private keys are never briefly world-readable or left half-written.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use qrcode::QrCode;
use qrcode::render::unicode;
use serde::Deserialize;
use vpn_proto::keys::{KeyPair, PresharedKey, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use crate::config::{Config, Endpoint};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct InitOptions {
    pub output: PathBuf,
    pub addresses: Vec<IpNet>,
    pub listen_port: Option<u16>,
    pub mtu: Option<u16>,
    pub dns: Vec<IpAddr>,
    pub metrics: Option<SocketAddr>,
    pub force: bool,
}

pub struct InitResult {
    pub public_key: String,
}

pub struct PeerAddOptions {
    pub server_config: PathBuf,
    pub name: Option<String>,
    pub public_key: Option<PublicKey>,
    pub endpoint: Option<Endpoint>,
    pub allowed_ips: Vec<IpNet>,
    pub dns: Vec<IpAddr>,
    pub keepalive: Option<u16>,
    pub full_tunnel: bool,
    pub out: Option<PathBuf>,
    pub psk: bool,
    pub force: bool,
}

pub struct PeerAddResult {
    pub name: Option<String>,
    pub public_key: String,
    /// Generated private key when neither `--public-key` nor `--out` was given.
    pub private_key: Option<PrivateKey>,
    pub preshared_key: Option<PresharedKey>,
    pub allowed_ips: Vec<IpNet>,
    pub client_config: Option<PathBuf>,
    pub updated_server_text: Zeroizing<String>,
}

pub struct PeerRmResult {
    pub name: Option<String>,
    pub public_key: String,
    pub updated_server_text: Zeroizing<String>,
}

pub struct RotatePskResult {
    pub name: Option<String>,
    pub public_key: String,
    pub preshared_key: PresharedKey,
    pub updated_client: Option<PathBuf>,
    pub updated_server_text: Zeroizing<String>,
}

pub fn init(opts: InitOptions) -> Result<InitResult> {
    if !opts.force && opts.output.exists() {
        bail!(
            "{} already exists (pass --force to overwrite)",
            opts.output.display()
        );
    }
    let kp = KeyPair::generate().context("generating keypair")?;
    let mut text = Zeroizing::new(String::new());
    let _ = writeln!(text, "[interface]");
    let _ = writeln!(text, "private_key = \"{}\"", kp.private.to_base64());
    if let Some(port) = opts.listen_port {
        let _ = writeln!(text, "listen_port = {port}");
    }
    let _ = writeln!(text, "addresses = {}", fmt_list(&opts.addresses));
    if let Some(mtu) = opts.mtu {
        let _ = writeln!(text, "mtu = {mtu}");
    }
    if !opts.dns.is_empty() {
        let _ = writeln!(text, "dns = {}", fmt_list(&opts.dns));
    }
    if let Some(metrics) = opts.metrics {
        let _ = writeln!(text, "metrics = \"{metrics}\"");
    }

    Config::parse(&text).context("validating generated config")?;
    write_secret_file(&opts.output, &text, opts.force)?;
    Ok(InitResult {
        public_key: kp.public.to_base64(),
    })
}

pub fn peer_add(opts: PeerAddOptions) -> Result<PeerAddResult> {
    if opts.out.is_some() && opts.public_key.is_some() {
        bail!(
            "--out generates a client config with a private key; cannot combine with --public-key"
        );
    }
    if let Some(out) = &opts.out
        && !opts.force
        && out.exists()
    {
        bail!(
            "{} already exists (pass --force to overwrite)",
            out.display()
        );
    }

    let raw_server = read_secret_file(&opts.server_config)?;
    let server = Config::parse(&raw_server)
        .with_context(|| format!("in {}", opts.server_config.display()))?;

    let allowed_ips = if opts.allowed_ips.is_empty() {
        vec![next_free_host(&server)?]
    } else {
        opts.allowed_ips
    };

    let (client_keypair, client_pub) = match opts.public_key {
        Some(pk) => (None, pk),
        None => {
            let kp = KeyPair::generate().context("generating client keypair")?;
            let pk = kp.public.clone();
            (Some(kp), pk)
        }
    };

    let preshared_key = opts
        .psk
        .then(PresharedKey::generate)
        .transpose()
        .context("generating pre-shared key")?;

    let mut updated_server = Zeroizing::new(raw_server.to_string());
    if !updated_server.is_empty() && !updated_server.ends_with('\n') {
        updated_server.push('\n');
    }
    if !updated_server.is_empty() && !updated_server.ends_with("\n\n") {
        updated_server.push('\n');
    }
    let _ = writeln!(updated_server, "[[peer]]");
    if let Some(name) = &opts.name {
        let _ = writeln!(updated_server, "name = \"{name}\"");
    }
    let _ = writeln!(
        updated_server,
        "public_key = \"{}\"",
        client_pub.to_base64()
    );
    if let Some(psk) = &preshared_key {
        let _ = writeln!(updated_server, "preshared_key = \"{}\"", psk.to_base64());
    }
    let _ = writeln!(updated_server, "allowed_ips = {}", fmt_list(&allowed_ips));

    Config::parse(&updated_server).context("validating updated server config")?;

    let (client_config, private_key) = if let Some(out_path) = opts.out {
        let kp = client_keypair.expect("checked above");
        let client_addrs = client_addresses(&server, &allowed_ips);
        let client_allowed = client_allowed_ips(&server, opts.full_tunnel);
        let keepalive = opts.keepalive.or(Some(25));

        let mut client_text = Zeroizing::new(String::new());
        let _ = writeln!(client_text, "[interface]");
        let _ = writeln!(client_text, "private_key = \"{}\"", kp.private.to_base64());
        let _ = writeln!(client_text, "addresses = {}", fmt_list(&client_addrs));
        if !opts.dns.is_empty() {
            let _ = writeln!(client_text, "dns = {}", fmt_list(&opts.dns));
        }
        let _ = writeln!(client_text);
        let _ = writeln!(client_text, "[[peer]]");
        let _ = writeln!(
            client_text,
            "public_key = \"{}\"",
            server.interface.private_key.public_key().to_base64()
        );
        if let Some(psk) = &preshared_key {
            let _ = writeln!(client_text, "preshared_key = \"{}\"", psk.to_base64());
        }
        if let Some(ep) = &opts.endpoint {
            let _ = writeln!(client_text, "endpoint = \"{ep}\"");
        }
        let _ = writeln!(client_text, "allowed_ips = {}", fmt_list(&client_allowed));
        if let Some(ka) = keepalive {
            let _ = writeln!(client_text, "persistent_keepalive = {ka}");
        }

        Config::parse(&client_text).context("validating generated client config")?;
        write_secret_file(&out_path, &client_text, opts.force)?;
        (Some(out_path), None)
    } else {
        (None, client_keypair.map(|kp| kp.private))
    };

    write_secret_file(&opts.server_config, &updated_server, true)?;
    Ok(PeerAddResult {
        name: opts.name,
        public_key: client_pub.to_base64(),
        private_key,
        preshared_key,
        allowed_ips,
        client_config,
        updated_server_text: updated_server,
    })
}

pub fn peer_rm(server_config: &Path, target: &str) -> Result<PeerRmResult> {
    let raw = read_secret_file(server_config)?;
    let config = Config::parse(&raw).with_context(|| format!("in {}", server_config.display()))?;

    let matched = config
        .peers
        .iter()
        .find(|p| p.name.as_deref() == Some(target) || p.public_key.to_base64() == target)
        .with_context(|| format!("no peer with name or public key {target:?}"))?;
    let name = matched.name.clone();
    let public_key = matched.public_key.to_base64();

    let updated = Zeroizing::new(remove_peer_block(&raw, &public_key)?);
    Config::parse(&updated).context("validating updated server config")?;
    write_secret_file(server_config, &updated, true)?;
    Ok(PeerRmResult {
        name,
        public_key,
        updated_server_text: updated,
    })
}

pub fn peer_rotate_psk(
    server_config: &Path,
    target: &str,
    client_config: Option<&Path>,
) -> Result<RotatePskResult> {
    let raw_server = read_secret_file(server_config)?;
    let server =
        Config::parse(&raw_server).with_context(|| format!("in {}", server_config.display()))?;

    let matched = server
        .peers
        .iter()
        .find(|p| p.name.as_deref() == Some(target) || p.public_key.to_base64() == target)
        .with_context(|| format!("no peer with name or public key {target:?}"))?;
    let name = matched.name.clone();
    let public_key = matched.public_key.to_base64();
    let server_pub = server.interface.private_key.public_key().to_base64();

    let new_psk = PresharedKey::generate().context("generating pre-shared key")?;
    let psk_b64 = Zeroizing::new(new_psk.to_base64());

    let updated_server = Zeroizing::new(set_peer_psk(&raw_server, &public_key, &psk_b64)?);
    Config::parse(&updated_server).context("validating updated server config")?;

    let updated_client = if let Some(client_path) = client_config {
        let raw_client = read_secret_file(client_path)?;
        Config::parse(&raw_client).with_context(|| format!("in {}", client_path.display()))?;
        let updated_client_text = Zeroizing::new(set_peer_psk(&raw_client, &server_pub, &psk_b64)?);
        Config::parse(&updated_client_text).context("validating updated client config")?;
        write_secret_file(client_path, &updated_client_text, true)?;
        Some(client_path.to_path_buf())
    } else {
        None
    };

    write_secret_file(server_config, &updated_server, true)?;
    Ok(RotatePskResult {
        name,
        public_key,
        preshared_key: new_psk,
        updated_client,
        updated_server_text: updated_server,
    })
}

/// Picks the next unused host IP inside the server's first interface subnet.
pub fn next_free_host(config: &Config) -> Result<IpNet> {
    let subnet = config
        .interface
        .addresses
        .first()
        .context("server config has no interface addresses")?;

    let used_hosts: HashSet<IpAddr> = config.interface.addresses.iter().map(IpNet::addr).collect();
    let subnet_prefix = subnet.prefix_len();
    let used_nets: Vec<IpNet> = config
        .peers
        .iter()
        .flat_map(|p| &p.allowed_ips)
        .copied()
        .filter(|n| n.prefix_len() >= subnet_prefix)
        .collect();
    let is_used =
        |ip: IpAddr| used_hosts.contains(&ip) || used_nets.iter().any(|n| n.contains(&ip));

    match subnet {
        IpNet::V4(v4) => {
            if v4.prefix_len() >= 31 {
                bail!("subnet {v4} is too small to allocate a peer address");
            }
            let net = u32::from(v4.network());
            let bcast = u32::from(v4.broadcast());
            for raw in (net + 1)..bcast {
                let ip = Ipv4Addr::from(raw);
                if !is_used(IpAddr::V4(ip)) {
                    return Ok(IpNet::V4(Ipv4Net::new(ip, 32).expect("valid /32")));
                }
            }
            bail!("no free addresses left in {v4}");
        }
        IpNet::V6(v6) => {
            if v6.prefix_len() >= 127 {
                bail!("subnet {v6} is too small to allocate a peer address");
            }
            let base = u128::from(v6.network());
            let max_offset = (1u128 << (128 - v6.prefix_len()).min(16)) - 1;
            for offset in 1..=max_offset {
                let ip = Ipv6Addr::from(base + offset);
                if !is_used(IpAddr::V6(ip)) {
                    return Ok(IpNet::V6(Ipv6Net::new(ip, 128).expect("valid /128")));
                }
            }
            bail!("no free addresses left in {v6}");
        }
    }
}

fn client_addresses(server: &Config, assigned: &[IpNet]) -> Vec<IpNet> {
    assigned
        .iter()
        .map(|net| {
            let prefix = server
                .interface
                .addresses
                .iter()
                .find(|s| s.contains(&net.addr()))
                .map_or_else(|| net.prefix_len(), IpNet::prefix_len);
            match net.addr() {
                IpAddr::V4(ip) => IpNet::V4(Ipv4Net::new(ip, prefix).expect("valid prefix")),
                IpAddr::V6(ip) => IpNet::V6(Ipv6Net::new(ip, prefix).expect("valid prefix")),
            }
        })
        .collect()
}

fn client_allowed_ips(server: &Config, full_tunnel: bool) -> Vec<IpNet> {
    if full_tunnel {
        let mut routes = Vec::new();
        if server
            .interface
            .addresses
            .iter()
            .any(|a| a.addr().is_ipv4())
        {
            routes.push("0.0.0.0/0".parse().expect("valid CIDR"));
        }
        if server
            .interface
            .addresses
            .iter()
            .any(|a| a.addr().is_ipv6())
        {
            routes.push("::/0".parse().expect("valid CIDR"));
        }
        routes
    } else {
        server
            .interface
            .addresses
            .iter()
            .map(IpNet::trunc)
            .collect()
    }
}

fn fmt_list<T: ToString>(items: &[T]) -> String {
    let inner = items
        .iter()
        .map(|x| format!("\"{x}\"", x = x.to_string()))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{inner}]")
}

#[derive(Deserialize)]
struct PeerHeaderOnly {
    public_key: Option<String>,
}

fn split_blocks(text: &str) -> Vec<(bool, String)> {
    let mut blocks: Vec<(bool, String)> = Vec::new();
    let mut current = String::new();
    let mut current_is_peer = false;

    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        let is_table_header = trimmed.starts_with('[') && !trimmed.starts_with('#');
        let is_peer_header = is_table_header && {
            let without_comment = trimmed.split('#').next().unwrap_or("").trim();
            without_comment == "[[peer]]"
        };
        if is_table_header {
            if !current.is_empty() {
                blocks.push((current_is_peer, std::mem::take(&mut current)));
            }
            current_is_peer = is_peer_header;
        }
        current.push_str(line);
    }
    if !current.is_empty() {
        blocks.push((current_is_peer, current));
    }
    blocks
}

fn block_matches_peer(block: &str, public_key: &str) -> bool {
    let body = block.split_once('\n').map_or("", |(_, rest)| rest);
    toml::from_str::<PeerHeaderOnly>(body)
        .is_ok_and(|parsed| parsed.public_key.as_deref().map(str::trim) == Some(public_key))
}

/// Removes the `[[peer]]` block matching `public_key`, preserving comments and
/// formatting everywhere else in the file.
fn remove_peer_block(text: &str, public_key: &str) -> Result<String> {
    let mut removed = false;
    let mut out = String::with_capacity(text.len());
    for (is_peer, block) in split_blocks(text) {
        if is_peer && !removed && block_matches_peer(&block, public_key) {
            removed = true;
            continue;
        }
        out.push_str(&block);
    }
    if !removed {
        bail!("could not locate peer block for {public_key}");
    }
    // Trim excessive trailing newlines while keeping one final newline.
    let trimmed = out.trim_end_matches('\n');
    let mut result = trimmed.to_owned();
    if !result.is_empty() {
        result.push('\n');
    }
    Ok(result)
}

/// Replaces or inserts `preshared_key` inside the `[[peer]]` block matching
/// `public_key`, preserving comments and formatting everywhere else.
fn set_peer_psk(text: &str, public_key: &str, new_psk: &str) -> Result<String> {
    let mut updated = false;
    let mut out = String::with_capacity(text.len() + 64);
    for (is_peer, block) in split_blocks(text) {
        if is_peer && !updated && block_matches_peer(&block, public_key) {
            updated = true;
            let mut replaced_line = false;
            let mut inserted_after_key = false;
            let mut lines_out = String::with_capacity(block.len() + 64);
            for line in block.split_inclusive('\n') {
                let key = line.split_once('=').map(|(k, _)| k.trim());
                if key == Some("preshared_key") {
                    let _ = writeln!(lines_out, "preshared_key = \"{new_psk}\"");
                    replaced_line = true;
                } else {
                    lines_out.push_str(line);
                    if !line.ends_with('\n') && key.is_some() {
                        lines_out.push('\n');
                    }
                    if key == Some("public_key") && !replaced_line {
                        inserted_after_key = true;
                        // Wait until loop end if there's an existing preshared_key line below.
                    }
                }
            }
            if !replaced_line {
                let mut rebuilt = String::with_capacity(block.len() + 64);
                let mut done = false;
                for line in block.split_inclusive('\n') {
                    let key = line.split_once('=').map(|(k, _)| k.trim());
                    rebuilt.push_str(line);
                    if inserted_after_key && !done && key == Some("public_key") {
                        if !line.ends_with('\n') {
                            rebuilt.push('\n');
                        }
                        let _ = writeln!(rebuilt, "preshared_key = \"{new_psk}\"");
                        done = true;
                    }
                }
                if !done {
                    if !rebuilt.ends_with('\n') {
                        rebuilt.push('\n');
                    }
                    let _ = writeln!(rebuilt, "preshared_key = \"{new_psk}\"");
                }
                out.push_str(&rebuilt);
            } else {
                out.push_str(&lines_out);
            }
        } else {
            out.push_str(&block);
        }
    }
    if !updated {
        bail!("could not locate peer block for {public_key}");
    }
    Ok(out)
}

const INVITE_PREFIX: &str = "vpnd1:";

/// Encodes a validated config file into a single-line `vpnd1:...` invite.
pub fn export_invite(config_path: &Path) -> Result<Zeroizing<String>> {
    let raw = read_secret_file(config_path)?;
    Config::parse(&raw).with_context(|| format!("in {}", config_path.display()))?;
    Ok(encode_invite(&raw))
}

pub fn encode_invite(config_toml: &str) -> Zeroizing<String> {
    let mut encoded = Zeroizing::new(String::from(INVITE_PREFIX));
    encoded.push_str(&URL_SAFE_NO_PAD.encode(config_toml.as_bytes()));
    encoded
}

pub fn decode_invite(invite: &str) -> Result<Zeroizing<String>> {
    let trimmed = invite.trim();
    let payload = trimmed
        .strip_prefix(INVITE_PREFIX)
        .with_context(|| format!("expected invite starting with {INVITE_PREFIX:?}"))?;
    let bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(payload)
            .context("decoding base64url invite")?,
    );
    let text = String::from_utf8(bytes.to_vec()).context("invite is not valid UTF-8")?;
    let text = Zeroizing::new(text);
    Config::parse(&text).context("validating invited config")?;
    Ok(text)
}

/// Decodes a `vpnd1:...` invite and writes a validated `0600` config file.
pub fn import_invite(invite: &str, output: &Path, force: bool) -> Result<Config> {
    let text = decode_invite(invite)?;
    let cfg = Config::parse(&text)?;
    write_secret_file(output, &text, force)?;
    Ok(cfg)
}

/// Renders a validated config (or its compact `vpnd1:` invite) as a terminal QR code.
pub fn render_qr(config_path: &Path, raw_toml: bool) -> Result<String> {
    let raw = read_secret_file(config_path)?;
    Config::parse(&raw).with_context(|| format!("in {}", config_path.display()))?;
    let payload = if raw_toml { raw } else { encode_invite(&raw) };
    let code =
        QrCode::new(payload.as_bytes()).map_err(|e| anyhow::anyhow!("encoding QR code: {e}"))?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

fn read_secret_file(path: &Path) -> Result<Zeroizing<String>> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(Zeroizing::new(text))
}

fn write_secret_file(path: &Path, contents: &str, overwrite: bool) -> Result<()> {
    if !overwrite && path.exists() {
        bail!(
            "{} already exists (pass --force to overwrite)",
            path.display()
        );
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.exists() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.toml");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{name}.tmp-{}-{seq}", std::process::id()));

    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut file = open
        .open(&tmp)
        .with_context(|| format!("creating temp file {}", tmp.display()))?;
    let write_res = (|| -> Result<()> {
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("writing {}", tmp.display()));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("replacing {}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use vpn_proto::keys::KeyPair;

    use super::*;

    #[test]
    fn allocates_next_free_ipv4_and_ipv6() {
        let kp = KeyPair::generate().unwrap();
        let p1 = KeyPair::generate().unwrap().public.to_base64();
        let cfg = Config::parse(&format!(
            "[interface]\nprivate_key = \"{}\"\naddresses = [\"10.8.0.1/24\"]\n\n[[peer]]\npublic_key = \"{p1}\"\nallowed_ips = [\"10.8.0.2/32\"]\n",
            kp.private.to_base64()
        ))
        .unwrap();
        assert_eq!(
            next_free_host(&cfg).unwrap(),
            "10.8.0.3/32".parse::<IpNet>().unwrap()
        );

        let cfg6 = Config::parse(&format!(
            "[interface]\nprivate_key = \"{}\"\naddresses = [\"fd08::1/64\"]\n",
            kp.private.to_base64()
        ))
        .unwrap();
        assert_eq!(
            next_free_host(&cfg6).unwrap(),
            "fd08::2/128".parse::<IpNet>().unwrap()
        );
        assert_eq!(
            client_allowed_ips(&cfg6, true),
            vec!["::/0".parse::<IpNet>().unwrap()]
        );

        // Skips addresses covered by an existing peer's routed subnet.
        let cfg_sub = Config::parse(&format!(
            "[interface]\nprivate_key = \"{}\"\naddresses = [\"10.8.0.1/24\"]\n\n[[peer]]\npublic_key = \"{p1}\"\nallowed_ips = [\"10.8.0.0/29\"]\n",
            kp.private.to_base64()
        ))
        .unwrap();
        assert_eq!(
            next_free_host(&cfg_sub).unwrap(),
            "10.8.0.8/32".parse::<IpNet>().unwrap()
        );
    }

    #[test]
    fn removes_only_matching_peer_block_and_keeps_comments() {
        let srv = KeyPair::generate().unwrap().private.to_base64();
        let p1 = KeyPair::generate().unwrap().public.to_base64();
        let p2 = KeyPair::generate().unwrap().public.to_base64();
        let text = format!(
            "# main config\n[interface]\nprivate_key = \"{srv}\"\naddresses = [\"10.8.0.1/24\"]\n\n[[peer]]\nname = \"alpha\"\npublic_key = \"{p1}\"\nallowed_ips = [\"10.8.0.2/32\"]\n\n[[peer]]\nname = \"beta\"\npublic_key = \"{p2}\"\nallowed_ips = [\"10.8.0.3/32\"]\n"
        );
        let out = remove_peer_block(&text, &p1).unwrap();
        assert!(out.contains("# main config"), "{out}");
        assert!(!out.contains("alpha"), "{out}");
        assert!(out.contains("beta"), "{out}");
        let parsed = Config::parse(&out).unwrap();
        assert_eq!(parsed.peers.len(), 1);
        assert_eq!(parsed.peers[0].name.as_deref(), Some("beta"));
    }

    #[test]
    fn invite_round_trips_and_qr_renders() {
        let kp = KeyPair::generate().unwrap();
        let peer_pub = KeyPair::generate().unwrap().public;
        let toml = format!(
            "[interface]\nprivate_key = \"{}\"\naddresses = [\"10.8.0.2/24\"]\n\n[[peer]]\npublic_key = \"{}\"\nendpoint = \"vpn.example.com:51820\"\nallowed_ips = [\"0.0.0.0/0\"]\n",
            kp.private.to_base64(),
            peer_pub.to_base64()
        );
        let invite = encode_invite(&toml);
        assert!(invite.starts_with(INVITE_PREFIX));
        assert!(!invite.contains('\n'));
        let decoded = decode_invite(&invite).unwrap();
        assert_eq!(&*decoded, &toml);
        assert!(decode_invite("bad:abc").is_err());

        let dir = std::env::temp_dir().join(format!("vpnd-qr-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("client.toml");
        write_secret_file(&path, &toml, true).unwrap();
        let qr = render_qr(&path, false).unwrap();
        assert!(qr.contains('▀') || qr.contains('▄') || qr.contains('█'));
        fs::remove_dir_all(dir).unwrap();
    }
}
