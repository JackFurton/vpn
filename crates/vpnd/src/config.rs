//! TOML config file. See examples/ for annotated configs.
//!
//! Parsing happens in two steps: serde reads the raw strings, then `validate`
//! turns them into typed values and checks the things serde can't, so every
//! error can name the peer it's about.

use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use serde::Deserialize;
use vpn_proto::keys::{KeyError, PresharedKey, PrivateKey, PublicKey};
use zeroize::Zeroizing;

pub const DEFAULT_MTU: u16 = 1420;
/// IPv6 requires every link to carry 1280-byte packets.
pub const MIN_MTU: u16 = 1280;
pub const MAX_MTU: u16 = 9000;
pub const MAX_PEER_NAME_LEN: usize = 64;

/// A peer endpoint: either a literal IP:port (IPv6 bracketed) or a hostname:port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Addr(SocketAddr),
    Host { host: String, port: u16 },
}

impl Endpoint {
    pub fn as_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Addr(addr) => Some(*addr),
            Self::Host { .. } => None,
        }
    }

    pub fn as_host(&self) -> Option<(&str, u16)> {
        match self {
            Self::Host { host, port } => Some((host.as_str(), *port)),
            Self::Addr(_) => None,
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Addr(addr) => write!(f, "{addr}"),
            Self::Host { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

impl FromStr for Endpoint {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(addr) = s.parse::<SocketAddr>() {
            if addr.port() == 0 {
                return Err("port 0 isn't valid".into());
            }
            return Ok(Self::Addr(addr));
        }
        let Some((host, port_str)) = s.rsplit_once(':') else {
            return Err("expected ip:port or host:port".into());
        };
        if host.is_empty() {
            return Err("missing host".into());
        }
        if host.starts_with('[') || host.ends_with(']') {
            return Err("invalid bracketed IPv6 endpoint".into());
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid port {port_str:?}"))?;
        if port == 0 {
            return Err("port 0 isn't valid".into());
        }
        let trimmed = host.strip_suffix('.').unwrap_or(host);
        if trimmed.is_empty() || trimmed.len() > 253 {
            return Err(format!("invalid hostname {host:?}"));
        }
        // Reject malformed numeric IPv4 literals like 999.999.999.999:51820.
        if trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return Err(format!("invalid IP address {host:?}"));
        }
        for label in trimmed.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(format!("invalid hostname {host:?}"));
            }
        }
        Ok(Self::Host {
            host: host.to_owned(),
            port,
        })
    }
}

#[derive(Debug)]
pub struct Config {
    pub interface: Interface,
    pub peers: Vec<Peer>,
}

#[derive(Debug)]
pub struct Interface {
    pub private_key: PrivateKey,
    /// None means pick a random port, which is fine for a client.
    pub listen_port: Option<u16>,
    pub addresses: Vec<IpNet>,
    pub mtu: u16,
    /// Where to serve Prometheus metrics, if anywhere.
    pub metrics: Option<SocketAddr>,
    /// DNS servers to use while the tunnel is up. Empty leaves DNS alone.
    pub dns: Vec<IpAddr>,
    /// Domains to route through `dns`. Empty routes all domains (`~.`).
    pub dns_domains: Vec<String>,
}

/// An RFC 3339 peer expiration timestamp (e.g. `2027-01-15T00:00:00Z` or
/// `2027-01-15T12:30:00-05:00`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiresAt {
    raw: String,
    at: SystemTime,
}

impl ExpiresAt {
    pub fn at(&self) -> SystemTime {
        self.at
    }

    pub fn is_expired(&self, now: SystemTime) -> bool {
        now >= self.at
    }
}

impl fmt::Display for ExpiresAt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl FromStr for ExpiresAt {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let bytes = s.as_bytes();
        if !s.is_ascii()
            || bytes.len() < 20
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || bytes[13] != b':'
            || bytes[16] != b':'
        {
            return Err("expected RFC 3339 timestamp like 2027-01-15T00:00:00Z".into());
        }
        if !matches!(bytes[10], b'T' | b't') {
            return Err("expected 'T' separator between date and time".into());
        }
        let parse_digits = |slice: &str, name: &str| -> Result<u32, String> {
            if !slice.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid {name}"));
            }
            slice.parse().map_err(|_| format!("invalid {name}"))
        };
        let year = i64::from(parse_digits(&s[0..4], "year")?);
        let month = parse_digits(&s[5..7], "month")?;
        let day = parse_digits(&s[8..10], "day")?;
        let hour = parse_digits(&s[11..13], "hour")?;
        let min = parse_digits(&s[14..16], "minute")?;
        let sec = parse_digits(&s[17..19], "second")?;

        if !(1..=12).contains(&month) {
            return Err(format!("month {month} out of range 1..=12"));
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(format!("day {day} out of range 1..={max_day}"));
        }
        if hour > 23 || min > 59 || sec > 59 {
            return Err("time component out of range".into());
        }

        let mut rest = &s[19..];
        if let Some(after_dot) = rest.strip_prefix('.') {
            let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return Err("empty fractional seconds".into());
            }
            rest = &after_dot[digits..];
        }

        let offset_secs: i64 = if matches!(rest, "Z" | "z") {
            0
        } else if rest.len() == 6
            && matches!(rest.as_bytes()[0], b'+' | b'-')
            && rest.as_bytes()[3] == b':'
        {
            let sign = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
            let oh = i64::from(parse_digits(&rest[1..3], "offset hour")?);
            let om = i64::from(parse_digits(&rest[4..6], "offset minute")?);
            if oh > 23 || om > 59 {
                return Err("timezone offset out of range".into());
            }
            sign * (oh * 3600 + om * 60)
        } else {
            return Err("expected timezone offset 'Z' or '+/-HH:MM'".into());
        };

        let days = days_from_civil(year, month, day);
        let unix_secs =
            days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec)
                - offset_secs;
        let at = if unix_secs >= 0 {
            UNIX_EPOCH
                .checked_add(Duration::from_secs(unix_secs as u64))
                .ok_or("timestamp out of range")?
        } else {
            UNIX_EPOCH
                .checked_sub(Duration::from_secs(unix_secs.unsigned_abs()))
                .ok_or("timestamp out of range")?
        };
        Ok(Self {
            raw: s.to_owned(),
            at,
        })
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let m = i64::from(m);
    let d = i64::from(d);
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub name: Option<String>,
    pub public_key: PublicKey,
    pub preshared_key: Option<PresharedKey>,
    pub endpoint: Option<Endpoint>,
    pub allowed_ips: Vec<IpNet>,
    pub persistent_keepalive: Option<u16>,
    pub expires_at: Option<ExpiresAt>,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
    #[error("interface private_key: {0}")]
    PrivateKey(KeyError),
    #[error("peer {index}: public_key: {source}")]
    PublicKey { index: usize, source: KeyError },
    #[error("peer {index}: preshared_key: {source}")]
    PresharedKey { index: usize, source: KeyError },
    #[error("interface needs at least one address")]
    NoAddress,
    #[error("listen_port 0 isn't valid, leave it out to pick a random port")]
    ZeroPort,
    #[error("mtu {0} is outside {MIN_MTU}..={MAX_MTU}")]
    Mtu(u16),
    #[error("peer {index} has our own public key")]
    SelfPeer { index: usize },
    #[error("peers {first} and {second} have the same public key")]
    DuplicatePeer { first: usize, second: usize },
    #[error("peer {index}: allowed_ips {net} has host bits set, did you mean {}?", net.trunc())]
    HostBits { index: usize, net: IpNet },
    #[error("peers {first} and {second} both claim allowed_ips {net}")]
    DuplicateRoute {
        first: usize,
        second: usize,
        net: IpNet,
    },
    #[error("peer {index}: persistent_keepalive 0 isn't valid, leave it out to disable")]
    ZeroKeepalive { index: usize },
    #[error(
        "peer {index}: invalid name {name:?} (must be 1..={MAX_PEER_NAME_LEN} ASCII alphanumeric, '-', '_', or '.')"
    )]
    InvalidPeerName { index: usize, name: String },
    #[error("peers {first} and {second} have the same name {name:?}")]
    DuplicatePeerName {
        first: usize,
        second: usize,
        name: String,
    },
    #[error("peer {index}: endpoint {endpoint:?}: {reason}")]
    InvalidEndpoint {
        index: usize,
        endpoint: String,
        reason: String,
    },
    #[error("dns_domains requires at least one dns server")]
    DnsDomainsWithoutDns,
    #[error("invalid dns_domains entry {0:?}")]
    InvalidDnsDomain(String),
    #[error("peer {index}: expires_at {value:?}: {reason}")]
    InvalidExpiresAt {
        index: usize,
        value: String,
        reason: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    interface: RawInterface,
    #[serde(default, rename = "peer")]
    peers: Vec<RawPeer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInterface {
    private_key: String,
    listen_port: Option<u16>,
    addresses: Vec<IpNet>,
    mtu: Option<u16>,
    metrics: Option<SocketAddr>,
    #[serde(default)]
    dns: Vec<IpAddr>,
    #[serde(default)]
    dns_domains: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPeer {
    name: Option<String>,
    public_key: String,
    preshared_key: Option<String>,
    endpoint: Option<String>,
    #[serde(default)]
    allowed_ips: Vec<IpNet>,
    persistent_keepalive: Option<u16>,
    expires_at: Option<String>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        if let Some(warning) = permission_warning(path) {
            tracing::warn!("{warning}");
        }
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let text = Zeroizing::new(text);
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        validate(toml::from_str(text)?)
    }

    pub fn format_summary(&self) -> String {
        use std::fmt::Write as _;

        let i = &self.interface;
        let addrs = i
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let mut out = String::new();
        let _ = writeln!(out, "config ok");
        let _ = writeln!(
            out,
            "public key: {}",
            i.private_key.public_key().to_base64()
        );
        let _ = writeln!(out, "addresses: {addrs}");
        match i.listen_port {
            Some(port) => {
                let _ = writeln!(out, "listen port: {port}");
            }
            None => {
                let _ = writeln!(out, "listen port: random");
            }
        }
        let _ = writeln!(out, "mtu: {}", i.mtu);
        let now = SystemTime::now();
        let names: Vec<String> = self
            .peers
            .iter()
            .filter_map(|p| {
                let name = p.name.as_deref()?;
                if p.expires_at.as_ref().is_some_and(|e| e.is_expired(now)) {
                    Some(format!("{name} [expired]"))
                } else {
                    Some(name.to_owned())
                }
            })
            .collect();
        let expired_count = self
            .peers
            .iter()
            .filter(|p| p.expires_at.as_ref().is_some_and(|e| e.is_expired(now)))
            .count();
        if names.is_empty() {
            let _ = writeln!(out, "peers: {}", self.peers.len());
        } else {
            let _ = writeln!(out, "peers: {} ({})", self.peers.len(), names.join(", "));
        }
        if expired_count > 0 {
            let _ = writeln!(out, "warning: {expired_count} peer(s) expired");
        }
        out
    }
}

fn validate(raw: RawConfig) -> Result<Config, ConfigError> {
    let i = raw.interface;
    let private_key: PrivateKey = Zeroizing::new(i.private_key)
        .parse()
        .map_err(ConfigError::PrivateKey)?;
    if i.addresses.is_empty() {
        return Err(ConfigError::NoAddress);
    }
    if i.listen_port == Some(0) {
        return Err(ConfigError::ZeroPort);
    }
    let mtu = i.mtu.unwrap_or(DEFAULT_MTU);
    if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        return Err(ConfigError::Mtu(mtu));
    }
    if !i.dns_domains.is_empty() && i.dns.is_empty() {
        return Err(ConfigError::DnsDomainsWithoutDns);
    }
    let mut dns_domains = Vec::with_capacity(i.dns_domains.len());
    for raw in i.dns_domains {
        let cleaned = raw.trim().trim_start_matches("~.").trim_end_matches('.');
        if !valid_dns_domain(cleaned) {
            return Err(ConfigError::InvalidDnsDomain(raw));
        }
        dns_domains.push(cleaned.to_owned());
    }

    let own_public = private_key.public_key();
    let mut peers: Vec<Peer> = Vec::with_capacity(raw.peers.len());
    for (index, p) in raw.peers.into_iter().enumerate() {
        let public_key: PublicKey = p
            .public_key
            .parse()
            .map_err(|source| ConfigError::PublicKey { index, source })?;
        if public_key == own_public {
            return Err(ConfigError::SelfPeer { index });
        }
        if let Some(first) = peers.iter().position(|q| q.public_key == public_key) {
            return Err(ConfigError::DuplicatePeer {
                first,
                second: index,
            });
        }
        if p.persistent_keepalive == Some(0) {
            return Err(ConfigError::ZeroKeepalive { index });
        }
        if let Some(&net) = p.allowed_ips.iter().find(|n| **n != n.trunc()) {
            return Err(ConfigError::HostBits { index, net });
        }
        // Nested prefixes across peers are fine: the longest match wins, so
        // one peer can be the default route while another owns a /32. The
        // same prefix on two peers has no winner.
        for (first, q) in peers.iter().enumerate() {
            if let Some(&net) = p.allowed_ips.iter().find(|n| q.allowed_ips.contains(n)) {
                return Err(ConfigError::DuplicateRoute {
                    first,
                    second: index,
                    net,
                });
            }
        }
        if let Some(name) = p.name.as_deref() {
            if !valid_peer_name(name) {
                return Err(ConfigError::InvalidPeerName {
                    index,
                    name: name.to_owned(),
                });
            }
            if let Some(first) = peers.iter().position(|q| q.name.as_deref() == Some(name)) {
                return Err(ConfigError::DuplicatePeerName {
                    first,
                    second: index,
                    name: name.to_owned(),
                });
            }
        }
        let preshared_key = p
            .preshared_key
            .map(|raw| {
                Zeroizing::new(raw)
                    .parse::<PresharedKey>()
                    .map_err(|source| ConfigError::PresharedKey { index, source })
            })
            .transpose()?;
        let endpoint = p
            .endpoint
            .map(|raw| {
                raw.parse::<Endpoint>()
                    .map_err(|reason| ConfigError::InvalidEndpoint {
                        index,
                        endpoint: raw,
                        reason,
                    })
            })
            .transpose()?;
        let expires_at = p
            .expires_at
            .map(|raw| {
                raw.parse::<ExpiresAt>()
                    .map_err(|reason| ConfigError::InvalidExpiresAt {
                        index,
                        value: raw,
                        reason,
                    })
            })
            .transpose()?;
        peers.push(Peer {
            name: p.name,
            public_key,
            preshared_key,
            endpoint,
            allowed_ips: p.allowed_ips,
            persistent_keepalive: p.persistent_keepalive,
            expires_at,
        });
    }

    Ok(Config {
        interface: Interface {
            private_key,
            listen_port: i.listen_port,
            addresses: i.addresses,
            mtu,
            metrics: i.metrics,
            dns: i.dns,
            dns_domains,
        },
        peers,
    })
}

fn valid_dns_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn valid_peer_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_PEER_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(unix)]
fn permission_warning(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).ok()?.permissions().mode();
    (mode & 0o077 != 0).then(|| {
        format!(
            "{} holds a private key but is accessible to group or others (mode {:o}), run chmod 600",
            path.display(),
            mode & 0o777
        )
    })
}

#[cfg(not(unix))]
fn permission_warning(_: &Path) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use vpn_proto::keys::KeyPair;

    use super::*;

    fn key() -> KeyPair {
        KeyPair::generate().unwrap()
    }

    fn config(peers: &str) -> String {
        format!(
            "[interface]\nprivate_key = \"{}\"\naddresses = [\"10.8.0.1/24\"]\n{peers}",
            key().private.to_base64()
        )
    }

    fn peer(allowed: &str) -> String {
        format!(
            "[[peer]]\npublic_key = \"{}\"\nallowed_ips = [{allowed}]\n",
            key().public.to_base64()
        )
    }

    fn err(text: &str) -> String {
        Config::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn parses_full_config() {
        let pk = key().public;
        let text = config(&format!(
            "listen_port = 51820\nmtu = 1400\n\n[[peer]]\npublic_key = \"{}\"\nendpoint = \"203.0.113.5:51820\"\nallowed_ips = [\"10.8.0.2/32\", \"fd00::/64\"]\npersistent_keepalive = 25\n",
            pk.to_base64()
        ));
        // listen_port and mtu above land in [interface] since no table follows yet.
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.interface.listen_port, Some(51820));
        assert_eq!(c.interface.mtu, 1400);
        assert_eq!(c.peers.len(), 1);
        let p = &c.peers[0];
        assert_eq!(p.public_key, pk);
        assert_eq!(
            p.endpoint,
            Some(Endpoint::Addr("203.0.113.5:51820".parse().unwrap()))
        );
        assert_eq!(p.allowed_ips.len(), 2);
        assert_eq!(p.persistent_keepalive, Some(25));
    }

    #[test]
    fn parses_dns() {
        let c = Config::parse(&config("dns = [\"10.8.0.1\", \"fd08::1\"]\n")).unwrap();
        assert_eq!(c.interface.dns.len(), 2);
        assert!(Config::parse(&config("dns = [\"not-an-ip\"]\n")).is_err());
    }

    #[test]
    fn parses_and_validates_dns_domains() {
        let c = Config::parse(&config(
            "dns = [\"10.8.0.1\"]\ndns_domains = [\"home.arpa\", \"~.lan.\"]\n",
        ))
        .unwrap();
        assert_eq!(c.interface.dns_domains, vec!["home.arpa", "lan"]);
        assert!(err(&config("dns_domains = [\"home.arpa\"]\n")).contains("requires"));
        assert!(
            err(&config(
                "dns = [\"10.8.0.1\"]\ndns_domains = [\"bad domain\"]\n"
            ))
            .contains("invalid dns_domains")
        );
    }

    #[test]
    fn defaults() {
        let c = Config::parse(&config("")).unwrap();
        assert_eq!(c.interface.mtu, DEFAULT_MTU);
        assert_eq!(c.interface.listen_port, None);
        assert!(c.peers.is_empty());
    }

    #[test]
    fn rejects_bad_keys() {
        let text = "[interface]\nprivate_key = \"nope\"\naddresses = [\"10.8.0.1/24\"]\n";
        assert!(err(text).starts_with("interface private_key"));
        let text = config("[[peer]]\npublic_key = \"AAAA\"\n");
        assert!(
            err(&text).starts_with("peer 0: public_key"),
            "{}",
            err(&text)
        );
    }

    #[test]
    fn rejects_typos_and_bad_values() {
        assert!(err(&config("mtuu = 1400\n")).contains("unknown field"));
        assert!(err(&config("mtu = 1000\n")).contains("mtu 1000"));
        assert!(err(&config("listen_port = 0\n")).contains("listen_port 0"));
        let no_addr = format!(
            "[interface]\nprivate_key = \"{}\"\naddresses = []\n",
            key().private.to_base64()
        );
        assert_eq!(err(&no_addr), "interface needs at least one address");
    }

    #[test]
    fn rejects_self_and_duplicate_peers() {
        let kp = key();
        let own = format!(
            "[interface]\nprivate_key = \"{}\"\naddresses = [\"10.8.0.1/24\"]\n[[peer]]\npublic_key = \"{}\"\n",
            kp.private.to_base64(),
            kp.public.to_base64()
        );
        assert_eq!(err(&own), "peer 0 has our own public key");

        let p = peer("");
        assert_eq!(
            err(&config(&format!("{p}{p}"))),
            "peers 0 and 1 have the same public key"
        );
    }

    #[test]
    fn rejects_host_bits_with_suggestion() {
        assert_eq!(
            err(&config(&peer("\"10.8.0.5/24\""))),
            "peer 0: allowed_ips 10.8.0.5/24 has host bits set, did you mean 10.8.0.0/24?"
        );
    }

    #[test]
    fn nested_routes_ok_duplicates_not() {
        let nested = config(&format!(
            "{}{}",
            peer("\"0.0.0.0/0\""),
            peer("\"10.8.0.2/32\"")
        ));
        assert!(Config::parse(&nested).is_ok());

        let text = config(&format!(
            "{}{}",
            peer("\"10.0.0.0/8\""),
            peer("\"192.168.0.0/16\", \"10.0.0.0/8\"")
        ));
        assert_eq!(
            err(&text),
            "peers 0 and 1 both claim allowed_ips 10.0.0.0/8"
        );
    }

    #[test]
    fn examples_parse() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
        for name in ["server.toml", "client.toml"] {
            let text = fs::read_to_string(dir.join(name)).unwrap();
            let filled = text
                .replace("<PRIVATE_KEY>", &key().private.to_base64())
                .replace("<PEER_PUBLIC_KEY>", &key().public.to_base64())
                .replace("<PEER2_PUBLIC_KEY>", &key().public.to_base64());
            Config::parse(&filled).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn warns_on_readable_config() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("vpnd-perm-{}.toml", std::process::id()));
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(permission_warning(&path).unwrap().contains("mode 644"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(permission_warning(&path).is_none());
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn formats_summary() {
        let kp = key();
        let peer_pub = key().public;
        let text = format!(
            "[interface]\nprivate_key = \"{}\"\nlisten_port = 51820\naddresses = [\"10.8.0.1/24\", \"fd08::1/64\"]\n\n[[peer]]\npublic_key = \"{}\"\nallowed_ips = [\"10.8.0.2/32\"]\n",
            kp.private.to_base64(),
            peer_pub.to_base64()
        );
        let summary = Config::parse(&text).unwrap().format_summary();
        assert!(summary.contains("config ok\n"), "{summary}");
        assert!(
            summary.contains(&format!("public key: {}\n", kp.public.to_base64())),
            "{summary}"
        );
        assert!(
            summary.contains("addresses: 10.8.0.1/24, fd08::1/64\n"),
            "{summary}"
        );
        assert!(summary.contains("listen port: 51820\n"), "{summary}");
        assert!(summary.contains("peers: 1\n"), "{summary}");

        let named_text = format!(
            "[interface]\nprivate_key = \"{}\"\naddresses = [\"10.8.0.1/24\"]\n\n[[peer]]\nname = \"laptop\"\npublic_key = \"{}\"\n\n[[peer]]\nname = \"phone\"\npublic_key = \"{}\"\n",
            kp.private.to_base64(),
            key().public.to_base64(),
            key().public.to_base64()
        );
        let named_summary = Config::parse(&named_text).unwrap().format_summary();
        assert!(
            named_summary.contains("peers: 2 (laptop, phone)\n"),
            "{named_summary}"
        );

        let minimal = Config::parse(&config("")).unwrap().format_summary();
        assert!(minimal.contains("listen port: random\n"), "{minimal}");
        assert!(minimal.contains("peers: 0\n"), "{minimal}");
    }

    #[test]
    fn parses_and_validates_hostname_endpoints() {
        let ep = |raw: &str| {
            format!(
                "[[peer]]\npublic_key = \"{}\"\nendpoint = \"{raw}\"\n",
                key().public.to_base64()
            )
        };
        let c = Config::parse(&config(&ep("vpn.example.com:51820"))).unwrap();
        assert_eq!(
            c.peers[0].endpoint,
            Some(Endpoint::Host {
                host: "vpn.example.com".into(),
                port: 51820
            })
        );
        let c = Config::parse(&config(&ep("localhost.:51820"))).unwrap();
        assert_eq!(
            c.peers[0].endpoint,
            Some(Endpoint::Host {
                host: "localhost.".into(),
                port: 51820
            })
        );
        let c = Config::parse(&config(&ep("[2001:db8::1]:51820"))).unwrap();
        assert!(matches!(c.peers[0].endpoint, Some(Endpoint::Addr(_))));

        for bad in [
            "vpn.example.com",
            "vpn.example.com:0",
            "203.0.113.5:0",
            ":51820",
            "vpn..example.com:51820",
            "-bad.example.com:51820",
            "bad-.example.com:51820",
            "bad host:51820",
            "999.999.999.999:51820",
            "[::1:51820",
            "[vpn.example.com]:51820",
            "[::1]:notaport",
        ] {
            assert!(err(&config(&ep(bad))).contains("endpoint"), "{bad}");
        }
    }

    #[test]
    fn validates_peer_names() {
        let p = |name: &str| {
            format!(
                "[[peer]]\nname = \"{name}\"\npublic_key = \"{}\"\n",
                key().public.to_base64()
            )
        };
        let c = Config::parse(&config(&p("laptop-1_home.local"))).unwrap();
        assert_eq!(c.peers[0].name.as_deref(), Some("laptop-1_home.local"));

        assert!(err(&config(&p(""))).contains("invalid name"));
        assert!(err(&config(&p("bad name"))).contains("invalid name"));
        assert!(err(&config(&p(&"a".repeat(MAX_PEER_NAME_LEN + 1)))).contains("invalid name"));
        assert!(
            err(&config(&format!("{}{}", p("laptop"), p("laptop"))))
                .contains("same name \"laptop\"")
        );
    }

    #[test]
    fn parses_and_validates_preshared_key() {
        let psk = PresharedKey::generate().unwrap();
        let text = config(&format!(
            "[[peer]]\npublic_key = \"{}\"\npreshared_key = \"{}\"\n",
            key().public.to_base64(),
            psk.to_base64()
        ));
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.peers[0].preshared_key, Some(psk));

        let bad = config(&format!(
            "[[peer]]\npublic_key = \"{}\"\npreshared_key = \"nope\"\n",
            key().public.to_base64()
        ));
        assert!(err(&bad).starts_with("peer 0: preshared_key"));
    }

    #[test]
    fn parses_and_validates_expires_at() {
        let z: ExpiresAt = "2027-01-15T00:00:00Z".parse().unwrap();
        let off: ExpiresAt = "2027-01-15T02:00:00+02:00".parse().unwrap();
        assert_eq!(z.at(), off.at());
        assert!("2024-02-29T12:00:00Z".parse::<ExpiresAt>().is_ok());
        assert!("2025-02-29T12:00:00Z".parse::<ExpiresAt>().is_err());
        assert!("not-a-date".parse::<ExpiresAt>().is_err());
        assert!("2027-01-15T00:00:0\u{00e9}Z".parse::<ExpiresAt>().is_err());
        assert!("2027-+1-+5T+0:+0:+0Z".parse::<ExpiresAt>().is_err());
        assert!("-999-01-15T00:00:00Z".parse::<ExpiresAt>().is_err());

        let text = config(&format!(
            "[[peer]]\nname = \"guest\"\npublic_key = \"{}\"\nexpires_at = \"2000-01-01T00:00:00Z\"\n",
            key().public.to_base64()
        ));
        let c = Config::parse(&text).unwrap();
        let summary = c.format_summary();
        assert!(summary.contains("guest [expired]"), "{summary}");
        assert!(summary.contains("warning: 1 peer(s) expired"), "{summary}");
    }
}
