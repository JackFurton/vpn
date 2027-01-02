//! Points the system resolver at the tunnel's DNS servers while it's up.
//!
//! Linux: systemd-resolved, as per-link DNS on the tunnel interface with the
//! routing domain "~." (or specific "~domain" entries when `dns_domains` is
//! set). resolved drops per-link settings when the interface disappears, so
//! there's nothing to undo after vpnd has given up its privileges. Setting
//! them needs CAP_NET_ADMIN, which is why this runs before the drop.
//!
//! macOS: a resolver entry in the dynamic store via scutil, removed on exit.
//!
//! If DNS is configured but can't be applied, vpnd refuses to start rather
//! than come up with lookups silently leaking outside the tunnel.

use std::net::IpAddr;

use anyhow::Result;

#[must_use = "call remove() on shutdown"]
pub struct Applied {
    #[cfg(target_os = "macos")]
    key: Option<String>,
}

pub fn apply(servers: &[IpAddr], domains: &[String], ifname: &str) -> Result<Applied> {
    if servers.is_empty() {
        return Ok(Applied {
            #[cfg(target_os = "macos")]
            key: None,
        });
    }
    imp::apply(servers, domains, ifname)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn resolvectl_domain_args(ifname: &str, domains: &[String]) -> Vec<String> {
    let mut args = vec!["domain".into(), ifname.into()];
    if domains.is_empty() {
        // "~." makes this link the route for every domain, not just a search
        // domain, so nothing falls through to the physical interface's DNS.
        args.push("~.".into());
    } else {
        for d in domains {
            args.push(format!("~{d}"));
        }
    }
    args
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn scutil_script(key: &str, servers: &[IpAddr], domains: &[String]) -> String {
    let addrs: Vec<String> = servers.iter().map(IpAddr::to_string).collect();
    // An empty supplemental match domain matches every name; otherwise only
    // the listed domains are routed through the tunnel DNS servers.
    let match_domains = if domains.is_empty() {
        "\"\"".to_owned()
    } else {
        domains.join(" ")
    };
    format!(
        "d.init\nd.add ServerAddresses * {}\nd.add SupplementalMatchDomains * {match_domains}\nset {key}\n",
        addrs.join(" ")
    )
}

impl Applied {
    pub fn remove(self) {
        drop(self);
    }
}

impl Drop for Applied {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(key) = self.key.take() {
            let _ = scutil(&format!("remove {key}\n"));
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::process::Command;

    use anyhow::{Context, bail};

    use super::*;

    fn run(cmd: &str, args: &[String]) -> Result<()> {
        let out = Command::new(cmd)
            .args(args)
            .output()
            .with_context(|| format!("running {cmd}"))?;
        if !out.status.success() {
            bail!(
                "{cmd} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    pub fn apply(servers: &[IpAddr], domains: &[String], ifname: &str) -> Result<Applied> {
        let mut dns = vec!["dns".to_owned(), ifname.to_owned()];
        dns.extend(servers.iter().map(IpAddr::to_string));
        run("resolvectl", &dns).context(
            "setting DNS through systemd-resolved; it needs to be running, or remove `dns` from the config and set DNS yourself",
        )?;
        let domain_args = resolvectl_domain_args(ifname, domains);
        run("resolvectl", &domain_args)?;
        let default_route = if domains.is_empty() { "yes" } else { "no" };
        run(
            "resolvectl",
            &["default-route".into(), ifname.into(), default_route.into()],
        )?;
        tracing::info!(
            ?servers,
            ?domains,
            interface = ifname,
            "DNS goes through the tunnel"
        );
        Ok(Applied {})
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;

    pub fn apply(servers: &[IpAddr], domains: &[String], ifname: &str) -> Result<Applied> {
        let key = format!("State:/Network/Service/vpnd-{ifname}/DNS");
        scutil(&scutil_script(&key, servers, domains))?;
        tracing::info!(
            ?servers,
            ?domains,
            interface = ifname,
            "DNS goes through the tunnel"
        );
        Ok(Applied { key: Some(key) })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use anyhow::bail;

    use super::*;

    pub fn apply(_: &[IpAddr], _: &[String], _: &str) -> Result<Applied> {
        bail!("`dns` isn't supported on this platform yet");
    }
}

#[cfg(target_os = "macos")]
fn scutil(script: &str) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use anyhow::{Context, bail};

    let mut child = Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("running scutil")?;
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("scutil: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_full_and_split_dns_commands() {
        let srv: Vec<IpAddr> = vec!["10.8.0.1".parse().unwrap()];
        let split = vec!["home.arpa".to_owned(), "lan".to_owned()];

        assert_eq!(
            resolvectl_domain_args("vpn0", &[]),
            ["domain", "vpn0", "~."]
        );
        assert_eq!(
            resolvectl_domain_args("vpn0", &split),
            ["domain", "vpn0", "~home.arpa", "~lan"]
        );

        let full = scutil_script("State:/k", &srv, &[]);
        assert!(full.contains("SupplementalMatchDomains * \"\"\n"), "{full}");
        let scoped = scutil_script("State:/k", &srv, &split);
        assert!(
            scoped.contains("SupplementalMatchDomains * home.arpa lan\n"),
            "{scoped}"
        );
    }
}
